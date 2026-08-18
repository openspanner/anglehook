"""
AngleHook - AI 代码审计平台 — 后端入口 (FastAPI) -liuyan2026817
复用 ai_security_agent 引擎，提供 REST API 与静态前端。
运行: python backend/main.py
"""
import asyncio
import json
import os
import queue
import secrets
import shutil
import sys
import threading
import time
import uuid
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ai_security_agent.core.orchestrator import Orchestrator  # noqa: E402
from ai_security_agent.core.models import AuditReport, VulnerabilityReport  # noqa: E402
from ai_security_agent.repair import RepairAgent  # noqa: E402
from ai_security_agent.utils.config import get_config  # noqa: E402

FRONTEND_DIR = ROOT / "frontend"
FRONTEND_DIR.mkdir(parents=True, exist_ok=True)

# 文件上传：临时目录、大小上限与允许的代码文件扩展名
UPLOAD_DIR = ROOT / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10MB
ALLOWED_UPLOAD_EXTS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go",
    ".php", ".rb", ".c", ".cpp", ".cs", ".swift", ".kt", ".rs",
    ".yaml", ".yml", ".toml", ".json", ".xml",
}

app = FastAPI(title="AngleHook - AI 代码审计平台")

_jobs = {}
_lock = threading.Lock()

# 先加载 .env，确保 ANGLEHOOK_API_TOKEN 等环境变量在读取前生效
get_config()

# 可选 API Token：设置 ANGLEHOOK_API_TOKEN 后所有 /api/* 请求需携带该 token
API_TOKEN = os.environ.get("ANGLEHOOK_API_TOKEN", "")

# 并发与清理限制，防止无界线程与内存泄漏
MAX_CONCURRENT_JOBS = 4
JOB_TTL_SECONDS = 1800

# 扫描根目录白名单：/api/scan 的 target 必须位于以下目录之一，防止任意目录/文件读取
# 可通过环境变量 ANGLEHOOK_SCAN_ROOTS 覆盖（逗号分隔多个路径），默认仅允许项目根目录
def _scan_roots():
    raw = os.environ.get("ANGLEHOOK_SCAN_ROOTS", str(ROOT))
    roots = []
    for part in raw.split(","):
        part = part.strip()
        if part:
            roots.append(Path(part).expanduser().resolve())
    return roots

def _is_allowed_target(target_path: Path) -> bool:
    """校验扫描目标是否在允许的根目录范围内"""
    target = target_path.resolve()
    for root in _scan_roots():
        try:
            if os.path.commonpath([str(target), str(root)]) == str(root):
                return True
        except ValueError:
            continue
    return False

def _safe_filename(name: str) -> str:
    """清洗上传文件名，去掉路径与危险字符，防止路径穿越"""
    name = Path(name or "").name
    name = "".join(c for c in name if c.isalnum() or c in "._-")
    return name or "uploaded_file"

def _verify_token(request: Request):
    """校验 API Token；未配置时仅允许本机回环访问，防止对外暴露被滥用"""
    token = request.headers.get("X-API-Token") or request.query_params.get("token")
    if API_TOKEN:
        if not token or not secrets.compare_digest(token, API_TOKEN):
            raise HTTPException(status_code=401, detail="未授权")
        return
    # 未配置 token：仅允许本机回环，避免误对外暴露
    host = (request.client.host if request.client else "") or ""
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise HTTPException(status_code=403, detail="未配置 ANGLEHOOK_API_TOKEN，禁止非本机访问")


def _prune_jobs():
    """清理已结束且超过 TTL 的任务，避免内存持续增长"""
    now = time.time()
    for jid in list(_jobs.keys()):
        job = _jobs[jid]
        if job["status"] in ("done", "error") and now - job.get("finished_at", now) > JOB_TTL_SECONDS:
            _jobs.pop(jid, None)

# ---- 序列化 ----
def _attack_path_text(ap) -> str:
    if not ap:
        return ""
    parts = [s.description for s in ap.steps]
    if ap.payload_example:
        parts.append(f"Payload: {ap.payload_example}")
    return " → ".join(parts)

def _display_path(file_path: str, target: str) -> str:
    """将绝对路径转为相对扫描目标的路径，避免暴露用户本地目录"""
    try:
        return os.path.relpath(file_path, os.path.abspath(target))
    except (ValueError, TypeError):
        return file_path


def finding_to_dict(f: VulnerabilityReport, target: str) -> dict:
    return {
        "id": f.id,
        "title": f.title,
        "vulnerability_type": f.vulnerability_type,
        "cwe_id": f.cwe_id,
        "severity": f.severity.value,
        "confidence": f.confidence.value,
        "cvss_score": f.cvss_score,
        "file_path": _display_path(f.file_path, target),
        "line_no": f.line_no,
        "vulnerable_code": f.vulnerable_code,
        "ai_analysis": f.ai_analysis,
        "attack_path": _attack_path_text(f.attack_path),
        "fix_suggestion": {
            "description": f.fix_suggestion.description,
            "safe_code": f.fix_suggestion.safe_code,
            "additional_notes": f.fix_suggestion.additional_notes,
        } if f.fix_suggestion else None,
        "risk_score": f.risk_score,
        "category": f.category,
        "dynamic_verified": f.dynamic_verified,
    }


def report_to_dict(r: AuditReport) -> dict:
    return {
        "target": r.target,
        "total_files": r.total_files,
        "total_findings": r.total_findings,
        "scan_duration_seconds": r.scan_duration_seconds,
        "overall_risk": r.overall_risk,
        "security_score": r.security_score,
        "risk_level": r.risk_level,
        "reliability_verdict": r.reliability_verdict,
        "category_scores": r.category_scores,
        "severity_counts": {
            "critical": r.critical_count,
            "high": r.high_count,
            "medium": r.medium_count,
            "low": r.low_count,
            "info": r.info_count,
        },
        "findings": [finding_to_dict(f, r.target) for f in r.findings],
    }

# ---- 扫描任务 ----
def _run_scan(job_id: str, target: str, mode: str, enable_ai: bool):
    job = _jobs[job_id]
    q = job["events"]

    def emit(event_type: str, data: dict):
        q.put({"type": event_type, **data})

    try:
        orch = Orchestrator(target, enable_ai=enable_ai, progress_callback=emit, mode=mode)
        report = orch.run()
        job["report_obj"] = report
        job["result"] = report_to_dict(report)
        job["report_path"] = getattr(report, "report_path", "")
        job["status"] = "done"
    except Exception as e:  # noqa: BLE001
        job["status"] = "error"
        job["error"] = str(e)
        emit("error", {"message": str(e)})
    finally:
        job["finished_at"] = time.time()
        upload_dir = job.get("upload_dir")
        if upload_dir:
            shutil.rmtree(upload_dir, ignore_errors=True)


@app.post("/api/upload", dependencies=[Depends(_verify_token)])
async def upload_files(
    files: list[UploadFile] = File(...),
    mode: str = Form("cloud"),
    enable_ai: bool = Form(True),
):
    if not files:
        return JSONResponse({"error": "未选择文件"}, status_code=400)

    job_id = uuid.uuid4().hex[:12]
    upload_dir = UPLOAD_DIR / job_id
    upload_dir.mkdir(parents=True, exist_ok=True)

    saved_names = []
    seen_names = set()
    for f in files:
        filename = _safe_filename(f.filename or "")
        ext = os.path.splitext(filename)[1].lower()
        if ext not in ALLOWED_UPLOAD_EXTS:
            shutil.rmtree(upload_dir, ignore_errors=True)
            return JSONResponse(
                {"error": f"不支持的文件类型: {ext or '(无扩展名)'} ({f.filename})"},
                status_code=400,
            )

        data = await f.read()
        if len(data) > MAX_UPLOAD_BYTES:
            shutil.rmtree(upload_dir, ignore_errors=True)
            return JSONResponse({"error": f"文件过大，超过 10MB 限制: {f.filename}"}, status_code=400)

        # 处理同批次重名文件，避免相互覆盖
        final_name = filename
        if filename.lower() in seen_names:
            stem, suffix = os.path.splitext(filename)
            idx = 2
            while f"{stem}_{idx}{suffix}".lower() in seen_names:
                idx += 1
            final_name = f"{stem}_{idx}{suffix}"
        seen_names.add(final_name.lower())

        (upload_dir / final_name).write_bytes(data)
        saved_names.append(final_name)

    with _lock:
        _prune_jobs()
        running = sum(1 for j in _jobs.values() if j["status"] == "running")
        if running >= MAX_CONCURRENT_JOBS:
            shutil.rmtree(upload_dir, ignore_errors=True)
            return JSONResponse({"error": "并发扫描任务过多，请稍后再试"}, status_code=429)
        _jobs[job_id] = {
            "status": "running",
            "target": str(upload_dir.resolve()),
            "mode": mode,
            "result": None,
            "error": None,
            "report_obj": None,
            "report_path": "",
            "events": queue.Queue(),
            "finished_at": None,
            "upload_dir": str(upload_dir),
        }

    threading.Thread(
        target=_run_scan,
        args=(job_id, str(upload_dir.resolve()), mode, enable_ai),
        daemon=True,
    ).start()
    return {"job_id": job_id, "files": saved_names}


@app.post("/api/scan", dependencies=[Depends(_verify_token)])
async def start_scan(request: Request):
    data = await request.json()
    target = data.get("target", ".")
    mode = data.get("mode", "cloud")
    enable_ai = data.get("enable_ai", True)
    if isinstance(enable_ai, str):
        enable_ai = enable_ai.lower() not in ("false", "0", "no", "")

    target_path = Path(target).expanduser()
    if not target_path.is_dir():
        return JSONResponse({"error": f"目标不存在或不是目录: {target}"}, status_code=400)
    if not _is_allowed_target(target_path):
        return JSONResponse({"error": "目标目录不在允许的扫描范围内"}, status_code=403)

    job_id = uuid.uuid4().hex[:12]
    with _lock:
        _prune_jobs()
        running = sum(1 for j in _jobs.values() if j["status"] == "running")
        if running >= MAX_CONCURRENT_JOBS:
            return JSONResponse({"error": "并发扫描任务过多，请稍后再试"}, status_code=429)
        _jobs[job_id] = {
            "status": "running",
            "target": str(target_path.resolve()),
            "mode": mode,
            "result": None,
            "error": None,
            "report_obj": None,
            "report_path": "",
            "events": queue.Queue(),
            "finished_at": None,
        }

    threading.Thread(
        target=_run_scan,
        args=(job_id, str(target_path.resolve()), mode, enable_ai),
        daemon=True,
    ).start()
    return {"job_id": job_id}


@app.get("/api/status/{job_id}", dependencies=[Depends(_verify_token)])
async def status(job_id: str):
    job = _jobs.get(job_id)
    if not job:
        return JSONResponse({"error": "任务不存在"}, status_code=404)
    return {
        "status": job["status"],
        "target": job["target"],
        "mode": job["mode"],
        "error": job["error"],
        "result": job["result"],
    }

@app.get("/api/report/{job_id}", dependencies=[Depends(_verify_token)])
async def download_report(job_id: str):
    job = _jobs.get(job_id)
    if not job:
        return JSONResponse({"error": "任务不存在"}, status_code=404)
    report_path = job.get("report_path") or ""
    if not report_path or not os.path.isfile(report_path):
        return JSONResponse({"error": "检测报告尚未生成或不存在"}, status_code=404)
    return FileResponse(report_path, filename=os.path.basename(report_path))

@app.get("/api/stream/{job_id}", dependencies=[Depends(_verify_token)])
async def stream(job_id: str):
    job = _jobs.get(job_id)
    if not job:
        return JSONResponse({"error": "任务不存在"}, status_code=404)

    q = job["events"]

    async def event_generator():
        while True:
            while True:
                try:
                    item = q.get_nowait()
                except queue.Empty:
                    break
                yield f"data: {json.dumps(item, ensure_ascii=False)}\n\n"
            if job["status"] in ("done", "error"):
                return
            await asyncio.sleep(0.5)

    return StreamingResponse(event_generator(), media_type="text/event-stream")

@app.post("/api/repair", dependencies=[Depends(_verify_token)])
async def repair(request: Request):
    data = await request.json()
    job_id = data.get("job_id")
    index = data.get("finding_index")

    job = _jobs.get(job_id)
    if not job or not job.get("report_obj"):
        return JSONResponse({"error": "任务不存在或未完成"}, status_code=404)

    findings = job["report_obj"].findings
    try:
        index = int(index)
    except (TypeError, ValueError):
        return JSONResponse({"error": "无效的漏洞索引"}, status_code=400)
    if not (0 <= index < len(findings)):
        return JSONResponse({"error": "无效的漏洞索引"}, status_code=400)

    finding = findings[index]
    agent = RepairAgent(job["target"])
    result = agent.repair(finding)
    return {
        "applied": result.applied,
        "diff": result.diff,
        "before_score": result.before_score,
        "after_score": result.after_score,
        "verified_fixed": result.verified_fixed,
        "test_passed": result.test_passed,
        "message": result.message,
    }

# 静态前端 (必须在 API 路由之后挂载)
app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="info")
