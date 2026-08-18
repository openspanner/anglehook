"""Orchestrator 调度器 — 串联全部分析流水线"""
import logging
import time
from typing import List

from .context import AnalysisContext
from .models import AuditReport, VulnerabilityReport, SuspiciousPoint, Severity, Confidence, FixSuggestion, Asset
from .scanner import Scanner
from ..analyzers.ai.llm_client import LLMClient
from ..analyzers.ai.fix_generator import AIFixGenerator
from ..analyzers.ai.engineering_auditor import AIEngineeringAuditor
from ..analyzers.ai.multi_agent import MultiAgentCoordinator
from ..engine import ScannerEngine, SCANNER_CATEGORY_MAP
from ..knowledge.vulnerability_db import get_vulnerability_db
from ..project import ProjectGraphBuilder, ContextBuilder
from ..report.cvss import CVSSCalculator
from ..report.generator import ReportGenerator
from ..risk import RiskEngine
from ..utils.code_extractor import get_language_from_extension
from ..utils.config import get_config
from ..utils.logger import setup_logger


class Orchestrator:
    """
    主调度器。
    负责协调整个分析流水线：
      扫描 → 项目理解(Project Graph) → 扫描引擎(11扫描器) → AI 深度分析 → 动态验证 → 报告生成
    """

    def __init__(self, target_dir: str = None, enable_ai: bool = True, progress_callback=None,
                 mode: str = None):
        config = get_config()
        self.target_dir = target_dir or config.get("analysis", "target_dir", default=".")
        self.enable_ai = enable_ai
        self.progress_callback = progress_callback
        self.logger = setup_logger(
            level=config.get("logging", "level", default="INFO"),
            log_file=config.get("logging", "file", default=None),
            backup_count=config.get("logging", "backup_count", default=7),
            when=config.get("logging", "when", default="midnight"),
        )
        self.ctx = AnalysisContext()
        self.llm_client = LLMClient(mode=mode) if enable_ai else None
        self.scanner_engine = ScannerEngine()
        self.ai_fixer = AIFixGenerator(self.llm_client) if enable_ai else None
        self.ai_engineering = AIEngineeringAuditor(self.llm_client) if enable_ai else None
        self.ai_coordinator = MultiAgentCoordinator(self.llm_client) if enable_ai else None
        self.sandbox_enabled = config.get("sandbox", "enabled", default=False)
        self.attack_simulator = self._build_attack_simulator(config) if self.sandbox_enabled else None
        self.report_generator = ReportGenerator()

    def _build_attack_simulator(self, config):
        """根据沙箱配置构建攻击模拟器（动态验证）"""
        from ..analyzers.dynamic.sandbox import Sandbox
        from ..attack.simulator import AttackSimulator

        sandbox = Sandbox(
            image=config.get("sandbox", "docker_image", default=None),
            timeout=config.get("sandbox", "timeout_seconds", default=30),
            memory_limit=config.get("sandbox", "memory_limit_mb", default=256),
            network=config.get("sandbox", "network", default="none"),
        )
        return AttackSimulator(sandbox)

    # ---- 流式事件 ----
    def _emit(self, event_type: str, **data):
        """向外部订阅者推送流式事件（未配置回调时为空操作）"""
        if self.progress_callback is None:
            return
        try:
            self.progress_callback(event_type, data)
        except Exception:
            pass

    def _log(self, msg: str):
        self.logger.log(logging.INFO, msg)
        self._emit("log", level="info", message=msg)

    def _warn(self, msg: str):
        self.logger.log(logging.WARNING, msg)
        self._emit("log", level="warning", message=msg)

    # ---- Phase 1: 扫描 ----
    def _phase_scan(self) -> List[Asset]:
        """扫描目标目录，发现源代码文件"""
        self._log("[Phase 1/6] 扫描源代码文件...")
        scanner = Scanner(self.target_dir)
        files = scanner.scan()
        for f in files:
            self.ctx.register_file(f)
        self._log(f"  发现 {len(files)} 个源代码文件")
        return files

    # ---- Phase 2: 项目理解 (Project Graph) ----
    def _phase_project_graph(self):
        """建立 Project Graph，提取文件/函数/类/变量/Import/API/数据库/依赖/调用关系"""
        self._log("[Phase 2/6] 项目理解 (Project Graph)...")
        builder = ProjectGraphBuilder()
        self.ctx.project_graph = builder.build(self.ctx.files, self.target_dir)
        s = self.ctx.project_graph.summary()
        self._log(
            f"  文件 {s['files']} | 函数 {s['functions']} | 类 {s['classes']} | "
            f"API {s['apis']} | 数据库 {s['databases']} | 依赖 {s['dependencies']}"
        )

    # ---- Phase 3: 扫描引擎 ----
    def _phase_scan_engine(self):
        """统一扫描引擎：语法 / AI 特征 / 安全 / Bug / 依赖 / 逻辑 / 类型 / AI幻觉 / 性能 / Token治理 / Harness工程"""
        self._log("[Phase 3/6] 扫描引擎 (11 个扫描器)...")
        issues = self.scanner_engine.run(self.ctx.files, self.ctx.project_graph)
        self.ctx.scan_issues = issues
        for issue in issues:
            if issue.suspicious_point is not None:
                self.ctx.add_suspicious_point(issue.suspicious_point)
        self._log(f"  共发现 {len(issues)} 个问题")

    # ---- Phase 4: AI 深度分析 ----
    def _phase_ai_analysis(self):
        """使用 LLM 对高危可疑点进行深度分析"""
        if not self.enable_ai:
            self._log("[Phase 4/6] AI 分析已禁用，保留静态发现...")
            analyzed: List[VulnerabilityReport] = []
            for sp in self.ctx.suspicious_points:
                if sp.severity.value not in ("Critical", "High"):
                    continue
                analyzed.append(self._create_static_report(sp, Confidence.LOW))
            self._log(f"  静态分析发现: {len(analyzed)} 个潜在漏洞")
            return analyzed

        self._log("[Phase 4/6] AI 深度分析...")
        analyzed: List[VulnerabilityReport] = []
        ai_failed: List[SuspiciousPoint] = []

        context_builder = ContextBuilder(self.ctx.project_graph, self.ctx.files) \
            if self.ctx.project_graph is not None else None

        seen_spots = set()
        for sp in self.ctx.suspicious_points:
            if sp.severity.value not in ("Critical", "High"):
                continue

            dedup_key = (sp.file_path, sp.line_no, sp.vulnerability_type)
            if dedup_key in seen_spots:
                continue
            seen_spots.add(dedup_key)

            self._log(f"  AI 分析(多agent): {sp.file_path}:{sp.line_no} [{sp.vulnerability_type}]")
            try:
                context = context_builder.build(sp.file_path, sp.line_no) if context_builder else None
                report = self.ai_coordinator.analyze(sp, context)
                if report:
                    fix = self.ai_fixer.generate_fix(sp)
                    report.fix_suggestion = fix
                    analyzed.append(report)
                else:
                    ai_failed.append(sp)
            except Exception as e:
                self._warn(f"  AI 分析失败: {e}")
                ai_failed.append(sp)

        # AI 失败时，仍将静态发现保留 (标记为低置信度)
        for sp in ai_failed:
            analyzed.append(self._create_static_report(sp, Confidence.LOW))

        self._log(f"  AI 确认漏洞: {len(analyzed)} 个")
        return analyzed

    # ---- Phase 4b: AI 工程语义审计 ----
    def _phase_ai_engineering(self) -> List[VulnerabilityReport]:
        """使用 LLM 审计目标项目的 AI 工程维度（CoT/知识库/记忆库/模型选择/上下文记忆）"""
        if not self.enable_ai or self.ai_engineering is None:
            return []
        self._log("[Phase 4b/6] AI 工程语义审计...")
        findings = self.ai_engineering.audit(self.ctx.files, str(self.target_dir))
        self._log(f"  AI 工程发现: {len(findings)} 个")
        return findings

    # ---- Phase 5: 动态验证 ----
    def _phase_dynamic_verify(self, findings: List[VulnerabilityReport]) -> List[VulnerabilityReport]:
        """在沙箱中注入 payload 执行，验证漏洞是否真实可利用"""
        if not self.sandbox_enabled or self.attack_simulator is None:
            self._log("[Phase 5/6] 动态验证已禁用，跳过...")
            return findings

        self._log("[Phase 5/6] 动态沙箱验证...")
        if not getattr(self.attack_simulator.sandbox, "_docker_available", False):
            self._warn("  Docker 不可用，跳过动态验证")
            return findings

        verified = 0
        for f in findings:
            if f.severity.value not in ("Critical", "High"):
                continue

            language = get_language_from_extension(f.file_path)
            if language not in ("python", "php"):
                continue

            sp = SuspiciousPoint(
                file_path=f.file_path,
                line_no=f.line_no,
                vulnerability_type=f.vulnerability_type,
                severity=f.severity,
                confidence=f.confidence,
                code_snippet=f.vulnerable_code.split("\n"),
                language=language,
            )

            self._log(f"  动态验证: {f.file_path}:{f.line_no} [{f.vulnerability_type}]")
            try:
                result = self.attack_simulator.simulate(sp, f.vulnerable_code, language)
                if result.get("success"):
                    f.dynamic_verified = True
                    verified += 1
                    self._log("  ✓ 漏洞确认可利用")
            except Exception as e:
                self._warn(f"  动态验证失败: {e}")

        self._log(f"  动态验证完成: {verified} 个漏洞确认可利用")
        return findings

    # ---- Phase 6: 报告生成 ----
    def _phase_report(self, ai_findings: List[VulnerabilityReport],
                      engineering_findings: List[VulnerabilityReport],
                      elapsed: float) -> AuditReport:
        """生成最终审计报告"""
        self._log("[Phase 6/6] 生成报告...")

        # 合并 AI 分析结果、AI 工程审计结果与静态分析结果
        all_findings = ai_findings.copy() + engineering_findings

        # 补充未被 AI 分析的低危发现
        for sp in self.ctx.suspicious_points:
            if sp.severity.value not in ("Critical", "High"):
                all_findings.append(self._create_static_report(sp, sp.confidence))

        # 补充扫描引擎产出的非安全类问题 (语法/Bug/依赖/逻辑/AI幻觉/性能)
        for issue in self.ctx.scan_issues:
            if issue.suspicious_point is None:
                all_findings.append(self._issue_to_report(issue))

        # Risk Engine: 评分、去重、排序、整体可靠性结论
        assessment = RiskEngine().evaluate(all_findings)

        # Vulnerability DB: 富化 CWE 信息 (Risk Engine 之后、Report 之前)
        get_vulnerability_db().enrich(assessment.findings)

        self._log(
            f"  风险评分: {assessment.overall_risk}/100 ({assessment.risk_level}) | "
            f"去重 {assessment.deduplicated_count} 条"
        )

        audit = AuditReport(
            target=str(self.target_dir),
            total_files=len(self.ctx.files),
            total_findings=len(assessment.findings),
            findings=assessment.findings,
            scan_duration_seconds=round(elapsed, 2),
            overall_risk=assessment.overall_risk,
            risk_level=assessment.risk_level,
            reliability_verdict=assessment.reliability_verdict,
            deduplicated_count=assessment.deduplicated_count,
            security_score=assessment.security_score,
            category_scores=assessment.category_scores,
        )

        audit.report_path = self.report_generator.generate(audit, self.ctx.project_graph) or ""
        return audit

    # ---- 主流程 ----
    def run(self) -> AuditReport:
        """执行完整审计流水线"""
        start = time.time()
        self._log("=" * 60)
        self._log("  AngleHook - 漏洞审计分析启动")
        self._log(f"  目标: {self.target_dir}")
        self._log("=" * 60)

        self._emit("phase", phase="scan", message="扫描源代码文件")
        self._phase_scan()
        self._emit("phase", phase="graph", message="项目理解 (Project Graph)")
        self._phase_project_graph()
        self._emit("phase", phase="engine", message="扫描引擎 (11 个扫描器)")
        self._phase_scan_engine()
        self._emit("phase", phase="ai", message="AI 深度分析")
        ai_findings = self._phase_ai_analysis()
        engineering_findings = self._phase_ai_engineering()
        self._emit("phase", phase="sandbox", message="动态验证")
        ai_findings = self._phase_dynamic_verify(ai_findings)
        elapsed = time.time() - start
        self._emit("phase", phase="report", message="生成报告")
        report = self._phase_report(ai_findings, engineering_findings, elapsed)

        self._log("=" * 60)
        self._log(f"  审计完成! 用时 {elapsed:.1f}s")
        self._log(f"  文件: {report.total_files} | 漏洞: {report.total_findings}")
        self._log(f"  Critical: {report.critical_count} | High: {report.high_count} "
                         f"| Medium: {report.medium_count} | Low: {report.low_count}")
        self._log("=" * 60)

        self._emit("done",
                   total_files=report.total_files,
                   total_findings=report.total_findings,
                   critical=report.critical_count,
                   high=report.high_count,
                   medium=report.medium_count,
                   low=report.low_count)
        return report

    def _create_static_report(self, sp: SuspiciousPoint, confidence: Confidence = None) -> VulnerabilityReport:
        """从可疑点构造 VulnerabilityReport，用于 AI 不可用/失败时的兜底"""
        return VulnerabilityReport(
            id=f"STATIC-{sp.vulnerability_type.upper().replace(' ', '-')}-{sp.line_no}",
            title=f"[{sp.severity.value}] {sp.vulnerability_type} at {sp.file_path}:{sp.line_no}",
            vulnerability_type=sp.vulnerability_type,
            cwe_id=self._cwe_for_type(sp.vulnerability_type),
            severity=sp.severity,
            cvss_score=CVSSCalculator.from_severity(sp.severity),
            confidence=confidence or Confidence.LOW,
            file_path=sp.file_path,
            line_no=sp.line_no,
            vulnerable_code="\n".join(sp.code_snippet) if sp.code_snippet else "",
        )

    def _issue_to_report(self, issue) -> VulnerabilityReport:
        """把扫描引擎的 ScanIssue 转换为 VulnerabilityReport"""
        return VulnerabilityReport(
            id=f"{issue.scanner.upper()}-{issue.line_no}",
            title=f"[{issue.severity.value}] {issue.title}",
            vulnerability_type=issue.vulnerability_type or issue.category,
            cwe_id=issue.cwe_id or self._cwe_for_type(issue.vulnerability_type),
            severity=issue.severity,
            cvss_score=CVSSCalculator.from_severity(issue.severity),
            confidence=issue.confidence,
            file_path=issue.file_path,
            line_no=issue.line_no,
            vulnerable_code="\n".join(issue.code_snippet) if issue.code_snippet else "",
            ai_analysis=issue.description,
            fix_suggestion=FixSuggestion(description=issue.suggestion, safe_code="") if issue.suggestion else None,
            category=self._category_for_scanner(issue.scanner),
        )

    # ---- 辅助方法 ----
    @staticmethod
    def _category_for_scanner(scanner: str) -> str:
        """扫描器 -> 风险评分维度"""
        return SCANNER_CATEGORY_MAP.get(scanner, "Security")

    @staticmethod
    def _cwe_for_type(vuln_type: str) -> str:
        from ..knowledge import get_module_by_type
        try:
            return get_module_by_type(vuln_type).cwe_id
        except ValueError:
            return "CWE-0"


