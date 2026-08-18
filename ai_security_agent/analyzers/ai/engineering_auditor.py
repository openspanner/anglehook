"""AI 工程语义审计器 — 用 LLM 审计目标项目的 AI 工程成熟度与正确性"""
import json
from typing import List

from .llm_client import LLMClient, extract_json
from ...core.models import Asset, VulnerabilityReport, Severity, Confidence, FixSuggestion, parse_severity
from ...report.cvss import CVSSCalculator
from ...utils.logger import setup_logger

class AIEngineeringAuditor:
    """审计目标项目作为 AI 项目的工程维度，返回 VulnerabilityReport 列表"""

    # 审计维度 -> 展示名
    DIMENSIONS = {
        "chain_of_thought": "思维链CoT",
        "knowledge_base": "知识库准确性",
        "memory": "记忆库准确性",
        "model_selection": "大模型选择",
        "context_memory": "上下文记忆",
    }

    # 判断文件是否与 AI 工程相关的关键词
    EVIDENCE_KEYWORDS = (
        "openai", "anthropic", "chat.completions", "completions.create",
        "messages", "prompt", "system_prompt", "llm", "gpt", "claude",
        "model", "max_tokens", "temperature", "embedding", "vector",
        "rag", "knowledge", "memory", "chain_of_thought", "reasoning",
        "tool", "agent", "retrieval",
    )

    MAX_EVIDENCE_CHARS = 12000
    MAX_FILE_CHARS = 2000

    def __init__(self, llm_client: LLMClient):
        self.llm = llm_client
        self.logger = setup_logger("ai_security_agent.engineering")

    def audit(self, files: List[Asset], target_dir: str = "") -> List[VulnerabilityReport]:
        """审计 AI 工程维度，返回发现列表（无相关证据时返回空）"""
        evidence = self._collect_evidence(files)
        if not evidence:
            return []

        try:
            result = self._ask_llm(evidence)
        except Exception as e:
            self.logger.warning(f"AI 工程审计失败: {e}")
            return []

        return self._to_reports(result, target_dir)

    def _collect_evidence(self, files: List[Asset]) -> str:
        """收集与 AI 工程相关的代码/配置片段"""
        parts = []
        total = 0
        for f in files:
            if f.asset_type not in ("code", "ai_skill", "config"):
                continue
            if not f.content:
                continue
            if not any(k in f.content.lower() for k in self.EVIDENCE_KEYWORDS):
                continue
            parts.append(f"### 文件: {f.path}\n{f.content[:self.MAX_FILE_CHARS]}")
            total += len(parts[-1])
            if total >= self.MAX_EVIDENCE_CHARS:
                break
        return "\n\n".join(parts)

    def _ask_llm(self, evidence: str) -> dict:
        system_prompt = (
            "你是 AI 工程审计专家。审计目标项目作为 AI 项目的工程成熟度与正确性。"
            "只返回 JSON，不要有任何额外文本。"
        )
        dims = "、".join(self.DIMENSIONS.values())
        user_prompt = (
            f"请审计目标项目的以下 AI 工程维度：{dims}。\n\n"
            "仅当某维度确实存在问题时才在 findings 中输出该维度；无问题则输出空数组。\n\n"
            f"以下是项目中与 AI 相关的代码/配置片段：\n\n{evidence}\n\n"
            "返回 JSON 格式：\n"
            '{"findings": [\n'
            '  {"dimension": "chain_of_thought|knowledge_base|memory|model_selection|context_memory",\n'
            '   "title": "简短标题",\n'
            '   "severity": "Critical|High|Medium|Low|Info",\n'
            '   "description": "问题描述",\n'
            '   "suggestion": "改进建议",\n'
            '   "file_path": "相关文件路径或空字符串",\n'
            '   "line_no": 0}\n'
            "]}"
        )
        raw = self.llm.chat(system_prompt, user_prompt)
        return json.loads(extract_json(raw))

    def _to_reports(self, result: dict, target_dir: str) -> List[VulnerabilityReport]:
        if not isinstance(result, dict):
            self.logger.warning("AI 工程审计返回非对象，忽略")
            return []
        findings = result.get("findings")
        if not isinstance(findings, list):
            return []

        reports = []
        for item in findings:
            if not isinstance(item, dict):
                continue
            dim = item.get("dimension", "")
            label = self.DIMENSIONS.get(dim, dim or "AI 工程")
            sev = parse_severity(item.get("severity"), Severity.LOW)
            file_path = item.get("file_path") or target_dir or ""
            try:
                line_no = int(item.get("line_no") or 0)
            except (TypeError, ValueError):
                line_no = 0
            reports.append(VulnerabilityReport(
                id=f"AIENG-{dim or 'unknown'}",
                title=f"[{sev.value}] {item.get('title') or label}",
                vulnerability_type=f"AI 工程: {label}",
                cwe_id="",
                severity=sev,
                cvss_score=CVSSCalculator.from_severity(sev),
                confidence=Confidence.MEDIUM,
                file_path=file_path,
                line_no=line_no,
                vulnerable_code="",
                ai_analysis=item.get("description", ""),
                fix_suggestion=FixSuggestion(
                    description=item.get("suggestion", ""), safe_code=""),
                category="AI Risk",
            ))
        return reports
