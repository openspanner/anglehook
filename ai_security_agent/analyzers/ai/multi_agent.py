"""多 Agent 协调层 — 检测 / 复核 / 仲裁 三 agent 协作，降低误报"""
import json
from typing import Optional

from .llm_client import LLMClient, extract_json
from ...core.models import (
    SuspiciousPoint, VulnerabilityReport, Confidence,
    AttackPath, AttackStep, parse_severity, parse_confidence,
)
from ...knowledge import get_module_by_type
from ...report.cvss import CVSSCalculator
from ...utils.code_extractor import format_code_for_llm
from ...utils.logger import setup_logger


class MultiAgentCoordinator:
    """检测 → 复核 → 仲裁 三 agent 协作。

    流程：
    1. 检测 agent 初步判定；
    2. 若判定为漏洞，复核 agent 独立复核（重点识别误报）；
    3. 若两者分歧，仲裁 agent 做最终裁决。
    只有复核或仲裁确认时，才作为漏洞报告，从而降低误报。
    """

    def __init__(self, llm_client: LLMClient):
        self.llm = llm_client
        self.logger = setup_logger("ai_security_agent.multi_agent")

    def analyze(self, sp: SuspiciousPoint, context=None) -> Optional[VulnerabilityReport]:
        """协调三个 agent 分析单个可疑点，误报时返回 None"""
        formatted, guide = self._prepare(sp, context)

        # 1) 检测 agent
        detect = self._detect(sp, formatted, guide)
        if detect is None or not detect.get("has_vulnerability", False):
            return None

        # 2) 复核 agent
        review = self._review(sp, formatted, guide, detect)

        # 3) 分歧 → 仲裁
        if not review.get("has_vulnerability", False):
            arbitrate = self._arbitrate(sp, formatted, guide, detect, review)
            if not arbitrate.get("has_vulnerability", False):
                self.logger.info(
                    f"多 agent 判定为误报，丢弃: {sp.file_path}:{sp.line_no} [{sp.vulnerability_type}]")
                return None
            return self._build_report(sp, detect, review, arbitrate)

        return self._build_report(sp, detect, review)

    # ---- 准备输入 ----
    def _prepare(self, sp, context):
        try:
            module = get_module_by_type(sp.vulnerability_type)
        except ValueError:
            module = None

        if context is not None and context.target_source:
            formatted = context.render(sp.language)
        else:
            code_text = "\n".join(sp.code_snippet) if sp.code_snippet else ""
            formatted = format_code_for_llm(code_text, sp.language)

        guide = module.detection_prompt if module else f"分析是否存在 {sp.vulnerability_type} 漏洞。"
        return formatted, guide

    # ---- 三个 agent ----
    def _detect(self, sp, formatted, guide) -> Optional[dict]:
        try:
            return self.llm.analyze_code(
                code=formatted,
                language=sp.language,
                vulnerability_type=sp.vulnerability_type,
                detection_prompt=guide,
            )
        except Exception as e:
            self.logger.warning(f"检测 agent 失败: {e}")
            return None

    def _review(self, sp, formatted, guide, detect) -> dict:
        system = (
            "你是一名独立的代码安全复核专家。你的任务是批判性复核另一个检测 agent 的结论，"
            "重点识别误报（false positive）。只返回 JSON，不要有任何额外文本。"
        )
        user = (
            f"## 漏洞类型: {sp.vulnerability_type}\n\n"
            f"## 检测指南:\n{guide}\n\n"
            f"## 待复核代码 ({sp.language}):\n{formatted}\n\n"
            f"## 检测 agent 的结论（判定存在漏洞）:\n"
            f"- 推理: {detect.get('reasoning', '')}\n"
            f"- 摘要: {detect.get('summary', '')}\n\n"
            "请独立判断该检测是否为误报，返回 JSON：\n"
            '{"has_vulnerability": true/false, "reasoning": "复核推理", '
            '"false_positive_reason": "若判定为误报，说明原因；否则为空", "confidence": "High/Medium/Low"}'
        )
        return self._chat_json(system, user)

    def _arbitrate(self, sp, formatted, guide, detect, review) -> dict:
        system = (
            "你是一名资深代码安全仲裁专家。两个 AI agent 对同一漏洞判定产生分歧，"
            "请基于代码事实做出最终裁决。只返回 JSON，不要有任何额外文本。"
        )
        user = (
            f"## 漏洞类型: {sp.vulnerability_type}\n\n"
            f"## 检测指南:\n{guide}\n\n"
            f"## 待裁决代码 ({sp.language}):\n{formatted}\n\n"
            f"## 检测 agent(认为存在漏洞):\n{detect.get('reasoning', '')}\n\n"
            f"## 复核 agent(认为可能是误报):\n{review.get('reasoning', '')}\n"
            f"  误报理由: {review.get('false_positive_reason', '')}\n\n"
            "请裁决该漏洞是否真实存在，返回 JSON：\n"
            '{"has_vulnerability": true/false, "reasoning": "裁决推理", '
            '"severity": "Critical/High/Medium/Low", "confidence": "High/Medium/Low"}'
        )
        return self._chat_json(system, user)

    def _chat_json(self, system: str, user: str) -> dict:
        raw = self.llm.chat(system, user)
        try:
            return json.loads(extract_json(raw))
        except json.JSONDecodeError:
            self.logger.warning("LLM 返回非 JSON，保守判定为不存在漏洞")
            return {"has_vulnerability": False, "reasoning": raw}

    # ---- 报告构造 ----
    def _build_report(self, sp, detect, review, arbitrate=None) -> VulnerabilityReport:
        if arbitrate is not None:
            severity = parse_severity(
                arbitrate.get("severity") or detect.get("severity"), sp.severity)
            confidence = parse_confidence(
                arbitrate.get("confidence") or "Medium", Confidence.MEDIUM)
            reasoning = (
                f"[检测 agent]\n{detect.get('reasoning', '')}\n\n"
                f"[复核 agent]\n{review.get('reasoning', '')}\n\n"
                f"[仲裁 agent]\n{arbitrate.get('reasoning', '')}"
            )
        else:
            severity = parse_severity(detect.get("severity"), sp.severity)
            confidence = parse_confidence(
                review.get("confidence") or detect.get("confidence") or "High",
                Confidence.HIGH)
            reasoning = (
                f"[检测 agent]\n{detect.get('reasoning', '')}\n\n"
                f"[复核 agent]\n{review.get('reasoning', '')}"
            )

        attack_path = None
        if detect.get("attack_path") or detect.get("proof_of_concept"):
            attack_path = AttackPath(
                vulnerability_type=sp.vulnerability_type,
                steps=[AttackStep(
                    step_no=1,
                    description=detect.get("attack_path", ""),
                    code_reference=f"{sp.file_path}:{sp.line_no}",
                )],
                payload_example=detect.get("proof_of_concept", ""),
            )

        return VulnerabilityReport(
            id=f"AI-{sp.vulnerability_type.upper().replace(' ', '-')}-{sp.line_no}",
            title=f"[{severity.value}] {detect.get('vulnerability_type', sp.vulnerability_type)} in {sp.file_path}:{sp.line_no}",
            vulnerability_type=detect.get("vulnerability_type", sp.vulnerability_type),
            cwe_id=detect.get("cwe_id", "CWE-0"),
            severity=severity,
            cvss_score=CVSSCalculator.from_severity(severity),
            confidence=confidence,
            file_path=sp.file_path,
            line_no=sp.line_no,
            vulnerable_code="\n".join(sp.code_snippet) if sp.code_snippet else "",
            attack_path=attack_path,
            ai_analysis=reasoning,
        )


