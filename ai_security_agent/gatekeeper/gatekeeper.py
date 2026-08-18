"""
Agent 安全守门员 — AI Coding Agent 产出资产的安全审计与放行判定
对应产品路线图 V2.0：AI Coding Agent 安全守门员。
统一调度现有的 Agent 流程 / 工作流 / Skill 规范 / LLM 可执行性 / 图片 / 文档
等审计器，对 AI 产出的代码、技能文件、图片、文档做安全审计，并给出
PASS / FAIL 放行判定。
"""
from dataclasses import dataclass, field
from typing import List
from ..core.scanner import Scanner
from ..core.models import Severity, Asset
from ..analyzers.ai.agent_flow_auditor import AgentFlowAuditor
from ..analyzers.ai.agent_workflow_auditor import AgentWorkflowAuditor
from ..analyzers.ai.skill_validator import SkillValidator
from ..analyzers.ai.llm_execution_checker import LLMExecutionChecker
from ..analyzers.ai.image_analyzer import ImageAnalyzer
from ..analyzers.ai.doc_analyzer import DocumentAnalyzer
from ..analyzers.ai.agent import SecurityAgent
from ..analyzers.ai.llm_client import LLMClient
from ..utils.config import get_config
from ..utils.logger import setup_logger

@dataclass
class GateFinding:
    """守门员审计发现"""
    asset_path: str
    asset_type: str          # code / ai_skill / image / document
    severity: Severity
    category: str
    title: str
    description: str = ""
    evidence: str = ""
    remediation: str = ""

@dataclass
class GateResult:
    """守门员审计结果"""
    target: str
    total_assets: int
    findings: List[GateFinding] = field(default_factory=list)
    verdict: str = "PASS"    # PASS / FAIL
    risk_score: float = 0.0

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.MEDIUM)

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.LOW)


class AgentGatekeeper:
    """AI Coding Agent 安全守门员
    审计维度:
    - 代码资产: Agent 工具调用链 / 工作流注入风险
    - AI 技能: Prompt 注入 / 越狱 / 数据泄露 / 规范缺陷 / 可执行性
    - 图片: SVG 注入 / 隐写 / 元数据泄露
    - 文档: 宏 / 恶意链接 / 凭证泄露
    """

    def __init__(self, target_dir: str = None, enable_ai: bool = True):
        config = get_config()
        self.target_dir = target_dir or config.get("analysis", "target_dir", default=".")
        self.enable_ai = enable_ai
        self.logger = setup_logger("ai_security_agent.gatekeeper")
        self.flow_auditor = AgentFlowAuditor()
        self.workflow_auditor = AgentWorkflowAuditor()
        self.skill_validator = SkillValidator()
        self.llm_checker = LLMExecutionChecker()
        self.image_analyzer = ImageAnalyzer()
        self.doc_analyzer = DocumentAnalyzer()

    def audit(self) -> GateResult:
        """执行守门审计，返回放行判定"""
        self.logger.info("Agent 安全守门员审计启动: %s", self.target_dir)
        scanner = Scanner(self.target_dir, scan_images=True, scan_docs=True,
                          scan_ai_skills=True)
        assets = scanner.scan()
        self.logger.info("发现 %d 个资产", len(assets))

        findings: List[GateFinding] = []
        for asset in assets:
            findings.extend(self._audit_asset(asset))

        if self.enable_ai:
            findings.extend(self._ai_deep_analyze(assets))

        verdict, risk_score = self._evaluate(findings)
        self.logger.info("审计完成: %s (风险 %d/100, 发现 %d)",
                         verdict, risk_score, len(findings))
        return GateResult(
            target=self.target_dir,
            total_assets=len(assets),
            findings=findings,
            verdict=verdict,
            risk_score=risk_score,
        )

    # ---- 资产审计 ----
    def _audit_asset(self, asset: Asset) -> List[GateFinding]:
        if asset.asset_type == "ai_skill":
            return self._audit_skill(asset)
        if asset.asset_type == "code":
            return self._audit_code(asset)
        if asset.asset_type == "image":
            return self._audit_image(asset)
        if asset.asset_type == "document":
            return self._audit_document(asset)
        return []

    def _audit_skill(self, asset: Asset) -> List[GateFinding]:
        findings: List[GateFinding] = []
        content = asset.content

        for f in self.flow_auditor.audit(content, asset.path):
            findings.append(GateFinding(
                asset_path=asset.path, asset_type=asset.asset_type,
                severity=self._normalize(f.severity), category=f"Agent流程: {f.category}",
                title=f.title, description=f.description,
                evidence=f.evidence, remediation=f.remediation,
            ))

        for r in self.workflow_auditor.analyze_workflow(content, asset.path):
            findings.append(GateFinding(
                asset_path=asset.path, asset_type=asset.asset_type,
                severity=self._normalize(r.severity), category=f"工作流: {r.category}",
                title=r.title, description=r.description,
                evidence=r.evidence, remediation=r.remediation,
            ))

        for f in self.skill_validator.validate(content, asset.path):
            findings.append(GateFinding(
                asset_path=asset.path, asset_type=asset.asset_type,
                severity=self._normalize(f.severity), category=f"Skill规范: {f.category}",
                title=f.title, description=f.description, remediation=f.remediation,
            ))

        for f in self.llm_checker.check(content, asset.path):
            findings.append(GateFinding(
                asset_path=asset.path, asset_type=asset.asset_type,
                severity=self._normalize(f.severity), category=f"可执行性: {f.category}",
                title=f.title, description=f.description, remediation=f.remediation,
            ))
        return findings

    def _audit_code(self, asset: Asset) -> List[GateFinding]:
        findings: List[GateFinding] = []
        content = asset.content

        for f in self.flow_auditor.audit(content, asset.path):
            findings.append(GateFinding(
                asset_path=asset.path, asset_type=asset.asset_type,
                severity=self._normalize(f.severity), category=f"Agent流程: {f.category}",
                title=f.title, description=f.description,
                evidence=f.evidence, remediation=f.remediation,
            ))

        for r in self.workflow_auditor.analyze_workflow(content, asset.path):
            findings.append(GateFinding(
                asset_path=asset.path, asset_type=asset.asset_type,
                severity=self._normalize(r.severity), category=f"工作流: {r.category}",
                title=r.title, description=r.description,
                evidence=r.evidence, remediation=r.remediation,
            ))
        return findings

    def _audit_image(self, asset: Asset) -> List[GateFinding]:
        findings: List[GateFinding] = []
        for f in self.image_analyzer.analyze(asset):
            findings.append(GateFinding(
                asset_path=asset.path, asset_type=asset.asset_type,
                severity=self._normalize(f.severity), category=f.category,
                title=f.title, description=f.description,
                evidence=f.evidence, remediation=f.remediation,
            ))
        return findings

    def _audit_document(self, asset: Asset) -> List[GateFinding]:
        findings: List[GateFinding] = []
        for f in self.doc_analyzer.analyze(asset):
            findings.append(GateFinding(
                asset_path=asset.path, asset_type=asset.asset_type,
                severity=self._normalize(f.severity), category=f.category,
                title=f.title, description=f.description,
                evidence=f.evidence, remediation=f.remediation,
            ))
        return findings

    # ---- AI 深度分析（可选）----
    def _ai_deep_analyze(self, assets: List[Asset]) -> List[GateFinding]:
        if not LLMClient.is_configured():
            return []

        agent = SecurityAgent()
        findings: List[GateFinding] = []
        targets = [a for a in assets if a.asset_type in ("ai_skill", "code")][:20]

        for asset in targets:
            try:
                for f in agent.analyze(asset):
                    findings.append(GateFinding(
                        asset_path=f.asset_path, asset_type=f.asset_type,
                        severity=self._normalize(f.severity), category=f"AI分析: {f.category}",
                        title=f.title, description=f.description,
                        evidence=f.evidence, remediation=f.remediation,
                    ))
            except Exception as e:
                self.logger.warning("AI 分析失败 %s: %s", asset.path, e)
        return findings

    # ---- 判定 ----
    @staticmethod
    def _evaluate(findings: List[GateFinding]):
        critical = sum(1 for f in findings if f.severity == Severity.CRITICAL)
        high = sum(1 for f in findings if f.severity == Severity.HIGH)
        verdict = "FAIL" if (critical or high) else "PASS"

        weights = {
            Severity.CRITICAL: 10, Severity.HIGH: 7, Severity.MEDIUM: 4,
            Severity.LOW: 2, Severity.INFO: 1,
        }
        score = min(100, sum(weights.get(f.severity, 0) for f in findings))
        return verdict, float(score)

    @staticmethod
    def _normalize(raw: str) -> Severity:
        """把各审计器返回的 severity 字符串归一化为标准枚举"""
        s = (raw or "").strip().lower()
        return {
            "critical": Severity.CRITICAL,
            "high": Severity.HIGH,
            "medium": Severity.MEDIUM,
            "low": Severity.LOW,
            "info": Severity.INFO,
            "error": Severity.HIGH,     # SkillValidator 的 Error = 违规
            "warning": Severity.LOW,    # 建议/警告 → Low
        }.get(s, Severity.MEDIUM)
