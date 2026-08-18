"""数据类定义 — 漏洞发现结果、可疑点、报告"""
import os
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional

class Severity(Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"

class Confidence(Enum):
    CERTAIN = "Certain"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"

@dataclass
class Asset:
    """通用资产对象 — 代码、图片、文档、AI技能等"""
    path: str
    asset_type: str  # "code" | "image" | "document" | "ai_skill" | "config"
    language: str = ""
    content: str = ""
    binary_data: Optional[bytes] = None
    lines: List[str] = field(default_factory=list)
    line_count: int = 0
    metadata: dict = field(default_factory=dict)

    def __post_init__(self):
        if self.lines is None:
            self.lines = []
        self.line_count = len(self.lines)

    def __repr__(self):
        return f"Asset({os.path.basename(self.path)}, type={self.asset_type}, lang={self.language})"


@dataclass
class TaintSource:
    """污点源：用户输入入口"""
    variable: str
    source_type: str          # "HTTP_GET", "HTTP_POST", "FILE_READ", "ENV", etc.
    file_path: str
    line_no: int


@dataclass
class TaintSink:
    """污点汇聚点：危险函数调用"""
    function: str
    sink_type: str            # "SQL_EXEC", "OS_COMMAND", "EVAL", "FILE_WRITE", etc.
    file_path: str
    line_no: int
    arguments: List[str] = field(default_factory=list)


@dataclass
class SuspiciousPoint:
    """可疑点：静态分析发现的潜在漏洞"""
    file_path: str
    line_no: int
    vulnerability_type: str
    severity: Severity
    confidence: Confidence
    source: Optional[TaintSource] = None
    sink: Optional[TaintSink] = None
    code_snippet: List[str] = field(default_factory=list)
    language: str = ""


@dataclass
class AttackStep:
    """攻击路径中的一步"""
    step_no: int
    description: str
    code_reference: str = ""


@dataclass
class AttackPath:
    """完整攻击路径"""
    vulnerability_type: str
    steps: List[AttackStep] = field(default_factory=list)
    payload_example: str = ""
    preconditions: List[str] = field(default_factory=list)


@dataclass
class FixSuggestion:
    """修复建议"""
    description: str
    safe_code: str
    additional_notes: List[str] = field(default_factory=list)


@dataclass
class VulnerabilityReport:
    """单个漏洞的完整报告"""
    id: str
    title: str
    vulnerability_type: str
    cwe_id: str
    severity: Severity
    cvss_score: float
    confidence: Confidence
    file_path: str
    line_no: int
    vulnerable_code: str
    attack_path: Optional[AttackPath] = None
    fix_suggestion: Optional[FixSuggestion] = None
    ai_analysis: str = ""
    dynamic_verified: bool = False
    risk_score: float = 0.0
    category: str = "Security"    # 分类: Security / Code Quality / AI Risk / Logic / Performance
    cwe_name: str = ""            # 由 Vulnerability DB 富化的 CWE 名称
    cwe_description: str = ""     # 由 Vulnerability DB 富化的 CWE 描述


@dataclass
class AuditReport:
    """审计总报告"""
    target: str
    total_files: int
    total_findings: int
    findings: List[VulnerabilityReport] = field(default_factory=list)
    scan_duration_seconds: float = 0.0
    overall_risk: float = 0.0
    risk_level: str = ""
    reliability_verdict: str = ""
    deduplicated_count: int = 0
    security_score: float = 0.0
    category_scores: dict = field(default_factory=dict)
    report_path: str = ""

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

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.INFO)


def parse_severity(raw, default: Severity) -> Severity:
    """把 LLM 返回的 severity 字符串归一化为标准枚举"""
    mapping = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "moderate": Severity.MEDIUM,
        "low": Severity.LOW,
        "info": Severity.INFO,
        "informational": Severity.INFO,
    }
    return mapping.get(str(raw).strip().lower(), default) if raw is not None else default


def parse_confidence(raw, default: Confidence) -> Confidence:
    """把 LLM 返回的 confidence 字符串归一化为标准枚举"""
    mapping = {
        "certain": Confidence.CERTAIN,
        "high": Confidence.HIGH,
        "medium": Confidence.MEDIUM,
        "low": Confidence.LOW,
    }
    return mapping.get(str(raw).strip().lower(), default) if raw is not None else default
