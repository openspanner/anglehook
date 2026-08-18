"""扫描引擎基础 — 统一扫描器接口与结果类型"""
from dataclasses import dataclass, field
from typing import List, Optional
from ..core.models import Severity, Confidence, SuspiciousPoint, Asset
from ..project.graph import ProjectGraph

# 扫描器标识 -> 风险评分维度（用于报告归类，避免在多处重复定义）
SCANNER_CATEGORY_MAP = {
    "security": "Security",
    "dependency": "Security",
    "syntax": "Code Quality",
    "bug": "Code Quality",
    "type_check": "Code Quality",
    "ai_feature": "AI Risk",
    "hallucination": "AI Risk",
    "logic": "Logic",
    "performance": "Performance",
    "token_usage": "AI Risk",
    "harness": "Code Quality",
}

@dataclass
class ScanIssue:
    """统一扫描结果：所有扫描器都产出该类型"""
    scanner: str                              # 扫描器标识: syntax/security/bug/dependency/logic/hallucination/performance
    category: str                             # 展示分类: 语法/安全/Bug/依赖/逻辑/AI幻觉/性能
    title: str
    severity: Severity
    confidence: Confidence
    file_path: str
    line_no: int
    description: str = ""
    suggestion: str = ""
    vulnerability_type: str = ""              # 用于报告归类与去重
    cwe_id: str = ""
    code_snippet: List[str] = field(default_factory=list)
    suspicious_point: Optional[SuspiciousPoint] = None   # 安全扫描器专用，供 AI 深度分析

class BaseScanner:
    """扫描器统一接口"""
    name = "base"

    def scan(self, files: List[Asset],
             project_graph: Optional[ProjectGraph] = None) -> List[ScanIssue]:
        raise NotImplementedError
