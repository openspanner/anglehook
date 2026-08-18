"""Scanner Engine — 统一扫描引擎，挂载并调度多个扫描器"""
from typing import List, Optional
from ..core.models import Asset
from ..project.graph import ProjectGraph
from ..utils.logger import setup_logger
from .base import ScanIssue
from .scanners import (
    SyntaxScanner,
    AICodeFeatureScanner,
    SecurityScanner,
    BugScanner,
    DependencyScanner,
    LogicScanner,
    TypeCheckScanner,
    AIHallucinationScanner,
    PerformanceScanner,
    TokenUsageScanner,
    HarnessScanner,
)

class ScannerEngine:
    """统一扫描引擎：注册 11 个扫描器并统一调度"""

    def __init__(self):
        self.logger = setup_logger("ai_security_agent.engine")
        self.scanners = [
            SyntaxScanner(),
            AICodeFeatureScanner(),
            SecurityScanner(),
            BugScanner(),
            DependencyScanner(),
            LogicScanner(),
            TypeCheckScanner(),
            AIHallucinationScanner(),
            PerformanceScanner(),
            TokenUsageScanner(),
            HarnessScanner(),
        ]

    def run(self, files: List[Asset],
            project_graph: Optional[ProjectGraph] = None) -> List[ScanIssue]:
        issues: List[ScanIssue] = []
        for scanner in self.scanners:
            try:
                found = scanner.scan(files, project_graph)
                issues.extend(found)
                self.logger.info(f"  {scanner.name}: {len(found)} 个问题")
            except Exception as e:
                self.logger.warning(f"  {scanner.name} 扫描失败: {e}")
        return issues
