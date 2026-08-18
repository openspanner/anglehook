"""分析上下文管理器 — 扫描期间的中间数据容器"""
from typing import List
from .models import SuspiciousPoint, Asset

class AnalysisContext:
    """全局分析上下文，管理扫描期间的所有中间数据。"""

    def __init__(self):
        self.files: List[Asset] = []
        self.suspicious_points: List[SuspiciousPoint] = []
        self.project_graph = None
        self.scan_issues: List = []

    def register_file(self, code_file: Asset):
        """注册一个待分析文件"""
        self.files.append(code_file)

    def add_suspicious_point(self, sp: SuspiciousPoint):
        """添加一个可疑发现"""
        self.suspicious_points.append(sp)
