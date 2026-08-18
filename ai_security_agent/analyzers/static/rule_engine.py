"""规则引擎 — 基于 regex 的快速模式匹配"""
import re
from typing import List
from ...core.models import Asset, SuspiciousPoint, Severity, Confidence
from ...knowledge.base import VulnerabilityPattern

class RuleEngine:
    """基于规则的静态匹配引擎 — Phase 2 使用"""

    def analyze(self, code_file: Asset,
                modules: List[VulnerabilityPattern]) -> List[SuspiciousPoint]:
        """
        对单个文件应用所有漏洞知识模块的正则规则。
        返回匹配到的可疑点列表。
        """
        suspicious: List[SuspiciousPoint] = []
        seen = set()
        lines = code_file.lines

        for module in modules:
            # 1. 正则模式匹配
            for pattern in module.patterns:
                for i, line in enumerate(lines, start=1):
                    if re.search(pattern, line):
                        key = (i, module.vuln_type)
                        if key in seen:
                            continue
                        seen.add(key)
                        sp = SuspiciousPoint(
                            file_path=code_file.path,
                            line_no=i,
                            vulnerability_type=module.vuln_type,
                            severity=Severity(module.severity),
                            confidence=Confidence.MEDIUM,
                            code_snippet=lines[max(0, i - 4):i + 3],
                            language=code_file.language,
                        )
                        suspicious.append(sp)

            # 2. Sink 函数名匹配 (更精确)
            for func_name, meta in module.sink_patterns.items():
                # 支持点号分隔的如 "os.system"
                search_name = func_name.split(".")[-1]
                for i, line in enumerate(lines, start=1):
                    # 匹配函数调用: func_name(
                    if re.search(r'\b' + re.escape(search_name) + r'\s*\(', line):
                        key = (i, module.vuln_type)
                        if key in seen:
                            continue
                        seen.add(key)
                        sp = SuspiciousPoint(
                            file_path=code_file.path,
                            line_no=i,
                            vulnerability_type=module.vuln_type,
                            severity=Severity(module.severity),
                            confidence=Confidence.HIGH,
                            code_snippet=lines[max(0, i - 4):i + 3],
                            language=code_file.language,
                        )
                        suspicious.append(sp)

        return suspicious
