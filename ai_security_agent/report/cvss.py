"""CVSS 3.1 评分计算"""
import math
from ..core.models import Severity

class CVSSCalculator:
    """
    CVSS 3.1 向量评分器。
    简化版 — 基于漏洞类型和严重程度估算 CVSS 分数。
    """

    # 预设 CVSS 向量 (简化)
    PRESETS = {
        "SQL Injection": {
            "AV": "N", "AC": "L", "PR": "N", "UI": "N",
            "S": "C", "C": "H", "I": "H", "A": "H",
        },
        "Remote Code Execution": {
            "AV": "N", "AC": "L", "PR": "N", "UI": "N",
            "S": "C", "C": "H", "I": "H", "A": "H",
        },
        "Cross-Site Scripting (XSS)": {
            "AV": "N", "AC": "L", "PR": "N", "UI": "R",
            "S": "C", "C": "L", "I": "L", "A": "N",
        },
        "SSRF": {
            "AV": "N", "AC": "L", "PR": "N", "UI": "N",
            "S": "C", "C": "H", "I": "N", "A": "N",
        },
        "Path Traversal": {
            "AV": "N", "AC": "L", "PR": "N", "UI": "N",
            "S": "U", "C": "H", "I": "N", "A": "N",
        },
        "File Upload": {
            "AV": "N", "AC": "L", "PR": "N", "UI": "N",
            "S": "C", "C": "H", "I": "H", "A": "H",
        },
        "Insecure Deserialization": {
            "AV": "N", "AC": "L", "PR": "N", "UI": "N",
            "S": "C", "C": "H", "I": "H", "A": "H",
        },
    }

    @classmethod
    def calculate(cls, vulnerability_type: str, severity: Severity) -> float:
        """
        计算 CVSS 3.1 分数。
        如果漏洞类型有预设，使用精确计算；否则根据 severity 估算。
        """
        preset = cls.PRESETS.get(vulnerability_type)
        if preset:
            return cls._compute_cvss(preset)

        # 根据 severity 回退
        return cls.from_severity(severity)

    @classmethod
    def from_severity(cls, severity) -> float:
        """按严重度估算 CVSS 分数（无预设向量时的统一回退值）"""
        defaults = {
            Severity.CRITICAL: 9.8,
            Severity.HIGH: 7.5,
            Severity.MEDIUM: 5.5,
            Severity.LOW: 3.1,
            Severity.INFO: 0.0,
        }
        return defaults.get(severity, 0.0)

    @classmethod
    def _compute_cvss(cls, metrics: dict) -> float:
        """
        简化版 CVSS 3.1 计算。
        完整实现可参考: https://www.first.org/cvss/v3.1/specification-document
        """
        # Impact Sub Score (ISS)
        c_val = {"H": 0.56, "L": 0.22, "N": 0.0}[metrics["C"]]
        i_val = {"H": 0.56, "L": 0.22, "N": 0.0}[metrics["I"]]
        a_val = {"H": 0.56, "L": 0.22, "N": 0.0}[metrics["A"]]

        iss = 1 - ((1 - c_val) * (1 - i_val) * (1 - a_val))

        # Impact
        if metrics["S"] == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15

        # Exploitability
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[metrics["AV"]]
        ac = {"L": 0.77, "H": 0.44}[metrics["AC"]]
        pr = {"N": 0.85, "L": 0.62, "H": 0.27}[metrics["PR"]]
        ui = {"N": 0.85, "R": 0.62}[metrics["UI"]]

        # 如果 Scope Changed，调整 PR
        if metrics["S"] == "C" and metrics["PR"] != "N":
            pr = {"L": 0.68, "H": 0.50}[metrics["PR"]]

        exploitability = 8.22 * av * ac * pr * ui

        # Base Score
        if impact <= 0:
            return 0.0

        if metrics["S"] == "U":
            base = min(impact + exploitability, 10)
        else:
            base = min(1.08 * (impact + exploitability), 10)

        # 向上取整到一位小数 (CVSS 3.1 规范要求 round-up)
        return math.ceil(base * 10) / 10


    @classmethod
    def severity_from_score(cls, score: float) -> str:
        """CVSS 分数 -> 严重程度"""
        if score >= 9.0:
            return "Critical"
        elif score >= 7.0:
            return "High"
        elif score >= 4.0:
            return "Medium"
        elif score > 0.0:
            return "Low"
        return "None"
