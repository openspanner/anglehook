"""Risk Engine — 风险评分、去重、排序，输出整体可靠性结论与分类子评分"""
from dataclasses import dataclass, field
from typing import Dict, List
from ..core.models import VulnerabilityReport, Severity, Confidence

@dataclass
class RiskAssessment:
    """风险评估结果"""
    findings: List[VulnerabilityReport]   # 去重 + 排序后的发现
    overall_risk: float                   # 整体风险分 0-100 (越高越危险)
    risk_level: str                       # 风险等级
    reliability_verdict: str              # 可靠性结论
    deduplicated_count: int               # 被去重掉的发现数
    security_score: float = 0.0           # 项目安全评分 0-100 (越高越安全)
    category_scores: Dict[str, float] = field(default_factory=dict)   # 各维度安全评分
    severity_counts: Dict[str, int] = field(default_factory=dict)     # 严重度分桶


class RiskEngine:
    """风险引擎：对发现评分、去重、排序，并聚合出整体可靠性结论与分类子评分"""

    DIMENSIONS = ["Security", "Code Quality", "AI Risk", "Logic", "Performance"]

    SEVERITY_WEIGHT = {
        Severity.CRITICAL: 95.0,
        Severity.HIGH: 80.0,
        Severity.MEDIUM: 55.0,
        Severity.LOW: 30.0,
        Severity.INFO: 10.0,
    }

    CONFIDENCE_WEIGHT = {
        Confidence.CERTAIN: 1.0,
        Confidence.HIGH: 0.9,
        Confidence.MEDIUM: 0.7,
        Confidence.LOW: 0.5,
    }

    def evaluate(self, findings: List[VulnerabilityReport]) -> RiskAssessment:
        """评分 -> 去重 -> 排序 -> 聚合整体风险与分类子评分"""
        deduped = self._deduplicate(findings)
        deduplicated_count = len(findings) - len(deduped)

        for f in deduped:
            f.risk_score = self.score_finding(f)

        deduped.sort(key=self._sort_key, reverse=True)

        overall = self.aggregate([f.risk_score for f in deduped])
        return RiskAssessment(
            findings=deduped,
            overall_risk=overall,
            risk_level=self._risk_level(overall),
            reliability_verdict=self._reliability_verdict(overall),
            deduplicated_count=deduplicated_count,
            security_score=round(100 - overall, 1),
            category_scores=self._category_scores(deduped),
            severity_counts=self._severity_counts(deduped),
        )

    def score_finding(self, f: VulnerabilityReport) -> float:
        """单条发现风险分 (0-100)：严重度权重 × 置信度，动态确认额外加分"""
        sev = self.SEVERITY_WEIGHT.get(f.severity, 30.0)
        conf = self.CONFIDENCE_WEIGHT.get(f.confidence, 0.7)
        score = sev * conf
        if f.dynamic_verified:
            score += 10.0
        return round(min(100.0, score), 1)

    @staticmethod
    def aggregate(scores: List[float]) -> float:
        """聚合整体风险：最高分全权重，其余按 0.5 指数衰减"""
        if not scores:
            return 0.0
        total = 0.0
        for i, s in enumerate(sorted(scores, reverse=True)):
            total += s * (0.5 ** i)
        return round(min(100.0, total), 1)

    @classmethod
    def _category_scores(cls, findings: List[VulnerabilityReport]) -> Dict[str, float]:
        """按维度聚合出安全评分 (0-100，越高越安全)"""
        buckets: Dict[str, List[float]] = {}
        for f in findings:
            buckets.setdefault(f.category or "Security", []).append(f.risk_score)

        scores = {d: 100.0 for d in cls.DIMENSIONS}
        for cat, s in buckets.items():
            if cat in scores:
                scores[cat] = round(100 - cls.aggregate(s), 1)
        return scores

    @staticmethod
    def _severity_counts(findings: List[VulnerabilityReport]) -> Dict[str, int]:
        """严重度分桶统计"""
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for f in findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        return counts

    # ---- 去重 ----
    def _deduplicate(self, findings: List[VulnerabilityReport]) -> List[VulnerabilityReport]:
        """按 (文件, 类型) 分桶，桶内按行号聚类 (邻近 ≤3 行视为重复)"""
        buckets = {}
        for f in findings:
            buckets.setdefault((f.file_path, f.vulnerability_type), []).append(f)

        deduped: List[VulnerabilityReport] = []
        for group in buckets.values():
            clusters = []
            for f in sorted(group, key=lambda x: x.line_no):
                merged = False
                for cluster in clusters:
                    if abs(f.line_no - cluster[-1].line_no) <= 3:
                        cluster.append(f)
                        merged = True
                        break
                if not merged:
                    clusters.append([f])

            for cluster in clusters:
                deduped.append(self._best(cluster))

        return deduped

    def _best(self, group: List[VulnerabilityReport]) -> VulnerabilityReport:
        """从一组重复发现中挑选质量最高的代表，并合并富信息"""
        representative = max(group, key=self._quality)

        representative.dynamic_verified = any(g.dynamic_verified for g in group)
        if not representative.fix_suggestion:
            representative.fix_suggestion = next(
                (g.fix_suggestion for g in group if g.fix_suggestion), None)
        if not representative.attack_path:
            representative.attack_path = next(
                (g.attack_path for g in group if g.attack_path), None)
        if not representative.ai_analysis:
            representative.ai_analysis = next(
                (g.ai_analysis for g in group if g.ai_analysis), "")
        return representative

    @staticmethod
    def _quality(f: VulnerabilityReport) -> tuple:
        conf = {
            Confidence.CERTAIN: 4,
            Confidence.HIGH: 3,
            Confidence.MEDIUM: 2,
            Confidence.LOW: 1,
        }
        return (
            conf.get(f.confidence, 0),
            f.cvss_score,
            f.dynamic_verified,
            f.fix_suggestion is not None,
            f.attack_path is not None,
        )

    @staticmethod
    def _sort_key(f: VulnerabilityReport) -> tuple:
        sev = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }
        return (f.risk_score, f.cvss_score, sev.get(f.severity, 0))

    # ---- 结论映射 ----
    @staticmethod
    def _risk_level(score: float) -> str:
        if score >= 80:
            return "严重"
        if score >= 60:
            return "高"
        if score >= 40:
            return "中"
        if score >= 20:
            return "低"
        return "极低"

    @staticmethod
    def _reliability_verdict(score: float) -> str:
        if score < 20:
            return "可靠性高 — AI 代码整体可信，未发现明显问题"
        if score < 40:
            return "可靠性较高 — 存在少量需关注的问题"
        if score < 60:
            return "可靠性中等 — 存在较明显风险，建议修复"
        if score < 80:
            return "可靠性较低 — 存在高风险，需修复后再使用"
        return "不可靠 — 存在严重安全隐患，不建议直接使用"
