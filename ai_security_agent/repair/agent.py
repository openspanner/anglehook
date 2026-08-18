"""Repair Agent — AI 自动修复：生成修复 → 应用 → 重扫 → 验证 → 前后评分"""
import difflib
import os
import shlex
import subprocess
from dataclasses import dataclass, field
from typing import List, Optional, Tuple
from ..analyzers.ai.fix_generator import AIFixGenerator
from ..analyzers.ai.llm_client import LLMClient
from ..core.models import (
    VulnerabilityReport, SuspiciousPoint, Confidence, FixSuggestion,
)
from ..core.scanner import Scanner
from ..engine import ScannerEngine, SCANNER_CATEGORY_MAP
from ..project.graph import ProjectGraphBuilder
from ..report.cvss import CVSSCalculator
from ..risk import RiskEngine
from ..risk.engine import RiskAssessment
from ..utils.code_extractor import get_language_from_extension
from ..utils.config import get_config
from ..utils.logger import setup_logger


@dataclass
class RepairResult:
    """一次自动修复的结果"""
    finding_id: str = ""
    title: str = ""
    location: str = ""
    applied: bool = False
    diff: str = ""
    before_score: float = 0.0
    after_score: float = 0.0
    verified_fixed: bool = False
    test_passed: Optional[bool] = None   # None = 未运行测试
    message: str = ""

    def summary(self) -> str:
        lines = [
            f"Before Security: {self.before_score}",
            f"After  Security: {self.after_score}",
        ]
        if self.test_passed is not None:
            lines.append(f"测试: {'通过' if self.test_passed else '失败'}")
        lines.append(f"漏洞确认消失: {'是' if self.verified_fixed else '否'}")
        lines.append(self.message)
        return "\n".join(lines)


class RepairAgent:
    """AI 自动修复 Agent — 把 Scanner 升级为 AI Coding Repair Agent"""

    def __init__(self, target_dir: str, llm_client: Optional[LLMClient] = None,
                 test_command: Optional[str] = None):
        config = get_config()
        self.target_dir = target_dir
        self.llm = llm_client or LLMClient()
        self.fixer = AIFixGenerator(self.llm)
        self.test_command = test_command if test_command is not None \
            else config.get("repair", "test_command", default="")
        if not self.test_command:
            self.test_command = self._detect_test_command()
        self.logger = setup_logger("ai_security_agent.repair")

    def repair(self, finding: VulnerabilityReport) -> RepairResult:
        """对单个漏洞执行 生成修复 → 应用 → 重扫 → 验证 → 前后评分"""
        title = finding.vulnerability_type or finding.title
        location = f"{finding.file_path}:{finding.line_no}"
        before = self._rescan_score()

        safe_code = self._get_safe_code(finding)
        if not safe_code:
            return RepairResult(
                finding_id=finding.id, title=title, location=location,
                before_score=before, after_score=before,
                message="未能生成修复代码",
            )

        applied, diff = self._apply(finding, safe_code)
        if not applied:
            return RepairResult(
                finding_id=finding.id, title=title, location=location,
                before_score=before, after_score=before,
                message="修复代码无法应用到源文件",
            )

        test_passed = self._run_tests()
        assessment, issues = self._rescan()
        after = assessment.security_score
        verified = self._verify_fixed(finding, issues)

        # 测试失败或漏洞未消除时自动回滚，避免把无效/有害改动留在源码中
        if test_passed is False or not verified:
            rolled_back = self._rollback(finding.file_path)
            if rolled_back:
                after = before
            return RepairResult(
                finding_id=finding.id, title=title, location=location,
                applied=False, diff=diff,
                before_score=before, after_score=after,
                verified_fixed=verified, test_passed=test_passed,
                message="修复未通过验证，已自动回滚" if rolled_back
                        else "修复未通过验证且回滚失败，请检查 .bak 备份",
            )

        return RepairResult(
            finding_id=finding.id, title=title, location=location,
            applied=True, diff=diff,
            before_score=before, after_score=after,
            verified_fixed=verified, test_passed=test_passed,
            message="修复完成",
        )

    def repair_loop(self, max_iterations: int = 3, max_per_round: int = 3) -> List[RepairResult]:
        """迭代修复闭环：扫描 → 修复 → 重扫 → 残留 → 再修，直到无高危或达到上限"""
        results: List[RepairResult] = []
        repaired = set()

        for iteration in range(1, max_iterations + 1):
            assessment, _ = self._rescan()
            pending = []
            for f in assessment.findings:
                if f.severity.value not in ("Critical", "High"):
                    continue
                key = (os.path.abspath(f.file_path), f.vulnerability_type,
                       (f.line_no // 3) * 3)
                if key not in repaired:
                    pending.append(f)

            if not pending:
                self.logger.info(f"修复闭环 [迭代 {iteration}]: 无残留高危问题，结束")
                break

            self.logger.info(f"修复闭环 [迭代 {iteration}]: 发现 {len(pending)} 个高危问题")
            applied_this_round = 0
            for f in pending[:max_per_round]:
                key = (os.path.abspath(f.file_path), f.vulnerability_type,
                       (f.line_no // 3) * 3)
                repaired.add(key)
                result = self.repair(f)
                results.append(result)
                if result.applied:
                    applied_this_round += 1

            if applied_this_round == 0:
                self.logger.warning("本轮未成功应用任何修复，提前结束闭环")
                break

        return results

    # ---- 生成修复 ----
    def _get_safe_code(self, finding: VulnerabilityReport) -> str:
        if finding.fix_suggestion and finding.fix_suggestion.safe_code:
            return finding.fix_suggestion.safe_code.strip()
        return self._generate_fix(finding)

    def _generate_fix(self, finding: VulnerabilityReport) -> str:
        sp = SuspiciousPoint(
            file_path=finding.file_path, line_no=finding.line_no,
            vulnerability_type=finding.vulnerability_type,
            severity=finding.severity, confidence=finding.confidence,
            code_snippet=finding.vulnerable_code.split("\n") if finding.vulnerable_code else [],
            language=get_language_from_extension(finding.file_path),
        )
        try:
            fix = self.fixer.generate_fix(sp)
            return fix.safe_code.strip() if fix and fix.safe_code else ""
        except Exception as e:
            self.logger.warning(f"修复生成失败: {e}")
            return ""

    # ---- 应用修复 ----
    def _is_within_target(self, path: str) -> bool:
        """校验文件路径必须位于目标项目目录内，防止路径穿越写盘"""
        try:
            target = os.path.realpath(self.target_dir)
            target_path = os.path.realpath(path)
            return os.path.commonpath([target, target_path]) == target
        except (OSError, ValueError):
            return False

    def _apply(self, finding: VulnerabilityReport, safe_code: str) -> Tuple[bool, str]:
        path = finding.file_path
        if not self._is_within_target(path):
            self.logger.error(f"拒绝写入目标目录之外的文件: {path}")
            return False, ""
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                old = fh.read()
        except OSError as e:
            self.logger.error(f"读取文件失败 {path}: {e}")
            return False, ""

        new = self._replace(old, finding.vulnerable_code, safe_code, finding.line_no)
        if new is None or new == old:
            return False, ""

        if not self._validate_syntax(new, path):
            self.logger.error(f"修复代码语法校验失败，拒绝写入: {path}")
            return False, ""

        # 修复前始终备份原文件，保证失败时可回滚
        try:
            with open(path + ".bak", "w", encoding="utf-8") as fh:
                fh.write(old)
        except OSError as e:
            self.logger.error(f"备份文件失败 {path}: {e}")
            return False, ""

        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(new)
        except OSError as e:
            self.logger.error(f"写入文件失败 {path}: {e}")
            return False, ""

        return True, self._diff(old, new, path)

    @staticmethod
    def _replace(content: str, vulnerable_code: str, safe_code: str, line_no: int) -> Optional[str]:
        """优先精确替换漏洞片段，回退到替换目标行"""
        v = (vulnerable_code or "").strip("\n")
        s = safe_code.strip("\n")
        if v and v in content:
            return content.replace(v, s, 1)

        lines = content.split("\n")
        idx = line_no - 1
        if 0 <= idx < len(lines):
            # 保留原行缩进
            indent = lines[idx][:len(lines[idx]) - len(lines[idx].lstrip())]
            lines[idx] = indent + s.lstrip()
            return "\n".join(lines)
        return None

    @staticmethod
    def _diff(old: str, new: str, path: str) -> str:
        diff = difflib.unified_diff(
            old.splitlines(), new.splitlines(),
            fromfile=f"{path} (Before)", tofile=f"{path} (After)",
            lineterm="",
        )
        return "\n".join(diff)

    @staticmethod
    def _validate_syntax(content: str, path: str) -> bool:
        """对修复后的代码做语法校验（目前支持 Python），防止写入损坏代码"""
        if not path.endswith(".py"):
            return True
        try:
            import ast
            ast.parse(content)
            return True
        except SyntaxError:
            return False

    def _rollback(self, path: str) -> bool:
        """从 .bak 备份恢复原文件，返回是否回滚成功"""
        backup = path + ".bak"
        try:
            if not os.path.isfile(backup):
                return False
            with open(backup, "r", encoding="utf-8", errors="ignore") as fh:
                original = fh.read()
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(original)
            return True
        except OSError as e:
            self.logger.error(f"回滚失败 {path}: {e}")
            return False

    # ---- 运行测试 ----
    def _detect_test_command(self) -> str:
        """未显式配置 test_command 时，自动探测项目的测试命令"""
        root = self.target_dir
        # Python: 存在 tests/ 目录或 test_*.py / *_test.py 文件
        if os.path.isdir(os.path.join(root, "tests")):
            return "pytest -q"
        try:
            for _, _, fnames in os.walk(root):
                if any(fn.startswith("test_") or fn.endswith("_test.py")
                       for fn in fnames):
                    return "pytest -q"
        except OSError:
            pass
        # Node: package.json 定义了 test 脚本
        pkg = os.path.join(root, "package.json")
        if os.path.isfile(pkg):
            try:
                import json as _json
                with open(pkg, "r", encoding="utf-8") as fh:
                    data = _json.load(fh)
                if isinstance(data.get("scripts"), dict) and data["scripts"].get("test"):
                    return "npm test"
            except (OSError, ValueError):
                pass
        return ""

    def _run_tests(self) -> Optional[bool]:
        if not self.test_command:
            return None
        try:
            proc = subprocess.run(
                shlex.split(self.test_command), cwd=self.target_dir,
                capture_output=True, text=True, timeout=180,
            )
            return proc.returncode == 0
        except Exception as e:
            self.logger.warning(f"测试运行失败: {e}")
            return None

    # ---- 重扫 + 评分 ----
    def _rescan(self) -> Tuple[RiskAssessment, list]:
        files = Scanner(self.target_dir).scan()
        graph = ProjectGraphBuilder().build(files, self.target_dir)
        issues = ScannerEngine().run(files, graph)
        findings = self._to_findings(issues)
        return RiskEngine().evaluate(findings), issues

    def _rescan_score(self) -> float:
        assessment, _ = self._rescan()
        return assessment.security_score

    def _verify_fixed(self, finding: VulnerabilityReport, issues) -> bool:
        for issue in issues:
            if issue.vulnerability_type != finding.vulnerability_type:
                continue
            if os.path.abspath(issue.file_path) != os.path.abspath(finding.file_path):
                continue
            if abs(issue.line_no - finding.line_no) <= 3:
                return False
        return True

    # ---- 转换 ----
    def _to_findings(self, issues) -> List[VulnerabilityReport]:
        findings = []
        for issue in issues:
            if issue.suspicious_point is not None:
                findings.append(self._sp_to_report(issue.suspicious_point))
            else:
                findings.append(self._issue_to_report(issue))
        return findings

    def _sp_to_report(self, sp: SuspiciousPoint) -> VulnerabilityReport:
        return VulnerabilityReport(
            id=f"STATIC-{sp.vulnerability_type}-{sp.line_no}",
            title=f"[{sp.severity.value}] {sp.vulnerability_type}",
            vulnerability_type=sp.vulnerability_type,
            cwe_id="CWE-0",
            severity=sp.severity,
            cvss_score=CVSSCalculator.from_severity(sp.severity),
            confidence=sp.confidence,
            file_path=sp.file_path,
            line_no=sp.line_no,
            vulnerable_code="\n".join(sp.code_snippet) if sp.code_snippet else "",
            category="Security",
        )

    def _issue_to_report(self, issue) -> VulnerabilityReport:
        return VulnerabilityReport(
            id=f"{issue.scanner.upper()}-{issue.line_no}",
            title=f"[{issue.severity.value}] {issue.title}",
            vulnerability_type=issue.vulnerability_type or issue.category,
            cwe_id=issue.cwe_id or "CWE-0",
            severity=issue.severity,
            cvss_score=CVSSCalculator.from_severity(issue.severity),
            confidence=issue.confidence,
            file_path=issue.file_path,
            line_no=issue.line_no,
            vulnerable_code="\n".join(issue.code_snippet) if issue.code_snippet else "",
            ai_analysis=issue.description,
            category=SCANNER_CATEGORY_MAP.get(issue.scanner, "Security"),
        )
