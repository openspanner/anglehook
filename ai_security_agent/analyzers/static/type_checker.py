"""
Type Checker — 轻量静态类型检查器。
针对动态语言（Python）做启发式类型检查，检测 AI 生成代码中常见的
类型不匹配问题：返回类型注解与字面量返回不一致、变量类型注解与
字面量赋值不一致、字符串与数字字面量直接相加等明显类型错误。
"""
import ast as _ast
from dataclasses import dataclass, field
from typing import List
from ...core.models import Severity, Confidence, Asset

# 仅处理简单类型名，复杂注解 (Optional/Union/List[...]) 交由 LLM 处理
SIMPLE_TYPES = {"str", "int", "float", "bool", "bytes", "list", "dict", "tuple", "set", "None"}

@dataclass
class TypeIssue:
    """静态类型检查发现的一条问题"""
    file_path: str
    line_no: int
    title: str
    description: str
    suggestion: str
    severity: Severity
    confidence: Confidence
    code_snippet: List[str] = field(default_factory=list)


def _literal_type(node) -> str:
    """推断字面量节点的类型名；非字面量返回空字符串"""
    if isinstance(node, _ast.Constant):
        v = node.value
        if v is None:
            return "None"
        if isinstance(v, bool):
            return "bool"
        if isinstance(v, str):
            return "str"
        if isinstance(v, int):
            return "int"
        if isinstance(v, float):
            return "float"
        if isinstance(v, bytes):
            return "bytes"
        if isinstance(v, list):
            return "list"
        if isinstance(v, dict):
            return "dict"
        if isinstance(v, tuple):
            return "tuple"
        if isinstance(v, set):
            return "set"
    return ""


def _annotation_name(ann) -> str:
    if isinstance(ann, _ast.Name):
        return ann.id
    return ""


def _collect_returns(func_node) -> List[_ast.Return]:
    """收集函数体内的 return 语句，跳过嵌套函数/类/lambda"""
    returns: List[_ast.Return] = []

    def visit(node):
        for child in _ast.iter_child_nodes(node):
            if isinstance(child, (_ast.FunctionDef, _ast.AsyncFunctionDef,
                                  _ast.ClassDef, _ast.Lambda)):
                continue
            if isinstance(child, _ast.Return):
                returns.append(child)
            visit(child)

    visit(func_node)
    return returns


class TypeChecker:
    """轻量静态类型检查器（引擎组件）"""

    def analyze(self, files: List[Asset]) -> List[TypeIssue]:
        issues: List[TypeIssue] = []
        for f in files:
            if f.language != "python":
                continue
            try:
                tree = _ast.parse(f.content)
            except SyntaxError:
                continue
            self._check_returns(tree, f, issues)
            self._check_ann_assign(tree, f, issues)
            self._check_bad_concat(tree, f, issues)
        return issues

    # ---- 1. 返回类型注解 vs 字面量返回 ----
    def _check_returns(self, tree, f, issues):
        for node in _ast.walk(tree):
            if not isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                continue
            if node.returns is None:
                continue
            annotated = _annotation_name(node.returns)
            if annotated not in SIMPLE_TYPES:
                continue
            for ret in _collect_returns(node):
                actual = "None" if ret.value is None else _literal_type(ret.value)
                if not actual or actual == annotated:
                    continue
                issues.append(TypeIssue(
                    file_path=f.path, line_no=ret.lineno,
                    title=f"返回类型不匹配: 注解 {annotated}，实际返回 {actual}",
                    description=f"函数 `{node.name}` 声明返回 `{annotated}`，但 return 语句返回了 `{actual}` 类型的字面量，可能导致调用方类型错误",
                    suggestion="修正返回值类型，或调整返回类型注解",
                    severity=Severity.MEDIUM, confidence=Confidence.MEDIUM,
                    code_snippet=f.lines[max(0, ret.lineno - 2):ret.lineno + 1],
                ))

    # ---- 2. 变量类型注解 vs 字面量赋值 ----
    def _check_ann_assign(self, tree, f, issues):
        for node in _ast.walk(tree):
            if not isinstance(node, _ast.AnnAssign):
                continue
            annotated = _annotation_name(node.annotation)
            if annotated not in SIMPLE_TYPES:
                continue
            if node.value is None:
                continue
            actual = _literal_type(node.value)
            if not actual or actual == annotated:
                continue
            issues.append(TypeIssue(
                file_path=f.path, line_no=node.lineno,
                title=f"变量类型不匹配: 注解 {annotated}，赋值为 {actual}",
                description=f"变量 `{self._target_name(node.target)}` 声明为 `{annotated}`，但被赋值为 `{actual}` 类型的字面量",
                suggestion="修正赋值表达式，或调整类型注解",
                severity=Severity.MEDIUM, confidence=Confidence.MEDIUM,
                code_snippet=f.lines[max(0, node.lineno - 2):node.lineno + 1],
            ))

    # ---- 3. 字符串与数字字面量直接相加 ----
    def _check_bad_concat(self, tree, f, issues):
        for node in _ast.walk(tree):
            if not isinstance(node, _ast.BinOp) or not isinstance(node.op, _ast.Add):
                continue
            left, right = _literal_type(node.left), _literal_type(node.right)
            if (left == "str" and right in ("int", "float", "bool")) or \
               (right == "str" and left in ("int", "float", "bool")):
                issues.append(TypeIssue(
                    file_path=f.path, line_no=node.lineno,
                    title="字符串与数字相加会导致 TypeError",
                    description="对 str 与数字字面量使用 `+` 会在运行时抛出 TypeError（应使用 f-string 或显式转换）",
                    suggestion=f"使用 f-string 或 str() 显式转换为字符串",
                    severity=Severity.MEDIUM, confidence=Confidence.HIGH,
                    code_snippet=f.lines[max(0, node.lineno - 2):node.lineno + 1],
                ))

    @staticmethod
    def _target_name(target) -> str:
        if isinstance(target, _ast.Name):
            return target.id
        if isinstance(target, _ast.Attribute):
            return target.attr
        return "?"
