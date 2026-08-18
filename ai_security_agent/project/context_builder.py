"""Context Builder — 基于 Project Graph 组装 AI 分析所需的上下文包。
流程：
  目标函数 → 调用者 → 依赖函数 → 相关数据库模型 → 相关 API → 上下文包 → LLM
"""
import os
from dataclasses import dataclass, field
from typing import List, Optional
from ..core.models import Asset
from .graph import ProjectGraph, FunctionNode

MAX_SOURCE_LINES = 200
MAX_REFS = 8


@dataclass
class CodeRef:
    """一段相关代码的引用"""
    name: str
    file_path: str
    line: int
    source: str


@dataclass
class ContextPackage:
    """上下文包：交给 LLM 的一组相关代码"""
    target_name: str = ""
    target_file: str = ""
    target_line: int = 0
    target_source: str = ""
    imports: List[str] = field(default_factory=list)
    callers: List[CodeRef] = field(default_factory=list)   # 调用该函数的函数
    callees: List[CodeRef] = field(default_factory=list)   # 该函数依赖的函数
    related_apis: List[str] = field(default_factory=list)
    related_database: List[str] = field(default_factory=list)

    def render(self, language: str = "python") -> str:
        """渲染成供 LLM 阅读的分段上下文文本"""
        parts: List[str] = []

        if self.target_source:
            parts.append(
                f"## 目标函数\n### {self.target_name} @ {self._short(self.target_file)}:{self.target_line}\n"
                + self._code_block(self.target_source, language)
            )

        if self.imports:
            parts.append("## 相关导入\n" + "\n".join(f"- `{i}`" for i in self.imports))

        if self.callers:
            body = "\n\n".join(self._render_ref(c, language) for c in self.callers)
            parts.append(f"## 调用者 (谁调用了该函数)\n{body}")

        if self.callees:
            body = "\n\n".join(self._render_ref(c, language) for c in self.callees)
            parts.append(f"## 依赖函数 (该函数调用了谁)\n{body}")

        if self.related_apis:
            parts.append("## 相关 API\n" + "\n".join(f"- {a}" for a in self.related_apis))

        if self.related_database:
            parts.append("## 相关数据库模型\n" + "\n".join(f"- {d}" for d in self.related_database))

        return "\n\n".join(parts)

    # ---- 渲染辅助 ----
    @staticmethod
    def _short(path: str) -> str:
        return os.path.basename(path) if path else ""

    @staticmethod
    def _code_block(source: str, language: str) -> str:
        return f"```{language}\n{ContextPackage._clip(source)}\n```"

    @staticmethod
    def _render_ref(ref: CodeRef, language: str) -> str:
        return (
            f"### {ref.name} @ {ContextPackage._short(ref.file_path)}:{ref.line}\n"
            + ContextPackage._code_block(ref.source, language)
        )

    @staticmethod
    def _clip(source: str) -> str:
        lines = source.split("\n")
        if len(lines) <= MAX_SOURCE_LINES:
            return source
        return "\n".join(lines[:MAX_SOURCE_LINES]) + f"\n... (截断，共 {len(lines)} 行)"


class ContextBuilder:
    """从 Project Graph 中为目标函数组装上下文包"""

    def __init__(self, graph: ProjectGraph, files: List[Asset]):
        self.graph = graph
        self.files = {os.path.abspath(f.path): f for f in files}

    def build(self, file_path: str, line_no: int) -> ContextPackage:
        """根据文件 + 行号定位目标函数并组装上下文"""
        fn = self._find_enclosing_function(file_path, line_no)
        if fn is None:
            return ContextPackage(target_file=file_path, target_line=line_no)

        pkg = ContextPackage(
            target_name=fn.name,
            target_file=fn.file_path,
            target_line=fn.start_line,
            target_source=self._slice(fn.file_path, fn.start_line, fn.end_line),
            imports=self._file_imports(fn.file_path),
        )
        pkg.callers = self._find_callers(fn)
        pkg.callees = self._find_callees(fn)
        pkg.related_apis = self._find_related_apis(fn)
        pkg.related_database = self._find_related_database(fn, pkg.callees)
        return pkg

    # ---- 定位 ----
    def _find_enclosing_function(self, file_path: str, line_no: int) -> Optional[FunctionNode]:
        candidates = [
            fn for fn in self.graph.functions
            if self._same_file(fn.file_path, file_path) and fn.start_line <= line_no <= fn.end_line
        ]
        if not candidates:
            return None
        candidates.sort(key=lambda fn: fn.end_line - fn.start_line)  # 取最内层
        return candidates[0]

    def _find_function(self, name: str, file_path: Optional[str] = None) -> Optional[FunctionNode]:
        for fn in self.graph.functions:
            if fn.name != name:
                continue
            if file_path is None or self._same_file(fn.file_path, file_path):
                return fn
        return None

    # ---- 关系解析 ----
    def _find_callers(self, fn: FunctionNode) -> List[CodeRef]:
        callers: List[CodeRef] = []
        seen = set()
        for call in self.graph.calls:
            if call.callee.split(".")[-1] != fn.name:
                continue
            if not self._same_file(call.resolved_file, fn.file_path):
                continue
            if call.caller == "<module>":
                continue
            key = (call.source_file, call.caller)
            if key in seen:
                continue
            seen.add(key)
            src = self._function_source(call.caller, call.source_file)
            callers.append(CodeRef(call.caller, call.source_file, call.line, src))
            if len(callers) >= MAX_REFS:
                break
        return callers

    def _find_callees(self, fn: FunctionNode) -> List[CodeRef]:
        callees: List[CodeRef] = []
        seen = set()
        for call in self.graph.calls:
            if not self._same_file(call.source_file, fn.file_path):
                continue
            if call.caller != fn.name:
                continue
            name = call.callee.split(".")[-1]
            target = self._find_function(name, call.resolved_file)
            if target is None:
                continue
            key = (target.file_path, target.name)
            if key in seen:
                continue
            seen.add(key)
            src = self._slice(target.file_path, target.start_line, target.end_line)
            callees.append(CodeRef(target.name, target.file_path, target.start_line, src))
            if len(callees) >= MAX_REFS:
                break
        return callees

    def _find_related_apis(self, fn: FunctionNode) -> List[str]:
        out = []
        for api in self.graph.apis:
            if self._same_file(api.file_path, fn.file_path) or api.handler == fn.name:
                out.append(f"{api.method} {api.path} @ {os.path.basename(api.file_path)}:{api.line}")
        return out

    def _find_related_database(self, fn: FunctionNode, callees: List[CodeRef]) -> List[str]:
        files = {fn.file_path}
        for c in callees:
            files.add(c.file_path)
        out = []
        for db in self.graph.databases:
            if any(self._same_file(db.file_path, fp) for fp in files):
                out.append(f"{db.kind}: {db.detail} @ {os.path.basename(db.file_path)}:{db.line}")
        return out

    # ---- 源码切片 ----
    def _file_imports(self, file_path: str) -> List[str]:
        return [imp.module for imp in self.graph.imports if self._same_file(imp.source_file, file_path)]

    def _function_source(self, name: str, file_path: str) -> str:
        fn = self._find_function(name, file_path)
        if fn is None:
            return ""
        return self._slice(fn.file_path, fn.start_line, fn.end_line)

    def _slice(self, file_path: str, start: int, end: int) -> str:
        f = self._get_file(file_path)
        if f is None:
            return ""
        return "\n".join(f.lines[start - 1:end])

    def _get_file(self, path: str) -> Optional[Asset]:
        if not path:
            return None
        f = self.files.get(os.path.abspath(path))
        if f is not None:
            return f
        base = os.path.basename(path)
        for fp, code_file in self.files.items():
            if os.path.basename(fp) == base:
                return code_file
        return None

    @staticmethod
    def _same_file(a: str, b: str) -> bool:
        if not a or not b:
            return False
        return os.path.abspath(a) == os.path.abspath(b)
