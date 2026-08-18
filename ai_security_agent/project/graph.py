"""
Project Graph — 项目结构化理解。
在静态/AI 分析之前，先把项目解析成一张图：
文件、函数、类、变量、Import、API、数据库、依赖、调用关系。
"""
import ast as _ast
import json
import os
import re
from dataclasses import dataclass, field
from typing import List, Optional

from ..core.models import Asset


HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "options"}
DB_LIBS = {
    "sqlalchemy", "pymysql", "mysql", "psycopg2", "sqlite3", "pymongo", "redis",
    "asyncpg", "aiosqlite", "mysqlclient", "cx_oracle",
}
DB_CALLS = {
    "execute", "executemany", "create_engine", "MongoClient", "connect", "query",
    "cursor", "raw", "find", "find_one", "insert_one", "insert_many",
}


@dataclass
class FunctionNode:
    name: str
    file_path: str
    start_line: int
    end_line: int
    params: str = ""
    parent_class: Optional[str] = None


@dataclass
class ClassNode:
    name: str
    file_path: str
    start_line: int
    end_line: int
    methods: List[str] = field(default_factory=list)


@dataclass
class VariableDef:
    name: str
    file_path: str
    line: int


@dataclass
class ImportEdge:
    source_file: str
    module: str
    line: int


@dataclass
class CallEdge:
    source_file: str
    caller: str
    callee: str
    line: int
    resolved_file: Optional[str] = None


@dataclass
class ApiEndpoint:
    method: str
    path: str
    file_path: str
    line: int
    handler: str = ""


@dataclass
class DatabaseUsage:
    kind: str
    detail: str
    file_path: str
    line: int


@dataclass
class Dependency:
    name: str
    version: str
    source: str


@dataclass
class ProjectGraph:
    """项目图：结构化理解产物"""
    target_dir: str = ""
    files: List[str] = field(default_factory=list)
    functions: List[FunctionNode] = field(default_factory=list)
    classes: List[ClassNode] = field(default_factory=list)
    variables: List[VariableDef] = field(default_factory=list)
    imports: List[ImportEdge] = field(default_factory=list)
    calls: List[CallEdge] = field(default_factory=list)
    apis: List[ApiEndpoint] = field(default_factory=list)
    databases: List[DatabaseUsage] = field(default_factory=list)
    dependencies: List[Dependency] = field(default_factory=list)

    def summary(self) -> dict:
        return {
            "files": len(self.files),
            "functions": len(self.functions),
            "classes": len(self.classes),
            "variables": len(self.variables),
            "imports": len(self.imports),
            "calls": len(self.calls),
            "apis": len(self.apis),
            "databases": len(self.databases),
            "dependencies": len(self.dependencies),
        }

    def render_tree(self, max_depth: int = 6) -> str:
        """基于 Import 关系渲染项目结构树"""
        basenames = {}
        for fp in self.files:
            base = os.path.splitext(os.path.basename(fp))[0]
            basenames.setdefault(base, fp)

        adjacency = {}
        for imp in self.imports:
            target = self._resolve_module(imp.module, basenames)
            if target and target != imp.source_file:
                adjacency.setdefault(imp.source_file, [])
                if target not in adjacency[imp.source_file]:
                    adjacency[imp.source_file].append(target)

        imported = {t for targets in adjacency.values() for t in targets}
        entry_names = {"main", "app", "manage", "run", "index", "server"}
        roots = [fp for fp in self.files if fp not in imported]
        roots.sort(key=lambda fp: (os.path.splitext(os.path.basename(fp))[0] not in entry_names, fp))
        if not roots:
            roots = self.files[:1]

        lines = []
        visited = set()

        def walk(fp, prefix, is_last, stack):
            if fp in stack or fp in visited:
                return
            base = os.path.basename(fp)
            lines.append(prefix + ("└── " if is_last else "├── ") + base)
            visited.add(fp)
            if len(stack) >= max_depth:
                return
            children = [c for c in adjacency.get(fp, []) if c not in visited and c not in stack]
            for i, c in enumerate(children):
                walk(c, prefix + ("    " if is_last else "│   "),
                     i == len(children) - 1, stack | {fp})

        for r in roots[:30]:
            lines.append(os.path.basename(r))
            children = [c for c in adjacency.get(r, []) if c not in visited]
            for i, c in enumerate(children):
                walk(c, "", i == len(children) - 1, {r})
            lines.append("")

        return "\n".join(lines).rstrip()

    @staticmethod
    def _resolve_module(module: str, basenames: dict) -> Optional[str]:
        for part in reversed(module.split(".")):
            if part in basenames:
                return basenames[part]
        return None


class ProjectGraphBuilder:
    """从已扫描文件中构建 Project Graph"""

    MANIFESTS = {
        "requirements.txt": "pip",
        "package.json": "npm",
        "pyproject.toml": "pip",
        "setup.py": "pip",
        "go.mod": "go",
        "pom.xml": "maven",
        "Cargo.toml": "cargo",
        "composer.json": "composer",
    }

    def build(self, files: List[Asset], target_dir: str = "") -> ProjectGraph:
        graph = ProjectGraph(target_dir=target_dir)
        graph.files = [f.path for f in files]

        for f in files:
            if f.asset_type != "code" or not f.content:
                continue
            if f.language == "python":
                self._parse_python(f, graph)
            elif f.language in ("javascript", "typescript"):
                self._parse_javascript(f, graph)
            else:
                self._parse_generic(f, graph)

        self._resolve_calls(graph)
        if target_dir:
            self._extract_dependencies(graph, target_dir)
        return graph

    # ---- Python (AST) ----
    def _parse_python(self, f: Asset, graph: ProjectGraph):
        try:
            tree = _ast.parse(f.content)
        except SyntaxError:
            self._parse_generic(f, graph)
            return
        self._visit_python(tree, f, graph, None, None)

    def _visit_python(self, node, f, graph, current_class, current_func):
        if isinstance(node, _ast.ClassDef):
            cls = ClassNode(node.name, f.path, node.lineno, node.end_lineno or node.lineno)
            graph.classes.append(cls)
            for child in node.body:
                self._visit_python(child, f, graph, cls.name, None)
            return

        if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
            fn = FunctionNode(
                name=node.name, file_path=f.path,
                start_line=node.lineno, end_line=node.end_lineno or node.lineno,
                params=self._format_args(node.args), parent_class=current_class,
            )
            graph.functions.append(fn)
            if current_class:
                for cls in graph.classes:
                    if cls.name == current_class and cls.file_path == f.path:
                        cls.methods.append(node.name)
            for dec in node.decorator_list:
                self._detect_api_decorator(dec, f, node.name, graph)
            for child in node.body:
                self._visit_python(child, f, graph, current_class, node.name)
            return

        if isinstance(node, _ast.Import):
            for alias in node.names:
                graph.imports.append(ImportEdge(f.path, alias.name, node.lineno))
            return

        if isinstance(node, _ast.ImportFrom):
            mod = node.module or ""
            prefix = "." * node.level
            for alias in node.names:
                full = f"{prefix}{mod}.{alias.name}" if mod else f"{prefix}{alias.name}"
                graph.imports.append(ImportEdge(f.path, full, node.lineno))
            return

        if isinstance(node, _ast.Assign):
            for t in node.targets:
                if isinstance(t, _ast.Name):
                    graph.variables.append(VariableDef(t.id, f.path, node.lineno))
        elif isinstance(node, _ast.AnnAssign):
            if isinstance(node.target, _ast.Name):
                graph.variables.append(VariableDef(node.target.id, f.path, node.lineno))
        elif isinstance(node, _ast.Call):
            name = self._call_name(node.func)
            if name:
                graph.calls.append(CallEdge(f.path, current_func or "<module>", name, node.lineno))
                self._detect_db_call(name, f, node.lineno, graph)

        for child in _ast.iter_child_nodes(node):
            self._visit_python(child, f, graph, current_class, current_func)

    # ---- JavaScript (regex) ----
    def _parse_javascript(self, f: Asset, graph: ProjectGraph):
        for i, line in enumerate(f.lines, start=1):
            stripped = line.strip()

            m = re.search(r"import\s+.*?\s+from\s+['\"]([^'\"]+)['\"]", stripped) \
                or re.search(r"require\(\s*['\"]([^'\"]+)['\"]\s*\)", stripped)
            if m:
                graph.imports.append(ImportEdge(f.path, m.group(1), i))

            m = re.match(r"(?:async\s+)?function\s+(\w+)", stripped) \
                or re.match(r"(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>", stripped)
            if m:
                graph.functions.append(FunctionNode(m.group(1), f.path, i, i))

            m = re.match(r"class\s+(\w+)", stripped)
            if m:
                graph.classes.append(ClassNode(m.group(1), f.path, i, i))

            m = re.match(r"(?:const|let|var)\s+(\w+)\s*=", stripped)
            if m:
                graph.variables.append(VariableDef(m.group(1), f.path, i))

            m = re.search(r"(app|router)\.(get|post|put|delete|patch)\s*\(\s*['\"]([^'\"]+)['\"]", stripped)
            if m:
                graph.apis.append(ApiEndpoint(m.group(2).upper(), m.group(3), f.path, i))

            self._detect_db_patterns(stripped, f.path, i, graph)

    # ---- 通用回退 (regex) ----
    def _parse_generic(self, f: Asset, graph: ProjectGraph):
        for i, line in enumerate(f.lines, start=1):
            stripped = line.strip()

            m = re.match(r"(?:def|func|fn|function)\s+(\w+)", stripped)
            if m:
                graph.functions.append(FunctionNode(m.group(1), f.path, i, i))

            m = re.match(r"(?:class|struct|interface)\s+(\w+)", stripped)
            if m:
                graph.classes.append(ClassNode(m.group(1), f.path, i, i))

            if re.match(r"(?:import|from|use|require)\b", stripped):
                m = re.search(r"['\"]?([\w.\-/]+)['\"]?", stripped)
                if m:
                    graph.imports.append(ImportEdge(f.path, m.group(1), i))

            self._detect_db_patterns(stripped, f.path, i, graph)

    # ---- 关系解析 ----
    def _resolve_calls(self, graph: ProjectGraph):
        """把调用解析到已定义函数所在文件"""
        defs = {}
        for fn in graph.functions:
            defs.setdefault(fn.name, []).append(fn.file_path)
        for call in graph.calls:
            name = call.callee.split(".")[-1]
            if name in defs:
                call.resolved_file = defs[name][0]

    # ---- API 检测 ----
    def _detect_api_decorator(self, dec, f, handler, graph):
        if isinstance(dec, _ast.Call):
            route = self._call_name(dec.func) or ""
            method = self._method_from_route(route)
            path = ""
            if dec.args and isinstance(dec.args[0], _ast.Constant):
                path = str(dec.args[0].value)
            # @app.route('/x', methods=['POST'])
            if route.endswith(".route") and not method:
                method = self._extract_methods_arg(dec)
            if method or route.endswith(".route"):
                graph.apis.append(ApiEndpoint(method or "GET", path, f.path, dec.lineno, handler))

    def _method_from_route(self, route: str) -> str:
        last = route.split(".")[-1]
        return last.upper() if last in HTTP_METHODS else ""

    def _extract_methods_arg(self, call) -> str:
        for kw in call.keywords:
            if kw.arg == "methods" and isinstance(kw.value, _ast.List):
                methods = [e.value for e in kw.value.elts if isinstance(e, _ast.Constant)]
                return methods[0].upper() if methods else "GET"
        return "GET"

    # ---- 数据库检测 ----
    def _detect_db_call(self, name, f, line, graph):
        last = name.split(".")[-1]
        if last in DB_CALLS or any(lib in name for lib in DB_LIBS):
            graph.databases.append(DatabaseUsage("database", name, f.path, line))

    def _detect_db_patterns(self, line, file_path, line_no, graph):
        if re.search(r"\b(SELECT|INSERT|UPDATE|DELETE)\s+", line, re.I):
            graph.databases.append(DatabaseUsage("query", line.strip(), file_path, line_no))
        elif any(lib in line for lib in DB_LIBS):
            graph.databases.append(DatabaseUsage("database", line.strip(), file_path, line_no))

    # ---- 依赖提取 ----
    def _extract_dependencies(self, graph: ProjectGraph, target_dir: str):
        for root, dirs, filenames in os.walk(target_dir):
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in {"node_modules", "venv", "__pycache__", ".git"}]
            for fname in filenames:
                if fname in self.MANIFESTS:
                    path = os.path.join(root, fname)
                    kind = self.MANIFESTS[fname]
                    try:
                        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                            content = fh.read()
                    except OSError:
                        continue
                    deps = self._parse_manifest(fname, content, kind)
                    for name, version in deps:
                        graph.dependencies.append(Dependency(name, version, fname))

    def _parse_manifest(self, fname, content, kind):
        deps = []
        if fname == "requirements.txt":
            deps = self._parse_requirements(content)
        elif fname == "package.json" or fname == "composer.json":
            deps = self._parse_json_manifest(content)
        elif fname == "pyproject.toml":
            deps = self._parse_pyproject(content)
        elif fname == "Cargo.toml":
            deps = self._parse_toml_deps(content)
        elif fname == "go.mod":
            deps = self._parse_gomod(content)
        elif fname == "pom.xml":
            deps = self._parse_pom(content)
        elif fname == "setup.py":
            deps = self._parse_setup_py(content)
        return deps

    @staticmethod
    def _parse_requirements(content):
        deps = []
        for line in content.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            m = re.match(r"([A-Za-z0-9_.\-]+)\s*([<>=!~].*)?", line)
            if m:
                deps.append((m.group(1), (m.group(2) or "").strip()))
        return deps

    @staticmethod
    def _parse_json_manifest(content):
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return []
        deps = []
        for key in ("dependencies", "devDependencies", "require"):
            for name, version in (data.get(key) or {}).items():
                deps.append((name, str(version)))
        return deps

    @staticmethod
    def _parse_toml_deps(content):
        try:
            import tomllib
            data = tomllib.loads(content)
        except Exception:
            return []
        deps = []
        for key in ("dependencies", "dev-dependencies"):
            for name, version in (data.get(key) or {}).items():
                deps.append((name, str(version)))
        return deps

    @staticmethod
    def _parse_pyproject(content):
        try:
            import tomllib
            data = tomllib.loads(content)
        except Exception:
            return []
        deps = []
        for dep in data.get("project", {}).get("dependencies", []):
            m = re.match(r"([A-Za-z0-9_.\-]+)\s*(.*)", str(dep))
            if m:
                deps.append((m.group(1), m.group(2).strip()))
        for name, spec in (data.get("tool", {}).get("poetry", {}).get("dependencies", {}) or {}).items():
            if name != "python":
                deps.append((name, str(spec)))
        return deps

    @staticmethod
    def _parse_gomod(content):
        deps = []
        for line in content.splitlines():
            line = line.strip()
            m = re.match(r"([\w./\-]+)\s+(v[\w.+\-]+)", line)
            if m and not line.startswith("module"):
                deps.append((m.group(1), m.group(2)))
        return deps

    @staticmethod
    def _parse_pom(content):
        deps = []
        for m in re.finditer(r"<dependency>\s*<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>\s*(?:<version>([^<]+)</version>)?", content):
            group, artifact, version = m.group(1), m.group(2), m.group(3) or ""
            deps.append((f"{group}:{artifact}", version))
        return deps

    @staticmethod
    def _parse_setup_py(content):
        deps = []
        m = re.search(r"install_requires\s*=\s*\[(.*?)\]", content, re.DOTALL)
        if m:
            for item in re.findall(r"['\"]([^'\"]+)['\"]", m.group(1)):
                dep = re.match(r"([A-Za-z0-9_.\-]+)\s*(.*)", item)
                if dep:
                    deps.append((dep.group(1), dep.group(2).strip()))
        return deps

    # ---- 辅助 ----
    @staticmethod
    def _call_name(node) -> Optional[str]:
        if isinstance(node, _ast.Name):
            return node.id
        if isinstance(node, _ast.Attribute):
            parts = []
            cur = node
            while isinstance(cur, _ast.Attribute):
                parts.append(cur.attr)
                cur = cur.value
            if isinstance(cur, _ast.Name):
                parts.append(cur.id)
            return ".".join(reversed(parts))
        return None

    @staticmethod
    def _format_args(args) -> str:
        names = [a.arg for a in getattr(args, "args", [])]
        return ", ".join(names)
