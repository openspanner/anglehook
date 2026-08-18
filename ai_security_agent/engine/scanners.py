"""内置扫描器 — 语法 / AI 特征 / 安全 / Bug / 依赖 / 逻辑 / AI 幻觉 / 性能"""
import ast as _ast
import importlib.util
import json
import os
import re
import sys
from typing import List, Optional
from ..analyzers.static.rule_engine import RuleEngine
from ..analyzers.static.taint_tracker import TaintTracker
from ..analyzers.static.type_checker import TypeChecker
from ..core.models import Severity, Confidence, SuspiciousPoint, Asset
from ..knowledge import get_all_knowledge_modules
from ..knowledge.vulnerability_db import get_vulnerability_db
from ..project.graph import ProjectGraph
from ..utils.config import get_config
from .base import BaseScanner, ScanIssue


class SyntaxScanner(BaseScanner):
    """语法扫描器 — 检测语法错误"""
    name = "syntax"

    def scan(self, files: List[Asset], project_graph: Optional[ProjectGraph] = None) -> List[ScanIssue]:
        issues = []
        for f in files:
            if f.language != "python":
                continue
            try:
                _ast.parse(f.content)
            except SyntaxError as e:
                line_no = e.lineno or 1
                issues.append(ScanIssue(
                    scanner=self.name, category="语法", title="语法错误",
                    severity=Severity.HIGH, confidence=Confidence.CERTAIN,
                    file_path=f.path, line_no=line_no,
                    description=f"语法错误: {e.msg}",
                    suggestion="修复语法错误后再运行",
                    vulnerability_type="语法错误",
                    code_snippet=f.lines[max(0, line_no - 2):line_no + 1],
                ))
        return issues


class AICodeFeatureScanner(BaseScanner):
    """AI 代码特征扫描器 — 识别 AI 生成代码的典型特征（占位/空实现/吞异常等）"""
    name = "ai_feature"

    LINE_RULES = [
        (re.compile(r'\b(TODO|FIXME|XXX|HACK)\b', re.I),
         "未完成占位符 (TODO/FIXME)",
         Severity.MEDIUM,
         "代码中残留 TODO/FIXME/XXX/HACK 占位标记，可能是 AI 生成时未完成实现。",
         "补全实现或移除占位标记。"),
        (re.compile(r'^\s*pass\s*$'),
         "空实现 (pass)",
         Severity.LOW,
         "函数/分支体仅包含 pass，属于空实现占位。",
         "实现具体逻辑，或明确说明为何留空。"),
        (re.compile(r'\braise\s+NotImplementedError\b'),
         "未实现方法 (NotImplementedError)",
         Severity.MEDIUM,
         "方法通过 raise NotImplementedError 占位，尚未实现。",
         "实现该方法，或避免在运行路径中调用。"),
        (re.compile(r'except[^\n:]*:\s*(?:pass|\.\.\.|continue)\s*$'),
         "忽略异常 (except: pass/continue)",
         Severity.MEDIUM,
         "异常被静默忽略（pass/continue/...），可能掩盖真实错误，是 AI 生成代码的常见占位。",
         "至少记录日志或显式处理该异常。"),
    ]

    def scan(self, files: List[Asset], project_graph: Optional[ProjectGraph] = None) -> List[ScanIssue]:
        issues = []
        for f in files:
            for i, line in enumerate(f.lines, start=1):
                for pattern, title, severity, desc, suggestion in self.LINE_RULES:
                    if pattern.search(line):
                        issues.append(ScanIssue(
                            scanner=self.name, category="AI 特征", title=title,
                            severity=severity, confidence=Confidence.MEDIUM,
                            file_path=f.path, line_no=i,
                            description=desc, suggestion=suggestion,
                            vulnerability_type=title,
                            code_snippet=f.lines[max(0, i - 2):i + 1],
                        ))
                        break
        return issues


class SecurityScanner(BaseScanner):
    """安全扫描器 — 规则引擎 + 污点追踪"""
    name = "security"

    def __init__(self):
        self.rule_engine = RuleEngine()
        self.taint_tracker = TaintTracker()

    def scan(self, files: List[Asset], project_graph: Optional[ProjectGraph] = None) -> List[ScanIssue]:
        issues = []
        modules = self._enabled_modules()
        for f in files:
            for sp in self.rule_engine.analyze(f, modules):
                issues.append(self._from_sp(sp))

            sources, sinks = self.taint_tracker.track(f)
            for source in sources:
                for sink in sinks:
                    if self.taint_tracker.is_tainted(source, sink, f):
                        sp = SuspiciousPoint(
                            file_path=f.path,
                            line_no=sink.line_no,
                            vulnerability_type=self._classify_sink(sink.sink_type),
                            severity=self._severity_for_sink(sink.sink_type),
                            confidence=Confidence.MEDIUM if source.source_type != "UNKNOWN" else Confidence.LOW,
                            source=source,
                            sink=sink,
                            code_snippet=f.lines[max(0, sink.line_no - 3):sink.line_no + 3],
                            language=f.language,
                        )
                        issues.append(self._from_sp(sp))
        return issues

    _CONFIG_KEY_MAP = {
        "Cross-Site Scripting (XSS)": "xss",
        "Cross-Site Request Forgery": "csrf",
        "Remote Code Execution": "rce",
        "Authorization Bypass": "auth_bypass",
        "Supply Chain Vulnerability": "supply_chain",
        "Insecure Deserialization": "deserialization",
        "Cryptographic Weakness": "crypto_weakness",
    }

    @staticmethod
    def _enabled_modules():
        modules = get_all_knowledge_modules()
        enabled_types = get_config().get("vulnerability_types", default={})

        def _key(m):
            return SecurityScanner._CONFIG_KEY_MAP.get(
                m.vuln_type, m.vuln_type.lower().replace(" ", "_"))

        return [m for m in modules if enabled_types.get(_key(m), True)]

    @staticmethod
    def _from_sp(sp: SuspiciousPoint) -> ScanIssue:
        return ScanIssue(
            scanner="security", category="安全", title=sp.vulnerability_type,
            severity=sp.severity, confidence=sp.confidence,
            file_path=sp.file_path, line_no=sp.line_no,
            vulnerability_type=sp.vulnerability_type,
            code_snippet=sp.code_snippet, suspicious_point=sp,
        )

    @staticmethod
    def _classify_sink(sink_type: str) -> str:
        mapping = {
            "SQL_EXEC": "SQL Injection",
            "OS_COMMAND": "Remote Code Execution",
            "EVAL": "Remote Code Execution",
            "FILE_WRITE": "Arbitrary File Write",
            "FILE_READ": "Path Traversal",
            "PATH_TRAVERSAL": "Path Traversal",
            "HTTP_REQUEST": "SSRF",
            "DESERIALIZE": "Insecure Deserialization",
            "TEMPLATE_RENDER": "Server-Side Template Injection",
            "HTML_OUTPUT": "Cross-Site Scripting (XSS)",
        }
        return mapping.get(sink_type, "Unknown")

    @staticmethod
    def _severity_for_sink(sink_type: str) -> Severity:
        critical = {"SQL_EXEC", "OS_COMMAND", "DESERIALIZE", "EVAL"}
        high = {"FILE_WRITE", "HTTP_REQUEST", "TEMPLATE_RENDER", "HTML_OUTPUT", "FILE_READ", "PATH_TRAVERSAL"}
        return Severity.CRITICAL if sink_type in critical else Severity.HIGH if sink_type in high else Severity.MEDIUM


class BugScanner(BaseScanner):
    """Bug 扫描器 — 常见编码缺陷"""
    name = "bug"

    RULES = [
        (re.compile(r'def\s+\w+\s*\([^)]*=\s*\[\]'), "可变默认参数", "默认参数使用可变列表，会在多次调用间共享状态", "用 None 作默认值，在函数体内再初始化"),
        (re.compile(r'def\s+\w+\s*\([^)]*=\s*\{\}'), "可变默认参数", "默认参数使用可变字典，会在多次调用间共享状态", "用 None 作默认值，在函数体内再初始化"),
        (re.compile(r'except\s*:'), "裸 except", "捕获所有异常会掩盖真实错误", "明确指定要捕获的异常类型"),
        (re.compile(r'\b(==|!=)\s*None\b'), "None 比较方式", "与 None 比较应使用 is / is not", "使用 is None / is not None"),
    ]

    def scan(self, files: List[Asset], project_graph: Optional[ProjectGraph] = None) -> List[ScanIssue]:
        issues = []
        for f in files:
            for i, line in enumerate(f.lines, start=1):
                for pattern, title, desc, suggestion in self.RULES:
                    if pattern.search(line):
                        issues.append(ScanIssue(
                            scanner=self.name, category="Bug", title=title,
                            severity=Severity.MEDIUM, confidence=Confidence.MEDIUM,
                            file_path=f.path, line_no=i,
                            description=desc, suggestion=suggestion,
                            vulnerability_type=title,
                            code_snippet=f.lines[max(0, i - 2):i + 1],
                        ))
                        break
        return issues


class DependencyScanner(BaseScanner):
    """依赖扫描器 — 未锁定版本 + 已知漏洞依赖（查询 Vulnerability DB）"""
    name = "dependency"

    _SEVERITY_MAP = {
        "Critical": Severity.CRITICAL,
        "High": Severity.HIGH,
        "Medium": Severity.MEDIUM,
        "Low": Severity.LOW,
    }

    def scan(self, files: List[Asset], project_graph: Optional[ProjectGraph] = None) -> List[ScanIssue]:
        if project_graph is None:
            return []
        issues = []
        vuln_db = get_vulnerability_db()
        for dep in project_graph.dependencies:
            name = dep.name.split(":")[-1].lower()
            if not dep.version:
                issues.append(ScanIssue(
                    scanner=self.name, category="依赖", title=f"依赖版本未锁定: {dep.name}",
                    severity=Severity.LOW, confidence=Confidence.HIGH,
                    file_path=dep.source, line_no=0,
                    description=f"依赖 {dep.name} 未固定版本，可能引入不兼容或存在漏洞的更新",
                    suggestion="固定依赖版本 (如 ==x.y.z)",
                    vulnerability_type=f"依赖版本未锁定: {dep.name}",
                ))
            for rec in vuln_db.lookup_dependency(name, dep.version):
                issues.append(ScanIssue(
                    scanner=self.name, category="依赖", title=f"已知漏洞依赖: {dep.name} ({rec.cve_id})",
                    severity=self._SEVERITY_MAP.get(rec.severity, Severity.HIGH),
                    confidence=Confidence.HIGH,
                    file_path=dep.source, line_no=0,
                    description=f"{rec.description} (受影响: {rec.affected}, CVSS {rec.cvss})",
                    suggestion=rec.recommendation,
                    vulnerability_type=f"已知漏洞依赖: {dep.name}",
                    cwe_id=rec.cve_id,
                ))
        return issues


class LogicScanner(BaseScanner):
    """逻辑扫描器 — 逻辑语义缺陷"""
    name = "logic"

    RULES = [
        (re.compile(r'\b(if|while)\s+.*\b(==|!=)\s*(True|False)\b'), "冗余布尔比较", "与 True/False 比较是冗余的", "直接使用布尔表达式"),
        (re.compile(r'if\s+not\s+\w+\s*=='), "逻辑优先级歧义", "not a == b 实际是 not (a == b)，易被误解", "改为 a != b 或显式加括号"),
    ]

    def scan(self, files: List[Asset], project_graph: Optional[ProjectGraph] = None) -> List[ScanIssue]:
        issues = []
        for f in files:
            for i, line in enumerate(f.lines, start=1):
                for pattern, title, desc, suggestion in self.RULES:
                    if pattern.search(line):
                        issues.append(ScanIssue(
                            scanner=self.name, category="逻辑", title=title,
                            severity=Severity.MEDIUM, confidence=Confidence.LOW,
                            file_path=f.path, line_no=i,
                            description=desc, suggestion=suggestion,
                            vulnerability_type=title,
                            code_snippet=f.lines[max(0, i - 2):i + 1],
                        ))
                        break
        return issues


class TypeCheckScanner(BaseScanner):
    """类型检查扫描器 — 检测类型注解/字面量不匹配等静态类型错误"""
    name = "type_check"

    def __init__(self):
        self.checker = TypeChecker()

    def scan(self, files: List[Asset], project_graph: Optional[ProjectGraph] = None) -> List[ScanIssue]:
        issues = []
        for ti in self.checker.analyze(files):
            issues.append(ScanIssue(
                scanner=self.name, category="类型", title=ti.title,
                severity=ti.severity, confidence=ti.confidence,
                file_path=ti.file_path, line_no=ti.line_no,
                description=ti.description, suggestion=ti.suggestion,
                vulnerability_type=ti.title, code_snippet=ti.code_snippet,
            ))
        return issues


class AIHallucinationScanner(BaseScanner):
    """AI 常见错误扫描器 — 检测 AI 生成代码的幻觉与典型错误"""
    name = "hallucination"

    # 已移除/已过时的 API: (module, member) -> 替代建议；member 为 None 表示整个模块
    OUTDATED_API = [
        (("distutils", None), "distutils 已在 Python 3.12 移除，改用 setuptools"),
        (("imp", None), "imp 已弃用，改用 importlib"),
        (("collections", "Mapping"), "collections.Mapping 已移除，改用 collections.abc.Mapping"),
        (("collections", "Iterable"), "collections.Iterable 已移除，改用 collections.abc.Iterable"),
        (("collections", "MutableMapping"), "collections.MutableMapping 已移除，改用 collections.abc.MutableMapping"),
        (("datetime", "utcnow"), "datetime.utcnow() 已弃用，改用 datetime.now(timezone.utc)"),
        (("datetime", "utcfromtimestamp"), "datetime.utcfromtimestamp() 已弃用，改用 datetime.fromtimestamp(ts, tz=timezone.utc)"),
        (("logging", "warn"), "logging.warn 已弃用，改用 logging.warning"),
        (("os", "popen"), "os.popen 已弃用，改用 subprocess"),
        (("pandas", "append"), "DataFrame.append 已在 pandas 2.0 移除，改用 pd.concat"),
        (("asyncio", "get_event_loop"), "asyncio.get_event_loop() 在无运行循环时行为不确定，改用 asyncio.run/get_running_loop"),
    ]

    # 常用库函数签名: 完整限定名 -> 合法关键字参数集合
    KNOWN_SIGNATURES = {
        "requests.get": {"url", "params", "headers", "cookies", "auth", "timeout", "proxies", "verify", "stream", "allow_redirects"},
        "requests.post": {"url", "data", "json", "headers", "cookies", "auth", "timeout", "proxies", "verify", "stream", "allow_redirects", "files"},
        "requests.request": {"method", "url", "params", "data", "json", "headers", "cookies", "auth", "timeout", "proxies", "verify"},
        "json.loads": {"s", "encoding", "cls", "object_hook", "parse_float", "parse_int"},
        "json.dumps": {"obj", "skipkeys", "ensure_ascii", "check_circular", "allow_nan", "cls", "indent", "separators", "default", "sort_keys"},
        "json.load": {"fp", "cls", "object_hook", "parse_float", "parse_int"},
        "json.dump": {"obj", "fp", "skipkeys", "ensure_ascii", "check_circular", "allow_nan", "cls", "indent", "separators", "default", "sort_keys"},
        "os.path.join": {"*args"},
        "os.environ.get": {"key", "default"},
        "subprocess.run": {"args", "stdin", "input", "stdout", "stderr", "shell", "cwd", "timeout", "check", "env", "capture_output"},
        "subprocess.Popen": {"args", "stdin", "stdout", "stderr", "shell", "cwd", "env"},
        "flask.Flask": {"import_name", "static_url_path", "static_folder", "template_folder", "instance_path"},
        "flask.render_template": {"template_name_or_list", "context"},
        "open": {"file", "mode", "buffering", "encoding", "errors", "newline"},
        "datetime.strptime": {"date_string", "format"},
        "datetime.strftime": {"format"},
    }

    def scan(self, files: List[Asset], project_graph: Optional[ProjectGraph] = None) -> List[ScanIssue]:
        issues: List[ScanIssue] = []
        seen = set()

        if project_graph is not None:
            stdlib = set(sys.stdlib_module_names) if hasattr(sys, "stdlib_module_names") else set()
            local_bases = {}
            for fp in project_graph.files:
                base = os.path.splitext(os.path.basename(fp))[0]
                local_bases.setdefault(base, []).append(fp)
            dep_names = {d.name.split(":")[-1].lower() for d in project_graph.dependencies}
            file_symbols = self._build_file_symbols(project_graph)
            issues += self._scan_unresolved_imports(project_graph, stdlib, local_bases, dep_names, seen)
            issues += self._scan_local_member_calls(project_graph, local_bases, file_symbols, seen)
            issues += self._scan_third_party_members(project_graph, stdlib, local_bases, seen)
            issues += self._scan_third_party_method_calls(project_graph, stdlib, local_bases, seen)
            issues += self._scan_outdated_api(project_graph, seen)

        # 以下基于源文件内容，不依赖 project graph
        issues += self._scan_dead_loop(files, seen)
        issues += self._scan_concurrency(files, seen)
        issues += self._scan_param_names(files, seen)
        issues += self._scan_config_keys(project_graph, files, seen)
        issues += self._scan_db_schema(project_graph, files, seen)
        issues += self._scan_api_return(project_graph, files, seen)
        return issues

    @staticmethod
    def _find_spec(name: str):
        """安全地查找模块，找不到返回 None 而非抛异常"""
        try:
            return importlib.util.find_spec(name)
        except (ModuleNotFoundError, ValueError, ImportError):
            return None

    @classmethod
    def _module_has_member(cls, module_name: str, member: str) -> bool:
        """安全判断模块是否定义/导出指定成员——仅解析源码，不执行模块代码。

        避免 importlib.import_module 执行目标项目中可能不可信的模块顶层代码。
        """
        try:
            spec = importlib.util.find_spec(module_name)
        except (ModuleNotFoundError, ValueError, ImportError):
            return False
        if spec is None:
            return False

        if spec.submodule_search_locations is not None:
            origin = os.path.join(spec.submodule_search_locations[0], "__init__.py")
        else:
            origin = spec.origin
        if not origin or not os.path.isfile(origin):
            return False

        try:
            with open(origin, "r", encoding="utf-8", errors="ignore") as fh:
                source = fh.read()
            tree = _ast.parse(source)
        except (OSError, SyntaxError, ValueError):
            return False

        for node in tree.body:
            if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef, _ast.ClassDef)):
                if node.name == member:
                    return True
            elif isinstance(node, _ast.Assign):
                if any(isinstance(t, _ast.Name) and t.id == member for t in node.targets):
                    return True
            elif isinstance(node, _ast.AnnAssign):
                if isinstance(node.target, _ast.Name) and node.target.id == member:
                    return True
            elif isinstance(node, _ast.ImportFrom):
                if any((a.asname or a.name) == member for a in node.names):
                    return True
            elif isinstance(node, _ast.Import):
                if any((a.asname or a.name.split(".")[0]) == member for a in node.names):
                    return True
        return False

    @staticmethod
    def _build_file_symbols(graph: ProjectGraph) -> dict:
        """构建 文件 -> 已定义符号(函数/类/变量/方法/导入成员) 的映射"""
        symbols = {}
        for fn in graph.functions:
            symbols.setdefault(fn.file_path, set()).add(fn.name)
        for cls in graph.classes:
            s = symbols.setdefault(cls.file_path, set())
            s.add(cls.name)
            s.update(cls.methods)
        for var in graph.variables:
            symbols.setdefault(var.file_path, set()).add(var.name)
        for imp in graph.imports:
            member = imp.module.split(".")[-1]
            if member:
                symbols.setdefault(imp.source_file, set()).add(member)
        return symbols

    def _scan_unresolved_imports(self, graph, stdlib, local_bases, dep_names, seen):
        """import 的顶层模块完全无法解析（标准库/项目文件/依赖/已安装包中都不存在）"""
        issues = []
        for imp in graph.imports:
            if imp.module.startswith("."):
                continue
            top = imp.module.split(".")[0]
            if top in ("__future__",):
                continue
            if top in stdlib or top in local_bases or top.lower() in dep_names:
                continue
            if self._find_spec(top) is not None:
                continue
            key = ("import", top, imp.source_file)
            if key in seen:
                continue
            seen.add(key)
            issues.append(ScanIssue(
                scanner=self.name, category="AI 幻觉", title=f"疑似幻觉导入: {top}",
                severity=Severity.MEDIUM, confidence=Confidence.MEDIUM,
                file_path=imp.source_file, line_no=imp.line,
                description=f"模块 `{top}` 无法在标准库、项目文件、依赖或已安装包中找到，可能是 AI 凭空生成的库",
                suggestion="确认该模块是否真实存在，或替换为正确的依赖",
                vulnerability_type=f"疑似幻觉导入: {top}",
            ))
        return issues

    def _scan_local_member_calls(self, graph, local_bases, file_symbols, seen):
        """检测 `database.get_customer_info()` 中本地模块不存在该函数的情况"""
        issues = []
        for call in graph.calls:
            parts = call.callee.split(".")
            if len(parts) < 2:
                continue
            root, member = parts[0], parts[1]
            target_files = local_bases.get(root)
            if not target_files:
                continue
            if any(member in file_symbols.get(fp, set()) for fp in target_files):
                continue
            key = ("local_member", call.source_file, call.callee, call.line)
            if key in seen:
                continue
            seen.add(key)
            issues.append(ScanIssue(
                scanner=self.name, category="AI 幻觉", title="AI 幻觉: 调用了不存在的函数",
                severity=Severity.HIGH, confidence=Confidence.HIGH,
                file_path=call.source_file, line_no=call.line,
                description=f"调用 `{call.callee}()`，但模块 `{root}` 中不存在 `{member}`。可能原因：AI 生成代码时虚构了 API",
                suggestion=f"在 `{root}` 中实现 `{member}`，或改用真实存在的方法",
                vulnerability_type=f"疑似幻觉调用: {call.callee}",
            ))
        return issues

    def _scan_third_party_members(self, graph, stdlib, local_bases, seen):
        """检测 `from xxx import NewAPI` 中第三方模块存在但成员不存在的情况"""
        issues = []
        for imp in graph.imports:
            module = imp.module
            if "." not in module:
                continue
            top = module.split(".")[0]
            if top.startswith(".") or top in stdlib or top in local_bases:
                continue
            # 整条路径是真实可导入的（子）模块，说明不是成员导入
            if self._find_spec(module) is not None:
                continue
            parent, member = module.rsplit(".", 1)
            if self._find_spec(parent) is None:
                continue
            if self._module_has_member(parent, member):
                continue
            key = ("third_party_member", imp.source_file, module)
            if key in seen:
                continue
            seen.add(key)
            issues.append(ScanIssue(
                scanner=self.name, category="AI 幻觉", title="AI 可能生成了不存在的第三方 API",
                severity=Severity.MEDIUM, confidence=Confidence.MEDIUM,
                file_path=imp.source_file, line_no=imp.line,
                description=f"`{module}` 在当前安装的 `{parent}` 中不存在成员 `{member}`，AI 可能生成了不存在的第三方 API",
                suggestion=f"确认 `{parent}` 当前版本是否提供 `{member}`，或改用正确的 API",
                vulnerability_type=f"不存在的第三方 API: {module}",
            ))
        return issues

    def _scan_third_party_method_calls(self, graph, stdlib, local_bases, seen):
        """检测 `requests.xxx()` 形式调用第三方模块不存在的方法（#2 盲区）"""
        roots = {imp.module.split(".")[0] for imp in graph.imports}
        issues = []
        for call in graph.calls:
            parts = call.callee.split(".")
            if len(parts) < 2:
                continue
            root, member = parts[0], parts[1]
            if root not in roots or root.startswith("."):
                continue
            top = root
            if top in stdlib or top in local_bases or self._find_spec(top) is None:
                continue
            if self._module_has_member(top, member):
                continue
            key = ("third_party_call", call.source_file, call.callee)
            if key in seen:
                continue
            seen.add(key)
            issues.append(ScanIssue(
                scanner=self.name, category="AI 幻觉", title="调用了不存在的第三方 API",
                severity=Severity.MEDIUM, confidence=Confidence.MEDIUM,
                file_path=call.source_file, line_no=call.line,
                description=f"`{call.callee}()` 中模块 `{top}` 不存在成员 `{member}`，可能是 AI 虚构的 API",
                suggestion=f"确认 `{top}` 是否提供 `{member}`，或改用真实存在的 API",
                vulnerability_type=f"不存在的第三方 API: {call.callee}",
            ))
        return issues

    def _scan_outdated_api(self, graph, seen):
        """检测使用已移除/过时的 API（#4）"""
        issues = []
        for imp in graph.imports:
            for (mod, member), suggestion in self.OUTDATED_API:
                hit = None
                if member is None:
                    if imp.module == mod or imp.module.startswith(mod + "."):
                        hit = mod
                elif imp.module == f"{mod}.{member}":
                    hit = f"{mod}.{member}"
                if not hit:
                    continue
                key = ("outdated_api", imp.source_file, hit)
                if key in seen:
                    continue
                seen.add(key)
                issues.append(ScanIssue(
                    scanner=self.name, category="AI 幻觉", title=f"使用了过时/已移除的 API: {hit}",
                    severity=Severity.MEDIUM, confidence=Confidence.HIGH,
                    file_path=imp.source_file, line_no=imp.line,
                    description=suggestion,
                    suggestion=suggestion,
                    vulnerability_type=f"过时 API: {hit}",
                ))
        for call in graph.calls:
            for (mod, member), suggestion in self.OUTDATED_API:
                if not member:
                    continue
                if call.callee != f"{mod}.{member}":
                    continue
                key = ("outdated_api", call.source_file, f"{mod}.{member}")
                if key in seen:
                    continue
                seen.add(key)
                issues.append(ScanIssue(
                    scanner=self.name, category="AI 幻觉", title=f"使用了过时/已移除的 API: {call.callee}",
                    severity=Severity.MEDIUM, confidence=Confidence.HIGH,
                    file_path=call.source_file, line_no=call.line,
                    description=suggestion, suggestion=suggestion,
                    vulnerability_type=f"过时 API: {call.callee}",
                ))
        return issues

    def _scan_dead_loop(self, files, seen):
        """检测 while True / while 1 循环体内缺少 break/return/raise（#11）"""
        issues = []
        for f in files:
            if f.language != "python":
                continue
            lines = f.lines
            for i, line in enumerate(lines):
                stripped = line.strip()
                if not re.match(r'while\s+(?:True|1)\s*:', stripped):
                    continue
                indent = len(line) - len(line.lstrip())
                has_exit = False
                for j in range(i + 1, len(lines)):
                    nxt = lines[j]
                    if not nxt.strip():
                        continue
                    nind = len(nxt) - len(nxt.lstrip())
                    if nind <= indent:
                        break
                    if re.search(r'\b(break|return|raise)\b', nxt):
                        has_exit = True
                        break
                if has_exit:
                    continue
                key = ("dead_loop", f.path, i + 1)
                if key in seen:
                    continue
                seen.add(key)
                issues.append(ScanIssue(
                    scanner=self.name, category="AI 幻觉", title="疑似死循环: while True 无退出条件",
                    severity=Severity.MEDIUM, confidence=Confidence.LOW,
                    file_path=f.path, line_no=i + 1,
                    description="`while True` 循环体内未发现 break/return/raise，可能造成死循环",
                    suggestion="确认循环存在明确的退出条件",
                    vulnerability_type="疑似死循环",
                    code_snippet=f.lines[max(0, i - 1):i + 3],
                ))
        return issues

    def _scan_concurrency(self, files, seen):
        """检测使用线程/协程却未发现锁保护（#8 启发式）"""
        issues = []
        thread_re = re.compile(r'\b(threading\.Thread|Thread\s*\(|ThreadPoolExecutor|ProcessPoolExecutor|asyncio\.create_task|create_task\s*\()')
        lock_re = re.compile(r'\b(Lock|RLock|Semaphore|BoundedSemaphore|asyncio\.Lock|Queue|threading\.Event)\b')
        for f in files:
            content = f.content
            if not thread_re.search(content):
                continue
            if lock_re.search(content):
                continue
            m = thread_re.search(content)
            line_no = content[:m.start()].count("\n") + 1 if m else 1
            key = ("concurrency", f.path)
            if key in seen:
                continue
            seen.add(key)
            issues.append(ScanIssue(
                scanner=self.name, category="AI 幻觉", title="并发代码未发现锁保护",
                severity=Severity.MEDIUM, confidence=Confidence.LOW,
                file_path=f.path, line_no=line_no,
                description="检测到线程/协程并发使用，但未发现 Lock/Queue 等同步原语，共享状态可能存在竞态",
                suggestion="确认共享可变状态是否已加锁或使用线程安全的数据结构",
                vulnerability_type="并发未加锁",
            ))
        return issues

    def _scan_param_names(self, files, seen):
        """检测调用常用库时关键字参数名错误（#5）"""
        issues = []
        for f in files:
            if f.language != "python":
                continue
            try:
                tree = _ast.parse(f.content)
            except SyntaxError:
                continue
            for node in _ast.walk(tree):
                if not isinstance(node, _ast.Call) or not node.keywords:
                    continue
                name = self._call_name(node.func)
                if not name:
                    continue
                allowed = self._signature_lookup(name)
                if allowed is None or "*args" in allowed:
                    continue
                for kw in node.keywords:
                    if kw.arg is None:  # **kwargs
                        continue
                    if kw.arg in allowed:
                        continue
                    key = ("param_name", f.path, node.lineno, kw.arg)
                    if key in seen:
                        continue
                    seen.add(key)
                    issues.append(ScanIssue(
                        scanner=self.name, category="AI 幻觉", title=f"参数名可能错误: {name}() 无 `{kw.arg}`",
                        severity=Severity.MEDIUM, confidence=Confidence.MEDIUM,
                        file_path=f.path, line_no=node.lineno,
                        description=f"`{name}()` 不存在关键字参数 `{kw.arg}`，可能是 AI 编造的参数名",
                        suggestion=f"检查 `{name}()` 的真实签名，改用正确参数名",
                        vulnerability_type=f"参数名错误: {kw.arg}",
                        code_snippet=f.lines[max(0, node.lineno - 2):node.lineno + 1],
                    ))
        return issues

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

    @classmethod
    def _signature_lookup(cls, name: str):
        if name in cls.KNOWN_SIGNATURES:
            return cls.KNOWN_SIGNATURES[name]
        parts = name.split(".")
        if len(parts) >= 2 and ".".join(parts[-2:]) in cls.KNOWN_SIGNATURES:
            return cls.KNOWN_SIGNATURES[".".join(parts[-2:])]
        return None

    def _scan_config_keys(self, graph, files, seen):
        """检测访问了配置文件中不存在的配置键（#10）"""
        if graph is None or not graph.target_dir:
            return []
        known = self._load_config_keys(graph.target_dir)
        if not known:
            return []
        issues = []
        patterns = [
            re.compile(r'config\[["\']([^"\']+)["\']\]'),
            re.compile(r'config\.get\(["\']([^"\']+)["\']'),
            re.compile(r'settings\.get\(["\']([^"\']+)["\']'),
            re.compile(r'os\.environ\[["\']([^"\']+)["\']'),
            re.compile(r'os\.getenv\(["\']([^"\']+)["\']'),
            re.compile(r'cfg\.get\(["\']([^"\']+)["\']'),
        ]
        for f in files:
            for i, line in enumerate(f.lines):
                for pat in patterns:
                    for m in pat.finditer(line):
                        key = m.group(1)
                        if key in known:
                            continue
                        k = ("config_key", f.path, i + 1, key)
                        if k in seen:
                            continue
                        seen.add(k)
                        issues.append(ScanIssue(
                            scanner=self.name, category="AI 幻觉", title=f"疑似不存在的配置键: {key}",
                            severity=Severity.MEDIUM, confidence=Confidence.LOW,
                            file_path=f.path, line_no=i + 1,
                            description=f"访问配置键 `{key}`，但项目配置文件中未发现该键，可能是 AI 编造的配置",
                            suggestion="确认配置文件中是否定义了该键，或补充配置",
                            vulnerability_type=f"不存在的配置键: {key}",
                        ))
        return issues

    @staticmethod
    def _load_config_keys(target_dir: str) -> set:
        keys = set()
        for root, dirs, fnames in os.walk(target_dir):
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in {"node_modules", "venv", "__pycache__", ".git", "reports"}]
            for fname in fnames:
                path = os.path.join(root, fname)
                try:
                    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                        content = fh.read()
                except OSError:
                    continue
                if fname.endswith(".json"):
                    try:
                        data = json.loads(content)
                        if isinstance(data, dict):
                            keys.update(str(k) for k in data.keys())
                    except (json.JSONDecodeError, ValueError):
                        pass
                elif fname.endswith((".yaml", ".yml")):
                    for m in re.finditer(r'^([A-Za-z_][\w.\-]*)\s*:', content, re.M):
                        keys.add(m.group(1).split(".")[0])
                elif fname == ".env":
                    for m in re.finditer(r'^\s*([A-Za-z_][\w]*)\s*=', content, re.M):
                        keys.add(m.group(1))
        return keys

    def _scan_db_schema(self, graph, files, seen):
        """检测访问了不存在的数据库表（#12，需 schema 文件）"""
        if graph is None or not graph.target_dir:
            return []
        tables = self._load_db_tables(graph.target_dir)
        if not tables:
            return []
        issues = []
        table_re = re.compile(r'\b(?:FROM|JOIN|INTO|UPDATE)\s+([A-Za-z_][\w]*)\b', re.I)
        sql_ctx = re.compile(r'\b(SELECT|INSERT|UPDATE|DELETE|FROM|JOIN|INTO)\b', re.I)
        for f in files:
            for i, line in enumerate(f.lines):
                if not sql_ctx.search(line):
                    continue
                for m in table_re.finditer(line):
                    table = m.group(1).lower()
                    if table in tables:
                        continue
                    k = ("db_table", f.path, i + 1, table)
                    if k in seen:
                        continue
                    seen.add(k)
                    issues.append(ScanIssue(
                        scanner=self.name, category="AI 幻觉", title=f"疑似不存在的数据库表: {table}",
                        severity=Severity.MEDIUM, confidence=Confidence.LOW,
                        file_path=f.path, line_no=i + 1,
                        description=f"SQL 引用了表 `{table}`，但 schema 中未定义该表，可能是 AI 错误假设了数据库结构",
                        suggestion="核对数据库 schema，确认表名正确",
                        vulnerability_type=f"不存在的数据库表: {table}",
                    ))
        return issues

    @staticmethod
    def _load_db_tables(target_dir: str) -> set:
        tables = set()
        for root, dirs, fnames in os.walk(target_dir):
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in {"node_modules", "venv", "__pycache__", ".git", "reports"}]
            for fname in fnames:
                path = os.path.join(root, fname)
                try:
                    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                        content = fh.read()
                except OSError:
                    continue
                if fname.endswith(".sql"):
                    tables.update(re.findall(r'CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["`]?(\w+)', content, re.I))
                elif fname in ("schema.json", "db_schema.json"):
                    try:
                        data = json.loads(content)
                        if isinstance(data, dict):
                            tables.update(str(k).lower() for k in data.keys())
                    except (json.JSONDecodeError, ValueError):
                        pass
        return {t.lower() for t in tables}

    def _scan_api_return(self, graph, files, seen):
        """检测访问了不存在的接口返回字段（#13，需 openapi/swagger spec）"""
        if graph is None or not graph.target_dir:
            return []
        fields = self._load_api_fields(graph.target_dir)
        if not fields:
            return []
        issues = []
        pat = re.compile(r'(?:response|resp|data|result|payload)\s*\[["\']([^"\']+)["\']\]')
        for f in files:
            for i, line in enumerate(f.lines):
                for m in pat.finditer(line):
                    field = m.group(1)
                    if field in fields:
                        continue
                    k = ("api_field", f.path, i + 1, field)
                    if k in seen:
                        continue
                    seen.add(k)
                    issues.append(ScanIssue(
                        scanner=self.name, category="AI 幻觉", title=f"疑似不存在的接口返回字段: {field}",
                        severity=Severity.MEDIUM, confidence=Confidence.LOW,
                        file_path=f.path, line_no=i + 1,
                        description=f"访问返回字段 `{field}`，但接口规范中未定义该字段，可能是 AI 错误假设了返回结构",
                        suggestion="核对接口响应结构，确认字段名正确",
                        vulnerability_type=f"不存在的返回字段: {field}",
                    ))
        return issues

    @staticmethod
    def _load_api_fields(target_dir: str) -> set:
        fields = set()
        for fname in ("openapi.json", "swagger.json", "api-spec.json"):
            path = os.path.join(target_dir, fname)
            if not os.path.isfile(path):
                continue
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                    data = json.load(fh)
            except (OSError, json.JSONDecodeError, ValueError):
                continue

            def _collect(obj):
                if isinstance(obj, dict):
                    if "properties" in obj and isinstance(obj["properties"], dict):
                        fields.update(obj["properties"].keys())
                    for v in obj.values():
                        _collect(v)
                elif isinstance(obj, list):
                    for v in obj:
                        _collect(v)

            _collect(data)
        return fields


class PerformanceScanner(BaseScanner):
    """性能扫描器 — 常见性能反模式"""
    name = "performance"

    RULES = [
        (re.compile(r'range\s*\(\s*len\s*\('), "range(len())", "range(len(...)) 应改用 enumerate", "使用 for i, item in enumerate(...)"),
        (re.compile(r'\.read\s*\(\s*\)'), "一次性读入整个文件", "大文件一次性 read 可能耗尽内存", "按块或按行流式读取"),
        (re.compile(r'SELECT\s+\*\s+FROM', re.I), "SELECT *", "SELECT * 会拉取不必要的列", "显式列出所需字段"),
    ]

    def scan(self, files: List[Asset], project_graph: Optional[ProjectGraph] = None) -> List[ScanIssue]:
        issues = []
        for f in files:
            for i, line in enumerate(f.lines, start=1):
                for pattern, title, desc, suggestion in self.RULES:
                    if pattern.search(line):
                        issues.append(ScanIssue(
                            scanner=self.name, category="性能", title=title,
                            severity=Severity.LOW, confidence=Confidence.MEDIUM,
                            file_path=f.path, line_no=i,
                            description=desc, suggestion=suggestion,
                            vulnerability_type=title,
                            code_snippet=f.lines[max(0, i - 2):i + 1],
                        ))
                        break
        return issues


class TokenUsageScanner(BaseScanner):
    """Token 治理扫描器 — 检测 LLM 调用的 token 浪费（循环内重复调用 / 无输出上限）"""
    name = "token_usage"

    LLM_CALL_RE = re.compile(
        r'(openai|anthropic|chat\.completions|completions\.create|\.responses\.create|\bmessages\s*=)',
        re.I)
    LOOP_RE = re.compile(r'^\s*(for|while)\s+')

    def scan(self, files: List[Asset], project_graph: Optional[ProjectGraph] = None) -> List[ScanIssue]:
        issues = []
        for f in files:
            if f.language != "python":
                continue
            if not self.LLM_CALL_RE.search(f.content):
                continue

            issues += self._scan_loop_calls(f)

            if not re.search(r'\bmax_tokens\s*=', f.content):
                line_no = self._first_llm_line(f)
                issues.append(ScanIssue(
                    scanner=self.name, category="Token 治理", title="LLM 调用未设置输出上限",
                    severity=Severity.LOW, confidence=Confidence.MEDIUM,
                    file_path=f.path, line_no=line_no,
                    description="检测到 LLM 调用但未设置 max_tokens，输出长度不受控，可能产生过长响应、浪费 token",
                    suggestion="为 LLM 调用设置合理的 max_tokens 上限",
                    vulnerability_type="LLM 调用未设置输出上限",
                    code_snippet=f.lines[max(0, line_no - 1):line_no + 1],
                ))
        return issues

    def _scan_loop_calls(self, f: Asset) -> List[ScanIssue]:
        issues = []
        lines = f.lines
        for i, line in enumerate(lines):
            if not self.LOOP_RE.match(line):
                continue
            indent = len(line) - len(line.lstrip())
            for j in range(i + 1, len(lines)):
                nxt = lines[j]
                if not nxt.strip():
                    continue
                nind = len(nxt) - len(nxt.lstrip())
                if nind <= indent:
                    break
                if self.LLM_CALL_RE.search(nxt):
                    issues.append(ScanIssue(
                        scanner=self.name, category="Token 治理", title="循环内重复调用 LLM",
                        severity=Severity.MEDIUM, confidence=Confidence.MEDIUM,
                        file_path=f.path, line_no=i + 1,
                        description="for/while 循环体内调用 LLM，每条数据单独请求，缺少批处理或结果缓存，会成倍消耗 token",
                        suggestion="对 LLM 调用做批处理、结果缓存或去重，避免循环内逐条调用",
                        vulnerability_type="循环内重复调用 LLM",
                        code_snippet=f.lines[max(0, i - 1):j + 1],
                    ))
                    break
        return issues

    def _first_llm_line(self, f: Asset) -> int:
        m = self.LLM_CALL_RE.search(f.content)
        return f.content[:m.start()].count("\n") + 1 if m else 1


class HarnessScanner(BaseScanner):
    """Harness 工程扫描器 — 检测自动化测试与 CI 流水线是否缺失"""
    name = "harness"

    TEST_DIRS = {"tests", "test", "__tests__", "spec"}
    TEST_FILE_RE = re.compile(
        r'^(test_.*\.(py|js|ts|jsx|tsx)|.*_test\.py|.*\.(test|spec)\.(js|ts|jsx|tsx)|conftest\.py|pytest\.ini|tox\.ini)$',
        re.I)
    CI_FILE_NAMES = {".gitlab-ci.yml", "jenkinsfile", ".travis.yml", "azure-pipelines.yml"}
    EXCLUDE_DIRS = {"node_modules", "venv", "__pycache__", ".git", "reports", "dist", "build", ".idea", ".vscode"}

    def scan(self, files: List[Asset], project_graph: Optional[ProjectGraph] = None) -> List[ScanIssue]:
        if project_graph is None or not project_graph.target_dir:
            return []
        has_test, has_ci = self._detect(project_graph.target_dir)
        issues = []
        if not has_test:
            issues.append(ScanIssue(
                scanner=self.name, category="工程", title="缺少自动化测试",
                severity=Severity.MEDIUM, confidence=Confidence.HIGH,
                file_path=str(project_graph.target_dir), line_no=0,
                description="未发现测试目录/文件（tests/、test_*.py、*.test.js 等），缺少回归测试，AI 修改后无法验证不引入回归",
                suggestion="补充单元/集成测试与 golden set",
                vulnerability_type="缺少自动化测试",
            ))
        if not has_ci:
            issues.append(ScanIssue(
                scanner=self.name, category="工程", title="缺少 CI 流水线",
                severity=Severity.LOW, confidence=Confidence.HIGH,
                file_path=str(project_graph.target_dir), line_no=0,
                description="未发现 CI 配置（.github/workflows、.gitlab-ci.yml、Jenkinsfile 等），缺少自动化构建/测试流水线",
                suggestion="配置 CI 在提交时自动运行测试",
                vulnerability_type="缺少 CI 流水线",
            ))
        return issues

    def _detect(self, target: str):
        has_test = False
        has_ci = False
        for root, dirs, fnames in os.walk(target):
            dirs[:] = [d for d in dirs
                       if d not in self.EXCLUDE_DIRS and (not d.startswith(".") or d in {".github", ".circleci"})]
            for d in dirs:
                if d.lower() in self.TEST_DIRS:
                    has_test = True
                if d == ".circleci":
                    has_ci = True
                if d == "workflows" and os.path.basename(root) == ".github":
                    has_ci = True
            for fname in fnames:
                if not has_test and self.TEST_FILE_RE.match(fname):
                    has_test = True
                if fname.lower() in self.CI_FILE_NAMES:
                    has_ci = True
        return has_test, has_ci
