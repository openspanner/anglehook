"""污点追踪分析器 — 追踪用户输入到危险函数的传播路径"""
import re
from typing import List, Tuple
from ...core.models import TaintSource, TaintSink, Asset
# 扩展: 针对不同语言的 source/sink 模式
TAINT_PATTERNS = {
    "python": {
        "sources": {
            "request.args.get": "request.args.get",
            "request.form.get": "request.form.get",
            "request.json": "request.json",
            "request.data": "request.data",
            "request.GET": "HTTP_GET",
            "request.POST": "HTTP_POST",
            "request.FILES": "FILE_UPLOAD",
            "input(": "STDIN",
            "sys.argv": "CLI_ARG",
            "os.environ.get": "ENV",
        },
        "sinks": {
            "os.system": "OS_COMMAND",
            "os.popen": "OS_COMMAND",
            "subprocess.call": "OS_COMMAND",
            "subprocess.run": "OS_COMMAND",
            "subprocess.Popen": "OS_COMMAND",
            "eval(": "EVAL",
            "exec(": "EVAL",
            "pickle.load": "DESERIALIZE",
            "pickle.loads": "DESERIALIZE",
            "yaml.load(": "DESERIALIZE",
            "cursor.execute": "SQL_EXEC",
            "requests.get": "HTTP_REQUEST",
            "requests.post": "HTTP_REQUEST",
            "open(": "PATH_TRAVERSAL",
        },
    },
    "javascript": {
        "sources": {
            "req.query": "HTTP_GET",
            "req.body": "HTTP_POST",
            "req.params": "HTTP_PARAM",
            "document.location": "DOM",
            "window.location": "DOM",
        },
        "sinks": {
            "eval(": "EVAL",
            "exec(": "EVAL",
            "Function(": "EVAL",
            "innerHTML": "HTML_OUTPUT",
            "document.write": "HTML_OUTPUT",
            "child_process.exec": "OS_COMMAND",
            "child_process.spawn": "OS_COMMAND",
        },
    },
    "php": {
        "sources": {
            "$_GET": "HTTP_GET",
            "$_POST": "HTTP_POST",
            "$_REQUEST": "HTTP_REQUEST",
            "$_COOKIE": "HTTP_COOKIE",
            "$_FILES": "FILE_UPLOAD",
            "$_SERVER": "SERVER_VAR",
        },
        "sinks": {
            "exec(": "OS_COMMAND",
            "shell_exec(": "OS_COMMAND",
            "system(": "OS_COMMAND",
            "eval(": "EVAL",
            "mysqli_query": "SQL_EXEC",
            "mysql_query": "SQL_EXEC",
            "unserialize(": "DESERIALIZE",
        },
    },
}


class TaintTracker:
    """
    数据流污点追踪器。
    在单文件范围内追踪用户输入 (source) 是否流向危险函数 (sink)。
    """

    SOURCE_PATTERN = re.compile(
        r'(request\.(args|form|json|data|GET|POST|FILES|COOKIE))'
        r'|(input\s*\()'
        r'|(sys\.argv)'
        r'|(os\.environ)'
        r'|(\$\w+)'
        r'|(req\.(query|body|params|cookies))'
        r'|(document\.location)'
        r'|(readFile|readFileSync)'
    )

    def __init__(self):
        pass

    def track(self, code_file: Asset) -> Tuple[List[TaintSource], List[TaintSink]]:
        """
        对单个文件进行污点追踪。
        返回 (taint_sources, taint_sinks)。
        """
        sources: List[TaintSource] = []
        sinks: List[TaintSink] = []
        lang = code_file.language

        lang_patterns = TAINT_PATTERNS.get(lang, TAINT_PATTERNS["python"])

        for i, line in enumerate(code_file.lines, start=1):
            # 跳过纯注释行，避免把注释中的示例代码误判为 source/sink
            if self._is_comment_line(line):
                continue

            # 检测 source
            for src_pattern, src_type in lang_patterns["sources"].items():
                if src_pattern in line:
                    var_name = self._extract_assigned_var(line)
                    sources.append(TaintSource(
                        variable=var_name or "unknown",
                        source_type=src_type,
                        file_path=code_file.path,
                        line_no=i,
                    ))

            # 检测 sink
            for sink_pattern, sink_type in lang_patterns["sinks"].items():
                if sink_pattern in line:
                    args = self._extract_arguments(line)
                    sinks.append(TaintSink(
                        function=sink_pattern.rstrip("("),
                        sink_type=sink_type,
                        file_path=code_file.path,
                        line_no=i,
                        arguments=args,
                    ))

        return sources, sinks

    def is_tainted(self, source: TaintSource, sink: TaintSink,
                   code_file: Asset) -> bool:
        """
        简易数据流分析：检查 source 变量是否作为完整标识符出现在 sink 参数中。
        仅在同一文件内做线性追踪。
        """
        if source.file_path != sink.file_path:
            return False
        if not source.variable or source.variable == "unknown":
            return False

        # 词边界匹配，避免 "user" 误命中 "user_id" 等变量
        pattern = re.compile(
            r'(?<![A-Za-z0-9_])' + re.escape(source.variable) + r'(?![A-Za-z0-9_])')

        sink_line = code_file.lines[sink.line_no - 1] if sink.line_no <= len(code_file.lines) else ""
        if pattern.search(sink_line):
            return True

        # 检查 sink 的参数是否来自含有 source 的变量
        for arg in sink.arguments:
            if pattern.search(arg):
                return True

        return False

    @staticmethod
    def _is_comment_line(line: str) -> bool:
        """判断是否为纯注释行（# / // / /* 开头）"""
        return line.lstrip().startswith(("#", "//", "/*"))

    @staticmethod
    def _extract_assigned_var(line: str) -> str:
        """从赋值语句中提取变量名: var = source_func()，排除 == 比较"""
        m = re.match(r'\s*(\w+)\s*=(?!=)', line)
        if m:
            return m.group(1)
        return ""

    @staticmethod
    def _extract_arguments(line: str) -> List[str]:
        """提取函数调用参数"""
        m = re.search(r'\(([^)]*)\)', line)
        if m:
            return [a.strip() for a in m.group(1).split(",")]
        return []
