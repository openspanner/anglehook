"""代码提取与格式化工具"""
def extract_function_context(code: str, line_no: int, context_lines: int = 15) -> str:
    """
    从代码中提取包含指定行的上下文片段。
    尝试定位包含该行的函数/方法范围。
    """
    lines = code.split("\n")
    start = max(0, line_no - context_lines)
    end = min(len(lines), line_no + context_lines)
    return "\n".join(lines[start:end])

def get_language_from_extension(filepath: str) -> str:
    """根据文件扩展名推断语言"""
    ext_map = {
        ".py": "python",
        ".js": "javascript",
        ".ts": "typescript",
        ".jsx": "javascript",
        ".tsx": "typescript",
        ".java": "java",
        ".go": "go",
        ".php": "php",
        ".rb": "ruby",
        ".c": "c",
        ".cpp": "cpp",
        ".cs": "csharp",
        ".swift": "swift",
        ".kt": "kotlin",
        ".rs": "rust",
    }
    import os
    _, ext = os.path.splitext(filepath)
    return ext_map.get(ext.lower(), "unknown")

def format_code_for_llm(code: str, language: str, max_lines: int = 200) -> str:
    """格式化代码供 LLM 分析"""
    lines = code.split("\n")
    if len(lines) > max_lines:
        code = "\n".join(lines[:max_lines])
        code += f"\n... (truncated, {len(lines) - max_lines} more lines)"
    return f"```{language}\n{code}\n```"
