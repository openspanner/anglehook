"""AI 修复代码生成器 — 让 LLM 生成安全修复方案"""
from .llm_client import LLMClient
from ...core.models import SuspiciousPoint, FixSuggestion
from ...knowledge import get_module_by_type
from ...utils.code_extractor import format_code_for_llm
from ...utils.logger import setup_logger

class AIFixGenerator:
    """
    AI 修复建议生成器。
    对已确认的漏洞，让 LLM 生成具体的修复代码。
    """

    SYSTEM_PROMPT = """你是一名资深安全工程师，专精于代码修复和安全加固。
请基于以下漏洞信息给出修复方案。

要求：
1. 给出简短、可操作的修复描述
2. 给出完整的修复代码 (修复前 vs 修复后)
3. 解释为什么修复后的代码是安全的
4. 如果有额外的加固建议，一并列出

输出格式 (纯文本):
【问题】
(一句话描述漏洞)

【修复方案】
(1-2句话说明修复思路)

【安全代码】
(修复后的代码)

【额外加固建议】
- 建议1
- 建议2"""

    def __init__(self, llm_client: LLMClient):
        self.llm = llm_client
        self.logger = setup_logger("ai_security_agent.fixer")

    def generate_fix(self, sp: SuspiciousPoint) -> FixSuggestion:
        """生成修复建议"""
        try:
            module = get_module_by_type(sp.vulnerability_type)
        except ValueError:
            module = None

        code_text = "\n".join(sp.code_snippet) if sp.code_snippet else ""
        formatted = format_code_for_llm(code_text, sp.language)

        fix_guide = module.fix_prompt if module else ""

        user_prompt = f"""## 漏洞类型: {sp.vulnerability_type}
## 文件: {sp.file_path}:{sp.line_no}

## 修复指南:
{fix_guide}

## 漏洞代码:
{formatted}"""

        try:
            response = self.llm.chat(self.SYSTEM_PROMPT, user_prompt)
            return self._parse_fix_response(response)
        except Exception as e:
            self.logger.error(f"AI 修复生成失败: {e}")
            return FixSuggestion(
                description="无法生成修复建议",
                safe_code="",
                additional_notes=[str(e)],
            )

    @staticmethod
    def _parse_fix_response(text: str) -> FixSuggestion:
        """解析 LLM 返回的修复方案文本"""
        import re

        description = ""
        safe_code = ""
        notes = []

        # 提取【修复方案】
        m = re.search(r'【修复方案】\s*\n+(.+?)(?=\n【|\Z)', text, re.DOTALL)
        if m:
            description = m.group(1).strip()

        # 提取【安全代码】
        m = re.search(r'【安全代码】\s*\n+(.+?)(?=\n【|\Z)', text, re.DOTALL)
        if m:
            safe_code = m.group(1).strip()
            # 提取代码块
            code_match = re.search(r'```[\w]*\n(.*?)```', safe_code, re.DOTALL)
            if code_match:
                safe_code = code_match.group(1).strip()

        # 提取【额外加固建议】
        m = re.search(r'【额外加固建议】\s*\n+(.+?)(?=\Z)', text, re.DOTALL)
        if m:
            raw = m.group(1).strip()
            notes = [line.strip("- ").strip() for line in raw.split("\n") if line.strip().startswith("-")]

        return FixSuggestion(
            description=description or text[:200],
            safe_code=safe_code,
            additional_notes=notes,
        )
