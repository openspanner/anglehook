"""AI 代码理解器 — 让 LLM 阅读并理解代码的业务逻辑"""
from .llm_client import LLMClient
from ...utils.code_extractor import format_code_for_llm

class CodeUnderstander:
    """
    代码理解器。
    让 AI 以安全审计的视角理解代码：这段代码在干什么？数据怎么流动？
    """

    SYSTEM_PROMPT = """你是一名代码审计专家。请用安全审计的视角分析以下代码。

分析要求：
1. **功能概述**: 这段代码的业务功能是什么？
2. **数据流**: 数据从哪里来、经过了哪些处理、最终去向哪里？
3. **外部输入**: 代码接收了哪些外部输入 (HTTP请求、文件上传、环境变量等)
4. **关键操作**: 代码执行了哪些敏感操作 (数据库查询、文件操作、命令执行、序列化等)
5. **安全相关逻辑**: 代码中是否有安全控制 (认证、授权、输入校验、加密等)

请用简洁的要点形式回答。"""

    def __init__(self, llm_client: LLMClient):
        self.llm = llm_client

    def understand(self, code: str, language: str) -> str:
        """分析并理解代码的业务逻辑"""
        formatted = format_code_for_llm(code, language)
        prompt = f"请分析以下 {language} 代码：\n\n{formatted}"
        return self.llm.chat(self.SYSTEM_PROMPT, prompt)
