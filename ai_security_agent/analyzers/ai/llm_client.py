"""LLM 客户端 — 可插拔模型层：DeepSeek / GPT / 本地模型 / 混合模式"""
import hashlib
import json
import os
from typing import List, Optional
import openai
from ...utils.config import get_config
from ...utils.logger import setup_logger

PROVIDER_DEFAULTS = {
    "openai": {"base_url": "", "api_key_env": "OPENAI_API_KEY"},
    "deepseek": {"base_url": "https://api.deepseek.com/v1", "api_key_env": "DEEPSEEK_API_KEY"},
    "ollama": {"base_url": "http://localhost:11434/v1", "api_key": "ollama"},
    "local": {"base_url": "http://localhost:11434/v1", "api_key": "ollama"},
    "custom": {"base_url": "", "api_key_env": ""},
}

def extract_json(text: str) -> str:
    """从 LLM 返回文本中提取 JSON（去除 markdown 代码块包裹）"""
    text = text.strip()
    if text.startswith("```"):
        lines = text.split("\n")
        for idx in range(1, len(lines)):
            if lines[idx].strip() == "```":
                text = "\n".join(lines[1:idx])
                break
    return text


class LLMClient:
    """LLM 调用客户端 — 支持 cloud / local / hybrid 三种模式"""

    def __init__(self, mode: str = None):
        config = get_config()
        self.mode = mode or config.get("llm", "mode", default="cloud")
        self.temperature = config.get("llm", "temperature", default=0.1)
        self.max_tokens = config.get("llm", "max_tokens", default=4096)
        self.logger = setup_logger("ai_security_agent.llm")
        self._clients = self._build_clients(config)
        self._cache = {}
        self.total_calls = 0
        self.cache_hits = 0

    def _build_clients(self, config) -> List[dict]:
        """根据模式构建一个或多个模型客户端（hybrid 时云优先、本地兜底）"""
        clients = []
        if self.mode in ("cloud", "hybrid"):
            clients.append(self._make_client(config, "cloud"))
        if self.mode in ("local", "hybrid"):
            clients.append(self._make_client(config, "local"))
        if not clients:
            clients.append(self._make_client(config, "cloud"))
        return clients

    def _make_client(self, config, kind: str) -> dict:
        provider = config.get("llm", kind, "provider",
                              default="openai" if kind == "cloud" else "ollama")
        model = config.get("llm", kind, "model", default="")
        api_key = config.get("llm", kind, "api_key", default="")
        base_url = config.get("llm", kind, "base_url", default="")

        defaults = PROVIDER_DEFAULTS.get(provider, {})
        base_url = base_url or defaults.get("base_url", "")
        api_key = api_key or defaults.get("api_key", "") \
            or os.environ.get(defaults.get("api_key_env", ""), "")

        if not api_key and provider not in ("ollama", "local"):
            env_name = defaults.get("api_key_env", "") or "API_KEY"
            self.logger.warning(
                f"未检测到 {provider} 的 API Key（请设置环境变量 {env_name}），"
                f"云端模型调用将返回 401 错误"
            )

        client = openai.OpenAI(api_key=api_key, base_url=base_url or None)
        return {"kind": kind, "provider": provider, "model": model, "client": client}

    @staticmethod
    def is_configured() -> bool:
        """判断当前模式是否配置了可用的 LLM 凭据。"""
        cfg = get_config()
        mode = cfg.get("llm", "mode", default="cloud")
        if mode == "local":
            return True  # 本地模型 (Ollama 等) 通常无需云端 API Key
        cloud_key = cfg.get("llm", "cloud", "api_key", default="")
        if mode == "hybrid":
            return bool(cloud_key or cfg.get("llm", "local", "api_key", default=""))
        return bool(cloud_key)

    def _cache_key(self, system_prompt: str, user_prompt: str,
                   response_format: Optional[dict] = None) -> str:
        """构造结果缓存键（temperature 低时结果确定性高，可安全复用）"""
        raw = json.dumps(
            {"mode": self.mode, "temp": self.temperature, "max": self.max_tokens,
             "system": system_prompt, "user": user_prompt, "fmt": response_format},
            ensure_ascii=False, sort_keys=True)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def clear_cache(self):
        """清空结果缓存与统计"""
        self._cache.clear()
        self.cache_hits = 0

    def chat(self, system_prompt: str, user_prompt: str,
             response_format: Optional[dict] = None) -> str:
        """发送对话请求，按顺序尝试各客户端，返回首个成功响应"""
        cache_key = self._cache_key(system_prompt, user_prompt, response_format)
        if cache_key in self._cache:
            self.cache_hits += 1
            return self._cache[cache_key]

        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]

        kwargs = dict(
            messages=messages,
            temperature=self.temperature,
            max_tokens=self.max_tokens,
        )
        if response_format:
            kwargs["response_format"] = response_format

        last_err: Optional[Exception] = None
        for entry in self._clients:
            try:
                response = entry["client"].chat.completions.create(
                    model=entry["model"], **kwargs)
                content = response.choices[0].message.content or ""
                self._cache[cache_key] = content
                self.total_calls += 1
                return content
            except Exception as e:
                last_err = e
                self.logger.warning(
                    f"模型调用失败 [{entry['kind']}:{entry['provider']}]: {e}")

        raise last_err or RuntimeError("无可用 LLM 客户端")

    def analyze_code(self, code: str, language: str,
                     vulnerability_type: str,
                     detection_prompt: str) -> dict:
        """
        发送代码给 LLM 进行安全分析，返回结构化 JSON 结果。
        """
        system_prompt = """你是一名资深应用安全 (AppSec) 专家，拥有 15 年代码审计和渗透测试经验。
你的任务是以结构化 JSON 格式返回分析结果。只返回 JSON，不要有任何额外文本。
先在 reasoning 字段中逐步完成推理（数据流追踪、判断依据），再给出最终结论。

分析流程：
1. 理解代码的业务逻辑
2. 追踪用户输入的数据流向
3. 识别潜在的安全漏洞
4. 构造攻击路径
5. 判断漏洞是否真实可利用
6. 检查第三方库/API 用法是否符合其真实语义（是否错误理解库的能力、参数/返回值类型是否匹配）
7. 检查异常处理是否完整合理（是否吞掉关键异常、缺少必要的错误处理分支）

输出 JSON 格式：
{
  "reasoning": "你的逐步推理过程：数据流追踪、关键判断依据、为何认定存在/不存在漏洞",
  "has_vulnerability": true/false,
  "vulnerability_type": "漏洞类型",
  "severity": "Critical/High/Medium/Low",
  "cwe_id": "CWE-xxx",
  "confidence": "Certain/High/Medium/Low",
  "summary": "简要描述",
  "attack_path": "攻击路径描述",
  "proof_of_concept": "POC 示例",
  "remediation": "修复方案描述",
  "safe_code": "修复后的安全代码"
}"""

        user_prompt = f"""## 漏洞类型: {vulnerability_type}

## 检测指南:
{detection_prompt}

## 待分析代码 ({language}):
{code}"""

        try:
            result_text = self.chat(system_prompt, user_prompt)
            # 尝试提取 JSON
            result_text = result_text.strip()
            if result_text.startswith("```"):
                # 移除 markdown 代码块
                lines = result_text.split("\n")
                # 找到代码块结束标记的位置
                end_idx = len(lines)
                for idx in range(1, len(lines)):
                    if lines[idx].strip() == "```":
                        end_idx = idx
                        break
                result_text = "\n".join(lines[1:end_idx])
            return json.loads(result_text)
        except json.JSONDecodeError:
            self.logger.warning("LLM 返回非 JSON 格式，使用原始文本")
            return {
                "has_vulnerability": False,
                "vulnerability_type": vulnerability_type,
                "severity": "Low",
                "confidence": "Low",
                "summary": result_text,
            }
