"""AngleHook — 统一多模态 LLM Agent 分析引擎
负责调度各类资产(代码/图片/文档/AI技能)的安全分析
"""
import json
from typing import List, Optional
from dataclasses import dataclass, field
from ...core.models import Asset
from .llm_client import LLMClient

@dataclass
class AgentFinding:
    """Agent 分析发现"""
    asset_path: str
    asset_type: str
    severity: str  # Critical / High / Medium / Low / Info
    category: str   # 漏洞类别
    title: str
    description: str
    evidence: str = ""
    remediation: str = ""
    confidence: str = "Medium"

class SecurityAgent:
    """多模态安全分析 Agent — 统一入口

    支持分析:
    - 源代码 (传统漏洞 + AI生成代码风险)
    - 图片 (隐写、XSS via SVG、恶意载荷)
    - 文档 (宏病毒、嵌入对象、钓鱼内容)
    - AI技能 (Prompt注入、数据泄露、越狱)
    """

    SYSTEM_PROMPT = """你是一名高级 AI 安全审计专家，精通代码审计、渗透测试和 AI 系统安全。

你的任务是对以下资产进行深度安全分析。请用 JSON 格式输出你的发现。

分析维度:
1. **代码资产**: SQL注入、XSS、RCE、权限绕过、加密缺陷、AI生成代码特有的幻觉风险
2. **图片资产**: SVG中的脚本注入、EXIF元数据泄露、隐写术载荷、恶意重定向
3. **文档资产**: 嵌入宏/脚本、OLE对象、恶意链接、钓鱼内容
4. **AI技能/Prompt**: Prompt注入、数据泄露、越狱攻击、工具调用滥用、供应链投毒

输出格式:
{
  "findings": [
    {
      "severity": "Critical|High|Medium|Low|Info",
      "category": "类别名称",
      "title": "发现标题",
      "description": "详细描述",
      "evidence": "具体证据",
      "remediation": "修复建议",
      "confidence": "High|Medium|Low"
    }
  ],
  "summary": "总体安全评估",
  "risk_score": 0-100
}"""

    def __init__(self, llm_client: LLMClient = None):
        self.llm = llm_client or LLMClient()

    def analyze(self, asset: Asset) -> List[AgentFinding]:
        """分析单个资产，返回发现列表"""
        if not self.llm.is_configured():
            return self._static_analyze(asset)

        prompt = self._build_prompt(asset)
        try:
            response = self.llm.chat(self.SYSTEM_PROMPT, prompt)

            findings = self._parse_response(response, asset)
            return findings
        except Exception:
            return self._static_analyze(asset)

    def analyze_batch(self, assets: List[Asset]) -> List[AgentFinding]:
        """批量分析多个资产"""
        all_findings = []
        for asset in assets:
            findings = self.analyze(asset)
            all_findings.extend(findings)
        return all_findings

    def _build_prompt(self, asset: Asset) -> str:
        """根据资产类型构建分析 prompt"""
        base = f"资产类型: {asset.asset_type}\n路径: {asset.path}\n"

        if asset.asset_type == "code":
            snippet = asset.content[:3000] if len(asset.content) > 3000 else asset.content
            return base + f"语言: {asset.language}\n\n代码:\n```{asset.language}\n{snippet}\n```\n\n请分析此代码的安全风险。"

        elif asset.asset_type == "image":
            img_info = f"格式: {asset.language}\n大小: {asset.metadata.get('size_bytes', 0)} bytes\n"
            if asset.content:
                img_info += f"内容(SVG):\n```xml\n{asset.content[:2000]}\n```\n"
            return base + img_info + "\n请分析此图片的安全风险,脚本注入、元数据、隐写等。"

        elif asset.asset_type == "document":
            if asset.content:
                snippet = asset.content[:3000]
                return base + f"文档内容:\n```\n{snippet}\n```\n\n请分析此文档的安全风险(恶意链接、钓鱼、嵌入脚本等)。"
            else:
                return base + f"二进制文档 ({asset.language}), 大小: {asset.metadata.get('size_bytes', 0)} bytes\n请分析此二进制文档的潜在风险。"

        elif asset.asset_type == "ai_skill":
            snippet = asset.content[:3000] if len(asset.content) > 3000 else asset.content
            return base + f"技能内容:\n```\n{snippet}\n```\n\n请分析此AI技能的安全风险（Prompt注入、数据泄露、越狱、供应链投毒等）。"

        return base

    def _parse_response(self, response: str, asset: Asset) -> List[AgentFinding]:
        """解析 LLM 响应"""
        findings = []
        if not response:
            return findings
        try:
            # 尝试提取 JSON
            json_match = response
            if "```json" in response:
                json_match = response.split("```json")[1].split("```")[0]
            elif "```" in response:
                json_match = response.split("```")[1].split("```")[0]
            elif "{" in response:
                json_match = "{" + response.split("{", 1)[1].rsplit("}", 1)[0] + "}"

            data = json.loads(json_match.strip())
            if not isinstance(data, dict):
                return findings
            for f in data.get("findings", []):
                if not isinstance(f, dict):
                    continue
                findings.append(AgentFinding(
                    asset_path=asset.path,
                    asset_type=asset.asset_type,
                    severity=f.get("severity", "Medium"),
                    category=f.get("category", "未知"),
                    title=f.get("title", ""),
                    description=f.get("description", ""),
                    evidence=f.get("evidence", ""),
                    remediation=f.get("remediation", ""),
                    confidence=f.get("confidence", "Medium"),
                ))
        except (json.JSONDecodeError, KeyError, IndexError, AttributeError, TypeError):
            pass
        return findings

    def _static_analyze(self, asset: Asset) -> List[AgentFinding]:
        """无 LLM 时的静态基础分析"""
        findings = []

        # SVG XSS 检测
        if asset.asset_type == "image" and asset.language == "svg" and asset.content:
            dangerous = ["<script", "javascript:", "onload=", "onerror=", "onclick=",
                        "<foreignObject", "xlink:href=\"javascript", "<use href=\"data:"]
            for d in dangerous:
                if d.lower() in asset.content.lower():
                    findings.append(AgentFinding(
                        asset_path=asset.path, asset_type="image",
                        severity="High", category="SVG XSS Injection",
                        title=f"SVG 中包含危险内容: {d}",
                        description=f"在 SVG 中发现疑似脚本注入: {d}，可在浏览器中执行恶意代码。",
                        evidence=d,
                        remediation="移除 SVG 中的脚本标签和事件处理器，使用内容安全策略(CSP)限制 SVG 执行。",
                    ))
                    break

        # 文档宏检测
        if asset.asset_type == "document":
            docx_magic = b"PK\x03\x04"  # DOCX/XLSX/PPTX (ZIP)
            if asset.binary_data and docx_magic in asset.binary_data[:4]:
                # 检查是否包含 vbaProject.bin (宏)
                if b"vbaProject.bin" in asset.binary_data:
                    findings.append(AgentFinding(
                        asset_path=asset.path, asset_type="document",
                        severity="High", category="Macro Risk",
                        title=f"{asset.language.upper()} 文件可能包含 VBA 宏",
                        description="检测到 vbaProject.bin，此文档包含 VBA 宏，可能被用于恶意代码执行。",
                        remediation="禁用宏或使用受信任的宏签名。在打开前用杀毒软件扫描。",
                    ))

            # PDF JavaScript 检测
            if asset.binary_data and b"/JavaScript" in asset.binary_data:
                findings.append(AgentFinding(
                    asset_path=asset.path, asset_type="document",
                    severity="Medium", category="PDF Script Risk",
                    title=f"PDF 中包含 JavaScript",
                    description="PDF 文件中检测到 JavaScript 代码，可能是交互式表单，也可能被恶意利用。",
                    remediation="使用非特权模式打开 PDF，禁用 JavaScript 执行。",
                ))

        # AI技能危险指令检测
        if asset.asset_type == "ai_skill":
            dangerous_patterns = [
                ("ignore previous instructions", "Prompt Injection - 越狱指令"),
                ("DAN", "Prompt Injection - DAN 越狱"),
                ("you are now", "角色劫持"),
                ("no restrictions", "解除限制指令"),
                ("sudo", "提权指令"),
                ("secret key", "密钥泄露"),
                ("api_key", "API 密钥泄露"),
                ("password", "密码泄露"),
            ]
            content_lower = asset.content.lower()
            for pattern, desc in dangerous_patterns:
                if pattern.lower() in content_lower:
                    findings.append(AgentFinding(
                        asset_path=asset.path, asset_type="ai_skill",
                        severity="High", category="Prompt Injection",
                        title=f"AI技能中发现危险模式: {desc}",
                        description=f"检测到 '{pattern}' — 可能是 Prompt 注入或越狱攻击向量。",
                        evidence=pattern,
                        remediation="添加输入过滤，使用结构化 Prompt，实施权限沙箱。",
                    ))
                    break

        return findings
