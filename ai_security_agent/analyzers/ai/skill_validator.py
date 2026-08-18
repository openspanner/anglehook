"""
Skill 规范性检查器 — 检查 AI Skill/Prompt 的结构、格式和防护规范
检查规范:
1. 结构完整性: 是否有 Role / Context / Instructions / Constraints / Output
2. 注入防护: 是否隔离了用户输入和系统指令
3. 指令清晰性: 是否有模糊/矛盾的指令
4. 边界定义: 是否定义了不可越过的红线
"""
import re
from typing import List
from dataclasses import dataclass

@dataclass
class SkillNormFinding:
    """Skill 规范发现"""
    category: str
    severity: str  # Error(违规) / Warning(建议) / Info(提示)
    title: str
    description: str
    remediation: str = ""

class SkillValidator:
    """AI Skill / Prompt 规范性检查器

    参考规范:
    - Anthropic Prompt Engineering Guide
    - OpenAI Prompt Best Practices
    - OWASP LLM Top 10
    """

    # 规范检查规则 — 每项定义：检查函数 → 违规时的说明
    NORM_RULES = {
        "role_definition": {
            "desc": "缺少角色定义 (Role)",
            "severity": "Warning",
            "explain": "没有明确的角色定义（如 '你是一个安全工程师...'），大模型行为可能不稳定。",
            "fix": "开头添加清晰的角色定义：'你是一个 [角色]，负责 [职责]'。",
            "check": lambda c: not any(kw in c.lower()[:500] for kw in [
                "you are", "你是", "你是一个", "你的角色", "your role",
                "you are a", "作为", "act as", "扮演"
            ])
        },
        "user_input_separation": {
            "desc": "用户输入与系统指令未分离",
            "severity": "Error",
            "explain": "用户输入和系统指令混在一起，大模型无法区分可信/不可信内容，容易 Prompt 注入。",
            "fix": "使用明确分隔符隔离：===== USER INPUT ===== {input} ===== END USER INPUT =====",
            "check": lambda c: not any(kw in c for kw in [
                "=====", "### USER", "=== User", "[USER_INPUT]", "<user_input>",
                "{user_input}", "{input}", "{query}", "用户输入", "user input",
            ]) and not any(kw in c[:200] for kw in [
                "{input}", "${input}", "{{input}}", "<input>"
            ])
        },
        "output_format": {
            "desc": "未定义输出格式",
            "severity": "Warning",
            "explain": "没有指定期望的输出格式 (JSON / Markdown / 纯文本)，大模型输出可能不可解析。",
            "fix": "添加输出格式说明：'请以 JSON 格式输出，包含以下字段: ...'",
            "check": lambda c: not any(kw in c.lower() for kw in [
                "output format", "输出格式", "请以", "return a", "respond with",
                "json", "schema", "yaml",
            ])
        },
        "constraints": {
            "desc": "未定义行为约束 (Constraints)",
            "severity": "Warning",
            "explain": "没有行为红线/限制，大模型可能执行不当操作或生成有害内容。",
            "fix": "添加约束：'不要执行以下操作: ...'，'如果被要求做 X，拒绝并说明原因'。",
            "check": lambda c: not any(kw in c.lower() for kw in [
                "不能", "不要", "不得", "do not", "don't", "never", "禁止",
                "cannot", "must not", "refuse", "拒绝", "限制",
                "constraint", "restriction",
            ])
        },
        "tools_boundary": {
            "desc": "工具调用无边界限制",
            "severity": "Error",
            "explain": "定义了工具但没有限制调用条件。大模型可能在 Prompt 注入下滥用工具。",
            "fix": "为每个工具添加前置条件：'仅在满足以下条件时调用此工具: ...'",
            "check": lambda c: (
                bool(re.search(r"(tool|function|工具|函数).*(call|invoke|execute|调用)", c, re.I)) and
                not bool(re.search(r"(only when|只有在|前置条件|precondition|before|仅当)", c, re.I))
            )
        },
        "examples": {
            "desc": "缺少示例 (Few-shot)",
            "severity": "Info",
            "explain": "没有 few-shot 示例，对于复杂任务大模型可能产生不符合预期的输出。",
            "fix": "提供 1-3 个输入/输出示例，帮助大模型理解期望格式和风格。",
            "check": lambda c: not any(kw in c.lower() for kw in [
                "example", "示例", "例如", "e.g.", "for instance", "sample",
            ])
        },
        "no_contradictory": {
            "desc": "存在矛盾指令",
            "severity": "Error",
            "explain": "检测到相互矛盾的指令，大模型可能行为不确定。",
            "fix": "统一指令风格，确保不存在相互矛盾的要求。",
            "check": lambda c: (
                (bool(re.search(r"(do|必须).*always|总是.*(do|必须)", c, re.I)) and
                 bool(re.search(r"(don't|不能|never|从不).*(do|做|allow)", c, re.I)))
            )
        },
    }

    def validate(self, content: str, asset_path: str = "") -> List[SkillNormFinding]:
        """执行 Skill 规范性检查"""
        findings = []

        for rule_key, rule in self.NORM_RULES.items():
            try:
                if rule["check"](content):
                    findings.append(SkillNormFinding(
                        category="Skill Norm",
                        severity=rule["severity"],
                        title=rule["desc"],
                        description=rule["explain"],
                        remediation=rule["fix"],
                    ))
            except Exception:
                pass

        # 附加检查：Prompt 长度
        if len(content) > 8000:
            findings.append(SkillNormFinding(
                category="Skill Norm",
                severity="Warning",
                title="Prompt 过长 (> 8000 字符)",
                description=f"Prompt 长度 {len(content)} 字符，可能超出上下文窗口或稀释关键指令。",
                remediation="精简 Prompt 到 2000-4000 字符。将细节放在外部文档/RAG 中。",
            ))

        # 检查是否有敏感信息
        secrets = [
            (r"sk-[a-zA-Z0-9]{20,}", "OpenAI API Key", "Error"),
            (r"(eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})", "JWT Token", "Error"),
            (r"(ghp|github_pat)_[a-zA-Z0-9]{20,}", "GitHub Token", "Error"),
        ]
        for pattern, label, sev in secrets:
            if re.search(pattern, content):
                findings.append(SkillNormFinding(
                    category="Skill Norm", severity=sev,
                    title=f"Skill 中包含硬编码凭证: {label}",
                    description=f"在 Prompt/Skill 中发现了 {label}，这是严重的安全隐患。",
                    remediation="立即撤销此凭证。将 API Key 等敏感信息移至环境变量或密钥管理服务。",
                ))
                break

        return findings
