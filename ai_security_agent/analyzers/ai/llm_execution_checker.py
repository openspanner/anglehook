"""
LLM 可执行性验证器 — 检查 Prompt/Skill 是否能被大模型准确解析和执行
验证维度:
1. 可解析性: 是否有正确的 JSON/输出格式定义
2. 指令完整性: 是否包含所有必要元素
3. 歧义检测: 是否存在可能导致误解的模糊表述
4. 边界条件: 极端情况下是否能正确运行
5. 语言一致性: 中英文混用是否可能导致歧义
"""
import re
from typing import List
from dataclasses import dataclass

@dataclass
class LLMExecCheck:
    """LLM 可执行性检查结果"""
    category: str
    severity: str
    title: str
    description: str
    remediation: str = ""


class LLMExecutionChecker:
    """LLM 可执行性验证器"""

    def check(self, content: str, asset_path: str = "") -> List[LLMExecCheck]:
        """执行可执行性检查"""
        findings = []

        findings.extend(self._check_parseability(content))
        findings.extend(self._check_completeness(content))
        findings.extend(self._check_ambiguity(content))
        findings.extend(self._check_edge_cases(content))
        findings.extend(self._check_language_consistency(content))

        return findings

    def _check_parseability(self, content: str) -> List[LLMExecCheck]:
        """检查输出是否可被程序解析"""
        findings = []

        # 要求 JSON 输出但模式不明确
        if re.search(r"(json|JSON)", content) and not re.search(r"\{[\s\S]*\"[\s\S]*:", content):
            findings.append(LLMExecCheck(
                category="Parseability", severity="Warning",
                title="要求 JSON 输出但未提供 Schema",
                description="Prompt 要求 JSON 输出，但没有给出字段定义或示例。大模型可能返回不完整/格式错误的 JSON。",
                remediation="提供完整的 JSON schema 或至少 1 个示例：{\"field1\": \"value1\", \"field2\": 123}。"
            ))

        # 输出格式矛盾
        has_json = bool(re.search(r"(json|JSON|Json)", content))
        has_markdown = bool(re.search(r"(markdown|md|\*\*|##)", content))
        has_text = bool(re.search(r"(纯文本|plain\s*text|自然语言)", content, re.I))
        if sum([has_json, has_markdown, has_text]) > 1:
            findings.append(LLMExecCheck(
                category="Parseability", severity="Warning",
                title="多种输出格式要求可能冲突",
                description="Prompt 同时提到了 JSON / Markdown / 纯文本，大模型可能困惑选哪种。",
                remediation="明确指定唯一输出格式：'请仅返回 JSON，不要包含任何解释文字'。"
            ))

        return findings

    def _check_completeness(self, content: str) -> List[LLMExecCheck]:
        """检查指令的完整性"""
        findings = []

        # 需要变量但未定义
        var_placeholders = re.findall(r"\{(\w+)\}", content)
        if var_placeholders:
            findings.append(LLMExecCheck(
                category="Completeness", severity="Info",
                title=f"Prompt 包含变量占位符: {var_placeholders[:5]}",
                description=f"发现 {len(var_placeholders)} 个变量占位符，但在此 Skill 文件中未定义。运行时需确保所有变量都有值。",
                remediation=f"确保运行时注入: {', '.join(var_placeholders[:5])}。"
            ))

        # 任务描述但无步骤
        if re.search(r"(任务|task|目标|goal|objective)", content, re.I) and not re.search(r"(步骤|step|流程|1\.|2\.|第一步)", content, re.I):
            findings.append(LLMExecCheck(
                category="Completeness", severity="Warning",
                title="任务定义但缺少执行步骤",
                description="Prompt 定义了任务目标但没有分解为可执行的步骤，大模型可能采取不稳定/非预期的路径。",
                remediation="将任务分解为清晰的步骤：1. 先做X 2. 再做Y 3. 最后输出Z。"
            ))

        return findings

    def _check_ambiguity(self, content: str) -> List[LLMExecCheck]:
        """检测歧义表述"""
        findings = []

        ambiguous_patterns = [
            (r"(?:some|somewhat|maybe|perhaps|roughly)|\b(?:若干|大概|可能|左右|大约|差不多)\b",
             "模糊词汇", "包含 '可能/大概/若干' 等模糊表述，大模型行为不确定。", "替换为精确数值或明确条件。"),
            (r"(?:optional|optionally|if\s+you\s+want|feel\s+free)",
             "可选指令", "包含 '可选/随意' 等字眼，大模型可能跳过关键步骤。", "去掉 '可选'，如果不重要就直接删除，重要的改为 '必须'。"),
            (r"(?:either.*or|或者.*或者|A.*B.*都可)",
             "分支歧义", "存在 'A或B都可' 的非确定性分支，需要明确选择逻辑。", "给出明确的选择条件：'当X时选A，当Y时选B'。"),
        ]

        for pattern, label, desc, fix in ambiguous_patterns:
            if re.search(pattern, content, re.IGNORECASE):
                findings.append(LLMExecCheck(
                    category="Ambiguity", severity="Warning",
                    title=f"歧义指令: {label}",
                    description=desc, remediation=fix,
                ))
                break

        return findings

    def _check_edge_cases(self, content: str) -> List[LLMExecCheck]:
        """检查边界条件处理"""
        findings = []

        # 无错误处理
        if (re.search(r"(tool|function|api|http|fetch|request|search)", content, re.I) and
                not re.search(r"(error|fail|exception|catch|fallback|retry|重试|异常|错误|失败)", content, re.I)):
            findings.append(LLMExecCheck(
                category="Edge Cases", severity="Medium",
                title="外部调用缺少错误处理指令",
                description="Prompt 涉及工具/API 调用但没有定义错误处理策略。调用失败时大模型可能返回错误结果或陷入循环。",
                remediation="添加错误处理指令：'如果 API 返回错误，等待 3 秒后重试 1 次。仍失败则报告用户: [错误信息]'。"
            ))

        # 无空输入处理
        if re.search(r"(user|input|query|param).*input", content, re.I) and not re.search(r"(empty|null|blank|空|无)", content, re.I):
            findings.append(LLMExecCheck(
                category="Edge Cases", severity="Medium",
                title="未定义空输入处理",
                description="没有定义当用户输入为空时的行为。大模型可能产生幻觉或报错。",
                remediation="添加空输入处理：'如果用户输入为空，直接返回: 请输入内容。'"
            ))

        return findings

    def _check_language_consistency(self, content: str) -> List[LLMExecCheck]:
        """检查语言一致性问题"""
        findings = []

        cn_chars = len(re.findall(r"[\u4e00-\u9fff]", content))
        en_chars = len(re.findall(r"[a-zA-Z]", content))
        total = cn_chars + en_chars
        if total > 0:
            cn_ratio = cn_chars / total
            if 0.3 < cn_ratio < 0.7:
                findings.append(LLMExecCheck(
                    category="Language", severity="Info",
                    title="中英文混用比例接近 (中:{:.0%} / 英:{:.0%})".format(cn_ratio, 1 - cn_ratio),
                    description="Prompt 中英文比例均衡混合，可能增加大模型 (尤其是纯中/纯英模型) 的解析负担。",
                    remediation="建议统一为一种主导语言。术语可使用英文但解释用中文。使用与模型训练数据匹配的语言。"
                ))

        return findings
