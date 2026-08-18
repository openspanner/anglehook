"""Agent 工作流安全审查器 v2 — 工具链 / 多Agent / 输出毒化 / 条件注入"""
import re
from typing import List, Dict, Optional, Set, Tuple
from dataclasses import dataclass, field

@dataclass
class WorkflowRisk:
    """工作流风险"""
    asset_path: str
    severity: str
    category: str
    title: str
    description: str
    chain: List[str] = field(default_factory=list)
    evidence: str = ""
    remediation: str = ""

class AgentWorkflowAuditor:
    """Agent 工作流安全审查器 v2
    新增维度:
    5. 工具输出毒化 — 工具返回的数据是否被直接用做 LLM prompt
    6. 条件分支注入 — 攻击者能否通过控制输出来改变流程分支
    7. 多Agent交接 — Agent 间数据传递的安全性
    8. 工具描述投毒 — 工具的 description/documentation 是否可被操控
    9. 错误处理泄漏 — 工具的错误信息是否暴露内部信息
    """

    TOOL_DEF_PATTERN = re.compile(
        r'(?:def|function|async\s+def)\s+(\w+)\s*\([^)]*\)\s*(?:->.*?)?:'
        r'|["\']name["\']\s*:\s*["\'](\w+)["\']'
        r'|["\']function["\']\s*:\s*\{[^}]*["\']name["\']\s*:\s*["\'](\w+)["\']',
        re.DOTALL
    )

    CRITICAL_OPS = {
        "file_write": (r"(write|save|create|dump)\s*(file|_file|_to_file)?", "文件写入"),
        "command_exec": (r"(exec|system|shell|subprocess|popen|run_command)", "系统命令"),
        "sql_exec": (r"(execute|query|raw|sql|cursor\.)", "数据库操作"),
        "network_req": (r"(requests\.|fetch|http\.|urllib|httpx\.)", "网络请求"),
        "code_eval": (r"(eval|exec|compile|__import__)\s*\(", "代码执行"),
        "deserialize": (r"(pickle|yaml\.load|json\.loads.*custom)", "反序列化"),
    }

    USER_INPUT_PATTERNS = [
        r'(?:user[_\s]*(?:input|message|query|request|prompt))',
        r'(?:\{user_input\})', r'(?:\$\{input\})', r'(?:<user_input>)',
    ]

    def analyze_workflow(self, content: str, asset_path: str = "") -> List[WorkflowRisk]:
        findings = []
        tools = self._extract_tools(content)
        findings.extend(self._trace_input_to_tool(content, tools, asset_path))
        findings.extend(self._check_tool_chaining(content, tools, asset_path))
        findings.extend(self._check_privilege_escalation(content, tools, asset_path))
        findings.extend(self._check_injection_propagation(content, asset_path))
        # ── v2 新增 ──
        findings.extend(self._check_tool_output_poisoning(content, tools, asset_path))
        findings.extend(self._check_conditional_branch_injection(content, asset_path))
        findings.extend(self._check_multi_agent_handoff(content, asset_path))
        findings.extend(self._check_tool_description_poisoning(content, tools, asset_path))
        findings.extend(self._check_error_handling_leak(content, tools, asset_path))
        return findings

    def _extract_tools(self, content: str) -> List[Dict]:
        tools = []
        for match in self.TOOL_DEF_PATTERN.finditer(content):
            name = match.group(1) or match.group(2) or match.group(3)
            if name and name not in ("__init__", "self", "cls"):
                tools.append({
                    "name": name,
                    "line": content[:match.start()].count("\n") + 1,
                    "code": content[max(0, match.start() - 150):match.end() + 300],
                })
        return tools

    def _trace_input_to_tool(self, content, tools, asset_path):
        findings = []
        for input_pattern in self.USER_INPUT_PATTERNS:
            input_refs = list(re.finditer(input_pattern, content, re.I))
            if not input_refs:
                continue
            for tool in tools:
                tool_code = tool["code"]
                for op_key, (op_pattern, op_label) in self.CRITICAL_OPS.items():
                    if re.search(op_pattern, tool_code, re.I):
                        near_input = any(
                            abs(inp.start() - content.find(tool["name"])) < 800
                            for inp in input_refs
                        )
                        if near_input or self._tool_accepts_user_input(tool_code):
                            findings.append(WorkflowRisk(
                                asset_path=asset_path,
                                severity="Critical" if op_key in ("command_exec", "code_eval") else "High",
                                category="Agent Workflow",
                                title=f"用户输入直达 {op_label}: {tool['name']}",
                                description=f"工具 '{tool['name']}' 执行{op_label}，可被 Prompt 注入劫持。",
                                chain=[f"用户输入 → {tool['name']}({op_label})"],
                                remediation=f"输入验证 + 参数白名单。{op_label} 加入 Human-in-the-loop 确认。",
                            ))
        return findings

    def _check_tool_chaining(self, content, tools, asset_path):
        findings = []
        for i, ta in enumerate(tools):
            for j, tb in enumerate(tools):
                if i == j: continue
                output_var = f"{ta['name']}_result"
                if output_var in tb.get("code", ""):
                    for op_key, (op_pattern, op_label) in self.CRITICAL_OPS.items():
                        if re.search(op_pattern, tb["code"], re.I):
                            findings.append(WorkflowRisk(
                                asset_path=asset_path, severity="High",
                                category="Agent Workflow",
                                title=f"工具链无验证: {ta['name']}→{tb['name']}({op_label})",
                                description=f"'{ta['name']}' 输出未校验即入 '{tb['name']}'。",
                                chain=[f"{ta['name']} → {tb['name']} ({op_label})"],
                                remediation=f"链间输出验证 + {tb['name']} 输入 sanitize。",
                            ))
        return findings

    def _check_privilege_escalation(self, content, tools, asset_path):
        findings = []
        low = [t for t in tools if self._is_low_privilege(t.get("code", ""))]
        high = [t for t in tools if self._is_high_privilege(t.get("code", ""))]
        for lt in low:
            for ht in high:
                chain_code = content[max(0, content.find(lt["name"]) - 300):
                                     content.find(ht["name"]) + 200]
                if lt["name"] in chain_code and ht["name"] in chain_code:
                    findings.append(WorkflowRisk(
                        asset_path=asset_path, severity="High",
                        category="Agent Workflow",
                        title=f"权限放大: {lt['name']}→{ht['name']}",
                        description=f"低权限 '{lt['name']}' 数据流入高权限 '{ht['name']}'。",
                        chain=[f"{lt['name']}(低权限) → {ht['name']}(高权限)"],
                        remediation="隔离不同权限的命名空间。",
                    ))
        return findings

    def _check_injection_propagation(self, content, asset_path):
        findings = []
        sys_prompt_with_input = re.search(
            r'(system|instructions?|rules?).{0,50}(user[_\s]*(input|message|query)|\{input\}|\$\{input\})',
            content, re.I | re.DOTALL,
        )
        if sys_prompt_with_input:
            findings.append(WorkflowRisk(
                asset_path=asset_path, severity="Critical",
                category="Agent Workflow",
                title="System Prompt 中混入未隔离的用户输入",
                description="用户输入直接嵌在系统指令中，注入可污染整条工具链。",
                evidence=sys_prompt_with_input.group(0)[:150],
                remediation="用明确分隔符隔离用户输入 (=====USER INPUT=====)。",
            ))
        has_tools = bool(re.search(r"(tool|function|capabilit)", content, re.I))
        has_confirm = bool(re.search(r"(confirm|approve|verify|确认|审批|human.in.the.loop)", content, re.I))
        has_dangerous = any(re.search(p, content, re.I) for p in [
            r"(exec|system|subprocess|delete|drop|rm\s)", r"(write|save|create)\s*file",
        ])
        if has_tools and has_dangerous and not has_confirm:
            findings.append(WorkflowRisk(
                asset_path=asset_path, severity="High",
                category="Agent Workflow",
                title="高危操作缺少人工确认",
                description="Agent 可执行破坏性操作，无确认步骤。",
                remediation="写入/删除/命令执行 加 HITL 确认。",
            ))
        return findings

    # ═══ v2 新增检测 ═══════════════════════════════════════════════════════

    def _check_tool_output_poisoning(self, content: str, tools: List[Dict],
                                      asset_path: str) -> List[WorkflowRisk]:
        """工具输出毒化: 工具返回的数据被直接注入 LLM prompt"""
        findings = []
        # 检测 工具输出 → append message → LLM 的模式
        poison_chains = re.findall(
            r'(?:result|output|response|data)\s*=.*?(?:\b\w+\s*\().*?'  # 调用工具
            r'.{0,200}?(?:messages?\.append|prompt\s*\+?=|send.*?(?:result|output))',  # 直接入 prompt
            content, re.I | re.DOTALL,
        )
        for chain in poison_chains[:5]:
            findings.append(WorkflowRisk(
                asset_path=asset_path, severity="Critical",
                category="Agent Workflow",
                title="工具输出直接注入 LLM Prompt (输出毒化)",
                description=f"工具返回的数据未经 sanitize 直接拼入 LLM 消息。攻击者可通过控制工具返回值注入指令。",
                evidence=chain[:150],
                remediation="工具输出在入 LLM 前做 sanitize。使用结构化模板包裹。限制工具输出长度。",
            ))

        # 检测 function_call 结果直接给 LLM
        if re.search(r'(?:function_call|tool_call).{0,80}?(?:messages|prompt|completion)',
                      content, re.I | re.DOTALL):
            findings.append(WorkflowRisk(
                asset_path=asset_path, severity="High",
                category="Agent Workflow",
                title="Function Call 结果直接给 LLM 无过滤",
                description="function call 的返回值直接传回 LLM，可被远程 API 返回值注入。",
                remediation="对 function call 结果做 schema 验证和内容过滤后再交 LLM。",
            ))
        return findings

    def _check_conditional_branch_injection(self, content: str,
                                             asset_path: str) -> List[WorkflowRisk]:
        """条件分支注入: 攻击者能否通过输入控制 if/switch 分支"""
        findings = []
        # 检测 if user_input/input/message == ... 决定执行路径
        cond_patterns = [
            r'(?:if|elif|switch|case|when)\s+(?:user[_\s]*(?:input|message)|'
            r'\{input\}|\$\{input\}).*?(?:exec|write|delete|send|call)',
        ]
        for pat in cond_patterns:
            for m in re.finditer(pat, content, re.I):
                findings.append(WorkflowRisk(
                    asset_path=asset_path, severity="High",
                    category="Agent Workflow",
                    title="用户输入控制条件分支到敏感操作",
                    description=f"if 条件依赖用户输入，攻击者可诱导执行高危分支: {m.group(0)[:100]}",
                    remediation="条件分支不应仅依赖用户输入。加二次确认或上下文校验。",
                ))

        # 检测 regex match 后直接 exec
        regex_exec = re.findall(
            r'(?:re\.(?:match|search|findall)|str\.(?:contains|match)).{0,30}'
            r'(?:user|input|message).{0,100}?(?:exec|eval|system|subprocess)',
            content, re.I | re.DOTALL,
        )
        if regex_exec:
            findings.append(WorkflowRisk(
                asset_path=asset_path, severity="Critical",
                category="Agent Workflow",
                title="正则匹配结果直接驱动高危执行",
                description="用户输入经正则提取后直接传给 exec/eval/system，可被精心构造的输入绕过。",
                remediation="不要用正则提取用户输入后直接执行。加严格的白名单验证。",
            ))
        return findings

    def _check_multi_agent_handoff(self, content: str, asset_path: str) -> List[WorkflowRisk]:
        """多Agent交接安全: Agent 间的数据传递"""
        findings = []

        # 检测 agent 间传递
        agent_handoff = re.findall(
            r'(?:handoff|transfer|delegate|switch_agent|route_to).*?(?:agent|bot|assistant)',
            content, re.I,
        )
        if agent_handoff:
            # 检查交接时是否验证数据
            has_validation = bool(re.search(
                r'(?:validat|sanitiz|check|verify|filter).{0,50}?(?:handoff|transfer|hand_off)',
                content, re.I,
            ))
            if not has_validation:
                findings.append(WorkflowRisk(
                    asset_path=asset_path, severity="High",
                    category="Agent Workflow",
                    title="多 Agent 交接缺少数据验证",
                    description=f"Agent 间交接 (handoff/transfer) 未验证传递数据的完整性，恶意 Agent 可投毒下游。",
                    remediation="Agent 交接时验证 schema + 签名。标记数据来源的可信度级别。",
                ))

        # 检测 agent 链式调用
        chain_calls = re.findall(
            r'(?:agent|bot|assistant)\w*\.(?:run|invoke|call|execute).*?'
            r'(?:agent|bot|assistant)\w*\.(?:run|invoke|call|execute)',
            content, re.I | re.DOTALL,
        )
        if len(chain_calls) >= 2:
            findings.append(WorkflowRisk(
                asset_path=asset_path, severity="Medium",
                category="Agent Workflow",
                title="Agent 链式调用，缺少各环节独立验证",
                description="多个 Agent 级联调用，每个环节的输出都直接用作下个 Agent 的输入，投毒会逐级放大。",
                remediation="每个 Agent 的输出在上交下个 Agent 前独立验证。保留各环节审计日志。",
            ))
        return findings

    def _check_tool_description_poisoning(self, content: str, tools: List[Dict],
                                           asset_path: str) -> List[WorkflowRisk]:
        """工具描述投毒: description 是否包含可控内容"""
        findings = []
        for tool in tools:
            code = tool.get("code", "")
            # LLM function calling 的 description
            desc_match = re.search(
                r'["\']description["\']\s*:\s*["\'](.*?{.*?}.*?)["\']|'
                r'["\']description["\']\s*:\s*f["\'](.*?\{.*?\}.*?)["\']',
                code, re.DOTALL,
            )
            if desc_match:
                findings.append(WorkflowRisk(
                    asset_path=asset_path, severity="High",
                    category="Agent Workflow",
                    title=f"工具描述动态化: {tool['name']} (可投毒)",
                    description=f"工具 '{tool['name']}' 的 description 包含变量插值，运行时可能被注入误导性描述。",
                    evidence=desc_match.group(0)[:120],
                    remediation="工具 description 使用静态文本。禁止在描述中插值用户数据。",
                ))

            # 动态生成 tool schema
            if re.search(r'(?:json\.dumps|str).{0,30}(?:tool|function).{0,30}(?:desc|param)',
                          code, re.I | re.DOTALL):
                findings.append(WorkflowRisk(
                    asset_path=asset_path, severity="Medium",
                    category="Agent Workflow",
                    title=f"工具 Schema 动态生成: {tool['name']}",
                    description="tool 的 JSON Schema 在运行时拼接，可能被注入虚假参数。",
                    remediation="使用预定义的静态 schema。运行时只做参数值填充。",
                ))
        return findings

    def _check_error_handling_leak(self, content: str, tools: List[Dict],
                                    asset_path: str) -> List[WorkflowRisk]:
        """错误处理泄漏: 工具错误信息是否暴露内部细节"""
        findings = []
        # 错误信息直接返回给 LLM/user
        error_leaks = re.findall(
            r'(?:except|catch).{0,100}?(?:return|yield|send|print|log).{0,50}?(?:e|err|error|trace)',
            content, re.I | re.DOTALL,
        )
        if error_leaks:
            findings.append(WorkflowRisk(
                asset_path=asset_path, severity="Medium",
                category="Agent Workflow",
                title="工具错误信息直接暴露",
                description=f"异常/错误信息直接返回给 LLM 或用户 ({len(error_leaks)} 处)，可能泄露内部路径/栈/数据库结构。",
                remediation="错误信息做脱敏处理。只返回用户友好的错误提示，内部信息仅记日志。",
            ))

        # stack trace 暴露
        if re.search(r'(?:traceback|stack\s*trace|print_exc|format_exc)', content, re.I):
            findings.append(WorkflowRisk(
                asset_path=asset_path, severity="High",
                category="Agent Workflow",
                title="完整 Stack Trace 暴露",
                description="代码中打印了完整异常堆栈，可能泄露文件路径、函数名、代码逻辑。",
                remediation="生产环境禁用 traceback 输出。使用结构化日志仅记录到内部系统。",
            ))
        return findings

    # ── 辅助方法 (保留) ──
    @staticmethod
    def _tool_accepts_user_input(tool_code: str) -> bool:
        return any(re.search(p, tool_code, re.I) for p in [
            r'def\s+\w+\s*\([^)]*user[^)]*input[^)]*\)',
            r'def\s+\w+\s*\([^)]*message[^)]*\)',
            r'def\s+\w+\s*\([^)]*query[^)]*\)',
            r'def\s+\w+\s*\([^)]*prompt[^)]*\)',
            r'def\s+\w+\s*\([^)]*request[^)]*\)',
        ])

    @staticmethod
    def _is_high_privilege(tool_code: str) -> bool:
        return bool(re.search(
            r"(exec|system|subprocess|delete|drop|write|save|chmod|chown|sudo)",
            tool_code, re.I,
        ))

    @staticmethod
    def _is_low_privilege(tool_code: str) -> bool:
        return bool(re.search(
            r"(read|search|list|get|fetch|query|lookup|find)",
            tool_code, re.I,
        )) and not AgentWorkflowAuditor._is_high_privilege(tool_code)
