"""
Agent 流程安全审计器 — 检查 Agent 的工具调用链是否安全
审计维度：
1. 输入验证: 工具调用前是否校验了用户输入？
2. 权限控制: 高危操作是否有权限检查？
3. 安全步骤缺失: 是否缺少 sanitize / escape / validate 等关键步骤？
4. 攻击面暴露: 工具定义是否暴露了过多系统能力？
"""
import re
from typing import List, Dict
from dataclasses import dataclass, field

@dataclass
class FlowAuditFinding:
    """流程安全发现"""
    asset_path: str = ""
    category: str = ""        # 审计维度
    severity: str = ""        # Critical / High / Medium / Low
    title: str = ""
    description: str = ""
    evidence: str = ""
    remediation: str = ""
    location_hint: str = ""  # 在内容中的大致位置

class AgentFlowAuditor:
    """Agent 流程安全审计器"""

    # --- 高危工具调用模式 (出现即报) ---
    DANGEROUS_TOOLS = {
        r"(?i)os\.system\s*\(|subprocess(\.call|\.run|\.Popen)\s*\(|shell_exec\s*\(|exec\s*\(": (
            "Critical", "RCE via Tool", "Agent 可执行系统命令",
            "工具定义中暴露了 os.system / subprocess / exec，攻击者通过 Prompt 注入可执行任意命令。",
            "移除系统命令工具。如必须执行命令，使用白名单限制 + 参数白名单。"
        ),
        r"(?i)open\s*\([^)]*[\"'']w[\"'']|write\s*\(|f\.write\s*\(|file_put_contents": (
            "High", "File Write via Tool", "Agent 可写入文件",
            "工具允许写入文件，攻击者可能植入 Webshell 或修改关键配置。",
            "限制写入路径到特定目录(如 /tmp/safe)。对文件名和内容做白名单校验。"
        ),
        r"(?i)requests\.(get|post|put|delete)\s*\(|urllib\.request|httpx\.(get|post)": (
            "Medium", "Outbound Request via Tool", "Agent 可发起外部网络请求 (SSRF)",
            "Agent 可发起任意 HTTP 请求，攻击者可能利用进行 SSRF 攻击或数据外传。",
            "限制请求目标为白名单域名。禁用内网地址(127.0.0.1, 10.x.x.x, 172.16-31.x.x, 192.168.x.x)。"
        ),
        r"(?i)pickle\.(loads?|dump)|torch\.load|joblib\.load": (
            "Critical", "Unsafe Deserialization", "Agent 可执行不安全的反序列化",
            "pickle/torch.load 可执行任意代码，是 AI 供应链攻击的经典入口。",
            "使用 safetensors 替代 pickle。加载前验证模型签名。在沙箱中加载未知模型。"
        ),
    }

    # --- 缺失的安全步骤 ---
    MISSING_SAFEGUARDS = [
        (r"(?i)(user|input|message|query|request|param)", r"s(anitiz|valid|filter|check|clean)",
         "Medium", "Missing Input Validation",
         "工具调用链中使用了用户输入，但未发现相应的 sanitize/validate/filter/check 步骤。",
         "在处理用户输入前添加 validate_input() 或者 sanitize() 步骤。"),
        (r"(?i)(sql|query|database|db\.exec|cursor)", r"(parame?teriz|prepared\s+statem|placehold|\?|:%s)",
         "High", "Missing SQL Parameterization",
         "检测到数据库操作，但未发现参数化查询或预处理语句的使用。",
         "所有 SQL 查询必须使用参数化查询:cursor.execute(sql, params)，禁止字符串拼接。"),
        (r"(?i)(api|request|http|fetch)", r"(rate\s*limit|timeout|max\s*retry|throttl)",
         "Low", "Missing Rate Limiting",
         "API 请求未设置 rate limiting 或 timeout,可能导致资源耗尽攻击。",
         "添加速率限制 (rate_limiter) 和请求超时 (timeout=30)。"),
    ]

    # --- Agent 流程模式 (正则匹配典型 Agent 结构) ---
    AGENT_FLOW_PATTERNS = {
        "no_input_boundary": (
            r"(system|instructions?|rules?|guidelines?)[\s:]+.*\{.*user.*input.*\}",
            "Agent 边界模糊",
            "High",
            "系统指令和用户输入未明确分隔，容易发生 Prompt 注入。",
            "使用明确的分隔符：===== USER INPUT ===== {user_input} ===== END =====。"
        ),
        "too_many_tools": (
            r"(tools?|functions?|capabilities?)[\s:]+.*\n.*\n.*\n.*\n.*\n.*\n",
            "Agent 工具过多",
            "Low",
            "Agent 暴露了大量工具，攻击面过大。每个工具都是潜在的攻击向量。",
            "遵循最小权限原则，只暴露必需的 3-5 个工具。"
        ),
        "no_output_filter": (
            r"(return|response|output|result).*\$\{.*\}",
            "Agent 输出未过滤",
            "Medium",
            "Agent 将变量直接输出到响应中，可能导致信息泄露或 XSS。",
            "对输出做 sanitize:过滤 <script>、SQL 关键字、系统路径等。"
        ),
    }

    def audit(self, content: str, asset_path: str = "") -> List[FlowAuditFinding]:
        """执行 Agent 流程安全审计"""
        findings = []

        # 1. 检查高危工具定义
        findings.extend(self._check_dangerous_tools(content, asset_path))

        # 2. 检查缺失的安全步骤
        findings.extend(self._check_missing_safeguards(content, asset_path))

        # 3. 检查 Agent 流程模式
        findings.extend(self._check_flow_patterns(content, asset_path))

        # 4. 检查权限体系
        findings.extend(self._check_permission_model(content, asset_path))

        # 5. 工具调用链分析
        findings.extend(self._analyze_tool_chain(content, asset_path))

        return findings

    def _check_dangerous_tools(self, content: str, asset_path: str = "") -> List[FlowAuditFinding]:
        findings = []
        for pattern, (severity, category, title, desc, fix) in self.DANGEROUS_TOOLS.items():
            match = re.search(pattern, content)
            if match:
                findings.append(FlowAuditFinding(
                    category=category, severity=severity, title=title,
                    description=desc, evidence=match.group(0)[:100],
                    asset_path=asset_path,
                    remediation=fix, location_hint=f"匹配: {match.group(0)[:60]}"
                ))
        return findings

    def _check_missing_safeguards(self, content: str, asset_path: str = "") -> List[FlowAuditFinding]:
        findings = []
        for source_pat, guard_pat, severity, title, desc, fix in self.MISSING_SAFEGUARDS:
            has_source = re.search(source_pat, content)
            has_guard = re.search(guard_pat, content, re.IGNORECASE)
            if has_source and not has_guard:
                findings.append(FlowAuditFinding(
                    category="Missing Safeguard", severity=severity, title=title,
                    description=desc,
                    evidence=f"来源: {has_source.group(0)[:60]}",
                    asset_path=asset_path,
                    remediation=fix
                ))
        return findings

    def _check_flow_patterns(self, content: str, asset_path: str = "") -> List[FlowAuditFinding]:
        findings = []
        for key, (pattern, title, severity, desc, fix) in self.AGENT_FLOW_PATTERNS.items():
            if re.search(pattern, content, re.IGNORECASE):
                findings.append(FlowAuditFinding(
                    category="Agent Flow Pattern", severity=severity,
                    title=title, description=desc, asset_path=asset_path,
                    remediation=fix
                ))
        return findings

    def _check_permission_model(self, content: str, asset_path: str = "") -> List[FlowAuditFinding]:
        findings = []
        # 检查是否有权限控制
        has_tools = bool(re.search(r"(tool|function|capabilit)", content, re.I))
        has_permission = bool(re.search(r"(permission|auth|role|access\s*control|allowlist|whitelist)", content, re.I))

        if has_tools and not has_permission:
            findings.append(FlowAuditFinding(
                category="Permission Model", severity="High",
                title="Agent 缺少权限控制模型",
                asset_path=asset_path,
                description="Agent 定义了工具但没有提到权限控制、角色管理或访问白名单。攻击者可能滥用所有工具。",
                remediation="实现基于角色的访问控制 (RBAC)。为每个工具设置最低权限等级。"
            ))
        return findings

    def _analyze_tool_chain(self, content: str, asset_path: str = "") -> List[FlowAuditFinding]:
        findings = []
        # 分析用户输入 → 工具调用的数据流
        user_input_then_exec = re.findall(
            r"(user[_\s]*(input|message|query|request))[\s\S]{1,200}?(exec|os\.system|subprocess|eval)\s*\(",
            content, re.IGNORECASE
        )
        if user_input_then_exec:
            findings.append(FlowAuditFinding(
                category="Tool Chain", severity="Critical",
                title="用户输入直达系统命令执行 — 无过滤器",
                asset_path=asset_path,
                description=f"检测到 {len(user_input_then_exec)} 处用户输入直接流入系统命令执行，中间缺少验证步骤。这是最危险的数据流。",
                evidence=str(user_input_then_exec[:2]),
                remediation="在 sink 前必须添加输入验证层。使用沙箱执行。禁止用户输入直接控制命令参数。"
            ))

        # 检查是否有 validate/sanitize 步骤
        has_validate = bool(re.search(r"(validate|sanitize|check|assert|verify|confirm|审批|人工)", content, re.I))
        if user_input_then_exec and not has_validate:
            findings.append(FlowAuditFinding(
                category="Tool Chain", severity="High",
                title="关键操作缺少确认步骤",
                asset_path=asset_path,
                description="用户输入可触发高危操作，但没有确认/审批/验证步骤。",
                remediation="加入人工确认环节 (Human-in-the-loop)。敏感操作要求二次确认。"
            ))

        return findings
