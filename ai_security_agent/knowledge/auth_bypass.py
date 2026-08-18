"""权限绕过漏洞知识库"""
from .base import VulnerabilityPattern

AUTH_BYPASS = VulnerabilityPattern(
    vuln_type="Authorization Bypass",
    severity="High",
    cwe_id="CWE-862",
    description="缺少或错误的权限检查，允许低权限用户访问或操作高权限资源。",

    # 正则无法可靠检测“缺少鉴权”，原规则匹配到的都是鉴权控件本身（如 @login_required、
    # .objects.filter/get），会产生大量误报。因此这里置空，交由 AI/污点分析判定。
    patterns=[],
    sink_patterns={},
    detection_prompt="""分析以下代码是否存在权限绕过漏洞：

1. 敏感操作 (删除、修改他人数据、访问管理功能) 是否检查了用户权限？
2. 权限检查是在前端还是后端进行？
3. 是否存在 IDOR (Insecure Direct Object Reference) — 用户通过修改ID访问他人资源？
4. 是否只检查了认证但未检查授权？
5. 是否使用了基于角色的访问控制 (RBAC)？

如果确认存在权限绕过：
- 说明哪些端点或操作缺少权限检查
- 攻击场景 (普通用户访问管理员接口等)""",

    fix_prompt="""为以下权限绕过漏洞生成安全修复代码：

要求：
1. 在每个敏感操作前添加权限检查
2. 实现基于角色的访问控制 (RBAC)
3. 验证用户是否有权访问目标资源 (而非仅检查认证)
4. 不要依赖客户端权限检查
5. 给出完整的修复前后对比代码""",

    test_payloads=[
        "user_id=1 (修改为其他用户的ID)",
        "role=admin (通过参数提权)",
    ],

    reference_payloads=[],

    references=[],
)
