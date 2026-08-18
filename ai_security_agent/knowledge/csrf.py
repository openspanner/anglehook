"""CSRF 跨站请求伪造知识库"""
from .base import VulnerabilityPattern

CSRF = VulnerabilityPattern(
    vuln_type="Cross-Site Request Forgery",
    severity="High",
    cwe_id="CWE-352",
    description="攻击者诱导已登录用户访问恶意页面，利用用户的身份凭证伪造请求。",

    patterns=[
        r'@csrf_exempt',
        r'csrf_protect\s*=\s*False',
        r'csrf\.exempt',
        r'http\.method\.(POST|PUT|DELETE|PATCH)',
    ],

    sink_patterns={},

    detection_prompt="""分析以下代码是否存在 CSRF 漏洞：

1. 敏感操作 (修改密码、转账、删除等) 的端点是否启用了 CSRF 保护？
2. 是否有 CSRF Token 验证机制？
3. 是否使用了 SameSite Cookie 属性？
4. 是否检查 Origin/Referer 头？
5. 是否使用了自定义请求头 (如 X-Requested-With) 作为防护？

如果确认存在 CSRF：
- 说明受影响的操作端点
- Token 机制缺失或绕过方式
- 攻击场景描述""",

    fix_prompt="""为以下 CSRF 漏洞生成安全修复代码：

要求：
1. 添加 CSRF Token 生成和验证逻辑
2. 设置 Cookie SameSite=Lax 或 Strict
3. 验证 Origin/Referer 头
4. 给出完整的修复前后对比代码""",

    test_payloads=[
        '<form action="http://target.com/change_password" method="POST"><input name="new_password" value="hacked"></form>',
    ],

    reference_payloads=[
        '<img src="http://target.com/transfer?to=attacker&amount=10000">',
    ],

    references=[],
)
