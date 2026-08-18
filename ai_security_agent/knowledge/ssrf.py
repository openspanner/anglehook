"""SSRF 服务端请求伪造知识库"""
from .base import VulnerabilityPattern

SSRF = VulnerabilityPattern(
    vuln_type="SSRF",
    severity="High",
    cwe_id="CWE-918",
    description="攻击者可控制服务器发起的请求目标，可能访问内网资源或绕过防火墙。",

    sink_patterns={
        "urlopen": {"arg_index": 0, "sink_type": "HTTP_REQUEST"},
        "HTTPConnection": {"arg_index": 0, "sink_type": "HTTP_REQUEST"},
        "file_get_contents": {"arg_index": 0, "sink_type": "HTTP_REQUEST"},
        "curl_exec": {"arg_index": 0, "sink_type": "HTTP_REQUEST"},
        "openConnection": {"arg_index": 0, "sink_type": "HTTP_REQUEST"},
        "fetch": {"arg_index": 0, "sink_type": "HTTP_REQUEST"},
    },

    patterns=[
        r'requests\.(get|post|put|delete|head)\s*\(',
        r'httpx\.(get|post|put|delete|head)\s*\(',
        r'urlopen\s*\(',
        r'file_get_contents\s*\(',
        r'curl_exec\s*\(',
        r'fetch\s*\(',
    ],

    detection_prompt="""分析以下代码是否存在 SSRF 漏洞：

1. 服务端是否根据用户输入发起 HTTP 请求？
2. URL 白名单/黑名单是否完整？能否被绕过？
3. 是否允许访问内网地址 (127.0.0.1, 10.x, 172.16-31.x, 192.168.x)？
4. 是否过滤了 file://、gopher://、dict:// 等危险协议？
5. 是否有DNS重绑定 (DNS rebinding) 风险？

如果确认存在 SSRF：
- 说明用户可以控制的请求目标范围
- 攻击向量 (读取云元数据、访问内网服务等)""",

    fix_prompt="""为以下 SSRF 漏洞生成安全修复代码：

要求：
1. 对用户输入的 URL 做严格校验 (白名单域名/IP)
2. 禁止访问内网地址和 localhost
3. 限制协议为 http/https
4. 使用代理或网络隔离策略
5. 给出完整的修复前后对比代码""",

    test_payloads=[
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/admin",
        "file:///etc/passwd",
        "http://10.0.0.1/",
        "gopher://127.0.0.1:6379/_*1%0d%0a$8%0d%0aflushall%0d%0a",
    ],

    reference_payloads=[
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "dict://127.0.0.1:11211/",
        "http://localhost:22/",
    ],

    references=[],
)
