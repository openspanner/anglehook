"""文件上传漏洞知识库"""
from .base import VulnerabilityPattern

FILE_UPLOAD = VulnerabilityPattern(
    vuln_type="File Upload",
    severity="High",
    cwe_id="CWE-434",
    description="上传文件时未对文件类型、内容做充分校验，攻击者可上传WebShell等恶意文件。",

    sink_patterns={
        "open": {"arg_index": 0, "sink_type": "FILE_WRITE"},
        "save": {"arg_index": 0, "sink_type": "FILE_WRITE"},
        "write": {"arg_index": 0, "sink_type": "FILE_WRITE"},
        "shutil.copy": {"arg_index": 1, "sink_type": "FILE_WRITE"},
        "move_uploaded_file": {"arg_index": 1, "sink_type": "FILE_WRITE"},
        "file_put_contents": {"arg_index": 1, "sink_type": "FILE_WRITE"},
    },

    patterns=[
        r'\.save\s*\(',
        r'shutil\.copy',
        r'move_uploaded_file',
        r'\.write\s*\(',
    ],

    detection_prompt="""分析以下代码是否存在文件上传漏洞：

1. 文件类型校验是否仅依赖客户端检测 (文件扩展名/MIME)
2. 是否检查了文件内容 (Magic Bytes)
3. 上传目录是否在 Web 可访问路径下
4. 是否允许执行脚本 (.php, .jsp, .py) 等危险扩展名？
5. 文件名是否可被用户控制 (路径穿越风险)

如果确认存在文件上传漏洞：
- 说明可上传的文件类型
- 是否可以覆盖现有文件
- 攻击向量 (WebShell、覆盖配置等)""",

    fix_prompt="""为以下文件上传漏洞生成安全修复代码：

要求：
1. 校验文件 Magic Bytes (文件头)
2. 使用白名单限制允许的扩展名
3. 上传目录不可被直接访问或禁止脚本执行
4. 使用随机文件名存储
5. 对上传文件进行病毒扫描
6. 给出完整的修复前后对比代码""",

    test_payloads=[
        "shell.php",
        "shell.php.jpg",
        "shell.php%00.jpg",
        "shell.pHp",
        "../../../etc/passwd",
    ],

    reference_payloads=[
        "webshell.jsp",
        "evil.aspx",
        ".htaccess (覆盖Apache配置)",
    ],

    references=[],
)
