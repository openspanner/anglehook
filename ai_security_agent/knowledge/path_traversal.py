"""路径穿越漏洞知识库"""
from .base import VulnerabilityPattern

PATH_TRAVERSAL = VulnerabilityPattern(
    vuln_type="Path Traversal",
    severity="High",
    cwe_id="CWE-22",
    description="用户可控制文件路径参数，通过../等序列访问文件系统上的任意文件。",

    sink_patterns={
        "open": {"arg_index": 0, "sink_type": "FILE_READ"},
        "send_file": {"arg_index": 0, "sink_type": "FILE_READ"},
        "send_from_directory": {"arg_index": 0, "sink_type": "FILE_READ"},
    },

    patterns=[
        r'open\s*\(',
        r'send_file\s*\(',
        r'file_get_contents\s*\(',
        r'readFile\s*\(',
        r'fs\.readFile',
    ],

    detection_prompt="""分析以下代码是否存在路径穿越漏洞：

1. 文件路径参数是否来自用户输入？
2. 是否对路径进行了规范化 (如 os.path.realpath)
3. 是否检查了最终路径仍在允许的目录范围内？
4. 是否过滤了 ../、..\\ 等路径穿越序列？
5. 符号链接 (symlink) 是否会造成逃逸？

如果确认存在路径穿越：
- 说明用户可以读取/写入的文件范围
- 攻击向量 (读取配置文件、源码、SSH密钥等)""",

    fix_prompt="""为以下路径穿越漏洞生成安全修复代码：

要求：
1. 使用 os.path.realpath 解析真实路径
2. 验证最终路径以白名单基路径开头
3. 过滤或规范化路径中的 .. 和 /
4. 使用安全的文件读取方式
5. 给出完整的修复前后对比代码""",

    test_payloads=[
        "../../../etc/passwd",
        "..\\..\\..\\windows\\system32\\config\\sam",
        "....//....//....//etc/passwd",
        "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    ],

    reference_payloads=[
        "../../../../etc/shadow",
        "..\\..\\..\\inetpub\\wwwroot\\web.config",
    ],

    references=[],
)
