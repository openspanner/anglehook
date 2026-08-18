"""SQL 注入知识库"""
from .base import VulnerabilityPattern

SQL_INJECTION = VulnerabilityPattern(
    vuln_type="SQL Injection",
    severity="Critical",
    cwe_id="CWE-89",
    description="用户输入被直接拼接到SQL查询语句中，攻击者可构造恶意SQL语句操纵数据库。",

    sink_patterns={
        "execute": {"arg_index": 0, "sink_type": "SQL_EXEC"},
        "executemany": {"arg_index": 0, "sink_type": "SQL_EXEC"},
        "cursor.execute": {"arg_index": 0, "sink_type": "SQL_EXEC"},
        "cursor.executemany": {"arg_index": 0, "sink_type": "SQL_EXEC"},
    },

    patterns=[
        r'execute\s*\(\s*f["\']',       # f-string 拼接
        r'execute\s*\(\s*["\'][^"\']*["\']\s*%',      # % 格式化（排除参数化占位符 %s）
        r'execute\s*\(\s*["\'].*\+',     # 字符串拼接
        r'(?i)(select|insert|update|delete|where|join)\b.*\.format\s*\(',  # SQL + .format 拼接
    ],

    detection_prompt="""分析以下代码是否存在 SQL 注入漏洞：

1. 检查 SQL 查询语句的构造方式：是否使用了字符串拼接、f-string、.format() 等方式？
2. 用户输入 (request参数、表单输入、URL参数等) 是否直接进入 SQL 语句？
3. 是否使用了参数化查询 (?, %s 占位符) 或 ORM 安全方法？
4. 如果有 WAF 或输入过滤，能否被绕过？

如果确认存在 SQL 注入：
- 说明注入点位置 (哪个参数)
- 数据库类型 (MySQL/PostgreSQL/SQLite 等)
- 攻击向量示例""",

    fix_prompt="""为以下 SQL 注入漏洞生成安全修复代码：

要求：
1. 使用参数化查询 (prepared statements)
2. 如果使用 ORM，使用 ORM 的安全查询方法
3. 不要依赖字符串过滤或黑名单
4. 给出完整的修复前后对比代码""",

    test_payloads=[
        "' OR '1'='1",
        "1; DROP TABLE users--",
        "1' UNION SELECT NULL--",
        "' OR 1=1--",
        "admin'--",
    ],

    reference_payloads=[
        "' OR '1'='1' --",
        "1' AND 1=1--",
        "' UNION SELECT username,password FROM users--",
        "1; EXEC xp_cmdshell('whoami')--",
    ],

    references=[],
)
