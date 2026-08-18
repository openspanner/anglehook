"""加密缺陷知识库"""
from .base import VulnerabilityPattern

CRYPTO = VulnerabilityPattern(
    vuln_type="Cryptographic Weakness",
    severity="Medium",
    cwe_id="CWE-327",
    description="使用了弱加密算法、硬编码密钥或不安全的随机数生成器。",

    sink_patterns={
        "hashlib.md5": {"arg_index": "all", "sink_type": "WEAK_CRYPTO"},
        "hashlib.sha1": {"arg_index": "all", "sink_type": "WEAK_CRYPTO"},
    },

    patterns=[
        r'hashlib\.md5\s*\(',
        r'hashlib\.sha1\s*\(',
        r'random\.randint',
        r'DES\.new',
        r'ARC4',
        r'ECB',
        r'SECRET_KEY\s*=\s*["\']',
        r'password\s*=\s*["\']',
        r'api_key\s*=\s*["\']',
        r'AES\.MODE_ECB',
        r'random\.random\s*\(',
    ],

    detection_prompt="""分析以下代码是否存在加密缺陷：

1. 是否使用了已知不安全的哈希算法 (MD5, SHA1)？
2. 密码是否硬编码在代码中？
3. 是否使用了不安全的随机数 (如 random 而非 secrets/os.urandom)？
4. AES 是否使用了 ECB 模式？
5. 密钥长度是否合规？密钥存储是否安全？

如果确认存在加密缺陷：
- 不安全的算法/方式
- 攻击方式 (暴力破解、彩虹表、已知明文攻击等)
- 影响范围""",

    fix_prompt="""为以下加密缺陷生成安全修复代码：

要求：
1. 使用 SHA-256 或 bcrypt/scrypt/argon2 替代 MD5/SHA1
2. 将密钥移至环境变量或密钥管理服务
3. 使用 secrets 模块生成安全随机数
4. AES 使用 CBC/GCM 模式
5. 给出完整的修复前后对比代码""",

    test_payloads=[],

    reference_payloads=[],

    references=[],
)
