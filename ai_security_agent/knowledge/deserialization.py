"""反序列化漏洞知识库"""
from .base import VulnerabilityPattern

DESERIALIZATION = VulnerabilityPattern(
    vuln_type="Insecure Deserialization",
    severity="Critical",
    cwe_id="CWE-502",
    description="反序列化不可信数据可能导致远程代码执行、权限提升等严重安全后果。",

    sink_patterns={
        "pickle.load": {"arg_index": 0, "sink_type": "DESERIALIZE"},
        "pickle.loads": {"arg_index": 0, "sink_type": "DESERIALIZE"},
        "yaml.load": {"arg_index": 0, "sink_type": "DESERIALIZE"},
        "jsonpickle.decode": {"arg_index": 0, "sink_type": "DESERIALIZE"},
        "marshal.loads": {"arg_index": 0, "sink_type": "DESERIALIZE"},
        "dill.load": {"arg_index": 0, "sink_type": "DESERIALIZE"},
        "ObjectInputStream.readObject": {"arg_index": "all", "sink_type": "DESERIALIZE"},
        "unserialize": {"arg_index": 0, "sink_type": "DESERIALIZE"},
    },

    patterns=[
        r'pickle\.(load|loads)\s*\(',
        r'yaml\.load\s*\(',
        r'_pickle\.(load|loads)',
        r'jsonpickle\.decode',
        r'unserialize\s*\(',
    ],

    detection_prompt="""分析以下代码是否存在反序列化漏洞：

1. 是否对不可信数据使用了 pickle.load/loads
2. yaml.load 是否使用了 Loader 参数？(yaml.Loader 不安全)
3. 反序列化的数据来源是否用户可控？
4. 是否使用了 cPickle, dill, marshal 等其他反序列化库？

如果确认存在反序列化漏洞：
- 反序列化函数及数据来源
- 可能的利用链 (Gadget Chain)
- 攻击向量 (RCE、文件读写等)""",

    fix_prompt="""为以下反序列化漏洞生成安全修复代码：

要求：
1. 禁止反序列化不可信数据
2. 如需序列化，使用 JSON 等安全格式
3. yaml 使用 yaml.safe_load 替代 yaml.load
4. 如果必须使用 pickle，用 HMAC 签名验证数据完整性
5. 给出完整的修复前后对比代码""",

    test_payloads=[
        "cos\nsystem\n(S'id'\ntR.",     # pickle RCE payload
    ],

    reference_payloads=[
        "c__builtin__\neval\n(S'__import__(\"os\").system(\"id\")'\ntR.",
    ],

    references=[],
)
