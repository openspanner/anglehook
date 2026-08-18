"""供应链漏洞知识库"""
from .base import VulnerabilityPattern

SUPPLY_CHAIN = VulnerabilityPattern(
    vuln_type="Supply Chain Vulnerability",
    severity="Medium",
    cwe_id="CWE-1104",
    description="依赖的第三方库存在已知漏洞、被篡改、或来源不可信。",

    # 原正则匹配的是 pickle/hashlib/yaml 等“不安全库用法”，语义与“供应链漏洞”不符，
    # 且与反序列化/弱加密知识库重复，会产生误分类。供应链检测由 DependencyScanner 负责。
    patterns=[],

    sink_patterns={},

    detection_prompt="""分析以下项目是否存在供应链安全风险：

1. 依赖库版本是否过旧？是否存在已知 CVE？
2. 是否使用了已废弃或不再维护的库？
3. 依赖来源是否可信 (官方仓库 vs 第三方)？
4. 是否有锁文件 (package-lock.json, Pipfile.lock, go.sum)？
5. 是否引入了不必要的依赖？

如果确认存在供应链风险：
- 列出有风险的依赖及对应 CVE
- 攻击影响范围""",

    fix_prompt="""为以下供应链风险提供修复建议：

1. 升级到安全版本
2. 移除不必要的依赖
3. 使用官方源而非第三方源
4. 定期运行依赖扫描 (pip-audit, npm audit, OWASP Dependency-Check)""",

    test_payloads=[],

    reference_payloads=[],

    references=[],
)
