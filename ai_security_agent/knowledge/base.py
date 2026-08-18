"""漏洞知识库基类 — 每种漏洞类型继承此类"""
from dataclasses import dataclass, field
from typing import List, Dict

@dataclass
class VulnerabilityPattern:
    """漏洞模式定义"""

    vuln_type: str              # "SQL Injection"
    severity: str               # "Critical" | "High" | "Medium" | "Low"
    cwe_id: str                 # "CWE-89"
    description: str            # 漏洞描述

    # 静态检测: 只检测危险模式 (source不在规则中体现，由污点追踪独立处理)
    patterns: List[str] = field(default_factory=list)
    # 危险函数名及其参数位置(从0开始), sink_type用于后续分类
    sink_patterns: Dict[str, Dict] = field(default_factory=dict)

    # AI 分析 prompt 模板
    detection_prompt: str = ""
    fix_prompt: str = ""

    # 用于动态验证的测试 payload
    test_payloads: List[str] = field(default_factory=list)

    # 用于攻击路径模拟的参考 payload
    reference_payloads: List[str] = field(default_factory=list)

    # 参考链接
    references: List[str] = field(default_factory=list)
