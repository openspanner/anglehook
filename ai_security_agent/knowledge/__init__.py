"""漏洞知识库 — 统一导出所有漏洞类型"""
from typing import List
from .base import VulnerabilityPattern
from .sql_injection import SQL_INJECTION
from .xss import XSS
from .csrf import CSRF
from .rce import RCE
from .ssrf import SSRF
from .file_upload import FILE_UPLOAD
from .auth_bypass import AUTH_BYPASS
from .supply_chain import SUPPLY_CHAIN
from .deserialization import DESERIALIZATION
from .path_traversal import PATH_TRAVERSAL
from .crypto import CRYPTO
from .ai_security import PROMPT_INJECTION, AI_SUPPLY_CHAIN, SVG_INJECTION, AI_TOOL_ABUSE

def get_all_knowledge_modules() -> List[VulnerabilityPattern]:
    """返回所有漏洞知识模块"""
    return [
        SQL_INJECTION,
        XSS,
        CSRF,
        RCE,
        SSRF,
        FILE_UPLOAD,
        AUTH_BYPASS,
        SUPPLY_CHAIN,
        DESERIALIZATION,
        PATH_TRAVERSAL,
        CRYPTO,
        PROMPT_INJECTION,
        AI_SUPPLY_CHAIN,
        SVG_INJECTION,
        AI_TOOL_ABUSE,
    ]


def get_module_by_type(vuln_type: str) -> VulnerabilityPattern:
    """按漏洞类型名称查找知识模块"""
    for m in get_all_knowledge_modules():
        if m.vuln_type.lower() == vuln_type.lower():
            return m
    raise ValueError(f"Unknown vulnerability type: {vuln_type}")
