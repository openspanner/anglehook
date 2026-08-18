"""攻击模拟器 — 自动执行攻击路径并验证漏洞"""
from typing import Dict, List, Optional
from .planner import AttackPlanner
from .payloads.sqli_payloads import SQLI_PAYLOADS
from .payloads.xss_payloads import XSS_PAYLOADS
from .payloads.rce_payloads import RCE_PAYLOADS
from ..analyzers.dynamic.sandbox import Sandbox
from ..core.models import SuspiciousPoint, AttackPath
from ..utils.logger import setup_logger

class AttackSimulator:
    """
    AI 攻击模拟器。
    结合攻击路径规划和动态沙箱，自动验证漏洞的可利用性。
    """

    def __init__(self, sandbox: Sandbox = None):
        self.planner = AttackPlanner()
        self.sandbox = sandbox or Sandbox()
        self.logger = setup_logger("ai_security_agent.simulator")
        self._payload_map = {
            "SQL Injection": SQLI_PAYLOADS,
            "Cross-Site Scripting (XSS)": XSS_PAYLOADS,
            "Remote Code Execution": RCE_PAYLOADS,
        }

    def simulate(self, sp: SuspiciousPoint, code: str, language: str) -> Dict:
        """
        对可疑点执行完整的攻击模拟。
        返回模拟结果: {success, attack_path, findings}
        """
        # 1. 规划攻击路径
        attack_path = self.planner.plan(sp)

        # 2. 选择 payload
        payloads = self._get_payloads(sp.vulnerability_type)

        # 3. 动态验证
        results = []
        for category, plist in payloads.items():
            for payload in plist[:5]:  # 限制每个类别的测试数量
                self.logger.info(f"  测试 [{category}]: {payload[:80]}")
                try:
                    result = self.sandbox.run_payload(code, payload, language)
                    result["category"] = category
                    result["payload"] = payload
                    results.append(result)

                    if result.get("vulnerable"):
                        self.logger.info(f"  ✓ 漏洞确认: {category}")
                        break
                except Exception as e:
                    self.logger.warning(f"  测试失败: {e}")

        return {
            "success": any(r.get("vulnerable") for r in results),
            "attack_path": attack_path,
            "test_results": results,
        }

    def _get_payloads(self, vuln_type: str) -> Dict:
        """根据漏洞类型获取对应的 payload 集合"""
        return self._payload_map.get(vuln_type, {})
