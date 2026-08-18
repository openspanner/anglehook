"""动态沙箱 — Docker 隔离执行环境"""
import json
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Optional
from ...utils.logger import setup_logger

class Sandbox:
    """
    Docker 沙箱执行器。
    在隔离容器中运行目标代码并注入 payload 来验证漏洞是否可利用。
    """

    DEFAULT_IMAGE = "ai-security-sandbox:latest"

    def __init__(self, image: str = None, timeout: int = 30,
                 memory_limit: int = 256, network: str = "none"):
        self.image = image or self.DEFAULT_IMAGE
        self.timeout = timeout
        self.memory_limit = memory_limit
        self.network = network
        self.logger = setup_logger("ai_security_agent.sandbox")
        self._docker_available = self._check_docker()

    def _check_docker(self) -> bool:
        try:
            result = subprocess.run(
                ["docker", "version", "--format", "json"],
                capture_output=True, text=True, timeout=5,
            )
            return result.returncode == 0
        except Exception:
            return False

    def run_payload(self, code: str, payload: str,
                    language: str = "python") -> Dict:
        """
        在沙箱中注入 payload 并执行代码，返回执行结果。
        """
        if not self._docker_available:
            return {"success": False, "error": "Docker 不可用"}

        script = self._build_test_script(code, payload, language)
        code_flag = "-r" if language == "php" else "-c"

        try:
            result = subprocess.run([
                "docker", "run", "--rm",
                f"--memory={self.memory_limit}m",
                f"--network={self.network}",
                f"--cpus=1",
                "--cap-drop=ALL",
                "--security-opt", "no-new-privileges",
                "--pids-limit", "64",
                "--read-only",
                "--tmpfs", "/tmp",
                "--user", "65534:65534",
                self.image,
                language, code_flag, script,
            ], capture_output=True, text=True, timeout=self.timeout)

            return {
                "success": True,
                "exit_code": result.returncode,
                "stdout": result.stdout[:2000],
                "stderr": result.stderr[:2000],
                "vulnerable": self._check_exploitation(result),
            }
        except subprocess.TimeoutExpired:
            return {"success": False, "error": "执行超时"}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def run_fuzzing(self, target_file: Path, payloads: List[str],
                    language: str = "python") -> List[Dict]:
        """模糊测试：用多个 payload 测试目标代码"""
        if not target_file.exists():
            return []

        code = target_file.read_text(encoding="utf-8", errors="ignore")
        results = []

        for payload in payloads:
            self.logger.info(f"  Fuzzing with: {payload[:50]}...")
            result = self.run_payload(code, payload, language)
            result["payload"] = payload
            results.append(result)
            time.sleep(0.5)

        return results

    @staticmethod
    def _build_test_script(code: str, payload: str, language: str) -> str:
        """构造测试脚本 — 通过 base64 传递 payload，避免引号/换行注入"""
        import base64
        encoded = base64.b64encode(payload.encode("utf-8")).decode("ascii")
        if language == "python":
            return f"""import sys, base64
sys.argv = ['test', base64.b64decode('{encoded}').decode('utf-8')]
# === TARGET CODE ===
{code}
"""
        elif language == "php":
            return f"""<?php
$_payload = base64_decode('{encoded}');
$_GET['input'] = $_payload;
$_POST['input'] = $_payload;
// === TARGET CODE ===
{code}
"""
        return code

    @staticmethod
    def _check_exploitation(result: subprocess.CompletedProcess) -> bool:
        """检查执行结果是否表明漏洞利用成功"""
        indicators = [
            "root:", "admin", "uid=", "gid=",  # 命令执行输出
            "SQL syntax", "mysql_fetch", "sqlite",  # SQL 错误
            "passwd", "shadow",  # 文件读取
            "error in your SQL", "ORA-",  # 数据库错误
        ]
        combined = (result.stdout + result.stderr).lower()
        return any(ind.lower() in combined for ind in indicators)
