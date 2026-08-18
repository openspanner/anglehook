"""配置加载模块"""
import os
import re
from pathlib import Path
from typing import Any
import yaml

def _load_env_file():
    """加载项目根目录的 .env 文件到环境变量（已存在的环境变量优先）。"""
    env_path = Path(__file__).parent.parent.parent / ".env"
    if not env_path.exists():
        return
    with open(env_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            if key and key not in os.environ:
                os.environ[key] = value

class Config:
    """全局配置管理"""

    def __init__(self, config_path: str = None):
        _load_env_file()
        if config_path is None:
            config_path = Path(__file__).parent.parent / "config.yaml"
        self._data = self._load(config_path)

    def _load(self, path: str) -> dict:
        with open(path, "r", encoding="utf-8") as f:
            raw = f.read()
        raw = self._resolve_env(raw)
        return yaml.safe_load(raw)

    @staticmethod
    def _resolve_env(raw: str) -> str:
        """替换 ${ENV_VAR} 为环境变量值"""

        def _replace(match):
            var = match.group(1)
            return os.environ.get(var, "")

        return re.sub(r"\$\{(\w+)\}", _replace, raw)

    def get(self, *keys: str, default: Any = None) -> Any:
        """通过点分隔路径获取配置值，如 config.get('llm', 'model')"""
        node = self._data
        for key in keys:
            if isinstance(node, dict):
                node = node.get(key)
            else:
                return default
            if node is None:
                return default
        return node

    def set(self, *keys: str, value: Any = None):
        """通过点分隔路径设置配置值，如 config.set('report', 'format', value='markdown')"""
        node = self._data
        for key in keys[:-1]:
            node = node.setdefault(key, {})
        node[keys[-1]] = value

    @property
    def data(self) -> dict:
        return self._data

# 全局单例
_config_instance: Config = None

def get_config() -> Config:
    global _config_instance
    if _config_instance is None:
        _config_instance = Config()
    return _config_instance
