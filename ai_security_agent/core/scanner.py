"""多类型资产扫描器 — 发现代码、图片、文档、AI技能等各类文件"""
import os
from pathlib import Path
from typing import List, Optional
from ..utils.code_extractor import get_language_from_extension
from ..utils.config import get_config
from .models import Asset

class Scanner:
    """多类型资产扫描器：递归发现代码 + 图片 + 文档 + AI技能文件 + AI生成文本"""

    CODE_EXTS = {
        ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go",
        ".php", ".rb", ".c", ".cpp", ".cs", ".swift", ".kt", ".rs",
        ".yaml", ".yml", ".toml", ".json", ".xml",
    }

    IMAGE_EXTS = {
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp",
        ".svg", ".ico", ".tiff", ".tif",
    }

    DOC_EXTS = {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
        ".txt", ".md", ".rst", ".csv", ".html", ".htm",
    }

    AI_SKILL_EXTS = {
        ".skill", ".agent", ".prompt", ".mdc", ".rules",
    }

    ALL_ASSET_EXTS = CODE_EXTS | IMAGE_EXTS | DOC_EXTS | AI_SKILL_EXTS

    def __init__(self, target_dir: str = None, scan_images: bool = False,
                 scan_docs: bool = False, scan_ai_skills: bool = False):
        config = get_config()
        self.target_dir = Path(target_dir or config.get("analysis", "target_dir", default=".")).resolve()
        self.max_size = config.get("analysis", "max_file_size_mb", default=10) * 1024 * 1024
        self.max_image_size = config.get("analysis", "max_image_size_mb", default=20) * 1024 * 1024
        self.exclude = set(config.get("analysis", "exclude_patterns", default=[]))
        self.scan_images = scan_images
        self.scan_docs = scan_docs
        self.scan_ai_skills = scan_ai_skills

    def scan(self) -> List[Asset]:
        """扫描目录，返回所有类型资产"""
        assets: List[Asset] = []
        for root, dirs, filenames in os.walk(self.target_dir):
            dirs[:] = [d for d in dirs if d not in self.exclude and not d.startswith(".")]

            for fname in filenames:
                filepath = os.path.join(root, fname)
                ext = os.path.splitext(fname)[1].lower()

                # 确定资产生成
                asset = self._process_file(filepath, fname, ext)
                if asset:
                    assets.append(asset)

        return assets

    def _process_file(self, filepath: str, fname: str, ext: str) -> Optional[Asset]:
        """处理单个文件，返回 Asset 或 None"""
        try:
            file_size = os.path.getsize(filepath)
        except OSError:
            return None

        # 图片文件
        if ext in self.IMAGE_EXTS and self.scan_images:
            if file_size > self.max_image_size:
                return None
            return self._process_image(filepath, fname, ext)

        # 文档文件
        if ext in self.DOC_EXTS and self.scan_docs:
            if file_size > self.max_size:
                return None
            return self._process_document(filepath, fname, ext)

        # AI 技能文件
        if ext in self.AI_SKILL_EXTS and self.scan_ai_skills:
            if file_size > self.max_size:
                return None
            return self._process_ai_skill(filepath, fname, ext)

        # 代码文件
        if ext in self.CODE_EXTS:
            if file_size > self.max_size:
                return None
            return self._process_code(filepath, fname, ext)

        return None

    def _process_code(self, filepath: str, fname: str, ext: str) -> Optional[Asset]:
        try:
            with open(filepath, "r", encoding="utf-8-sig", errors="ignore") as f:
                content = f.read()
        except Exception:
            return None
        if not content.strip():
            return None
        language = get_language_from_extension(filepath)
        return Asset(path=filepath, asset_type="code", language=language,
                     content=content, lines=content.split("\n"))

    def _process_image(self, filepath: str, fname: str, ext: str) -> Optional[Asset]:
        try:
            with open(filepath, "rb") as f:
                data = f.read()
        except Exception:
            return None
        if not data:
            return None
        lang = ext.lstrip(".")
        # SVG 是文本格式，也要读取文本内容
        content = ""
        if ext == ".svg":
            try:
                content = data.decode("utf-8", errors="ignore")
            except Exception:
                pass
        return Asset(path=filepath, asset_type="image", language=lang,
                     binary_data=data, content=content,
                     metadata={"size_bytes": len(data)})

    def _process_document(self, filepath: str, fname: str, ext: str) -> Optional[Asset]:
        lang = ext.lstrip(".")
        content = ""
        binary_data = None

        # 纯文本文件
        if ext in {".txt", ".md", ".rst", ".csv", ".html", ".htm"}:
            try:
                with open(filepath, "r", encoding="utf-8-sig", errors="ignore") as f:
                    content = f.read()
            except Exception:
                return None
        else:
            # 二进制文档 (PDF, DOCX等)
            try:
                with open(filepath, "rb") as f:
                    binary_data = f.read()
            except Exception:
                return None
            if not binary_data:
                return None

        if not content and not binary_data:
            return None

        return Asset(path=filepath, asset_type="document", language=lang,
                     content=content, binary_data=binary_data,
                     metadata={"size_bytes": len(binary_data) if binary_data else len(content)})

    def _process_ai_skill(self, filepath: str, fname: str, ext: str) -> Optional[Asset]:
        try:
            with open(filepath, "r", encoding="utf-8-sig", errors="ignore") as f:
                content = f.read()
        except Exception:
            return None
        if not content.strip():
            return None
        return Asset(path=filepath, asset_type="ai_skill", language=ext.lstrip("."),
                     content=content, lines=content.split("\n"))
