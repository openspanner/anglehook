"""图片安全分析器 — EXIF元数据 / 隐写检测 / SVG注入 / 恶意载荷"""
import re
from typing import List
from dataclasses import dataclass, field
from ...core.models import Asset

@dataclass
class ImageFinding:
    """图片安全发现"""
    asset_path: str
    severity: str
    category: str
    title: str
    description: str
    evidence: str = ""
    remediation: str = ""


class ImageAnalyzer:
    """图片安全分析器"""

    # 危险 SVG 模式
    SVG_DANGEROUS = [
        (r"<script[\s>]", "Critical", "SVG Script Injection", "SVG 内嵌 script 标签，可执行任意 JavaScript"),
        (r"""on\w+\s*=\s*["']""", "High", "SVG Event Handler", "SVG 事件处理器可能被用于 XSS 攻击"),
        (r"javascript\s*:", "Critical", "SVG JavaScript URI", "javascript: URI 可执行恶意代码"),
        (r"<foreignObject[\s>]", "High", "SVG Foreign Object", "foreignObject 可嵌入外部 HTML/XHTML"),
        (r"<iframe[\s>]|<embed[\s>]|<object[\s>]", "High", "SVG Embedded Content", "SVG 嵌入外部内容，有内容注入风险"),
        (r"xlink:href\s*=\s*[\"']data:", "Medium", "SVG Data URI", "data: URI 可能包含 base64 编码的恶意内容"),
        (r"<use\s[^>]*href\s*=\s*[\"']#", "Low", "SVG Use Element", "use 元素引用可能被滥用"),
    ]

    # 图片元数据关键字
    METADATA_SENSITIVE = [
        "GPS", "latitude", "longitude", "geolocation",
        "serial", "device_id", "camera_model",
        "author", "creator", "username",
        "password", "secret", "token",
    ]

    def analyze(self, asset: Asset) -> List[ImageFinding]:
        """分析图片资产"""
        findings = []

        if asset.language == "svg":
            findings.extend(self._analyze_svg(asset))
        else:
            findings.extend(self._analyze_raster(asset))

        findings.extend(self._check_metadata(asset))
        findings.extend(self._check_steganography(asset))

        return findings

    def _analyze_svg(self, asset: Asset) -> List[ImageFinding]:
        """分析 SVG 文件"""
        findings = []
        if not asset.content:
            return findings

        for pattern, severity, category, desc in self.SVG_DANGEROUS:
            matches = re.findall(pattern, asset.content, re.IGNORECASE)
            if matches:
                findings.append(ImageFinding(
                    asset_path=asset.path,
                    severity=severity,
                    category=category,
                    title=desc,
                    description=f"在 SVG 中发现 {len(matches)} 处匹配: {matches[:3]}",
                    evidence=matches[0] if matches else "",
                    remediation="从 SVG 中移除脚本和事件处理器。使用内容安全策略限制内联脚本执行。",
                ))
                break  # SVG 只要有一个危险模式就报告最严重那个

        return findings

    def _analyze_raster(self, asset: Asset) -> List[ImageFinding]:
        """分析光栅图片 (PNG, JPG 等)"""
        findings = []
        data = asset.binary_data
        if not data:
            return findings

        # 检查 PNG 文件末尾是否附加了额外数据 (隐写/载荷)
        if asset.language == "png" and data[:8] == b"\x89PNG\r\n\x1a\n":
            # PNG IEND 标记
            iend_pos = data.rfind(b"IEND")
            if iend_pos > 0:
                extra = data[iend_pos + 8:]  # IEND chunk = 4B length + 4B type + 4B CRC
                if len(extra) > 0:
                    # 检查是否包含可执行代码
                    text_preview = ""
                    try:
                        text_preview = extra[:200].decode("utf-8", errors="ignore")
                    except Exception:
                        pass

                    has_code = any(
                        keyword in text_preview.lower()
                        for keyword in ["<script", "eval(", "exec(", "system(", "<?php", "#!/"]
                    )

                    if has_code:
                        findings.append(ImageFinding(
                            asset_path=asset.path,
                            severity="Critical",
                            category="Steganography / Malicious Payload",
                            title="PNG 文件末尾包含可执行代码",
                            description=f"PNG IEND 后检测到 {len(extra)} bytes 附加数据，疑似隐写载荷或恶意注入。",
                            evidence=text_preview[:200],
                            remediation="检查文件的来源，不要执行或渲染来源不明的图片。使用 stegdetect 等工具进一步分析。",
                        ))
                    elif len(extra) > 100:
                        findings.append(ImageFinding(
                            asset_path=asset.path,
                            severity="Medium",
                            category="Suspicious Appended Data",
                            title=f"PNG 文件末尾附加了 {len(extra)} bytes 额外数据",
                            description="IEND 块后不应有额外数据，可能是隐写术或信息隐藏。",
                            evidence=text_preview[:100],
                            remediation="使用 binwalk 或 strings 命令进一步检查隐藏内容。",
                        ))

        return findings

    def _check_metadata(self, asset: Asset) -> List[ImageFinding]:
        """检查图片元数据中的敏感信息"""
        findings = []
        data = asset.binary_data
        if not data:
            return findings

        try:
            text = data[:4096].decode("utf-8", errors="ignore")
        except Exception:
            text = ""

        for keyword in self.METADATA_SENSITIVE:
            if keyword.lower() in text.lower():
                findings.append(ImageFinding(
                    asset_path=asset.path,
                    severity="Low",
                    category="Metadata Leak",
                    title=f"图片元数据可能包含敏感信息: '{keyword}'",
                    description=f"检测到元数据关键字 '{keyword}'，可能泄露隐私或设备信息。",
                    remediation="在上传/分享图片前清除 EXIF 元数据 (使用 exiftool -all= 或在线工具)。",
                ))
                break

        return findings

    def _check_steganography(self, asset: Asset) -> List[ImageFinding]:
        """基础隐写检测"""
        findings = []
        data = asset.binary_data
        if not data:
            return findings

        # 异常大的图片
        if len(data) > 20 * 1024 * 1024:
            findings.append(ImageFinding(
                asset_path=asset.path,
                severity="Low",
                category="Large Image",
                title=f"图片文件异常大 ({len(data) / 1024 / 1024:.1f} MB)",
                description="超大图片文件可能包含隐藏数据。",
                remediation="检查图片实际分辨率是否与文件大小匹配。",
            ))

        return findings
