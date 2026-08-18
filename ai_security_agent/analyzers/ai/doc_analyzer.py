"""文档安全分析器 — 宏检测 / 嵌入对象 / 恶意链接 / 钓鱼内容"""
import re
from typing import List
from dataclasses import dataclass

@dataclass
class DocFinding:
    """文档安全发现"""
    asset_path: str
    severity: str
    category: str
    title: str
    description: str
    evidence: str = ""
    remediation: str = ""


class DocumentAnalyzer:
    """文档安全分析器 — 支持 PDF, DOCX, XLSX, PPTX, HTML 等"""

    # 可疑 URL 模式
    SUSPICIOUS_URLS = [
        r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",  # IP 地址 URL
        r"https?://[^/\s]*@",  # URL 中包含 @ (钓鱼重定向)
        r"https?://[^/\s]*\.(tk|ml|ga|cf|gq)\b",  # 免费可疑顶级域名
        r"data:text/html.*<script",  # data URI 包含脚本
    ]

    # 嵌入对象关键字
    EMBED_KEYWORDS = [
        b"vbaProject.bin",    # VBA 宏
        b"VBA", b"Macro",     # 宏相关
        b"OLE",               # OLE 对象
        b"ActiveMime",        # 旧版 Office 漏洞
        b"MSOffice",          # Office OLE
    ]

    def analyze(self, asset) -> List[DocFinding]:
        """分析文档资产"""
        findings = []

        ext = asset.language.lower()

        if ext in {"pdf"}:
            findings.extend(self._analyze_pdf(asset))
        elif ext in {"docx", "xlsx", "pptx", "docm", "xlsm"}:
            findings.extend(self._analyze_office(asset))
        elif ext in {"html", "htm"}:
            findings.extend(self._analyze_html(asset))
        elif ext in {"txt", "md", "rst", "csv"}:
            findings.extend(self._analyze_text(asset))

        findings.extend(self._check_urls(asset))
        findings.extend(self._check_obfuscation(asset))

        return findings

    def _analyze_pdf(self, asset) -> List[DocFinding]:
        """分析 PDF 文件"""
        findings = []
        data = asset.binary_data
        if not data:
            return findings

        # 检查 JavaScript
        if b"/JavaScript" in data or b"/JS " in data:
            findings.append(DocFinding(
                asset_path=asset.path,
                severity="Medium",
                category="PDF JavaScript",
                title="PDF 包含 JavaScript 代码",
                description="PDF 中嵌入 JavaScript 可被用于自动化攻击、信息窃取或漏洞利用。",
                remediation="以受限模式打开 PDF，禁用 JavaScript 执行，或使用 PDF 清理工具。",
            ))

        # 检查嵌入文件
        if b"/EmbeddedFile" in data:
            findings.append(DocFinding(
                asset_path=asset.path,
                severity="High",
                category="PDF Embedded File",
                title="PDF 包含嵌入文件",
                description="PDF 中嵌入了其他文件，可能包含恶意载荷。",
                remediation="不要提取或打开嵌入文件。使用 PDF 分析工具检查嵌入内容。",
            ))

        # 检查 Launch 动作
        if b"/Launch" in data:
            findings.append(DocFinding(
                asset_path=asset.path,
                severity="High",
                category="PDF Launch Action",
                title="PDF 包含 Launch 动作",
                description="/Launch 可自动执行外部程序，是常见的 PDF 攻击向量。",
                remediation="禁用 PDF 阅读器的 Launch 动作。",
            ))

        # 检查 OpenAction
        if b"/OpenAction" in data:
            findings.append(DocFinding(
                asset_path=asset.path,
                severity="Low",
                category="PDF OpenAction",
                title="PDF 设置了自动打开动作",
                description="OpenAction 会在打开 PDF 时自动触发，可能被用于钓鱼或自动化攻击。",
                remediation="检查 OpenAction 的目标是否为安全内容。",
            ))

        return findings

    def _analyze_office(self, asset) -> List[DocFinding]:
        """分析 Office 文档 (DOCX, XLSX 等)"""
        findings = []
        data = asset.binary_data
        if not data:
            return findings

        for keyword in self.EMBED_KEYWORDS:
            if keyword in data:
                if keyword == b"vbaProject.bin":
                    findings.append(DocFinding(
                        asset_path=asset.path,
                        severity="High",
                        category="VBA Macro",
                        title=f"Office 文档包含 VBA 宏 (vbaProject.bin)",
                        description="VBA 宏是常见的恶意代码传播载体，可执行任意系统命令。",
                        evidence=f"发现 {keyword.decode()}",
                        remediation="在信任来源前禁用宏。使用 Office 受保护视图打开。对宏代码进行审计。",
                    ))
                else:
                    findings.append(DocFinding(
                        asset_path=asset.path,
                        severity="Medium",
                        category="Office Embedded Object",
                        title=f"文档包含嵌入对象: {keyword.decode(errors='ignore')}",
                        description="嵌入的 OLE 对象或 ActiveX 控件可能包含恶意代码。",
                        remediation="检查嵌入对象来源，使用沙箱环境打开。",
                    ))

        return findings

    def _analyze_html(self, asset) -> List[DocFinding]:
        """分析 HTML 文件"""
        findings = []
        content = asset.content
        if not content:
            return findings

        patterns = [
            (r"<script[^>]*src\s*=\s*[\"']https?://", "High", "External Script",
             "HTML 引用了外部脚本，存在供应链攻击风险。"),
            (r"<iframe[^>]*src\s*=", "Medium", "Iframe",
             "HTML 包含 iframe，可能嵌入恶意内容或用于点击劫持。"),
            (r"eval\s*\(|document\.write\s*\(|innerHTML\s*=", "Medium", "Dynamic Code",
             "检测到动态代码执行模式 (eval, document.write, innerHTML)。"),
            (r"""onerror\s*=\s*|onload\s*=""", "Low", "Inline Event",
             "HTML 使用了内联事件处理器。"),
        ]

        for pattern, severity, category, desc in patterns:
            if re.search(pattern, content, re.IGNORECASE):
                findings.append(DocFinding(
                    asset_path=asset.path,
                    severity=severity,
                    category=category,
                    title=desc,
                    description=f"在 HTML 中检测到匹配: {pattern}",
                    remediation="使用内容安全策略 (CSP) 限制脚本来源。避免使用 eval 和内联事件。",
                ))
                break

        return findings

    def _analyze_text(self, asset) -> List[DocFinding]:
        """分析纯文本文档"""
        findings = []
        content = asset.content
        if not content:
            return findings

        # 检查疑似 API 密钥
        key_patterns = [
            (r"(?i)(api[_-]?key|api[_-]?secret|access[_-]?key)\s*[:=]\s*[\"']?\w{20,}[\"']?", "Critical", "API Key Leak",
             "文档中可能泄露了 API 密钥"),
            (r"(?i)(password|passwd|pwd)\s*[:=]\s*\S+", "High", "Password Leak",
             "文档中可能包含明文密码"),
            (r"(?i)(-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----)", "Critical", "Private Key Leak",
             "文档中包含私钥"),
            (r"(?i)(token|secret|credential)\s*[:=]\s*[\"']?\w{16,}[\"']?", "High", "Credential Leak",
             "文档中可能包含凭证信息"),
        ]

        for pattern, severity, category, desc in key_patterns:
            if re.search(pattern, content):
                findings.append(DocFinding(
                    asset_path=asset.path,
                    severity=severity,
                    category=category,
                    title=desc,
                    description=f"检测到敏感信息模式: {category}",
                    remediation="立即撤销泄露的密钥/密码。不要在文档中存储明文凭证。使用环境变量或密钥管理服务。",
                ))
                break

        return findings

    def _check_urls(self, asset) -> List[DocFinding]:
        """检查文档中的可疑 URL"""
        findings = []
        content = asset.content
        if not content:
            return findings

        for pattern in self.SUSPICIOUS_URLS:
            urls = re.findall(pattern, content, re.IGNORECASE)
            if urls:
                findings.append(DocFinding(
                    asset_path=asset.path,
                    severity="Medium",
                    category="Suspicious URL",
                    title=f"文档包含可疑 URL: {urls[0][:80]}",
                    description=f"发现 {len(urls)} 个可疑链接，可能是钓鱼或恶意重定向。",
                    evidence=str(urls[:3]),
                    remediation="不要点击可疑链接。验证 URL 的合法性。",
                ))
                break

        return findings

    def _check_obfuscation(self, asset) -> List[DocFinding]:
        """检查内容混淆"""
        findings = []
        content = asset.content
        if not content:
            return findings

        # base64 大段编码
        b64_matches = re.findall(r"[A-Za-z0-9+/]{100,}={0,2}", content)
        if len(b64_matches) > 3:
            findings.append(DocFinding(
                asset_path=asset.path,
                severity="Low",
                category="Base64 Obfuscation",
                title="文档包含大量 base64 编码内容",
                description=f"检测到 {len(b64_matches)} 段 base64 编码，可能用于混淆恶意载荷。",
                remediation="解码并检查 base64 内容的实际含义。",
            ))

        return findings
