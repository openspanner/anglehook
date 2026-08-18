"""报告生成器 — 输出 HTML / Markdown / JSON 格式报告"""
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Optional
from jinja2 import Environment
from ..core.models import AuditReport
from ..utils.config import get_config

class ReportGenerator:
    """
    报告生成器。
    支持 HTML、Markdown、JSON 三种输出格式。
    """

    def __init__(self):
        config = get_config()
        self.format = config.get("report", "format", default="html")
        self.output_dir = Path(config.get("report", "output_dir", default="./reports"))
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(self, report: AuditReport, project_graph=None) -> str:
        """生成报告并保存到文件"""
        if self.format == "html":
            content = self._generate_html(report, project_graph)
            ext = "html"
        elif self.format == "markdown":
            content = self._generate_markdown(report, project_graph)
            ext = "md"
        else:
            content = self._generate_json(report, project_graph)
            ext = "json"

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"security_audit_{timestamp}.{ext}"
        filepath = self.output_dir / filename

        with open(filepath, "w", encoding="utf-8") as f:
            f.write(content)

        return str(filepath)

    @staticmethod
    def _project_data(project_graph):
        if project_graph is None:
            return None
        return {
            "summary": project_graph.summary(),
            "tree": project_graph.render_tree(),
            "apis": project_graph.apis,
            "dependencies": project_graph.dependencies,
        }

    @staticmethod
    def _display_path(file_path: str, target: str) -> str:
        """将绝对路径转为相对扫描目标的路径，避免暴露用户本地目录"""
        try:
            return os.path.relpath(file_path, os.path.abspath(target))
        except (ValueError, TypeError):
            return file_path

    def _generate_html(self, report: AuditReport, project_graph=None) -> str:
        project = self._project_data(project_graph)
        template = Environment(autoescape=True).from_string("""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AngleHook - AI 代码审计报告</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#0d1117;color:#c9d1d9;padding:40px 20px}
.container{max-width:960px;margin:0 auto}
h1{font-size:28px;color:#58a6ff;margin-bottom:8px}
.meta{color:#8b949e;font-size:14px;margin-bottom:24px}
.summary{display:flex;gap:16px;margin-bottom:32px;flex-wrap:wrap}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px 24px;min-width:130px;text-align:center}
.card .num{font-size:32px;font-weight:700}
.card .label{font-size:12px;color:#8b949e;margin-top:4px}
.critical .num{color:#f85149}
.high .num{color:#d2991d}
.medium .num{color:#d2a100}
.low .num{color:#3fb950}
.finding{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:24px;margin-bottom:20px}
.finding h3{font-size:18px;margin-bottom:8px}
.severity{display:inline-block;padding:2px 10px;border-radius:12px;font-size:12px;font-weight:600;margin-right:8px}
.sev-critical{background:#f851491a;color:#f85149;border:1px solid #f8514940}
.sev-high{background:#d2991d1a;color:#d2991d;border:1px solid #d2991d40}
.sev-medium{background:#d2a1001a;color:#d2a100;border:1px solid #d2a10040}
.sev-low{background:#3fb9501a;color:#3fb950;border:1px solid #3fb95040}
.cwe{display:inline-block;padding:2px 10px;border-radius:12px;font-size:12px;background:#1f6feb1a;color:#58a6ff;border:1px solid #1f6feb40}
.section{margin-top:20px}
.section h4{font-size:14px;color:#58a6ff;margin-bottom:8px;border-bottom:1px solid #21262d;padding-bottom:4px}
pre{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:16px;overflow-x:auto;font-size:13px}
code{font-family:'JetBrains Mono','Fira Code',monospace}
.notes li{color:#8b949e;font-size:13px;margin:4px 0 4px 20px}
.footer{text-align:center;color:#484f58;font-size:12px;margin-top:40px;padding-top:20px;border-top:1px solid #21262d}
</style>
</head>
<body>
<div class="container">
<h1>AngleHook - AI 代码审计报告</h1>
<div class="meta">
  扫描目标: {{ report.target }} &nbsp;|&nbsp;
  扫描时间: {{ now.strftime('%Y-%m-%d %H:%M:%S') }} &nbsp;|&nbsp;
  用时: {{ report.scan_duration_seconds }}s
</div>
{% if project %}
<div style="background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px 24px;margin-bottom:24px">
  <div style="font-size:14px;color:#58a6ff;margin-bottom:8px">项目理解 (Project Graph)</div>
  <div style="color:#8b949e;font-size:13px;margin-bottom:8px">
    文件 {{ project.summary.files }} · 函数 {{ project.summary.functions }} · 类 {{ project.summary.classes }} · API {{ project.summary.apis }} · 数据库 {{ project.summary.databases }} · 依赖 {{ project.summary.dependencies }}
  </div>
  {% if project.tree %}
  <pre style="background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:12px;overflow-x:auto;margin:0 0 8px 0"><code>{{ project.tree }}</code></pre>
  {% endif %}
  {% if project.apis %}
  <div style="margin-top:8px;color:#8b949e;font-size:13px">API 端点:</div>
  <ul class="notes">
    {% for a in project.apis %}
    <li>{{ a.method }} {{ a.path }} — {{ relpath(a.file_path) }}:{{ a.line }}</li>
    {% endfor %}
  </ul>
  {% endif %}
  {% if project.dependencies %}
  <div style="margin-top:8px;color:#8b949e;font-size:13px">依赖 ({{ project.dependencies|length }}):</div>
  <ul class="notes">
    {% for d in project.dependencies[:20] %}
    <li>{{ d.name }}{% if d.version %} {{ d.version }}{% endif %}</li>
    {% endfor %}
  </ul>
  {% endif %}
</div>
{% endif %}
<div style="background:#161b22;border:1px solid #30363d;border-left:4px solid #58a6ff;border-radius:8px;padding:16px 24px;margin-bottom:24px">
  <div style="font-size:14px;color:#58a6ff;margin-bottom:4px">可靠性结论</div>
  <div style="font-size:16px">{{ report.reliability_verdict }}</div>
  <div style="font-size:12px;color:#8b949e;margin-top:4px">风险评分 {{ report.overall_risk }}/100 · 项目安全评分 {{ report.security_score }}/100 · {{ report.risk_level }} · 去重 {{ report.deduplicated_count }} 条</div>
</div>
<div class="summary">
  <div class="card critical"><div class="num">{{ report.critical_count }}</div><div class="label">Critical</div></div>
  <div class="card high"><div class="num">{{ report.high_count }}</div><div class="label">High</div></div>
  <div class="card medium"><div class="num">{{ report.medium_count }}</div><div class="label">Medium</div></div>
  <div class="card low"><div class="num">{{ report.low_count }}</div><div class="label">Low</div></div>
  <div class="card"><div class="num">{{ report.info_count }}</div><div class="label">Info</div></div>
  <div class="card"><div class="num">{{ report.security_score }}</div><div class="label">Security / 100</div></div>
  <div class="card"><div class="num">{{ report.total_files }}</div><div class="label">Files</div></div>
</div>
{% if report.category_scores %}
<div style="background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px 24px;margin-bottom:24px">
  <div style="font-size:14px;color:#58a6ff;margin-bottom:12px">评分维度</div>
  {% for name, score in report.category_scores.items() %}
  <div style="margin-bottom:8px">
    <div style="display:flex;justify-content:space-between;font-size:13px;color:#c9d1d9">
      <span>{{ name }}</span><span>{{ score }}</span>
    </div>
    <div style="background:#21262d;border-radius:4px;height:8px;margin-top:2px">
      <div style="background:#58a6ff;height:8px;border-radius:4px;width:{{ score }}%"></div>
    </div>
  </div>
  {% endfor %}
</div>
{% endif %}

{% for f in report.findings %}
<div class="finding">
  <h3>
    <span class="severity sev-{{ f.severity.value.lower() }}">{{ f.severity.value }}</span>
    <span class="cwe" title="{{ f.cwe_description }}">{{ f.cwe_id }}{% if f.cwe_name %} · {{ f.cwe_name }}{% endif %}</span>
    {{ f.vulnerability_type }}
  </h3>
  <div style="color:#8b949e;font-size:13px;margin:8px 0">
    文件: {{ relpath(f.file_path) }}:{{ f.line_no }} &nbsp;|&nbsp; CVSS {{ f.cvss_score }} &nbsp;|&nbsp; Risk {{ f.risk_score }}
  </div>

  {% if f.vulnerable_code %}
  <div class="section">
    <h4>漏洞代码</h4>
    <pre><code>{{ f.vulnerable_code }}</code></pre>
  </div>
  {% endif %}

  {% if f.attack_path %}
  <div class="section">
    <h4>攻击路径</h4>
    {% for step in f.attack_path.steps %}
    <p>{{ step.step_no }}. {{ step.description }}</p>
    {% endfor %}
    {% if f.attack_path.payload_example %}
    <pre><code>{{ f.attack_path.payload_example }}</code></pre>
    {% endif %}
  </div>
  {% endif %}

  {% if f.ai_analysis %}
  <div class="section">
    <h4>AI 分析</h4>
    <p>{{ f.ai_analysis }}</p>
  </div>
  {% endif %}

  {% if f.fix_suggestion %}
  <div class="section">
    <h4>修复建议</h4>
    <p>{{ f.fix_suggestion.description }}</p>
    {% if f.fix_suggestion.safe_code %}
    <pre><code>{{ f.fix_suggestion.safe_code }}</code></pre>
    {% endif %}
    {% if f.fix_suggestion.additional_notes %}
    <ul class="notes">
      {% for note in f.fix_suggestion.additional_notes %}
      <li>{{ note }}</li>
      {% endfor %}
    </ul>
    {% endif %}
  </div>
  {% endif %}

  {% if f.dynamic_verified %}
  <div style="margin-top:8px;color:#3fb950;font-size:12px">✓ 动态验证通过 — 漏洞确认可利用</div>
  {% endif %}
</div>
{% endfor %}

<div class="footer">
  AngleHook v1.0 &mdash; 仅供安全审计和教育目的使用
</div>
</div>
</body>
</html>""")
        return template.render(report=report, now=datetime.now(), project=project,
                               relpath=lambda p: self._display_path(p, report.target))

    def _generate_markdown(self, report: AuditReport, project_graph=None) -> str:
        project = self._project_data(project_graph)
        lines = [
            f"# AngleHook - AI 代码审计报告",
            f"",
            f"**目标**: {report.target}  ",
            f"**时间**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ",
            f"**文件数**: {report.total_files} | **漏洞数**: {report.total_findings} | **用时**: {report.scan_duration_seconds}s",
            f"**可靠性结论**: {report.reliability_verdict}  ",
            f"**风险评分**: {report.overall_risk}/100 | **项目安全评分**: {report.security_score}/100 ({report.risk_level}) | **去重**: {report.deduplicated_count} 条",
            f"",
        ]

        if report.category_scores:
            lines.append("## 评分维度")
            lines.append("")
            lines.append("| 维度 | 评分 |")
            lines.append("|------|------|")
            for name, score in report.category_scores.items():
                lines.append(f"| {name} | {score} |")
            lines.append("")

        if project:
            s = project["summary"]
            lines.extend([
                f"## 项目理解 (Project Graph)",
                f"",
                f"- 文件 {s['files']} · 函数 {s['functions']} · 类 {s['classes']} · API {s['apis']} · 数据库 {s['databases']} · 依赖 {s['dependencies']}",
                f"",
            ])
            if project["tree"]:
                lines.extend(["```", project["tree"], "```", ""])
            if project["apis"]:
                lines.append("**API 端点**:")
                for a in project["apis"]:
                    lines.append(f"- `{a.method} {a.path}` — {self._display_path(a.file_path, report.target)}:{a.line}")
                lines.append("")
            if project["dependencies"]:
                lines.append(f"**依赖** ({len(project['dependencies'])}):")
                for d in project["dependencies"][:20]:
                    lines.append(f"- {d.name} {d.version}".rstrip())
                lines.append("")

        lines.extend([
            f"| Critical | High | Medium | Low | Info |",
            f"|----------|------|--------|-----|------|",
            f"| {report.critical_count} | {report.high_count} | {report.medium_count} | {report.low_count} | {report.info_count} |",
            f"",
            f"---",
            f"",
        ])

        for i, f in enumerate(report.findings, 1):
            lines.extend([
                f"## {i}. [{f.severity.value}] {f.vulnerability_type}",
                f"",
                f"- **CWE**: {f.cwe_id}" + (f" ({f.cwe_name})" if f.cwe_name else ""),
                f"- **CVSS**: {f.cvss_score}",
                f"- **文件**: `{self._display_path(f.file_path, report.target)}:{f.line_no}`",
                f"- **置信度**: {f.confidence.value}",
                f"- **动态验证**: {'✓ 已确认可利用' if f.dynamic_verified else '未验证'}",
                f"- **风险分**: {f.risk_score}/100",
                f"",
            ])

            if f.vulnerable_code:
                lines.extend([
                    f"### 漏洞代码",
                    f"",
                    f"```{f.file_path.split('.')[-1]}",
                    f.vulnerable_code,
                    f"```",
                    f"",
                ])

            if f.attack_path:
                lines.append("### 攻击路径")
                for step in f.attack_path.steps:
                    lines.append(f"{step.step_no}. {step.description}")
                if f.attack_path.payload_example:
                    lines.extend(["", "**POC**:", f"```", f.attack_path.payload_example, f"```"])
                lines.append("")

            if f.fix_suggestion:
                lines.append("### 修复建议")
                lines.append(f.fix_suggestion.description)
                if f.fix_suggestion.safe_code:
                    lines.extend(["", "**安全代码**:", f"```", f.fix_suggestion.safe_code, f"```"])
                lines.append("")

            lines.extend(["---", ""])

        return "\n".join(lines)

    def _generate_json(self, report: AuditReport, project_graph=None) -> str:
        project = self._project_data(project_graph)
        findings = []
        for f in report.findings:
            findings.append({
                "id": f.id,
                "title": f.title,
                "vulnerability_type": f.vulnerability_type,
                "cwe_id": f.cwe_id,
                "cwe_name": f.cwe_name,
                "cwe_description": f.cwe_description,
                "severity": f.severity.value,
                "cvss_score": f.cvss_score,
                "confidence": f.confidence.value,
                "dynamic_verified": f.dynamic_verified,
                "risk_score": f.risk_score,
                "file_path": self._display_path(f.file_path, report.target),
                "line_no": f.line_no,
                "vulnerable_code": f.vulnerable_code,
                "attack_path": {
                    "steps": [{"step_no": s.step_no, "description": s.description} for s in f.attack_path.steps]
                } if f.attack_path else None,
                "fix_suggestion": {
                    "description": f.fix_suggestion.description,
                    "safe_code": f.fix_suggestion.safe_code,
                } if f.fix_suggestion else None,
            })

        project_json = None
        if project:
            project_json = {
                "summary": project["summary"],
                "tree": project["tree"],
                "apis": [
                    {"method": a.method, "path": a.path, "file_path": self._display_path(a.file_path, report.target),
                     "line": a.line, "handler": a.handler} for a in project["apis"]
                ],
                "dependencies": [
                    {"name": d.name, "version": d.version, "source": d.source}
                    for d in project["dependencies"]
                ],
            }

        return json.dumps({
            "target": report.target,
            "scan_time": datetime.now().isoformat(),
            "total_files": report.total_files,
            "total_findings": report.total_findings,
            "overall_risk": report.overall_risk,
            "security_score": report.security_score,
            "risk_level": report.risk_level,
            "reliability_verdict": report.reliability_verdict,
            "deduplicated_count": report.deduplicated_count,
            "category_scores": report.category_scores,
            "project_graph": project_json,
            "severity_counts": {
                "critical": report.critical_count,
                "high": report.high_count,
                "medium": report.medium_count,
                "low": report.low_count,
                "info": report.info_count,
            },
            "findings": findings,
        }, indent=2, ensure_ascii=False)
