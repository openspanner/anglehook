"""CLI 入口 — 命令行接口"""
import os
import sys
from pathlib import Path
import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from .core.orchestrator import Orchestrator

# Windows 控制台默认可能非 UTF-8，强制 UTF-8 以便正确输出 emoji 摘要
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

console = Console()

def _risk_level_en(level: str) -> str:
    """把中文风险等级映射为英文大写，用于最终摘要输出"""
    mapping = {"严重": "CRITICAL", "高": "HIGH", "中": "MEDIUM", "低": "LOW", "极低": "NONE"}
    return mapping.get(level, level.upper())

@click.group()
@click.version_option(version="1.0.0")
def cli():
    """AngleHook — AI 驱动的代码漏洞审计工具"""
    pass

@cli.command()
@click.argument("target", default=".", type=click.Path(exists=True))
@click.option("--no-ai", is_flag=True, help="禁用 AI 分析，仅使用静态规则")
@click.option("--format", "-f", type=click.Choice(["html", "markdown", "json"]),
              default="html", help="报告输出格式")
@click.option("--output", "-o", type=click.Path(), help="输出目录")
def scan(target: str, no_ai: bool, format: str, output: str):
    """扫描目标目录，检测安全漏洞

    TARGET: 要扫描的目录路径 (默认当前目录)
    """
    target_path = Path(target).resolve()

    console.print(Panel.fit(
        "[bold cyan]AngleHook[/bold cyan] — 漏洞审计分析",
        subtitle=f"目标: {target_path}"
    ))

    # 先应用命令行覆盖，确保报告生成器读取到正确的输出格式/目录
    if format:
        from .utils.config import get_config
        get_config().set("report", "format", value=format)
    if output:
        from .utils.config import get_config
        get_config().set("report", "output_dir", value=output)

    # 实例化调度器
    orch = Orchestrator(str(target_path), enable_ai=not no_ai)

    try:
        report = orch.run()

        # 打印最终摘要
        risk_level = _risk_level_en(report.risk_level)
        console.print(f"\n项目风险：[bold red]{risk_level}[/bold red]")
        console.print(f"发现问题：[bold]{report.total_findings}[/bold]")
        console.print(f"🔴 Critical  {report.critical_count}")
        console.print(f"🟠 High      {report.high_count}")
        console.print(f"🟡 Medium    {report.medium_count}")
        console.print(f"🔵 Low/Info  {report.low_count + report.info_count}")
        console.print(f"\n[green]报告已生成:[/green] {orch.report_generator.output_dir}")

    except KeyboardInterrupt:
        console.print("\n[yellow]扫描已取消[/yellow]")
        sys.exit(1)
    except Exception as e:
        console.print(f"\n[red]错误:[/red] {e}")
        sys.exit(1)


@cli.command()
@click.argument("target", default=".", type=click.Path(exists=True))
@click.option("--max", "-m", default=3, type=int, help="每轮最多修复的漏洞数 (默认 3)")
@click.option("--iterations", "-i", default=3, type=int, help="修复闭环最大迭代轮数 (默认 3)")
def repair(target: str, max: int, iterations: int):
    """自动修复扫描发现的高危漏洞 (AI Coding Repair Agent，扫描→修复→重扫迭代闭环)"""
    from .repair import RepairAgent

    target_path = Path(target).resolve()
    console.print(Panel.fit(
        "[bold cyan]AI Repair Agent[/bold cyan] — 自动修复闭环",
        subtitle=f"目标: {target_path}"
    ))

    agent = RepairAgent(str(target_path))
    results = agent.repair_loop(max_iterations=iterations, max_per_round=max)

    if not results:
        console.print("[green]未发现需要修复的高危漏洞[/green]")
        return

    table = Table(title="修复结果", show_header=True, header_style="bold")
    table.add_column("漏洞", style="cyan")
    table.add_column("Before", justify="right")
    table.add_column("After", justify="right", style="green")
    table.add_column("确认消失", justify="center")

    for result in results:
        table.add_row(
            result.title,
            str(result.before_score),
            str(result.after_score),
            "✓" if result.verified_fixed else "✗",
        )
        if result.diff:
            console.print(Panel(result.diff, title=f"Diff — {result.location}", border_style="yellow"))

    console.print(table)
    console.print("\n[green]修复完成[/green] — 原始文件已备份为 .bak")


@cli.command()
@click.argument("file_path", type=click.Path(exists=True))
def analyze_file(file_path: str):
    """分析单个文件"""
    from .core.models import SuspiciousPoint, Severity, Confidence
    from .analyzers.ai.llm_client import LLMClient
    from .analyzers.ai.code_understander import CodeUnderstander
    from .utils.code_extractor import get_language_from_extension

    path = Path(file_path).resolve()
    language = get_language_from_extension(str(path))

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()

    console.print(f"[cyan]分析文件:[/cyan] {path} ({language})")

    # 代码理解
    llm = LLMClient()
    understander = CodeUnderstander(llm)
    understanding = understander.understand(content, language)

    console.print(Panel(understanding, title="代码理解", border_style="green"))

@cli.command()
@click.option("--port", "-p", default=8000, type=int, help="Web 服务端口 (默认: 8000)")
@click.option("--no-browser", is_flag=True, help="不自动打开浏览器")
def web(port: int, no_browser: bool):
    """启动 Web Dashboard，可视化查看扫描过程"""
    import webbrowser
    import uvicorn

    if not no_browser:
        webbrowser.open(f"http://localhost:{port}")

    console.print(Panel.fit(
        "[bold cyan]AngleHook Dashboard[/bold cyan]",
        subtitle=f"地址: http://localhost:{port}"
    ))
    uvicorn.run("backend.main:app", host="127.0.0.1", port=port, log_level="info")

@cli.command()
@click.argument("target", default=".", type=click.Path(exists=True))
@click.option("--no-ai", is_flag=True, help="禁用 AI 深度分析，仅使用静态审计")
def gate(target: str, no_ai: bool):
    """AI Coding Agent 安全守门员 — 审计 AI 产出资产并判定 PASS/FAIL"""
    from .gatekeeper import AgentGatekeeper

    target_path = Path(target).resolve()
    console.print(Panel.fit(
        "[bold cyan]AI Coding Agent 安全守门员[/bold cyan]",
        subtitle=f"目标: {target_path}"
    ))

    gatekeeper = AgentGatekeeper(str(target_path), enable_ai=not no_ai)
    try:
        result = gatekeeper.audit()
    except KeyboardInterrupt:
        console.print("\n[yellow]审计已取消[/yellow]")
        sys.exit(1)
    except Exception as e:
        console.print(f"\n[red]错误:[/red] {e}")
        sys.exit(1)

    if result.verdict == "FAIL":
        console.print(Panel.fit("[bold red]FAIL[/bold red] — 存在高危风险，禁止放行",
                                border_style="red"))
    else:
        console.print(Panel.fit("[bold green]PASS[/bold green] — 未发现高危风险，允许放行",
                                border_style="green"))

    table = Table(title="守门员审计摘要", show_header=True, header_style="bold")
    table.add_column("指标", style="cyan")
    table.add_column("数值", justify="right")
    table.add_row("资产总数", str(result.total_assets))
    table.add_row("发现总数", str(len(result.findings)))
    table.add_row("[red]Critical[/red]", str(result.critical_count))
    table.add_row("[yellow]High[/yellow]", str(result.high_count))
    table.add_row("[orange3]Medium[/orange3]", str(result.medium_count))
    table.add_row("[green]Low[/green]", str(result.low_count))
    table.add_row("风险评分", f"{result.risk_score:.0f}/100")
    console.print(table)

    if result.findings:
        console.print("\n[bold]发现明细:[/bold]")
        color_map = {"Critical": "red", "High": "yellow", "Medium": "orange3",
                     "Low": "green", "Info": "cyan"}
        for f in result.findings[:50]:
            color = color_map.get(f.severity.value, "white")
            console.print(
                f"  [{color}]{f.severity.value}[/{color}] "
                f"[cyan]{f.category}[/cyan] {f.title} "
                f"— {os.path.basename(f.asset_path)}"
            )
        if len(result.findings) > 50:
            console.print(f"  ... 还有 {len(result.findings) - 50} 条")


@cli.command()
def version():
    """显示版本信息"""
    from . import __version__
    console.print(f"AngleHook v{__version__}")

def main():
    cli()

if __name__ == "__main__":
    main()
