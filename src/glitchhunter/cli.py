"""CLI entry points for GlitchHunter."""

from __future__ import annotations

import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from .core.config import Config
from .report.exporter import write_all
from .scan.static import scan

console = Console()


@click.group()
@click.version_option()
def cli() -> None:
    """GlitchHunter — universal game security audit toolkit."""


@cli.command("scan")
@click.argument("target", type=click.Path(exists=True, file_okay=True, dir_okay=True, path_type=Path))
@click.option("--config", "config_path", type=click.Path(path_type=Path), default=None, help="Path to glitchhunter.yaml.")
@click.option("--report-dir", type=click.Path(path_type=Path), default=Path("reports"), help="Where to write reports.")
@click.option("--rules", "rules_path", type=click.Path(path_type=Path), default=None, help="Extra user rule pack.")
@click.option("--min-severity", type=click.Choice(["cosmetic", "progression", "economy", "gameplay", "rce"]), default=None)
def scan_cmd(target: Path, config_path: Path | None, report_dir: Path, rules_path: Path | None, min_severity: str | None) -> None:
    """Run static + asset scan over TARGET (file or directory)."""
    cfg = Config.load(config_path) if config_path else Config()
    if rules_path is not None:
        cfg.scan.rules_path = str(rules_path)

    console.rule(f"[bold]GlitchHunter scan[/] — {target}")
    ctx = scan(target, cfg)

    findings = ctx.findings
    if min_severity is not None:
        order = ["cosmetic", "progression", "economy", "gameplay", "rce"]
        min_idx = order.index(min_severity)
        findings = [f for f in findings if order.index(f.severity.value) >= min_idx]
        ctx.findings = findings

    _print_summary(ctx)
    _print_top_table(findings[:25])

    paths = write_all(ctx, report_dir)
    console.print()
    for k, p in paths.items():
        console.print(f"[bold]{k:>8}[/] → [link=file://{p.resolve()}]{p}[/]")


@cli.command("gui")
@click.option("--config", "config_path", type=click.Path(path_type=Path), default=None)
def gui_cmd(config_path: Path | None) -> None:
    """Launch the GlitchHunter PyQt6 GUI."""
    try:
        from .gui.app import run_gui
    except ImportError as exc:
        console.print(f"[red]PyQt6 not installed.[/] Run `pip install glitchhunter[gui]`.\n{exc}")
        sys.exit(2)
    cfg = Config.load(config_path) if config_path else Config()
    run_gui(cfg)


@cli.command("net")
@click.option("--config", "config_path", type=click.Path(path_type=Path), default=None)
@click.option("--seed-from", type=click.Path(path_type=Path), default=None, help="Reuse findings JSON to seed anomaly rules.")
def net_cmd(config_path: Path | None, seed_from: Path | None) -> None:
    """Start the live network monitor (mitmproxy + scapy)."""
    from .network.monitor import run_monitor

    cfg = Config.load(config_path) if config_path else Config()
    run_monitor(cfg, seed_from=seed_from)


def _print_summary(ctx) -> None:
    from collections import Counter

    sev = Counter(f.severity.value for f in ctx.findings)
    cat = Counter(f.category.value for f in ctx.findings)
    side = Counter(f.side.value for f in ctx.findings)
    console.print()
    console.print(
        f"[bold]{ctx.files_scanned}[/] files · "
        f"[bold]{ctx.bytes_scanned:,}[/] bytes · "
        f"[bold]{len(ctx.findings)}[/] findings"
    )
    console.print(f"by severity: {dict(sev)}")
    console.print(f"by category: {dict(cat)}")
    console.print(f"by side:     {dict(side)}")


def _print_top_table(findings) -> None:
    if not findings:
        console.print("\n[green]No findings.[/]")
        return
    t = Table(title="Top findings", show_lines=False, expand=False)
    t.add_column("Sev")
    t.add_column("Cat")
    t.add_column("Side")
    t.add_column("Where")
    t.add_column("Title")
    for f in findings:
        t.add_row(
            f"[bold]{f.severity.value}[/]",
            f.category.value,
            f.side.value,
            f"{f.location.path}:{f.location.line_start}",
            f.title[:60],
        )
    console.print(t)


def main() -> int:
    cli(standalone_mode=False)
    return 0


__all__ = ["cli", "gui_cmd", "main", "net_cmd", "scan_cmd"]
