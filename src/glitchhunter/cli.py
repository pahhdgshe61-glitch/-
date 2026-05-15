"""CLI entry points for GlitchHunter.

The CLI is the smallest and most stable surface for everything the GUI does.
All subcommands accept ``--config`` so an existing project can pin its
settings in a ``.glitchhunter.yaml`` file and let CI run the same scan.
"""

from __future__ import annotations

import json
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


# ----- scan -----

@cli.command("scan")
@click.argument("target", type=click.Path(exists=True, file_okay=True, dir_okay=True, path_type=Path))
@click.option("--config", "config_path", type=click.Path(path_type=Path), default=None, help="Path to glitchhunter.yaml.")
@click.option("--report-dir", type=click.Path(path_type=Path), default=Path("reports"), help="Where to write reports.")
@click.option("--rules", "rules_path", type=click.Path(path_type=Path), default=None, help="Extra user rule pack.")
@click.option(
    "--min-severity",
    type=click.Choice(["cosmetic", "progression", "economy", "gameplay", "rce"]),
    default=None,
    help="Drop findings below this severity.",
)
@click.option(
    "--min-confidence",
    type=float,
    default=None,
    help="Drop findings below this confidence (0..1).",
)
@click.option("--aggressive/--no-aggressive", default=None, help="Run low-confidence rules too.")
@click.option("--source-only", is_flag=True, default=False, help="Skip decompile pass entirely.")
@click.option("--no-translate", is_flag=True, default=False, help="Skip the readable-rewrite translator.")
@click.option(
    "--binaries",
    "binaries_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Separate folder containing compiled binaries (decompiled into the scan tree).",
)
@click.option(
    "--exclude-category",
    "exclude_categories",
    multiple=True,
    help="Disable a whole category (repeatable).",
)
@click.option(
    "--exclude-rule",
    "exclude_rules",
    multiple=True,
    help="Disable a specific rule_id (repeatable).",
)
def scan_cmd(
    target: Path,
    config_path: Path | None,
    report_dir: Path,
    rules_path: Path | None,
    min_severity: str | None,
    min_confidence: float | None,
    aggressive: bool | None,
    source_only: bool,
    no_translate: bool,
    binaries_path: Path | None,
    exclude_categories: tuple[str, ...],
    exclude_rules: tuple[str, ...],
) -> None:
    """Run static + asset + (optional) decompile scan over TARGET."""
    cfg = Config.load_with_project(target, explicit=config_path)
    if rules_path is not None:
        cfg.scan.rules_path = str(rules_path)
    if min_confidence is not None:
        cfg.scan.suppression.min_confidence = float(min_confidence)
    if aggressive is not None:
        cfg.scan.suppression.aggressive_mode = bool(aggressive)
    if source_only:
        cfg.scan.source_only = True
        cfg.scan.decompile.enabled = False
    if no_translate:
        cfg.scan.decompile.translate = False
    if binaries_path is not None:
        cfg.scan.binaries_path = str(binaries_path)
    if exclude_categories:
        cfg.scan.suppression.disabled_categories = list(
            {*cfg.scan.suppression.disabled_categories, *exclude_categories}
        )
    if exclude_rules:
        cfg.scan.suppression.disabled_rules = list(
            {*cfg.scan.suppression.disabled_rules, *exclude_rules}
        )

    console.rule(f"[bold]GlitchHunter scan[/] — {target}")

    # Optional decompile pre-pass (binaries → readable source tree).
    decompile_summary: dict[str, object] | None = None
    if cfg.scan.decompile.enabled and not cfg.scan.source_only:
        decompile_summary = _maybe_decompile(target, cfg, binaries_path)

    ctx = scan(target, cfg)

    # Also fold in any binaries-folder findings if a separate path was given.
    if binaries_path is not None and binaries_path.exists():
        side_ctx = scan(binaries_path, cfg)
        ctx.findings.extend(side_ctx.findings)
        ctx.files_scanned += side_ctx.files_scanned
        ctx.bytes_scanned += side_ctx.bytes_scanned
        ctx.languages_seen.update(side_ctx.languages_seen)

    findings = ctx.findings
    if min_severity is not None:
        order = ["cosmetic", "progression", "economy", "gameplay", "rce"]
        min_idx = order.index(min_severity)
        findings = [f for f in findings if order.index(f.severity.value) >= min_idx]
        ctx.findings = findings

    _print_summary(ctx, decompile_summary)
    _print_top_table(findings[:25])

    paths = write_all(ctx, report_dir)
    console.print()
    for k, p in paths.items():
        console.print(f"[bold]{k:>8}[/] → [link=file://{p.resolve()}]{p}[/]")


def _maybe_decompile(target: Path, cfg: Config, binaries_path: Path | None) -> dict[str, object] | None:
    """Run the batch decompile step if anything in ``target`` looks like a binary."""
    from .decompile.batch import decompile_folder, discover_binaries

    candidates_root = binaries_path if binaries_path is not None else target
    if not candidates_root.exists():
        return None

    binaries = discover_binaries(candidates_root)
    if not binaries:
        return None

    out_dir = Path(cfg.scan.decompile.output_dir)
    console.print(
        f"[bold]decompile[/]: {len(binaries)} binar{'y' if len(binaries) == 1 else 'ies'} → {out_dir}"
    )
    result = decompile_folder(
        candidates_root,
        out_dir,
        translate=cfg.scan.decompile.translate,
    )
    return result.as_dict()


# ----- decompile -----

@cli.command("decompile")
@click.argument("target", type=click.Path(exists=True, file_okay=True, dir_okay=True, path_type=Path))
@click.option(
    "--output",
    "output_dir",
    type=click.Path(path_type=Path),
    default=Path(".glitchhunter/decompiled"),
    help="Where to put the decompiled tree.",
)
@click.option("--translate/--no-translate", default=True, help="Run the deterministic translator over the output.")
@click.option("--ai-translate", is_flag=True, default=False, help="Also run the AI translator (requires AI to be configured).")
@click.option("--config", "config_path", type=click.Path(path_type=Path), default=None)
def decompile_cmd(
    target: Path,
    output_dir: Path,
    translate: bool,
    ai_translate: bool,
    config_path: Path | None,
) -> None:
    """Decompile every binary under TARGET (file or folder) and translate it."""
    from .decompile.ai_translate import ai_translate_file
    from .decompile.batch import decompile_folder

    cfg = Config.load_with_project(target, explicit=config_path)
    console.rule(f"[bold]GlitchHunter decompile[/] — {target}")
    result = decompile_folder(target, output_dir, translate=translate)
    console.print(f"Discovered {len(result.entries)} binaries.")
    for e in result.entries:
        console.print(
            f"  [bold]{e.status:>11}[/] {e.binary.name} ({e.info.kind}) tool={e.tool} translated={e.translated_files}"
        )

    if ai_translate:
        from .ai.provider import make_provider

        provider = make_provider(cfg.ai)
        if provider is None:
            console.print("[yellow]AI is not configured; skipping --ai-translate.[/]")
        else:
            console.rule("[bold]AI translation[/]")
            for entry in result.entries:
                if entry.status != "ok":
                    continue
                for path in entry.out_dir.rglob("*.gh.translated"):
                    res = ai_translate_file(provider, path, write=True)
                    console.print(
                        f"  {path.name}: chunks ok={res.chunks_succeeded} fail={res.chunks_failed}"
                    )

    summary_path = output_dir / "summary.json"
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(result.as_dict(), indent=2), encoding="utf-8")
    console.print(f"\nSummary → [link=file://{summary_path.resolve()}]{summary_path}[/]")


# ----- translate (standalone) -----

@cli.command("translate")
@click.argument("path", type=click.Path(exists=True, path_type=Path))
@click.option("--ai/--no-ai", default=False, help="Use the AI translator on top of the deterministic one.")
@click.option("--config", "config_path", type=click.Path(path_type=Path), default=None)
def translate_cmd(path: Path, ai: bool, config_path: Path | None) -> None:
    """Translate one decompiled file or a folder of decompiled files to readable code."""
    cfg = Config.load_with_project(path, explicit=config_path)
    from .decompile.translator import translate_file, translate_tree

    if path.is_file():
        out, report = translate_file(path, write=True)
        console.print(
            f"[bold]renamed[/] funcs={len(report.renamed_functions)} "
            f"globals={len(report.renamed_globals)} locals={len(report.renamed_locals)} "
            f"casts_removed={report.casts_removed}"
        )
        console.print(f"output → [link=file://{path.resolve()}.gh.translated]{path}.gh.translated[/]")
    else:
        reports = translate_tree(path, write=True)
        console.print(f"Translated {len(reports)} files under {path}")

    if ai:
        from .ai.provider import make_provider
        from .decompile.ai_translate import ai_translate_file

        provider = make_provider(cfg.ai)
        if provider is None:
            console.print("[yellow]AI not configured (set GLITCHHUNTER_AI_KEY); skipping --ai.[/]")
            return
        targets = [path] if path.is_file() else list(path.rglob("*.gh.translated"))
        for t in targets:
            res = ai_translate_file(provider, t, write=True)
            console.print(
                f"  ai-translated {t.name}: chunks ok={res.chunks_succeeded} fail={res.chunks_failed}"
            )


# ----- gui -----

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


# ----- net -----

@cli.command("net")
@click.option("--config", "config_path", type=click.Path(path_type=Path), default=None)
@click.option("--seed-from", type=click.Path(path_type=Path), default=None, help="Reuse findings JSON to seed anomaly rules.")
def net_cmd(config_path: Path | None, seed_from: Path | None) -> None:
    """Start the live network monitor (mitmproxy + scapy)."""
    from .network.monitor import run_monitor

    cfg = Config.load(config_path) if config_path else Config()
    run_monitor(cfg, seed_from=seed_from)


# ----- rules -----

@cli.command("rules")
@click.option("--config", "config_path", type=click.Path(path_type=Path), default=None)
@click.option("--json", "as_json", is_flag=True, default=False)
def rules_cmd(config_path: Path | None, as_json: bool) -> None:
    """List every loaded rule (and where it came from)."""
    from .rules.loader import load_all_rules

    cfg = Config.load(config_path) if config_path else Config()
    rules = load_all_rules(Path(cfg.scan.rules_path) if cfg.scan.rules_path else None)
    if as_json:
        out = [
            {
                "id": r.id,
                "title": r.title,
                "category": r.category.value,
                "severity": r.severity.value,
                "side": r.side.value,
                "confidence": r.confidence,
                "languages": list(r.languages),
            }
            for r in rules
        ]
        console.print_json(data=out)
        return

    t = Table(title=f"GlitchHunter rules · {len(rules)} loaded", show_lines=False)
    t.add_column("rule_id")
    t.add_column("cat")
    t.add_column("sev")
    t.add_column("conf")
    t.add_column("title")
    for r in rules:
        t.add_row(r.id, r.category.value, r.severity.value, f"{r.confidence:.2f}", r.title[:70])
    console.print(t)


# ----- config -----

@cli.command("config")
@click.option("--out", "out_path", type=click.Path(path_type=Path), default=None, help="Write a template to this path.")
def config_cmd(out_path: Path | None) -> None:
    """Print the effective configuration (or write a starter file)."""
    cfg = Config()
    if out_path is None:
        console.print(cfg.dump_json())
        return
    import yaml

    out_path.write_text(yaml.safe_dump(cfg.as_dict(), sort_keys=False), encoding="utf-8")
    console.print(f"wrote template → [link=file://{out_path.resolve()}]{out_path}[/]")


# ----- output helpers -----

def _print_summary(ctx, decompile_summary: dict | None = None) -> None:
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
    if decompile_summary is not None:
        console.print(
            f"decompile:   by_kind={decompile_summary.get('by_kind')}  "
            f"by_status={decompile_summary.get('by_status')}"
        )


def _print_top_table(findings) -> None:
    if not findings:
        console.print("\n[green]No findings.[/]")
        return
    t = Table(title="Top findings", show_lines=False, expand=False)
    t.add_column("Sev")
    t.add_column("Cat")
    t.add_column("Side")
    t.add_column("Conf")
    t.add_column("Where")
    t.add_column("Title")
    for f in findings:
        t.add_row(
            f"[bold]{f.severity.value}[/]",
            f.category.value,
            f.side.value,
            f"{f.confidence:.2f}",
            f"{f.location.path}:{f.location.line_start}",
            f.title[:60],
        )
    console.print(t)


def main() -> int:
    cli(standalone_mode=False)
    return 0


__all__ = [
    "cli",
    "config_cmd",
    "decompile_cmd",
    "gui_cmd",
    "main",
    "net_cmd",
    "rules_cmd",
    "scan_cmd",
    "translate_cmd",
]
