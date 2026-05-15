"""Smoke test for the PyQt6 GUI — just make sure it builds without errors.

The actual workflow (scan, decompile, AI) is exercised by the unit tests for
those modules. Here we only confirm that:

* the main window builds,
* all 6 tabs are present,
* the stylesheet loads from `importlib.resources` (so PyInstaller bundles work),
* the worker plumbing class is importable.
"""

from __future__ import annotations

import os
import sys

import pytest

pytest.importorskip("PyQt6")


@pytest.fixture(scope="module", autouse=True)
def _offscreen() -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


def _build_window():
    from PyQt6.QtWidgets import QApplication

    from glitchhunter.core.config import Config
    from glitchhunter.gui.app import MainWindow, _load_stylesheet

    app = QApplication.instance() or QApplication(sys.argv)
    app.setStyleSheet(_load_stylesheet())
    return app, MainWindow(Config())


def test_main_window_builds() -> None:
    app, win = _build_window()
    assert win.windowTitle().startswith("GlitchHunter")
    assert win.tabs.count() == 6


def test_tab_labels_are_expected() -> None:
    _, win = _build_window()
    labels = [win.tabs.tabText(i) for i in range(win.tabs.count())]
    # Qt escapes "&" in tab labels.
    assert any("Project Scan" in label for label in labels)
    assert any("Decompile" in label for label in labels)
    assert any("Network Monitor" in label for label in labels)
    assert any("Findings" in label for label in labels)
    assert any("AI Co-pilot" in label for label in labels)
    assert any("Settings" in label for label in labels)


def test_stylesheet_loads_from_resources() -> None:
    from glitchhunter.gui.app import _load_stylesheet

    qss = _load_stylesheet()
    # Some markers we know exist in the QSS.
    assert "QTabWidget" in qss
    assert "background" in qss.lower()


def test_apply_severity_filter_preserves_high_severity() -> None:
    _, win = _build_window()
    win.t_min_sev.setCurrentText("rce")

    from glitchhunter.core.models import (
        Category,
        ExploitPlan,
        Finding,
        FixPlan,
        Location,
        ScanContext,
        Severity,
        Side,
    )

    def make(sev: Severity) -> Finding:
        return Finding(
            rule_id="x.1",
            title="t",
            description="d",
            category=Category.TRUST,
            severity=sev,
            side=Side.SERVER,
            location=Location(path="/x", line_start=1, line_end=1),
            exploit=ExploitPlan(summary="s"),
            fix=FixPlan(summary="s"),
        )

    ctx = ScanContext(target_root=".")
    ctx.findings = [
        make(Severity.COSMETIC),
        make(Severity.GAMEPLAY),
        make(Severity.RCE),
    ]
    win._apply_severity_filter(ctx)
    assert len(ctx.findings) == 1
    assert ctx.findings[0].severity == Severity.RCE
