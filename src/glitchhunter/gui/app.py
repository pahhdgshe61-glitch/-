"""GlitchHunter PyQt6 GUI — main application window with five tabs.

The GUI is intentionally a thin wrapper around the core scanner / AI / network
modules. All heavy work runs in `QThread`s so the UI stays responsive.
"""

from __future__ import annotations

import os
import sys
import traceback
from importlib import resources
from pathlib import Path

from ..core.config import Config

try:
    from PyQt6.QtCore import QObject, Qt, QThread, pyqtSignal
    from PyQt6.QtGui import QFont
    from PyQt6.QtWidgets import (
        QApplication,
        QComboBox,
        QFileDialog,
        QFrame,
        QGroupBox,
        QHBoxLayout,
        QHeaderView,
        QLabel,
        QLineEdit,
        QMainWindow,
        QPlainTextEdit,
        QPushButton,
        QSplitter,
        QStatusBar,
        QTableWidget,
        QTableWidgetItem,
        QTabWidget,
        QVBoxLayout,
        QWidget,
    )
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "PyQt6 is required for the GUI. Install with: pip install glitchhunter[gui]\n" + str(exc)
    ) from exc


# ----- Worker plumbing -----

class _Worker(QObject):
    progress = pyqtSignal(str)
    finished = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(self, fn, *args, **kwargs) -> None:
        super().__init__()
        self._fn = fn
        self._args = args
        self._kwargs = kwargs

    def run(self) -> None:
        try:
            self.progress.emit("running…")
            result = self._fn(*self._args, **self._kwargs)
            self.finished.emit(result)
        except Exception:  # noqa: BLE001
            self.failed.emit(traceback.format_exc())


def _spawn(parent: QObject, fn, *args, on_done=None, on_progress=None, on_failed=None, **kwargs) -> QThread:
    thread = QThread(parent)
    worker = _Worker(fn, *args, **kwargs)
    worker.moveToThread(thread)
    thread.started.connect(worker.run)
    if on_done is not None:
        worker.finished.connect(on_done)
    if on_progress is not None:
        worker.progress.connect(on_progress)
    if on_failed is not None:
        worker.failed.connect(on_failed)
    worker.finished.connect(thread.quit)
    worker.failed.connect(thread.quit)
    thread.finished.connect(worker.deleteLater)
    thread.finished.connect(thread.deleteLater)
    # Keep references alive on the parent so the GC doesn't collect them mid-run
    if not hasattr(parent, "_gh_workers"):
        parent._gh_workers = []  # type: ignore[attr-defined]
    parent._gh_workers.append((thread, worker))  # type: ignore[attr-defined]
    thread.start()
    return thread


# ----- Main window -----

class MainWindow(QMainWindow):
    def __init__(self, cfg: Config) -> None:
        super().__init__()
        self.cfg = cfg
        self.setWindowTitle("GlitchHunter — game security audit")
        self.resize(1280, 820)

        self._build_topbar()
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_scan_tab(), "Project Scan")
        self.tabs.addTab(self._build_network_tab(), "Network Monitor")
        self.tabs.addTab(self._build_findings_tab(), "Findings")
        self.tabs.addTab(self._build_ai_tab(), "AI Co-pilot")
        self.tabs.addTab(self._build_settings_tab(), "Settings")

        central = QWidget()
        outer = QVBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        outer.addWidget(self.topbar)
        outer.addWidget(self.tabs, 1)
        self.setCentralWidget(central)

        self.status = QStatusBar()
        self.setStatusBar(self.status)
        self.status.showMessage("Ready.")

        self._scan_ctx = None  # type: ignore[assignment]

    # --- Top bar ---
    def _build_topbar(self) -> None:
        self.topbar = QFrame()
        self.topbar.setObjectName("topbar")
        lay = QHBoxLayout(self.topbar)
        lay.setContentsMargins(16, 10, 16, 10)
        brand = QLabel("GlitchHunter")
        brand.setObjectName("brand")
        muted = QLabel("game security audit toolkit")
        muted.setObjectName("muted")
        lay.addWidget(brand)
        lay.addSpacing(8)
        lay.addWidget(muted)
        lay.addStretch(1)

    # --- Scan tab ---
    def _build_scan_tab(self) -> QWidget:
        w = QWidget()
        root = QVBoxLayout(w)
        root.setContentsMargins(16, 16, 16, 16)

        row = QHBoxLayout()
        self.scan_path = QLineEdit()
        self.scan_path.setPlaceholderText("Path to your game folder or binary")
        browse = QPushButton("Browse…")
        browse.clicked.connect(self._on_browse)
        self.scan_button = QPushButton("Scan")
        self.scan_button.setObjectName("primary")
        self.scan_button.clicked.connect(self._on_scan)
        row.addWidget(self.scan_path, 1)
        row.addWidget(browse)
        row.addWidget(self.scan_button)
        root.addLayout(row)

        self.scan_table = QTableWidget(0, 5)
        self.scan_table.setHorizontalHeaderLabels(["Sev", "Cat", "Side", "Where", "Title"])
        self.scan_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.scan_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        self.scan_table.verticalHeader().setVisible(False)
        self.scan_table.cellClicked.connect(self._on_scan_row_click)
        self.scan_detail = QPlainTextEdit()
        self.scan_detail.setReadOnly(True)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self.scan_table)
        splitter.addWidget(self.scan_detail)
        splitter.setSizes([640, 540])
        root.addWidget(splitter, 1)

        self.scan_summary = QLabel("No scan run yet.")
        self.scan_summary.setObjectName("muted")
        root.addWidget(self.scan_summary)
        return w

    def _on_browse(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select game folder")
        if path:
            self.scan_path.setText(path)

    def _on_scan(self) -> None:
        path = self.scan_path.text().strip()
        if not path:
            self.status.showMessage("Pick a path first.", 4000)
            return
        target = Path(path)
        if not target.exists():
            self.status.showMessage("Path doesn't exist.", 4000)
            return
        self.scan_button.setEnabled(False)
        self.scan_table.setRowCount(0)
        self.scan_summary.setText("Scanning…")

        from ..scan.static import scan as do_scan

        def _done(ctx) -> None:
            self._scan_ctx = ctx
            self._populate_scan_table(ctx)
            self._populate_findings_tab(ctx)
            self.scan_button.setEnabled(True)
            self.status.showMessage(f"Scan complete: {len(ctx.findings)} findings.", 6000)
            self.scan_summary.setText(
                f"{ctx.files_scanned} files · {ctx.bytes_scanned:,} bytes · "
                f"{len(ctx.findings)} findings · langs: {', '.join(sorted(ctx.languages_seen)) or '—'}"
            )

        def _fail(tb: str) -> None:
            self.scan_button.setEnabled(True)
            self.scan_summary.setText("Scan failed.")
            self.scan_detail.setPlainText(tb)

        _spawn(self, do_scan, target, self.cfg, on_done=_done, on_failed=_fail)

    def _populate_scan_table(self, ctx) -> None:
        self.scan_table.setRowCount(len(ctx.findings))
        for row, f in enumerate(
            sorted(ctx.findings, key=lambda f: (-f.severity.score, -f.confidence))
        ):
            self.scan_table.setItem(row, 0, QTableWidgetItem(f.severity.value))
            self.scan_table.setItem(row, 1, QTableWidgetItem(f.category.value))
            self.scan_table.setItem(row, 2, QTableWidgetItem(f.side.value))
            self.scan_table.setItem(row, 3, QTableWidgetItem(f"{f.location.path}:{f.location.line_start}"))
            self.scan_table.setItem(row, 4, QTableWidgetItem(f.title))
            for col in range(5):
                self.scan_table.item(row, col).setData(Qt.ItemDataRole.UserRole, f.fingerprint)
        self.scan_table.resizeColumnsToContents()
        self.scan_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)

    def _on_scan_row_click(self, row: int, _col: int) -> None:
        if self._scan_ctx is None:
            return
        item = self.scan_table.item(row, 0)
        if not item:
            return
        fingerprint = item.data(Qt.ItemDataRole.UserRole)
        finding = next((f for f in self._scan_ctx.findings if f.fingerprint == fingerprint), None)
        if finding is None:
            return
        self.scan_detail.setPlainText(_render_finding(finding))

    # --- Network tab ---
    def _build_network_tab(self) -> QWidget:
        w = QWidget()
        root = QVBoxLayout(w)
        root.setContentsMargins(16, 16, 16, 16)

        msg = QLabel(
            "Live capture requires <b>mitmproxy</b> and/or <b>scapy</b> "
            "(<code>pip install glitchhunter[network]</code>). Run "
            "<code>glitchhunter net --seed-from reports/report.json</code> from a privileged shell "
            "to launch the listener; the dashboard view here is for offline analysis of seeded findings."
        )
        msg.setWordWrap(True)
        msg.setObjectName("muted")
        root.addWidget(msg)

        self.net_table = QTableWidget(0, 4)
        self.net_table.setHorizontalHeaderLabels(["When", "Route", "Anomaly", "Hint"])
        self.net_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.net_table.verticalHeader().setVisible(False)
        root.addWidget(self.net_table, 1)

        info = QGroupBox("Seeding")
        ib = QVBoxLayout(info)
        ib.addWidget(QLabel(
            "Routes flagged by the static scan above are automatically used to focus the network monitor."
        ))
        ib.addWidget(QLabel(
            "Recommended setup: route your game client through "
            "<code>http_proxy=127.0.0.1:8888</code> while the listener runs."
        ))
        root.addWidget(info)
        return w

    # --- Findings tab ---
    def _build_findings_tab(self) -> QWidget:
        w = QWidget()
        root = QVBoxLayout(w)
        root.setContentsMargins(16, 16, 16, 16)

        row = QHBoxLayout()
        self.findings_search = QLineEdit()
        self.findings_search.setPlaceholderText("Filter by title / file / rule_id…")
        self.findings_search.textChanged.connect(self._on_findings_filter)
        export = QPushButton("Export reports…")
        export.clicked.connect(self._on_export)
        row.addWidget(self.findings_search, 1)
        row.addWidget(export)
        root.addLayout(row)

        self.findings_table = QTableWidget(0, 6)
        self.findings_table.setHorizontalHeaderLabels(["Sev", "Cat", "Side", "Conf", "Rule", "Where / Title"])
        self.findings_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.findings_table.verticalHeader().setVisible(False)
        self.findings_table.cellClicked.connect(self._on_finding_click)
        self.findings_detail = QPlainTextEdit()
        self.findings_detail.setReadOnly(True)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self.findings_table)
        splitter.addWidget(self.findings_detail)
        splitter.setSizes([700, 540])
        root.addWidget(splitter, 1)
        return w

    def _populate_findings_tab(self, ctx) -> None:
        self.findings_table.setRowCount(len(ctx.findings))
        for row, f in enumerate(sorted(ctx.findings, key=lambda f: (-f.severity.score, -f.confidence))):
            self.findings_table.setItem(row, 0, QTableWidgetItem(f.severity.value))
            self.findings_table.setItem(row, 1, QTableWidgetItem(f.category.value))
            self.findings_table.setItem(row, 2, QTableWidgetItem(f.side.value))
            self.findings_table.setItem(row, 3, QTableWidgetItem(f"{f.confidence:.2f}"))
            self.findings_table.setItem(row, 4, QTableWidgetItem(f.rule_id))
            self.findings_table.setItem(row, 5, QTableWidgetItem(f"{f.location.path}:{f.location.line_start}  —  {f.title}"))
            for col in range(6):
                self.findings_table.item(row, col).setData(Qt.ItemDataRole.UserRole, f.fingerprint)

    def _on_findings_filter(self, text: str) -> None:
        text = text.lower()
        for row in range(self.findings_table.rowCount()):
            hit = any(
                text in (self.findings_table.item(row, c).text() or "").lower()
                for c in range(self.findings_table.columnCount())
            )
            self.findings_table.setRowHidden(row, not hit)

    def _on_finding_click(self, row: int, _col: int) -> None:
        if self._scan_ctx is None:
            return
        item = self.findings_table.item(row, 0)
        fingerprint = item.data(Qt.ItemDataRole.UserRole) if item else None
        finding = next((f for f in self._scan_ctx.findings if f.fingerprint == fingerprint), None)
        if finding is None:
            return
        self.findings_detail.setPlainText(_render_finding(finding))

    def _on_export(self) -> None:
        if self._scan_ctx is None:
            self.status.showMessage("Run a scan first.", 4000)
            return
        out_dir = QFileDialog.getExistingDirectory(self, "Select export folder")
        if not out_dir:
            return
        from ..report.exporter import write_all

        paths = write_all(self._scan_ctx, Path(out_dir))
        self.status.showMessage("Exported " + ", ".join(str(p) for p in paths.values()), 8000)

    # --- AI tab ---
    def _build_ai_tab(self) -> QWidget:
        w = QWidget()
        root = QVBoxLayout(w)
        root.setContentsMargins(16, 16, 16, 16)

        info = QLabel(
            "The AI co-pilot generates fix patches and tests from your findings, or runs your own "
            "custom 'dev tools' against any code snippet. Provider is configured in Settings."
        )
        info.setWordWrap(True)
        info.setObjectName("muted")
        root.addWidget(info)

        sysbox = QGroupBox("System prompt (used for 'Run custom tool')")
        sb = QVBoxLayout(sysbox)
        self.ai_system = QPlainTextEdit()
        self.ai_system.setPlainText(self.cfg.ai.system_prompt_fix)
        self.ai_system.setMaximumHeight(120)
        sb.addWidget(self.ai_system)
        root.addWidget(sysbox)

        userbox = QGroupBox("User input")
        ub = QVBoxLayout(userbox)
        self.ai_user = QPlainTextEdit()
        self.ai_user.setPlaceholderText("Paste the snippet or describe what dev tool you want…")
        ub.addWidget(self.ai_user)
        row = QHBoxLayout()
        fix_btn = QPushButton("Generate fix for selected finding")
        fix_btn.clicked.connect(self._on_ai_fix_selected)
        test_btn = QPushButton("Generate test for selected finding")
        test_btn.clicked.connect(self._on_ai_test_selected)
        custom_btn = QPushButton("Run custom tool")
        custom_btn.setObjectName("primary")
        custom_btn.clicked.connect(self._on_ai_custom)
        row.addWidget(fix_btn)
        row.addWidget(test_btn)
        row.addWidget(custom_btn)
        ub.addLayout(row)
        root.addWidget(userbox)

        outbox = QGroupBox("Output")
        ob = QVBoxLayout(outbox)
        self.ai_output = QPlainTextEdit()
        self.ai_output.setReadOnly(True)
        ob.addWidget(self.ai_output)
        root.addWidget(outbox, 1)
        return w

    def _selected_finding(self):
        row = self.findings_table.currentRow()
        if row < 0 or self._scan_ctx is None:
            return None
        item = self.findings_table.item(row, 0)
        fingerprint = item.data(Qt.ItemDataRole.UserRole) if item else None
        return next((f for f in self._scan_ctx.findings if f.fingerprint == fingerprint), None)

    def _ai_provider_or_warn(self):
        from ..ai.provider import make_provider

        try:
            provider = make_provider(self.cfg.ai)
        except RuntimeError as exc:
            self.ai_output.setPlainText(str(exc))
            return None
        if provider is None:
            self.ai_output.setPlainText(
                "AI is disabled. Enable it in Settings and set your API key in the "
                f"`{self.cfg.ai.api_key_env}` env var."
            )
        return provider

    def _on_ai_fix_selected(self) -> None:
        finding = self._selected_finding()
        if finding is None:
            self.ai_output.setPlainText("Select a finding in the Findings tab first.")
            return
        provider = self._ai_provider_or_warn()
        if provider is None:
            return
        from ..ai.devtools import ai_generate_fix

        def _done(result) -> None:
            self.ai_output.setPlainText(result.output)
        _spawn(self, ai_generate_fix, provider, finding, on_done=_done, on_failed=lambda tb: self.ai_output.setPlainText(tb))

    def _on_ai_test_selected(self) -> None:
        finding = self._selected_finding()
        if finding is None:
            self.ai_output.setPlainText("Select a finding in the Findings tab first.")
            return
        provider = self._ai_provider_or_warn()
        if provider is None:
            return
        from ..ai.devtools import ai_generate_test

        def _done(result) -> None:
            self.ai_output.setPlainText(result.output)
        _spawn(self, ai_generate_test, provider, finding, on_done=_done, on_failed=lambda tb: self.ai_output.setPlainText(tb))

    def _on_ai_custom(self) -> None:
        provider = self._ai_provider_or_warn()
        if provider is None:
            return
        from ..ai.devtools import ai_custom_tool

        sys_prompt = self.ai_system.toPlainText().strip()
        user_text = self.ai_user.toPlainText().strip()
        if not user_text:
            self.ai_output.setPlainText("Empty user input.")
            return

        def _done(result) -> None:
            self.ai_output.setPlainText(result.output)
        _spawn(self, ai_custom_tool, provider, sys_prompt, user_text, on_done=_done, on_failed=lambda tb: self.ai_output.setPlainText(tb))

    # --- Settings tab ---
    def _build_settings_tab(self) -> QWidget:
        w = QWidget()
        root = QVBoxLayout(w)
        root.setContentsMargins(16, 16, 16, 16)

        aibox = QGroupBox("AI provider")
        f = QVBoxLayout(aibox)
        self.s_provider = QComboBox()
        self.s_provider.addItems(["openai_compatible", "nvidia_nim", "devin"])
        self.s_provider.setCurrentText(self.cfg.ai.provider)
        self.s_base = QLineEdit(self.cfg.ai.base_url)
        self.s_model = QLineEdit(self.cfg.ai.model)
        self.s_key_env = QLineEdit(self.cfg.ai.api_key_env)
        self.s_enabled = QComboBox()
        self.s_enabled.addItems(["disabled", "enabled"])
        self.s_enabled.setCurrentText("enabled" if self.cfg.ai.enabled else "disabled")
        for label, widget in [
            ("Provider", self.s_provider),
            ("Base URL", self.s_base),
            ("Model", self.s_model),
            ("API key env var", self.s_key_env),
            ("State", self.s_enabled),
        ]:
            row = QHBoxLayout()
            lab = QLabel(label)
            lab.setObjectName("muted")
            lab.setFixedWidth(140)
            row.addWidget(lab)
            row.addWidget(widget, 1)
            f.addLayout(row)

        save = QPushButton("Apply")
        save.setObjectName("primary")
        save.clicked.connect(self._on_settings_apply)
        f.addWidget(save)
        root.addWidget(aibox)
        root.addStretch(1)
        return w

    def _on_settings_apply(self) -> None:
        self.cfg.ai.provider = self.s_provider.currentText()
        self.cfg.ai.base_url = self.s_base.text().strip()
        self.cfg.ai.model = self.s_model.text().strip()
        self.cfg.ai.api_key_env = self.s_key_env.text().strip() or "GLITCHHUNTER_AI_KEY"
        self.cfg.ai.enabled = self.s_enabled.currentText() == "enabled"
        self.status.showMessage("Settings applied.", 4000)


def _render_finding(f) -> str:
    """Render a finding as a single readable block for the right pane."""
    lines: list[str] = []
    lines.append(f"[{f.severity.value.upper()}] {f.title}")
    lines.append(f"rule={f.rule_id}  category={f.category.value}  side={f.side.value}  confidence={f.confidence:.2f}")
    lines.append(f"where: {f.location.path}:{f.location.line_start}")
    if f.location.snippet:
        lines.append("")
        lines.append("snippet:")
        lines.append(f.location.snippet)
    lines.append("")
    lines.append("─── How it gets exploited ───")
    lines.append(f.exploit.summary)
    for i, s in enumerate(f.exploit.steps, 1):
        lines.append(f"  {i}. {s}")
    if f.exploit.tools:
        lines.append("  tools: " + ", ".join(f.exploit.tools))
    if f.exploit.example_payload:
        lines.append("  example payload:")
        lines.append("  " + f.exploit.example_payload)
    lines.append("")
    lines.append("─── How to fix ───")
    lines.append(f.fix.summary)
    for c in f.fix.server_changes:
        lines.append(f"  • (server) {c}")
    for c in f.fix.client_changes:
        lines.append(f"  • (client) {c}")
    if f.fix.patch_before:
        lines.append("")
        lines.append("before:")
        lines.append(f.fix.patch_before)
    if f.fix.patch_after:
        lines.append("after:")
        lines.append(f.fix.patch_after)
    if f.fix.test_sketch:
        lines.append("test sketch:")
        lines.append(f.fix.test_sketch)
    if f.ai_notes:
        lines.append("")
        lines.append("─── AI notes ───")
        lines.append(f.ai_notes)
    return "\n".join(lines)


def _load_stylesheet() -> str:
    pkg = resources.files("glitchhunter.gui.assets") / "theme.qss"
    return pkg.read_text("utf-8")


def run_gui(cfg: Config) -> int:
    # Allow running headless tests on CI by forcing offscreen
    if not os.environ.get("QT_QPA_PLATFORM") and not sys.stdout.isatty():
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication(sys.argv)
    app.setStyleSheet(_load_stylesheet())
    app.setFont(QFont("Inter", 10))
    win = MainWindow(cfg)
    win.show()
    return app.exec()


__all__ = ["MainWindow", "run_gui"]
