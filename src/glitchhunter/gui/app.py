"""GlitchHunter PyQt6 GUI — main application window.

The GUI is intentionally a thin wrapper around the core scanner / decompile /
translator / AI / network modules. All heavy work runs in ``QThread``s so the
UI stays responsive even when scanning a large game install.

Tabs:
    1. Project Scan       — pick a source folder + optional binaries folder,
                            tune confidence/aggressive/source-only/min-severity,
                            run the static scan + decompile pass, see findings.
    2. Decompile & Translate — batch-decompile a folder of binaries, run the
                            deterministic translator over the output, and
                            optionally enhance the rewrite with the AI
                            translator (if AI is enabled in Settings).
    3. Network Monitor    — placeholder + run instructions for the CLI listener.
    4. Findings           — one row per finding, filter by text, show full
                            WHERE / WHAT / HOW exploited / HOW to fix in the
                            right pane.
    5. AI Co-pilot        — generate fix / test / custom dev-tool answers.
    6. Settings           — AI provider, confidence threshold, ignore markers,
                            decompile output dir, network options.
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
        QCheckBox,
        QComboBox,
        QDoubleSpinBox,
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
        self.resize(1320, 860)

        self._build_topbar()
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_scan_tab(), "Project Scan")
        self.tabs.addTab(self._build_decompile_tab(), "Decompile / Translate")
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
        self._batch_result = None

    # --- Top bar ---
    def _build_topbar(self) -> None:
        self.topbar = QFrame()
        self.topbar.setObjectName("topbar")
        lay = QHBoxLayout(self.topbar)
        lay.setContentsMargins(16, 10, 16, 10)
        brand = QLabel("GlitchHunter")
        brand.setObjectName("brand")
        muted = QLabel("game security audit toolkit · WHERE + HOW + HOW-to-fix")
        muted.setObjectName("muted")
        lay.addWidget(brand)
        lay.addSpacing(8)
        lay.addWidget(muted)
        lay.addStretch(1)

    # ------------------------------------------------------------------
    # Scan tab
    # ------------------------------------------------------------------
    def _build_scan_tab(self) -> QWidget:
        w = QWidget()
        root = QVBoxLayout(w)
        root.setContentsMargins(16, 16, 16, 16)

        paths_box = QGroupBox("Targets")
        pl = QVBoxLayout(paths_box)

        # Source folder row.
        src_row = QHBoxLayout()
        self.scan_path = QLineEdit()
        self.scan_path.setPlaceholderText("Path to source folder (game project root)…")
        src_browse = QPushButton("Browse…")
        src_browse.clicked.connect(self._on_browse_source)
        src_row.addWidget(QLabel("Source folder"))
        src_row.addSpacing(8)
        src_row.addWidget(self.scan_path, 1)
        src_row.addWidget(src_browse)
        pl.addLayout(src_row)

        # Binaries folder row (separate from source).
        bin_row = QHBoxLayout()
        self.scan_bin_path = QLineEdit()
        self.scan_bin_path.setPlaceholderText(
            "Optional: folder containing Game.exe + Mono/*.dll + Plugins/*.dll …"
        )
        bin_browse = QPushButton("Browse…")
        bin_browse.clicked.connect(self._on_browse_binaries)
        bin_row.addWidget(QLabel("Compiled binaries"))
        bin_row.addSpacing(8)
        bin_row.addWidget(self.scan_bin_path, 1)
        bin_row.addWidget(bin_browse)
        pl.addLayout(bin_row)
        root.addWidget(paths_box)

        # Toggle row.
        toggles_box = QGroupBox("Pipeline toggles")
        tl = QHBoxLayout(toggles_box)
        self.t_source_only = QCheckBox("Source-only (skip decompile)")
        self.t_source_only.setChecked(self.cfg.scan.source_only)
        self.t_decompile = QCheckBox("Decompile binaries")
        self.t_decompile.setChecked(self.cfg.scan.decompile.enabled)
        self.t_translate = QCheckBox("Translate to readable code")
        self.t_translate.setChecked(self.cfg.scan.decompile.translate)
        self.t_ai_translate = QCheckBox("AI-enhanced translation")
        self.t_ai_translate.setChecked(self.cfg.scan.decompile.ai_translate)
        self.t_aggressive = QCheckBox("Aggressive (low-confidence rules)")
        self.t_aggressive.setChecked(self.cfg.scan.suppression.aggressive_mode)
        for w_ in (self.t_source_only, self.t_decompile, self.t_translate, self.t_ai_translate, self.t_aggressive):
            tl.addWidget(w_)
        tl.addStretch(1)
        root.addWidget(toggles_box)

        # Threshold + run row.
        run_row = QHBoxLayout()
        run_row.addWidget(QLabel("Min confidence"))
        self.t_min_conf = QDoubleSpinBox()
        self.t_min_conf.setRange(0.0, 1.0)
        self.t_min_conf.setSingleStep(0.05)
        self.t_min_conf.setValue(self.cfg.scan.suppression.min_confidence)
        run_row.addWidget(self.t_min_conf)
        run_row.addSpacing(16)
        run_row.addWidget(QLabel("Min severity"))
        self.t_min_sev = QComboBox()
        self.t_min_sev.addItems(["(any)", "cosmetic", "progression", "economy", "gameplay", "rce"])
        run_row.addWidget(self.t_min_sev)
        run_row.addStretch(1)
        self.scan_button = QPushButton("Run scan")
        self.scan_button.setObjectName("primary")
        self.scan_button.clicked.connect(self._on_scan)
        run_row.addWidget(self.scan_button)
        root.addLayout(run_row)

        # Findings table.
        self.scan_table = QTableWidget(0, 6)
        self.scan_table.setHorizontalHeaderLabels(["Sev", "Cat", "Side", "Conf", "Where", "Title"])
        self.scan_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.scan_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        self.scan_table.verticalHeader().setVisible(False)
        self.scan_table.cellClicked.connect(self._on_scan_row_click)
        self.scan_detail = QPlainTextEdit()
        self.scan_detail.setReadOnly(True)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self.scan_table)
        splitter.addWidget(self.scan_detail)
        splitter.setSizes([720, 560])
        root.addWidget(splitter, 1)

        self.scan_summary = QLabel("No scan run yet.")
        self.scan_summary.setObjectName("muted")
        root.addWidget(self.scan_summary)
        return w

    def _on_browse_source(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select source folder")
        if path:
            self.scan_path.setText(path)

    def _on_browse_binaries(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select binaries folder")
        if path:
            self.scan_bin_path.setText(path)

    def _on_scan(self) -> None:
        path = self.scan_path.text().strip()
        if not path:
            self.status.showMessage("Pick a source folder first.", 4000)
            return
        target = Path(path)
        if not target.exists():
            self.status.showMessage("Path doesn't exist.", 4000)
            return

        # Reflect GUI toggles back into the config.
        cfg = self.cfg
        cfg.scan.source_only = self.t_source_only.isChecked()
        cfg.scan.decompile.enabled = self.t_decompile.isChecked() and not cfg.scan.source_only
        cfg.scan.decompile.translate = self.t_translate.isChecked()
        cfg.scan.decompile.ai_translate = self.t_ai_translate.isChecked()
        cfg.scan.suppression.aggressive_mode = self.t_aggressive.isChecked()
        cfg.scan.suppression.min_confidence = float(self.t_min_conf.value())
        bin_path = self.scan_bin_path.text().strip()
        cfg.scan.binaries_path = bin_path or None

        self.scan_button.setEnabled(False)
        self.scan_table.setRowCount(0)
        self.scan_summary.setText("Scanning…")

        from ..scan.static import scan as do_scan

        def _runner() -> object:
            ctx = do_scan(target, cfg)
            if bin_path:
                side = do_scan(Path(bin_path), cfg)
                ctx.findings.extend(side.findings)
                ctx.files_scanned += side.files_scanned
                ctx.bytes_scanned += side.bytes_scanned
                ctx.languages_seen.update(side.languages_seen)
            return ctx

        def _done(ctx) -> None:
            ctx = self._apply_severity_filter(ctx)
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

        _spawn(self, _runner, on_done=_done, on_failed=_fail)

    def _apply_severity_filter(self, ctx):
        choice = self.t_min_sev.currentText()
        if choice == "(any)":
            return ctx
        order = ["cosmetic", "progression", "economy", "gameplay", "rce"]
        idx = order.index(choice)
        ctx.findings = [f for f in ctx.findings if order.index(f.severity.value) >= idx]
        return ctx

    def _populate_scan_table(self, ctx) -> None:
        self.scan_table.setRowCount(len(ctx.findings))
        for row, f in enumerate(
            sorted(ctx.findings, key=lambda f: (-f.severity.score, -f.confidence))
        ):
            self.scan_table.setItem(row, 0, QTableWidgetItem(f.severity.value))
            self.scan_table.setItem(row, 1, QTableWidgetItem(f.category.value))
            self.scan_table.setItem(row, 2, QTableWidgetItem(f.side.value))
            self.scan_table.setItem(row, 3, QTableWidgetItem(f"{f.confidence:.2f}"))
            self.scan_table.setItem(row, 4, QTableWidgetItem(f"{f.location.path}:{f.location.line_start}"))
            self.scan_table.setItem(row, 5, QTableWidgetItem(f.title))
            for col in range(6):
                self.scan_table.item(row, col).setData(Qt.ItemDataRole.UserRole, f.fingerprint)
        self.scan_table.resizeColumnsToContents()
        self.scan_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)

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

    # ------------------------------------------------------------------
    # Decompile & Translate tab
    # ------------------------------------------------------------------
    def _build_decompile_tab(self) -> QWidget:
        w = QWidget()
        root = QVBoxLayout(w)
        root.setContentsMargins(16, 16, 16, 16)

        intro = QLabel(
            "Point this at the install folder of your shipped game (or any single binary). "
            "Every <code>.exe / .dll / .so / .dylib / .apk / .jar / .class</code> is detected and "
            "passed to the right decompiler. The deterministic translator then turns "
            "<code>FUN_0040ABCD</code> into readable function names, drops redundant casts, "
            "and annotates every rename so you can always cross-reference the original."
        )
        intro.setWordWrap(True)
        intro.setObjectName("muted")
        root.addWidget(intro)

        pick_row = QHBoxLayout()
        self.d_path = QLineEdit()
        self.d_path.setPlaceholderText("Binaries folder (or single binary)…")
        browse = QPushButton("Browse…")
        browse.clicked.connect(self._on_browse_decompile)
        pick_row.addWidget(self.d_path, 1)
        pick_row.addWidget(browse)
        root.addLayout(pick_row)

        out_row = QHBoxLayout()
        self.d_out = QLineEdit(self.cfg.scan.decompile.output_dir)
        out_browse = QPushButton("Browse output…")
        out_browse.clicked.connect(self._on_browse_decompile_out)
        out_row.addWidget(QLabel("Output dir"))
        out_row.addSpacing(8)
        out_row.addWidget(self.d_out, 1)
        out_row.addWidget(out_browse)
        root.addLayout(out_row)

        toggles = QHBoxLayout()
        self.d_translate = QCheckBox("Translate (deterministic)")
        self.d_translate.setChecked(self.cfg.scan.decompile.translate)
        self.d_ai = QCheckBox("AI-enhanced translation")
        self.d_ai.setChecked(self.cfg.scan.decompile.ai_translate)
        toggles.addWidget(self.d_translate)
        toggles.addWidget(self.d_ai)
        toggles.addStretch(1)
        self.d_run = QPushButton("Run decompile")
        self.d_run.setObjectName("primary")
        self.d_run.clicked.connect(self._on_decompile)
        toggles.addWidget(self.d_run)
        root.addLayout(toggles)

        self.d_table = QTableWidget(0, 6)
        self.d_table.setHorizontalHeaderLabels(["Binary", "Kind", "Tool", "Status", "Translated", "Message"])
        self.d_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.d_table.verticalHeader().setVisible(False)
        root.addWidget(self.d_table, 1)
        return w

    def _on_browse_decompile(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select binaries folder")
        if path:
            self.d_path.setText(path)

    def _on_browse_decompile_out(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select output folder")
        if path:
            self.d_out.setText(path)

    def _on_decompile(self) -> None:
        path = self.d_path.text().strip()
        if not path:
            self.status.showMessage("Pick a binary or folder first.", 4000)
            return
        target = Path(path)
        if not target.exists():
            self.status.showMessage("Path doesn't exist.", 4000)
            return
        out = Path(self.d_out.text().strip() or self.cfg.scan.decompile.output_dir)
        translate = self.d_translate.isChecked()
        use_ai = self.d_ai.isChecked()

        from ..decompile.batch import decompile_folder

        def _runner():
            return decompile_folder(target, out, translate=translate)

        def _done(result) -> None:
            self._batch_result = result
            self._populate_decompile_table(result)
            self.d_run.setEnabled(True)
            self.status.showMessage(
                f"Decompile done: {len(result.entries)} binaries; statuses={result.by_status}",
                8000,
            )
            if use_ai:
                self._run_ai_translate_for(result)

        def _fail(tb: str) -> None:
            self.d_run.setEnabled(True)
            self.status.showMessage("Decompile failed (see Findings detail).", 6000)
            self.scan_detail.setPlainText(tb)

        self.d_run.setEnabled(False)
        _spawn(self, _runner, on_done=_done, on_failed=_fail)

    def _populate_decompile_table(self, result) -> None:
        self.d_table.setRowCount(len(result.entries))
        for row, e in enumerate(result.entries):
            self.d_table.setItem(row, 0, QTableWidgetItem(e.binary.name))
            self.d_table.setItem(row, 1, QTableWidgetItem(e.info.kind))
            self.d_table.setItem(row, 2, QTableWidgetItem(e.tool))
            self.d_table.setItem(row, 3, QTableWidgetItem(e.status))
            self.d_table.setItem(row, 4, QTableWidgetItem(str(e.translated_files)))
            msg = (e.message or "").splitlines()
            self.d_table.setItem(row, 5, QTableWidgetItem(msg[0] if msg else ""))
        self.d_table.resizeColumnsToContents()

    def _run_ai_translate_for(self, batch_result) -> None:
        provider = self._ai_provider_or_warn()
        if provider is None:
            return
        from ..decompile.ai_translate import ai_translate_file

        def _runner():
            count = 0
            for entry in batch_result.entries:
                if entry.status != "ok":
                    continue
                for path in entry.out_dir.rglob("*.gh.translated"):
                    ai_translate_file(provider, path, write=True)
                    count += 1
            return count

        def _done(count) -> None:
            self.status.showMessage(f"AI translation done over {count} files.", 6000)

        _spawn(self, _runner, on_done=_done, on_failed=lambda tb: self.ai_output.setPlainText(tb))

    # ------------------------------------------------------------------
    # Network tab
    # ------------------------------------------------------------------
    def _build_network_tab(self) -> QWidget:
        w = QWidget()
        root = QVBoxLayout(w)
        root.setContentsMargins(16, 16, 16, 16)

        msg = QLabel(
            "Live capture requires <b>mitmproxy</b> and/or <b>scapy</b> "
            "(<code>pip install glitchhunter[network]</code>). Run "
            "<code>glitchhunter net --seed-from reports/report.json</code> from a privileged shell "
            "to launch the listener; this view shows offline analysis of seeded findings."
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

    # ------------------------------------------------------------------
    # Findings tab
    # ------------------------------------------------------------------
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

    # ------------------------------------------------------------------
    # AI tab
    # ------------------------------------------------------------------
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
        translate_btn = QPushButton("AI-translate snippet above")
        translate_btn.clicked.connect(self._on_ai_translate_snippet)
        custom_btn = QPushButton("Run custom tool")
        custom_btn.setObjectName("primary")
        custom_btn.clicked.connect(self._on_ai_custom)
        row.addWidget(fix_btn)
        row.addWidget(test_btn)
        row.addWidget(translate_btn)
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

    def _on_ai_translate_snippet(self) -> None:
        provider = self._ai_provider_or_warn()
        if provider is None:
            return
        from ..decompile.ai_translate import ai_translate_text

        text = self.ai_user.toPlainText().strip()
        if not text:
            self.ai_output.setPlainText("Paste a decompiled snippet first.")
            return

        def _done(result) -> None:
            self.ai_output.setPlainText(result.text)
        _spawn(self, ai_translate_text, provider, text, on_done=_done, on_failed=lambda tb: self.ai_output.setPlainText(tb))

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

    # ------------------------------------------------------------------
    # Settings tab
    # ------------------------------------------------------------------
    def _build_settings_tab(self) -> QWidget:
        w = QWidget()
        root = QVBoxLayout(w)
        root.setContentsMargins(16, 16, 16, 16)

        aibox = QGroupBox("AI provider")
        f = QVBoxLayout(aibox)
        self.s_provider = QComboBox()
        self.s_provider.addItems(["openai_compatible", "nvidia_nim", "devin", "ollama"])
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
        save = QPushButton("Apply AI settings")
        save.setObjectName("primary")
        save.clicked.connect(self._on_settings_apply)
        f.addWidget(save)
        root.addWidget(aibox)

        sbox = QGroupBox("Scan / suppression")
        sb = QVBoxLayout(sbox)
        self.s_min_conf = QDoubleSpinBox()
        self.s_min_conf.setRange(0.0, 1.0)
        self.s_min_conf.setSingleStep(0.05)
        self.s_min_conf.setValue(self.cfg.scan.suppression.min_confidence)
        self.s_aggressive = QCheckBox("Aggressive mode")
        self.s_aggressive.setChecked(self.cfg.scan.suppression.aggressive_mode)
        self.s_ignore = QLineEdit(self.cfg.scan.suppression.ignore_marker)
        self.s_decompile_out = QLineEdit(self.cfg.scan.decompile.output_dir)
        for label, widget in [
            ("Min confidence", self.s_min_conf),
            ("Aggressive mode", self.s_aggressive),
            ("Ignore marker", self.s_ignore),
            ("Decompile output dir", self.s_decompile_out),
        ]:
            row = QHBoxLayout()
            lab = QLabel(label)
            lab.setObjectName("muted")
            lab.setFixedWidth(140)
            row.addWidget(lab)
            row.addWidget(widget, 1)
            sb.addLayout(row)
        save2 = QPushButton("Apply scan settings")
        save2.clicked.connect(self._on_scan_settings_apply)
        sb.addWidget(save2)
        root.addWidget(sbox)

        root.addStretch(1)
        return w

    def _on_settings_apply(self) -> None:
        self.cfg.ai.provider = self.s_provider.currentText()
        self.cfg.ai.base_url = self.s_base.text().strip()
        self.cfg.ai.model = self.s_model.text().strip()
        self.cfg.ai.api_key_env = self.s_key_env.text().strip() or "GLITCHHUNTER_AI_KEY"
        self.cfg.ai.enabled = self.s_enabled.currentText() == "enabled"
        self.status.showMessage("AI settings applied.", 4000)

    def _on_scan_settings_apply(self) -> None:
        self.cfg.scan.suppression.min_confidence = float(self.s_min_conf.value())
        self.cfg.scan.suppression.aggressive_mode = self.s_aggressive.isChecked()
        self.cfg.scan.suppression.ignore_marker = self.s_ignore.text().strip() or "glitchhunter: ignore"
        self.cfg.scan.decompile.output_dir = self.s_decompile_out.text().strip() or ".glitchhunter/decompiled"
        # Mirror back into the scan tab.
        self.t_min_conf.setValue(self.cfg.scan.suppression.min_confidence)
        self.t_aggressive.setChecked(self.cfg.scan.suppression.aggressive_mode)
        self.status.showMessage("Scan settings applied.", 4000)


def _render_finding(f) -> str:
    """Render a finding as a single readable block for the right pane."""
    lines: list[str] = []
    lines.append(f"[{f.severity.value.upper()}] {f.title}")
    lines.append(
        f"rule={f.rule_id}  category={f.category.value}  side={f.side.value}  "
        f"confidence={f.confidence:.2f}"
    )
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
