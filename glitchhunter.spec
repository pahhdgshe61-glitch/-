# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for the GlitchHunter Windows build.

Build from a Windows host with:
    pip install -e ".[gui,dev]" pyinstaller
    pyinstaller glitchhunter.spec --clean --noconfirm

The result is a single-folder build under ``dist/glitchhunter/`` plus the
launcher ``dist/glitchhunter/glitchhunter.exe``. We deliberately *don't* use
``--onefile`` because PyQt6 + every YAML rule pack inflate startup time to
several seconds when bootstrapped from a single archive.
"""

from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules


HERE = Path(SPECPATH).resolve()
PKG = HERE / "src" / "glitchhunter"


# Bundle every YAML rule pack and the GUI assets next to the executable so
# importlib.resources can still load them from the frozen exe.
datas = []
datas += [(str(PKG / "rules" / "data"), "glitchhunter/rules/data")]
datas += [(str(PKG / "gui" / "assets"), "glitchhunter/gui/assets")]

# Pull in optional plugins that PyInstaller's static analysis can't see.
hiddenimports = []
hiddenimports += collect_submodules("glitchhunter")
hiddenimports += [
    "PyQt6",
    "PyQt6.QtCore",
    "PyQt6.QtGui",
    "PyQt6.QtWidgets",
    "yaml",
    "click",
    "httpx",
    "rich",
    "rich.console",
    "rich.table",
    "jinja2",
]


a = Analysis(
    [str(PKG / "__main__.py")],
    pathex=[str(HERE / "src")],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "tkinter",
        "matplotlib",
        "numpy",
        "scipy",
        "pandas",
    ],
    noarchive=False,
)

pyz = PYZ(a.pure)


exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="glitchhunter",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,                      # GUI launcher; CLI users use _cli.exe
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

# Companion CLI executable (console window enabled). Users who launch
# `glitchhunter scan ...` from a terminal get a real console attached.
exe_cli = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="glitchhunter_cli",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    exe_cli,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="glitchhunter",
)
