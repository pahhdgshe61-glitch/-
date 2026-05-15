"""Module entry — ``python -m glitchhunter``.

Behaviour:
    * If invoked with no arguments, launch the GUI (so a user double-clicking
      the frozen ``glitchhunter.exe`` lands in the GUI).
    * If invoked with any subcommand, defer to the Click CLI.
"""

from __future__ import annotations

import sys


def _looks_like_gui_launch() -> bool:
    if len(sys.argv) <= 1:
        return True
    # If the binary name says "cli", always run the CLI, even with no args.
    exe = (sys.executable or "").lower()
    if "_cli" in exe or "glitchhunter_cli" in exe:
        return False
    return False


def main() -> int:
    if _looks_like_gui_launch():
        from .core.config import Config
        from .gui.app import run_gui

        return run_gui(Config())
    from .cli import main as cli_main

    return cli_main()


if __name__ == "__main__":
    raise SystemExit(main())
