# GlitchHunter

> Universal game security audit toolkit — **static analysis + decompilation + live network monitoring + AI-powered fix generator**, in a single tool.

GlitchHunter helps independent game developers find places where cheaters can attack their games, **before** the cheaters do. It points out **WHERE** the vulnerability is in your code, **HOW** an attacker would exploit it (step-by-step, tooling and all), and **HOW** to fix it (with concrete patch snippets and generated tests).

It is **not** an anti-cheat. Anti-cheats (BattlEye, EAC, Vanguard) catch players at runtime. GlitchHunter is a **debugger / auditor** that fixes the underlying problem so cheaters have nothing to exploit.

---

## What's inside

1. **Static scanner** — multi-language (C/C++/C#/JS/TS/Python/Go/Java/Lua/GDScript), rule-based, **56+** starter rules across 10 categories. **Confidence-aware**: every match gets a 0–1 score, you set a global `--min-confidence`, suppress single rules / whole categories / paths from `.glitchhunter.yaml`, or annotate a line with `// glitchhunter: ignore` and the scanner skips it.
2. **Decompilation pipeline** — auto-detects PE/ELF/APK/.NET binaries and shells out to Ghidra / JADX / ilspycmd. Point it at a folder (Game.exe + Mono/*.dll + Plugins/x86_64/*.dll) and it **batch-decompiles every recognised binary** in one pass.
3. **Decompile-aware rules** — a dedicated rule pack for patterns that only show up in decompiled output: `FUN_*` unchecked `strcpy`, `srand(time(...))`, leftover cheat strings (`godmode`, `noclip`), JNI exports with unchecked args, IL2CPP markers, hardcoded server URLs, weak checksums on packets, anti-debug calls, etc.
4. **Readable-rewrite translator** — a **deterministic** post-pass that turns `FUN_0040ABCD → handle_login_1`, `iVar1 → i1`, `pcVar3 → ptr1`, drops `(int)(int)` double-casts, normalises layout, and writes a header listing every rename so the original is always recoverable. Optional **AI-enhanced translator** layers a small chunked LLM call on top to refine names and types — works with weak models.
5. **Asset scanner** — detects open `.lua`/`.json`/`.cfg` shipped with the game, leftover `.pdb`, Unity development builds, source-maps, `.env` files in the release.
6. **Live network monitor** — mitmproxy + scapy, real-time anomaly detection (replay, rate-limit gaps, out-of-range values, traffic on routes flagged by the static scan).
7. **Cheat-Vector Mapper** — every finding has: **WHERE** (file:line + snippet), **WHAT** (category + severity + side + confidence), **HOW** an attacker exploits it (steps, tools, example payload), and **HOW** to fix it (server / client changes, before/after patch, test sketch).
8. **AI co-pilot** — provider-agnostic (NVIDIA NIM, Devin API, OpenAI-compatible, local Ollama). Generates fix patches, tests, **readable translations of decompiled code**, and arbitrary dev tools by custom system prompt. Built to work even with weak models — prompts are short, concrete, findings-grounded.
9. **PyQt6 GUI** — dark-themed tabs for Project Scan / Decompile-Translate / Network Monitor / Findings / AI Co-pilot / Settings. Toggles for source-only mode, translation on/off, AI translation on/off, aggressive mode, min-confidence slider.
10. **Project config** — drop `.glitchhunter.yaml` at your game's repo root to pin suppression rules, decompile settings, AI provider, scan exclusions. CI uses the same file.
11. **Reports** — HTML / JSON / Markdown export.
12. **PyInstaller-ready** — ships with `glitchhunter.spec` and `tools/build_windows.bat`; one command on a Windows host gives you `dist/glitchhunter/glitchhunter.exe` + `glitchhunter_cli.exe`.

---

## Status

**Alpha.** Active development. See `CHANGELOG.md` and the GitHub issues for what's landed and what's next.

---

## Quick start

```bash
git clone https://github.com/pahhdgshe61-glitch/-.git glitchhunter
cd glitchhunter
python -m venv .venv && source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[gui,network]"

# Source-only scan of a project folder (skips decompile)
glitchhunter scan ./path/to/your/game --source-only --report-dir reports

# Source + decompile + translate in one pass; binaries can live in a separate folder
glitchhunter scan ./game/Source --binaries ./game/Bin --report-dir reports

# Translate one decompiled file (or a folder of them) standalone
glitchhunter translate ./decompiled/Game.c
glitchhunter translate ./decompiled/  # recurses

# Batch-decompile every binary under a folder, translate the output, write summary.json
glitchhunter decompile ./game/Bin --output ./.glitchhunter/decompiled --translate

# Try it against the bundled intentionally-vulnerable demo target
glitchhunter scan examples/vulnerable_game --report-dir reports

# Launch the GUI
glitchhunter gui

# Live network monitor seeded by static findings
glitchhunter net --seed-from reports/report.json

# See every loaded rule and where it came from
glitchhunter rules
```

### Tuning false positives

```bash
# Only show high-confidence findings
glitchhunter scan ./game --min-confidence 0.7

# Enable low-confidence rules (more findings, more noise)
glitchhunter scan ./game --aggressive

# Silence a category or a single rule globally
glitchhunter scan ./game --exclude-category debug --exclude-rule decompile.009.embedded-asm
```

In-source suppression: append `// glitchhunter: ignore` (or `# glitchhunter: ignore`, `-- glitchhunter: ignore`) to the offending line or the line directly above it. Configure the marker via `suppression.ignore_marker` in `.glitchhunter.yaml`.

A starter `.glitchhunter.example.yaml` ships at the repo root.

### AI co-pilot

Export an API key (any OpenAI-compatible endpoint will work — including NVIDIA
NIM at `https://integrate.api.nvidia.com/v1`, the Devin API, or a local Ollama):

```bash
export GLITCHHUNTER_AI_KEY=...
```

Then enable AI in **Settings → AI provider** inside the GUI, or run a custom
dev-tool prompt from the **AI Co-pilot** tab. Built-in presets:

- *Generate fix* — turns a finding into a concrete patch.
- *Generate test* — produces a failing test that passes after the fix.
- *Custom tool* — your own system prompt + your own user message.

The prompts are deliberately small and concrete so even a weak model can
produce useful output.

---

## Building a Windows .exe

On a Windows host, from a clean checkout:

```cmd
tools\build_windows.bat
```

This sets up a venv, installs build deps, and runs `pyinstaller glitchhunter.spec`. Output:

- `dist\glitchhunter\glitchhunter.exe` — GUI launcher (no console window)
- `dist\glitchhunter\glitchhunter_cli.exe` — CLI launcher with attached console

The spec bundles every YAML rule pack and the GUI theme via `importlib.resources`, so no extra files need to live next to the exe.

---

## Security policy

GlitchHunter is intended **only** for auditing software you own or have written permission to audit. It will refuse to run runtime hooks against processes that are not pointed at as user-owned targets. See `SECURITY.md`.

---

## License

MIT — see `LICENSE`.
