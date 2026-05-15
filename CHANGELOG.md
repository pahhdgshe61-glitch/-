# Changelog

## [Unreleased]

### Added

- Initial project skeleton (README, LICENSE, SECURITY, pyproject).
- Static scanner core: language detection, rule loader, regex + AST scanners.
- Starter rule pack across 9 categories: trust, crypto, net, auth, econ, time, debug, injection, secrets.
- Decompilation pipeline with auto-detect for PE/ELF/.NET/APK.
- Asset scanner for leftover artefacts in shipping game folders.
- Network monitor (HTTP via mitmproxy, raw via scapy) with anomaly detection seeded by static findings.
- AI co-pilot provider abstraction: NVIDIA NIM, Devin API, OpenAI-compatible, custom base URL.
- AI Dev Tools: generate fix patches, generate tests, custom system prompts.
- PyQt6 GUI with dark theme: Project Scan / Network Monitor / Findings / AI Co-pilot / Settings.
- HTML / JSON / Markdown report exporters.
- Intentionally-vulnerable demo game folder for end-to-end testing of the scanner.

### Added in 0.2 (decompile/translate/suppression expansion)

- **Decompile-aware rule pack** (`rules/data/decompile.yaml`) — 10 rules tuned for typical decompiler output: unbounded `strcpy`/`strcat`/`sprintf` in `FUN_*`, `srand(time(...))` / constant seeds, leftover cheat strings (`godmode`, `noclip`, debug menu literals), Android JNI exports with unchecked args, IL2CPP markers, hardcoded prod/stage server URLs, weak packet checksums (`crc32` / `md5` / `sha1` without HMAC), anti-debug calls in shipped client, inline-asm hotpaths, multi-KB stack arrays.
- **Deterministic readable-rewrite translator** (`decompile/translator.py`): renames `FUN_0040ABCD → handle_login_1`, `iVar1 → i1`, `pcVar3 → ptr1`, drops `(int)(int)` / `(undefined4)` redundant cast chains, normalises layout, prepends a header listing every rename. Output is fully deterministic — same input always produces the same translation.
- **AI-enhanced translator** (`decompile/ai_translate.py`): chunked (120 lines per chunk), short prompt, weak-model friendly. Runs the deterministic translator first then asks the LLM to refine names and types. Falls back to the deterministic chunk if the API call fails.
- **Folder/batch decompile** (`decompile/batch.py`): point it at a folder containing `Game.exe + Mono/*.dll + Plugins/x86_64/*.dll`, and every recognised binary (`*.exe / *.dll / *.so / *.dylib / *.apk / *.jar / *.class`) is decompiled in one pass. Survives individual failures, emits a JSON summary.
- **Suppression engine** (`scan/suppression.py`): per-finding confidence threshold, disable individual rule IDs, disable whole categories, glob path excludes, `// glitchhunter: ignore` / `# glitchhunter: ignore` / `-- glitchhunter: ignore` markers (custom marker configurable), aggressive mode toggle.
- **Project config** (`.glitchhunter.yaml`): auto-discovered by walking up from the scan target. Pin all of the above (plus AI provider, decompile output dir, ignore globs) so CI uses the same settings as local dev.
- **CLI flags**: `--source-only`, `--no-translate`, `--binaries <dir>`, `--min-confidence`, `--aggressive`, `--exclude-rule`, `--exclude-category`, `--config <path>`. New top-level commands: `glitchhunter decompile <path>`, `glitchhunter translate <path>`, `glitchhunter rules [--json]`, `glitchhunter config [--out <file>]`.
- **GUI**: 6th tab "Decompile / Translate" with batch progress table; "Project Scan" tab gains separate Source / Binaries inputs, source-only toggle, translate toggle, AI translate toggle, aggressive toggle, min-confidence spin box, min-severity dropdown. "AI Co-pilot" tab gains an "AI-translate snippet" button.
- **PyInstaller readiness**: `glitchhunter.spec` (GUI launcher + CLI launcher), `tools/build_windows.bat`, packaged YAML/QSS via `importlib.resources`.
- **Headless Qt** smoke tests in CI (`QT_QPA_PLATFORM=offscreen`).
