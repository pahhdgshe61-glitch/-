# GlitchHunter

> Universal game security audit toolkit — **static analysis + decompilation + live network monitoring + AI-powered fix generator**, in a single tool.

GlitchHunter helps independent game developers find places where cheaters can attack their games, **before** the cheaters do. It points out **WHERE** the vulnerability is in your code, **HOW** an attacker would exploit it (step-by-step, tooling and all), and **HOW** to fix it (with concrete patch snippets and generated tests).

It is **not** an anti-cheat. Anti-cheats (BattlEye, EAC, Vanguard) catch players at runtime. GlitchHunter is a **debugger / auditor** that fixes the underlying problem so cheaters have nothing to exploit.

---

## What's inside

1. **Static scanner** — multi-language (C/C++/C#/JS/TS/Python/Go/Java/Lua/GDScript), rule-based, 50+ starter rules across 9 categories.
2. **Decompilation pipeline** — auto-detects PE/ELF/APK/.NET binaries and shells out to Ghidra / JADX / ilspycmd. The decompiler output is then fed back into the static scanner.
3. **Asset scanner** — detects open `.lua`/`.json`/`.cfg` shipped with the game, leftover `.pdb`, Unity development builds, source-maps, `.env` files in the release.
4. **Live network monitor** — mitmproxy + scapy, real-time anomaly detection (replay, rate-limit gaps, out-of-range values, traffic on routes flagged by stage 1).
5. **Cheat-Vector Mapper** — every finding has: **WHERE** (file:line + snippet), **WHAT** (category + severity + side), **HOW** an attacker exploits it (steps, tools, example payload), and **HOW** to fix it (server / client changes, before/after patch, test sketch).
6. **AI co-pilot** — provider-agnostic (NVIDIA NIM, Devin API, OpenAI-compatible, custom base URL). Generates fix patches and tests on demand. Built to work even with weak models because prompts are short, concrete and findings-grounded.
7. **PyQt6 GUI** — dark-themed tabs for Project Scan / Network Monitor / Findings / AI Co-pilot / Settings.
8. **Reports** — HTML / JSON / Markdown export.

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

# Scan a project folder, writes report.html / report.md / report.json into ./reports
glitchhunter scan ./path/to/your/game --report-dir reports

# Or try it against the bundled intentionally-vulnerable demo target
glitchhunter scan examples/vulnerable_game --report-dir reports

# Launch the GUI
glitchhunter gui

# Live network monitor seeded by static findings
glitchhunter net --seed-from reports/report.json
```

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

## Security policy

GlitchHunter is intended **only** for auditing software you own or have written permission to audit. It will refuse to run runtime hooks against processes that are not pointed at as user-owned targets. See `SECURITY.md`.

---

## License

MIT — see `LICENSE`.
