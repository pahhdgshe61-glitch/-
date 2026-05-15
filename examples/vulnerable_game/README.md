# Intentionally Vulnerable Mini-Game

This folder is **fake**. It is a tiny mock of an online game that
deliberately contains many of the security mistakes GlitchHunter is
designed to catch. Use it to validate the scanner without exposing your
real codebase.

DO NOT deploy any of this code. It is a target dummy, not a starting point.

Run the scanner:

```bash
glitchhunter scan examples/vulnerable_game --report-dir reports
```

Expected: tens of findings spanning trust / crypto / econ / debug / secrets / assets.
