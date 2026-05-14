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
