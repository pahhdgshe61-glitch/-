# Security policy

GlitchHunter is a **defensive** security tool. It is intended **only** for auditing software you own or have written permission to audit.

## Scope

- The static scanner reads files from a path you provide. It does not exfiltrate code.
- The decompilation pipeline shells out to Ghidra / JADX / dnSpy / Il2CppDumper, which are well-known open-source tools. Outputs stay on your machine.
- The network monitor only captures traffic on interfaces you explicitly point it at, and stores capture files locally.
- The runtime hook module uses `frida` against processes **you launch yourself** through GlitchHunter's UI. It will not attach to arbitrary system processes.

## What GlitchHunter will not do

- It will not write malware, working cheats, ransomware, or weaponised exploits.
- It will not extract credentials, browser cookies, SSH keys, or wallets from a host.
- It will not bypass DRM or attach to processes belonging to other vendors' games.
- The AI co-pilot is constrained by a defensive system prompt: requests to generate cheats or weaponised PoCs are refused.

## Reporting a security issue

If you find a security issue **in GlitchHunter itself**, please open a private security advisory on GitHub rather than a public issue.
