<p align="center">
  <img src="docs/assets/icon.png" width="112" alt="Clavis app icon">
</p>

<h1 align="center">Clavis</h1>

<p align="center">
  <img src="https://img.shields.io/badge/Swift-6-orange.svg" alt="Swift 6">
  <img src="https://img.shields.io/badge/macOS-15%2B-blue.svg" alt="macOS 15+">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green.svg" alt="MIT License"></a>
</p>

<p align="center"><b>English</b> · <a href="README.zh-CN.md">简体中文</a></p>

Clavis is a local-first SSH agent for macOS. Private keys stay in the Secure Enclave, Keychain, or a YubiKey PIV, and every signature requires local confirmation. No network access, no telemetry, no cloud sync.

> Vibe-coded with DeepSeek V4.1 Flash 1214 / OpenCode / HITL

## Screenshots

| Overview | Menu bar |
| --- | --- |
| ![Clavis overview](docs/assets/screenshot-overview.png) | ![Clavis menu bar panel](docs/assets/screenshot-menubar.png) |

## Highlights

- **Keys where they belong** — Secure Enclave, Keychain (Ed25519 / ECDSA / RSA), or YubiKey PIV; one isolated record per key.
- **Confirm every signature** — panel, notification actions, or the menu bar; Touch ID / login password enforced per key.
- **Per-key control** — access policy and approval mode are chosen at creation and read-only by default.
- **Always available, never intrusive** — a separate background agent keeps the socket open; the UI can hide or quit after use.
- **Export is opt-in** — new software keys cannot export private material by default; enable migration export when creating the key. The choice is fixed and applies to single-key export and encrypted backups.
- **Guided rotation** — Ed25519, P-256, and short RSA keys are marked for migration; generate a P-384 replacement and follow the checklist before deleting the old key.
- **Local-only data** — encrypted backup, local JSONL audit log, no network entitlement.
- **Clean menu bar workflow** — left-click for status and switches, right-click for settings, states, restart, and quit.

## Supported keys

| Type | Private key | Backup | Notes |
| --- | --- | --- | --- |
| Secure Enclave P-256 | Secure Enclave | No | Requires a provisioning profile; re-enroll on a new Mac |
| Software Ed25519 | Keychain | Yes | Compatibility; existing keys keep working, but new keys should move on |
| Software P-256 | Keychain | Yes | Compatibility with older servers and clients |
| Software P-384 / P-521 | Keychain | Yes | Recommended for new keys |
| Software RSA 2048–4096 | Keychain | Yes | Signs with `rsa-sha2-256` / `rsa-sha2-512` |
| YubiKey PIV P-256/P-384/P-521 | Hardware | Public metadata only | Private key never leaves the card |

New keys should use **ECDSA P-384/P-521**. Following the
[NSA advisory of 2026-12-01](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF),
Ed25519 and 256-bit elliptic curves are listed for replacement; upstream OpenSSH
has also switched its default key generation to P-384. Ed25519, P-256, and RSA
remain fully supported for compatibility and transition, but are not the default
choice. OpenSSH 10.6's hybrid `ssh-mldsa44-ed25519` key type is not supported yet;
P-384/P-521 is the interim recommendation. Passphrase-protected OpenSSH keys are
supported for AES-CTR and AES-CBC containers; keys encrypted with AES-GCM or
ChaCha20-Poly1305 must be re-encrypted with `ssh-keygen -p -Z aes256-ctr` first. See
[Guide](docs/GUIDE.md#keys-and-import) for import details.

## Quick start

1. Launch Clavis and add an ECDSA P-384 key under **Keys**.
2. Add the public key to the target server (`~/.ssh/authorized_keys` or `ssh-copy-id`).
3. Point your shell at the agent socket:

   ```bash
   export SSH_AUTH_SOCK="$HOME/Library/Containers/me.whynbnb.Clavis/Data/Library/Application Support/Clavis/agent.sock"
   ```

4. Open a new terminal and verify:

   ```bash
   ssh-add -l
   ```

GUI apps need `launchctl setenv` or `IdentityAgent`. See [Guide → Integrations](docs/GUIDE.md#integrations).

## Menu bar

- **Left-click** opens the panel: open Clavis, lock/unlock, stop/start the agent, and approve pending requests.
- **Right-click** opens the menu: unlock, start, launch at login, Settings, About, Restart, Quit App, Quit Completely.
- **Menu bar modes**: always visible, hidden until needed, or quit after use (5–120 s, default 15 s).
- The background agent is a separate process and keeps listening when the UI quits.

## Security

Clavis uses App Sandbox with no network entitlement. Software keys are read only at signing time and wiped from memory; PIV keys never leave the card. Locking, screen lock, and sleep cancel pending requests and reuse grants. The real boundary is per-signature confirmation plus LocalAuthentication, not the `0600` socket.

Read the full threat model in [Security](docs/SECURITY.md).

## Build

Requirements: Xcode 16+ (verified with Xcode 27.2 / Swift 6.4.2). XcodeGen is only needed after editing `project.yml`.

```bash
open Clavis.xcodeproj

xcodebuild -project Clavis.xcodeproj -scheme Clavis \
  -configuration Debug -destination 'platform=macOS' build
xcodebuild -project Clavis.xcodeproj -scheme Clavis \
  -configuration Debug -destination 'platform=macOS' test
```

The default build is ad-hoc signed. Use `./scripts/self-sign.sh` for Hardened Runtime and quarantine removal. Secure Enclave and the Data Protection Keychain need a provisioning profile. See [Development](docs/DEVELOPMENT.md#signing-and-hardening).

## Documentation

| Document | Contents |
| --- | --- |
| [Guide](docs/GUIDE.md) | First use, settings, menu bar, approvals, access policies, backup, integrations |
| [Security](docs/SECURITY.md) | Key storage, authentication, sandbox, threat model, limitations |
| [Development](docs/DEVELOPMENT.md) | Build, signing, project layout, tests, icon generation, debug switches |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Common errors and fixes |

## License

MIT. See [LICENSE](LICENSE).

Copyright © 2026 whynbnb.
