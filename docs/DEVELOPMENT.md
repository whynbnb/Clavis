# Development

**English** · [简体中文](DEVELOPMENT.zh-CN.md)

Build, signing, project layout, tests, and debug helpers for Clavis.

## Build

Requirements:

- Xcode 16 or newer (verified with Xcode 27.2 / Swift 6.4.2)
- [XcodeGen](https://github.com/yonaskolb/XcodeGen) — only needed to regenerate the project
  after editing `project.yml`

The repository already contains a generated `Clavis.xcodeproj`:

```bash
open Clavis.xcodeproj
```

Regenerate after changing `project.yml`:

```bash
xcodegen generate
```

Build and test from the command line:

```bash
xcodebuild -project Clavis.xcodeproj -scheme Clavis \
  -configuration Debug -destination 'platform=macOS' build

xcodebuild -project Clavis.xcodeproj -scheme Clavis \
  -configuration Debug -destination 'platform=macOS' test
```

## Signing and hardening

The repository is **ad-hoc signed** by default and contains no developer certificate,
Team ID, or personal information:

```yaml
CODE_SIGN_STYLE: Manual
CODE_SIGN_IDENTITY: "-"
DEVELOPMENT_TEAM: ""
```

An ad-hoc build is enough to run on the local Mac; App Sandbox, smartcard, and
user-selected file permissions still apply. Release builds normally have Hardened Runtime,
but Debug builds with the debug dylib have runtime disabled by Xcode ("Disabling hardened
runtime with ad-hoc codesigning"). The script handles hardening, explicit entitlements,
verification, and quarantine removal:

```bash
./scripts/self-sign.sh                        # Release build + self-sign + Hardened Runtime
./scripts/self-sign.sh --debug                # Debug build (debug dylib disabled) + Hardened Runtime
./scripts/self-sign.sh /path/to/Clavis.app    # Re-sign an existing app
```

The script:

- re-signs with `codesign --sign - --options runtime --timestamp=none`;
- explicitly applies `Clavis/Resources/Clavis.entitlements`;
- ensures `get-task-allow` is absent;
- verifies the signature and the `runtime` flag;
- clears `com.apple.quarantine` so the app can be copied to another Mac.

The default output is `build/Build/Products/Release/Clavis.app`.

Notes:

- Hardened Runtime cannot load Xcode's debug dylib (ad-hoc signing has no Team ID, so
  library validation rejects it). `--debug` passes `ENABLE_DEBUG_DYLIB=NO`; re-signing an
  existing Debug app fails with a message to rebuild.
- Ad-hoc designated requirements use the binary cdhash, so the first key read after each
  rebuild may ask for the login keychain password. Click "Always Allow"; keys are not lost.
- Secure Enclave still requires a provisioning profile with `com.apple.application-identifier`.
- To use a developer identity, override `CODE_SIGN_IDENTITY` / `DEVELOPMENT_TEAM` in
  `project.yml` or on the command line. Do not commit certificate information.

Keychain behavior is described in [Security](SECURITY.md#signing-and-provisioning).

## Project structure

```
Clavis/
  App/          App entry, AppModel, AppDelegate, settings
  Agent/        Unix socket server, agent protocol, client identity, signing orchestration
  Auth/         LocalAuthentication, approval panel, notifications, approval center
  Backup/       Encrypted backup and restore
  Keys/         Keychain / Secure Enclave / PIV / OpenSSH parsing
  Support/      SSH wire format, SecureBytes, paths, audit, localization and theme
  UI/           SwiftUI views
  Resources/    Info.plist, entitlements, assets, localized strings
ClavisTests/    Unit tests
scripts/        Self-signing + Hardened Runtime, translation resource generator
Tools/          App icon generator and previews
project.yml     XcodeGen configuration
```

The SSH agent runs in a separate background process (`--agent-daemon`) started from the
same executable. The UI and the agent share `keys.json` and the Keychain container and
communicate over a `0600` control socket; the agent keeps listening when the UI quits.
`ssh-add -l` and real signatures use the agent socket.

## Tests

Unit tests cover:

- SSH wire encoding / mpint
- Ed25519 / ECDSA P-256/P-384/P-521 / RSA key blobs, fingerprints, signature blobs
- ECDSA DER → SSH `r || s` conversion (including verification)
- Agent protocol parsing and response framing (avoiding duplicate length prefixes)
- OpenSSH private key parsing (Ed25519, ECDSA P-256/P-384/P-521, RSA, ML-DSA-44 + Ed25519)
- PEM/PKCS#1/SEC1/PKCS#8 import (plaintext, legacy OpenSSL PEM encryption, PBES2 with HMAC-SHA1/256 and AES-CBC/GCM)
- Encrypted `openssh-key-v1` import with bcrypt_pbkdf and every `ssh -Q cipher` (AES-CBC/CTR/GCM, ChaCha20-Poly1305, 3DES-CBC)
- OpenSSH private key export round-trip, including validation with system `ssh-keygen`
- ML-DSA-44 + Ed25519 generation, sign/verify, import/export, backup restore, and two-way interoperability with system `ssh-keygen`
- SSH certificate parsing, public-key binding, agent dual identities and certificate signing, backup persistence, and certificate type coverage for every key algorithm
- Vendored libcrux (MIT) for ML-DSA-44 under `Clavis/Crypto/`
- Per-key export permission defaults and immutability
- Protected software-key write/read under the file-based Keychain fallback (regression for `-34018`)
- Non-interactive file-Keychain readability probe and ACL repair for current signature + partition
- PBKDF2 known vectors, AES-GCM backup round-trip
- PIV point parsing, multi-curve key creation, and signature verification for P-256/P-384/P-521
- Short ECDSA mpint scalar normalization and RSA 2048–4096 bounds for import/restore/generation
- Secure Enclave public-key blob matching, x963 wrapping, and protection normalization
- Approval cancel/lock/policy-revocation races, client cdhash identity, and local PIN lifetime
- Backup/import healing of missing private keys, save-failure rollback, and secret buffer cleanup
- End-to-end encrypted backup export → delete source keys → restore → sign/export
- Access-policy grants, read-only policy enforcement, backup policy restoration
- Connection-success notification default, persistence, and legacy snapshot compatibility
- Menu bar modes, menu-bar approval flags, and the control-channel message format
- Localization resources, format placeholders, and theme appearances

132 tests currently pass.

```bash
xcodebuild -project Clavis.xcodeproj -scheme Clavis \
  -configuration Debug -destination 'platform=macOS' test
```

## App icon and key mark

`Tools/GenerateAppIcon.swift` draws the icon in code: a soft teal key with a pointed,
two-notch bit and a check-shaped keyhole, floating on a pale mint gradient. Run it after
changing the design; it writes the 1024 pt master and every macOS size to
`Clavis/Resources/Assets.xcassets/AppIcon.appiconset`, then refreshes `Contents.json`.
A large preview is written to `Tools/AppIcon-preview.png`.

The same script exports the key as a standalone `KeyMark` PNG set (160/320/480 px) in
`Clavis/Resources/Assets.xcassets/KeyMark.imageset`, used by the Overview hero card. Its
preview is `Tools/KeyMark-preview.png`.

```bash
swift Tools/GenerateAppIcon.swift
```

## DEBUG-only switches

Compiled only under `#if DEBUG`; not present in release builds:

| Environment variable | Effect |
| --- | --- |
| `CLAVIS_DEV_RESET=1` | On launch, delete Keychain items for registered keys and clear the Clavis container data (audit, socket) |
| `CLAVIS_DEV_SEED=1` | If there are no keys, create an Ed25519 test key with no authentication |
| `CLAVIS_DEV_SEED_PROTECTED=1` | With `CLAVIS_DEV_SEED`, protect the test key with Touch ID / login password |
| `CLAVIS_DEV_SEED_POLICY` | With `CLAVIS_DEV_SEED`, choose the test key policy: `ask` / `session` / `run` / `silent` / `deny` |
| `CLAVIS_DEV_SEED_APPROVAL` | With `CLAVIS_DEV_SEED`, choose the test key approval mode: `panel` / `notification` / `menuBar` |
| `CLAVIS_DEV_SEED_EDITABLE=1` | With `CLAVIS_DEV_SEED`, allow editing the test key's policy and approval mode |
| `CLAVIS_DEV_MENUBAR_MODE` | Override the menu bar mode for this run: `always` / `onDemand` / `quitAfterUse` |
| `CLAVIS_DEV_MENUBAR_DURATION` | Override the menu bar display duration in seconds |
| `CLAVIS_DEV_APPROVAL_TIMEOUT` | Override the approval timeout in seconds (useful with `menuBar`) |
| `CLAVIS_DEV_AUTOAPPROVE=1` | Skip the panel and approve signatures directly; protected keys still run local authentication (**automation only**) |
| `CLAVIS_DEV_LANGUAGE` | Force the UI language: `system` / `chinese` / `english`; does not write settings |
| `CLAVIS_DEV_THEME` | Force the appearance: `system` / `light` / `dark`; does not write settings |
| `CLAVIS_DEV_OPEN_SETTINGS=1` | Open the Settings window automatically after launch |
| `CLAVIS_DEV_SHOW_ABOUT=1` | Open the About window automatically after launch |
| `CLAVIS_DEV_OPEN_INTEGRATIONS` | Open the integrations window at launch: `terminal` / `guiApps` / `sshConfig` / `apps` / `verify` |
| `CLAVIS_DEV_PAGE` | Open a sidebar page on launch: `overview` / `keys` / `activity` |
| `CLAVIS_DEV_SETTINGS_TAB` | Open Settings on a tab: `general` / `agent` / `approval` / `security` / `backup` |
| `CLAVIS_DEV_RESET_PREFS=1` | Reset language and theme to Follow System on launch; keys are untouched |
| `CLAVIS_DEV_CLEAR_AUDIT=1` | Clear the activity log on launch; keys are untouched |
| `CLAVIS_DEV_REGISTER_AGENT=1` | Register the background-agent login item (debug) |
| `CLAVIS_DEV_UNREGISTER_AGENT=1` | Unregister the background-agent login item (debug) |
| `CLAVIS_DEV_SHOW_MENUBAR_PANEL=1` | Open the menu bar panel after launch |
| `CLAVIS_DEV_SHOW_MENUBAR_MENU=1` | Open the menu bar right-click menu after launch |

Example:

```bash
"/path/to/Clavis.app/Contents/MacOS/Clavis" \
  CLAVIS_DEV_RESET=1 CLAVIS_DEV_SEED=1
```

> Do not use these switches with production builds or real keys.
