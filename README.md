# Clavis

**English** · [简体中文](README.zh-CN.md)

Clavis is a local-first SSH agent for macOS, written in Swift 6 + SwiftUI. It keeps SSH private keys in the Secure Enclave, the Keychain, or a YubiKey PIV, and asks for local confirmation before every signature. There are no network requests, no telemetry, and no cloud sync.

- Bundle ID: `me.whynbnb.Clavis`
- Version: 1.0 (1)
- License: MIT
- Repository: [whynbnb/Clavis](https://github.com/whynbnb/Clavis)
- Minimum OS: macOS 15
- Language: Swift 6 (strict concurrency)
- UI: English / Simplified Chinese, follows the system by default; SSH, Touch ID, Secure Enclave, and other technical terms stay in English

## Features

| Capability | Implementation |
| --- | --- |
| Multiple keys, per-key isolation | A separate Keychain item / Secure Enclave tag / PIV slot per key |
| Local authentication | LocalAuthentication: Touch ID or login password, configurable per key |
| SSH agent | Unix domain socket in the app process; supports `identities` / `sign` / `lock` |
| Approval | In-app confirmation panel + notification actions (Allow Once / Allow & Reuse / Deny) |
| Hardware keys | YubiKey PIV (P-256, slots 9A / 9C / 9D / 9E); PINs are never stored |
| Backup & migration | PBKDF2-HMAC-SHA256 (600,000 iterations) + AES-256-GCM encrypted file |
| Audit | Local JSONL for signing, denial, timeout, lock, and backup events |
| Auto-lock | Screen lock / system sleep / manual lock in the app |
| Launch at login | `SMAppService.mainApp` |

### Supported key types

| Type | Private key location | Exportable | Notes |
| --- | --- | --- | --- |
| Secure Enclave P-256 | Secure Enclave | No | Not exportable; requires a provisioning profile; after moving to a new Mac, generate a new key and update `authorized_keys` |
| Software Ed25519 | Keychain | Yes | Recommended when you need migration |
| Software P-256 | Keychain | Yes | Same protection as Ed25519 |
| YubiKey PIV P-256 | Hardware | Public metadata only | The private key never leaves the card; the same card works on a new Mac |

RSA is not supported. Import accepts **unencrypted** OpenSSH `openssh-key-v1` Ed25519 / ECDSA P-256 private keys only. For a passphrase-protected key, remove the passphrase temporarily before importing:

```bash
ssh-keygen -p -f ~/.ssh/id_ed25519 -N ""
# Import, delete the temporary file, then set a passphrase again if needed
```

## Settings

Settings is a tabbed window with **General**, **Agent**, **Approval**, **Security**, and **Backup**. Open it with `Cmd+,`, the app menu, or **More (⋯) → Settings** in the toolbar. Backup and migration now live in the Backup tab; the main sidebar no longer has separate Settings or Backup entries, and there is no About tab. The app menu's **About Clavis** item opens a dedicated window with the version, repository, and MIT license.

The General tab contains:

| Setting | Options | Behavior |
| --- | --- | --- |
| Language | Follow System / 简体中文 / English | Switches immediately, no restart; UI, date formatting, notification actions, and approval panels update together |
| Theme | Follow System / Light / Dark | Applies immediately to the main window, Settings, the menu bar panel, and signature approval windows |
| Menu bar | Always in Menu Bar / Hidden Until Needed / Quit After Use | Controls whether the menu bar icon is permanent, appears only for activity, or also ends the interface process |
| Display duration | 5–120 seconds (default 15) | How long the icon stays visible in the two non-permanent modes |
| Start Background Agent at Login | Off / On | Registers a LaunchAgent so the agent listens after login without opening the Clavis window |

- Language and theme default to **Follow System**.
- The language setting only changes Clavis's own UI; it never changes the macOS language.
- English translations use the Chinese source text as the lookup key. Resources live in `Clavis/Resources/en.lproj/Localizable.strings`; edit `scripts/generate-strings.py` and regenerate to maintain them.
- Settings from older versions without these fields are treated as **Follow System**.

## Background agent and menu bar

Clavis runs SSH listening in a **separate background process** started from the same signed app bundle. The process uses the same sandbox container and Keychain items, but no SwiftUI/AppKit window is created. It keeps the agent socket open, answers `ssh-add -l`, and performs signing after approval.

- **Always in Menu Bar** keeps the UI process and the menu bar icon alive.
- **Hidden Until Needed** hides the icon after the display duration; the UI process stays available.
- **Quit After Use** hides the icon and ends the UI process after the duration. The background agent keeps running.
- **Start Background Agent at Login** registers a per-user LaunchAgent; the agent then listens after login even if Clavis has never been opened. macOS may ask you to allow it under Login Items.
- When a new signature request needs a UI, the agent wakes Clavis in background mode, so the main window stays hidden and only the menu bar/notification appears.
- If the UI cannot be started, the request **fails closed** and is denied.
- Quitting with `Cmd+Q` ends the UI only. The menu bar icon's right-click menu has **Quit App** and **Quit Completely** (stops the background agent too), along with **Settings**, **About Clavis** (with version), and **Restart Clavis**.
- Left-clicking the menu bar icon opens the status panel; right-clicking opens the short menu.
- Clavis keeps a single foreground UI instance. Launching it again activates the existing window instead of creating a second menu bar item or a second agent; the background agent is shared.
- Settings changes are sent to the agent immediately; key changes reload in both processes.
- When a debugger is attached (for example, **Run** from Xcode), Clavis keeps the agent **in-process**. A sandboxed child process of a debugged app can abort in `libsecinit` before `main` (`SYSCALL_SET_USERLAND_PROFILE`). Run the app from Finder or a Release build to exercise the separate background process.

The menu bar panel can show up to four pending requests with **Allow Once**, **Allow & Reuse**, and **Deny** buttons. YubiKey PINs can be entered directly in the menu bar card.

## Build

Requirements:

- Xcode 16 or newer (verified with Xcode 27.2 / Swift 6.4.2)
- [XcodeGen](https://github.com/yonaskolb/XcodeGen) (only needed to regenerate the project after editing `project.yml`)

The repository already contains a generated `Clavis.xcodeproj`, so you can open it directly:

```bash
cd /Users/tom/Downloads/Clavis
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

### Signing and hardening

The repository is **ad-hoc signed** by default and contains no developer certificate, Team ID, or personal information:

```yaml
CODE_SIGN_STYLE: Manual
CODE_SIGN_IDENTITY: "-"
DEVELOPMENT_TEAM: ""
```

An ad-hoc build is enough to run on the local Mac; App Sandbox, smartcard, and user-selected file permissions still apply. Release builds normally have Hardened Runtime, but Debug builds with the debug dylib have runtime disabled by Xcode (“Disabling hardened runtime with ad-hoc codesigning”). The script handles hardening, explicit entitlements, verification, and quarantine removal:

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

- Hardened Runtime cannot load Xcode's debug dylib (ad-hoc signing has no Team ID, so library validation rejects it). `--debug` passes `ENABLE_DEBUG_DYLIB=NO`; re-signing an existing Debug app fails with a message to rebuild.
- Ad-hoc designated requirements use the binary cdhash, so the first key read after each rebuild may ask for the login keychain password. Click “Always Allow”; keys are not lost.
- Secure Enclave still requires a provisioning profile with `com.apple.application-identifier`.
- To use a developer identity, override `CODE_SIGN_IDENTITY` / `DEVELOPMENT_TEAM` in `project.yml` or on the command line. Do not commit certificate information.

Keychain behavior:

- With a provisioning profile (`com.apple.application-identifier`): the Data Protection Keychain is used, `kSecAttrAccessControl` / Touch ID ACLs apply, and **Secure Enclave keys work**.
- With ad-hoc signing or no profile: Clavis falls back to the file-based Keychain. The file-based Keychain rejects `kSecAttrAccessControl` (`errSecMissingEntitlement -34018`), so software keys are stored with `WhenUnlockedThisDeviceOnly` and authenticated by in-app LocalAuthentication before each use. **Secure Enclave keys cannot be persisted; the add-key sheet disables them and explains why.**
- For distribution, use Developer ID + notarization with a provisioning profile so the Data Protection Keychain and Secure Enclave are available.

Current entitlements:

```
com.apple.security.app-sandbox
com.apple.security.files.user-selected.read-write
com.apple.security.smartcard
```

There is no `com.apple.security.network.client`, so the app cannot make network requests.

## First use

1. Launch Clavis.
2. In **Keys**, click `+` and add an Ed25519 key or import an OpenSSH private key. Secure Enclave requires a provisioning profile and is disabled in the default ad-hoc build.
3. Copy the public key to the server:

   ```bash
   # Copy the authorized_keys line from Clavis, or:
   ssh-copy-id -i ~/.ssh/id_ed25519.pub user@host
   ```

4. In **Overview**, copy `export SSH_AUTH_SOCK=...` and add it to `~/.zshrc`:

   ```bash
   export SSH_AUTH_SOCK="$HOME/Library/Containers/me.whynbnb.Clavis/Data/Library/Application Support/Clavis/agent.sock"
   ```

5. Open a new terminal and verify:

   ```bash
   ssh-add -l
   # 256 SHA256:... comment (ED25519)
   ```

6. GUI apps (VS Code, Tower, Fork, etc.) do not read your shell configuration. Use:

   ```bash
   launchctl setenv SSH_AUTH_SOCK "$HOME/Library/Containers/me.whynbnb.Clavis/Data/Library/Application Support/Clavis/agent.sock"
   ```

   Then fully quit and reopen the target app. `launchctl setenv` applies to processes started afterwards and must be run again after a reboot, or persisted with a LaunchAgent.

> The socket lives inside the App Sandbox container with mode `0600`. Other processes owned by the same user can still connect and **send requests**, so the real security boundary is per-signature approval + LocalAuthentication, not the socket itself.

## Third-party integrations

The toolbar's **More (⋯)** menu opens a dedicated **Third-Party Integrations** window. It contains copyable snippets for:

- **Terminal (zsh / bash)** — export `SSH_AUTH_SOCK` and add it to your shell profile.
- **GUI apps** — `launchctl setenv SSH_AUTH_SOCK ...`, then fully restart the app.
- **SSH config** — a `Host *` / `IdentityAgent` block for `~/.ssh/config`.
- **Common apps** — notes for VS Code, JetBrains IDEs, Fork / Tower / SourceTree, and 1Password / Secretive.
- **Verify** — `ssh-add -l` and `ssh -T git@github.com`.

The same menu also has an **SSH Config** entry that opens the window directly at that section.

`IdentityAgent` takes precedence over `SSH_AUTH_SOCK`. If `~/.ssh/config` already points at Secretive, 1Password, or another agent, replace that `IdentityAgent` or scope the entries per `Host`. Keep the quotes around the socket path because the App Sandbox container path contains a space.

## Approval and notifications

System notifications **can** carry action buttons. Clavis registers a `UNNotificationCategory`:

- `Allow Once`
- `Allow & Reuse` (the exact scope is decided by the key policy)
- `Deny`
- Dismiss / close the notification → deny (`.customDismissAction`)

Notifications cannot be the only authorization path:

- Focus modes, summaries, or banner settings may hide or delay them.
- Action buttons usually require expanding the notification.
- Notifications cannot securely collect a YubiKey PIN.
- Notification actions are asynchronous and must be tied to a live `requestID`; local authentication is repeated before allowing.

Therefore:

- The confirmation panel, notification, and menu bar are all presentation paths. A menu-bar-only key can be approved from its menu bar card.
- Clicking Allow in a notification or the menu bar still runs Touch ID / login-password authentication (performed by the background agent). Failed authentication never signs.
- Disabled notifications, timeouts, unknown actions, and expired sessions **fail closed**.
- When the app is active and “send notifications while in the foreground” is off, Clavis forces the panel so requests cannot silently time out.
- **Allow Once** is not bound to Return, to avoid accidental approval when pressing Enter elsewhere; it must be clicked explicitly.
- YubiKey requests open the panel for a PIN. The PIN is used only for the current APDU and is never stored.

Each key chooses its approval mode at creation: **Panel + Notification**, **Panel Only**, **Notification Only**, or **Menu Bar**. Read-only keys cannot change it later. Global settings can adjust:

- Approval timeout (15–180 seconds)
- Session reuse (0–300 seconds, same client + same key)
- Notification sound, foreground notifications, password fallback

## Agent access policies

Each key chooses an access policy **and approval mode at creation**. By default the key is **read-only**, so neither can be changed later. Turn off “Read-only After Creation” when adding the key to allow both to be edited in the key details; changes are written to the activity log. High-risk policy changes still show an extra confirmation.

| Policy | Behavior |
| --- | --- |
| Ask Every Time | Show the approval panel for every signature. |
| Session Reuse | Ask once; the same client is then allowed automatically for the configured session duration. |
| Ask Once, Allow for This Run | Ask once per client, then allow until the background agent stops or the agent locks. |
| Don't Ask | No approval panel. If the key requires authentication, Touch ID / login password is still enforced; otherwise any local process with socket access can sign directly. |
| Deny | Not listed by the agent; all signature requests are denied. |

Notes:

- **Don't Ask** is the highest risk and must be explicitly confirmed at creation. Combined with “No Authentication”, signatures have no confirmation at all.
- YubiKey PIV requires a PIN for every signature, so it is fixed to “Ask Every Time”; other policies never bypass the PIN.
- Session reuse and run grants are bound to **the same client + the same key**; different SSH programs (Terminal, VS Code, Fork, etc.) are tracked separately.
- Locking the agent, screen lock, sleep, or quitting Clavis clears all reuse grants.
- Policies are read-only by default; only keys created with “Allow Editing Policy Later” can be changed in the key details.
- Old records and backups without the editability field are treated as read-only; old keys default to Panel + Notification.

## Security model

### Protected

- **Keys at rest**: Secure Enclave private keys are not exportable; Keychain private keys have access control (Data Protection Keychain or file-based fallback); PIV private keys stay on the card.
- **Memory**: software keys are read only at the moment of signing and buffers are wiped with `memset_s`; plaintext backup material is erased immediately.
- **Isolation**: App Sandbox, no network entitlement, socket `0600`, and independent policies per key.
- **Authentication**: `LAContext` enforces the key's authentication mode; `.biometryCurrentSet` accepts only the currently enrolled fingerprints. Even when the file-based Keychain fallback cannot use access control, in-app LocalAuthentication still runs.
- **Client identification**: `LOCAL_PEERPID` provides the PID, then `SecCodeCopyGuestWithAttributes` / code-signing information provides the client name, signing identifier, and PID, all written to the audit log.
- **Audit**: signing, denial, timeout, locking, key add/remove, backup import/export.
- **Locking**: manual / screen lock / sleep immediately cancels pending requests and clears session grants and LAContext reuse.

### Not protected

- Malware that already controls your user session (it can spoof UI, read the clipboard, or log keystrokes).
- A malicious client that you deliberately approve.
- Screen recording or abuse of Accessibility permissions.
- Compromised Secure Enclave / YubiKey firmware (outside the app's scope).
- “Remote approval” when notifications are disabled: Clavis has no remote channel.

### Passkeys / WebAuthn

Clavis uses **YubiKey PIV** for hardware support (CryptoTokenKit + PIV APDU), not WebAuthn/passkeys. An SSH agent needs raw P-256 ECDSA signatures, which PIV provides; WebAuthn assertion formats are not SSH-compatible. The private key always stays inside the YubiKey.

## Backup and migration

Export:

1. Open **Settings → Backup**.
2. Enter a backup passphrase of at least 10 characters (16+ random characters recommended).
3. Choose a save location.

The backup file is a JSON envelope:

```json
{
  "format": "clavis-backup",
  "version": 2,
  "kdf": { "name": "PBKDF2-HMAC-SHA256", "iterations": 600000, "salt": "..." },
  "cipher": "AES-256-GCM",
  "payload": "..."
}
```

- Key derivation: PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte random salt.
- Encryption: AES-256-GCM (CryptoKit).
- Backups include each key's access policy, approval mode, and read-only flag.
- Software keys export their 32-byte seed; each export triggers one local authentication.
- Secure Enclave private keys are **not** exported; only the public key and metadata are backed up, and the record is marked “needs re-enrollment” after import.
- For YubiKey, only the public key, slot, and comment are backed up; the same card works on a new Mac.
- Import de-duplicates by public key; corrupt files, newer versions, and weak KDF parameters are rejected.
- Backups are never uploaded anywhere.
- Backups containing the new access policies use envelope/payload version 2; older Clavis versions ask you to upgrade instead of misparsing them.
- Upgrades do not rewrite existing key policies: an old `allowSession` value is displayed with the new “Session Reuse” semantics, other values stay unchanged, and old records default to read-only.

Migration checklist:

1. Export a backup and keep the file and passphrase separate.
2. Install Clavis on the new Mac, import the backup, and verify fingerprints.
3. Regenerate Secure Enclave keys on the new Mac and update the server's `authorized_keys`.
4. YubiKey users just insert the original card.
5. On the old Mac, delete the keys and backup files, and remove `SSH_AUTH_SOCK` from shell / launchctl configuration.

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
Tools/          App icon generator and preview
project.yml     XcodeGen configuration
```

The SSH agent runs in a separate background process (`--agent-daemon`) started from the same executable. The UI and the agent share `keys.json` and the Keychain container and communicate over a 0600 control socket; the agent keeps listening when the UI quits. `ssh-add -l` and real signatures use the agent socket.

## Development and testing

Unit tests cover:

- SSH wire encoding / mpint
- Ed25519 / P-256 key blobs, fingerprints, signature blobs
- ECDSA DER → SSH `r || s` conversion (including verification)
- Agent protocol parsing and response framing (avoiding duplicate length prefixes)
- OpenSSH private key parsing (Ed25519, P-256, rejecting encrypted keys)
- Protected software-key write/read under the file-based Keychain fallback (regression for `-34018`)
- PBKDF2 known vectors, AES-GCM backup round-trip
- Access-policy grants, read-only policy enforcement, backup policy restoration
- Menu bar modes, menu-bar approval flags, and the control-channel message format
- Localization resources, format placeholders, and theme appearances

50 tests currently pass.

```bash
xcodebuild -project Clavis.xcodeproj -scheme Clavis \
  -configuration Debug -destination 'platform=macOS' test
```

### App icon and key mark

`Tools/GenerateAppIcon.swift` draws the icon in code: a soft teal key with a pointed, two-notch bit and a check-shaped keyhole, floating on a pale mint gradient. Run it after changing the design; it writes the 1024 pt master and every macOS size to `Clavis/Resources/Assets.xcassets/AppIcon.appiconset`, then refreshes `Contents.json`. A large preview is written to `Tools/AppIcon-preview.png`.

The same script exports the key as a standalone `KeyMark` PNG set (160/320/480 px) in `Clavis/Resources/Assets.xcassets/KeyMark.imageset`, used by the Overview hero card. Its preview is `Tools/KeyMark-preview.png`.

```bash
swift Tools/GenerateAppIcon.swift
```

### DEBUG-only switches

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
| `CLAVIS_DEV_REGISTER_AGENT=1` | Register the background-agent login item (debug) |
| `CLAVIS_DEV_UNREGISTER_AGENT=1` | Unregister the background-agent login item (debug) |

Example:

```bash
"/path/to/Clavis.app/Contents/MacOS/Clavis" \
  CLAVIS_DEV_RESET=1 CLAVIS_DEV_SEED=1
```

> Do not use these switches with production builds or real keys.

## Troubleshooting

**`ssh-add -l` reports `error fetching identities: invalid format`**

The client is usually talking to an old or wrong socket. Confirm that `SSH_AUTH_SOCK` exactly matches the path shown in **Overview**, then restart the agent.

**`ssh-add -l` says `The agent has no identities`**

- The key's “List this key in the agent” option is off.
- The key is in `needsReenrollment` state.
- The key policy is Deny.
- The agent is locked.

**Signing waits forever**

Check whether notifications are disabled and the app is in the background; Clavis forces the panel. If the panel is closed, the request is treated as denied.

**Touch ID does not appear**

- The key policy is “No Authentication”.
- “Touch ID Only” is selected but no fingerprint is enrolled.
- A Session Reuse or Allow for This Run grant is still valid.

**YubiKey not found**

- Make sure YubiKey Manager is installed and a P-256 key exists in slot 9A / 9C / 9D / 9E.
- The first access may require allowing smartcard permission.
- PIN / PUK are managed by the YubiKey and never stored by Clavis.

**Keychain asks for authorization after a rebuild**

Ad-hoc designated requirements use the binary cdhash, which changes on every rebuild. Enter the login keychain password and click “Always Allow” on the first key read; keys and backups are unaffected. Use a stable developer certificate or provisioning profile to reduce prompts.

**Launch at login fails**

`SMAppService.mainApp` needs a stable signing identity; ad-hoc or unsigned builds may fail to register.

## Known limitations

- RSA keys and encrypted OpenSSH private keys are not supported yet.
- Secure Enclave private keys cannot be backed up; this is a hardware design constraint, not a bug.
- There is no remote approval; Clavis has no network access.
- `ssh-add -x` can lock the agent; unlocking must be authenticated inside Clavis, and `ssh-add -X` is refused.
- Notification actions cannot collect a PIN, so PIV requests return to the panel.
- Builds without a provisioning profile cannot create Secure Enclave keys (the Data Protection Keychain is unavailable); software Ed25519 / P-256 keys still work.
- Without a profile, software keys have no Keychain ACL and authentication is handled by in-app LocalAuthentication. This is a development fallback; distribution builds should use a profile.
- The default build is ad-hoc signed and contains no developer information; configure a provisioning profile yourself when you need Secure Enclave / Data Protection Keychain.
- Notarization is not configured; a Developer ID flow is required before public distribution.

## License

Clavis is released under the MIT License. See [LICENSE](LICENSE) for the full text.
