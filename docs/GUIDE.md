# Clavis Guide

**English** · [简体中文](GUIDE.zh-CN.md)

Detailed usage for Clavis 1.5. For the overview, see the [README](../README.md).

## First use

1. Launch Clavis.
2. Open **Keys**, click `+`, and create an ECDSA P-384 key or import an OpenSSH private key.
   Secure Enclave requires a provisioning profile and is disabled in the default ad-hoc build.
3. Copy the public key to the server:

   ```bash
   # Copy the authorized_keys line from Clavis, or:
   ssh-copy-id -i ~/.ssh/id_ed25519.pub user@host
   ```

4. Open **Overview** and add the exported socket path to your shell profile:

   ```bash
   export SSH_AUTH_SOCK="$HOME/Library/Containers/me.whynbnb.Clavis/Data/Library/Application Support/Clavis/agent.sock"
   ```

5. Open a new terminal and verify:

   ```bash
   ssh-add -l
   # 256 SHA256:... comment (ED25519)
   ```

The socket lives inside the App Sandbox container with mode `0600`. Other processes
owned by the same user can still connect and **send requests**, so the real security
boundary is per-signature approval plus LocalAuthentication, not the socket itself.

## Keys and import

| Type | Private key location | Exportable | Notes |
| --- | --- | --- | --- |
| Secure Enclave P-256 | Secure Enclave | No | Not exportable; requires a provisioning profile. After moving to a new Mac, generate a new key and update `authorized_keys`. |
| Software Ed25519 | Keychain | Yes | Compatibility; existing keys keep working, but new keys should move on. |
| Software P-256 | Keychain | Yes | Compatibility with older servers and clients. |
| Software P-384 / P-521 | Keychain | Yes | Recommended for new keys. |
| Software ML-DSA-44 + Ed25519 | Keychain | Yes | OpenSSH 10.6+ post-quantum hybrid; servers and clients must support `ssh-mldsa44-ed25519`. |
| Software RSA 2048–4096 | Keychain | Yes | Signs with `rsa-sha2-256` / `rsa-sha2-512`. |
| YubiKey PIV P-256/P-384/P-521 | Hardware | Public metadata only | The private key never leaves the card; the same card works on a new Mac. |

New keys should use **ECDSA P-384/P-521**. The
[NSA advisory of 2026-12-01](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
lists Ed25519 and 256-bit elliptic curves for replacement, and upstream OpenSSH has
switched its default `ssh-keygen` key to P-384. Ed25519, P-256, and RSA (3072 bits
or more) remain fully supported for compatibility and transition, but they are not
the default choice for new deployments.

OpenSSH 10.6's hybrid `ssh-mldsa44-ed25519` (ML-DSA-44 + Ed25519) is fully supported:
create it under **Add Key → ML-DSA**, or import, export, back up, and sign with it.
Servers and clients must also support the algorithm; older systems can keep using
ECDSA P-384/P-521.

Import accepts passphrase-protected and unencrypted OpenSSH `openssh-key-v1`
Ed25519, ECDSA P-256/P-384/P-521, RSA 2048–4096, and ML-DSA-44 + Ed25519 private keys. Enter the passphrase
in the import sheet; it is used only for that decryption and is not stored. Every
OpenSSH private-key cipher from `ssh -Q cipher` is supported: AES-128/192/256-CBC,
AES-128/192/256-CTR, AES-128/256-GCM, ChaCha20-Poly1305, and legacy 3DES-CBC. Traditional
PEM (PKCS#1 RSA / SEC1 EC, including legacy OpenSSL `Proc-Type`/`DEK-Info` encryption)
and PKCS#8 (unencrypted or PBES2-encrypted with PBKDF2-HMAC-SHA1/224/256/384/512 and
AES-CBC, AES-GCM, or 3DES-CBC) are also supported.

Each key is created with an access policy and an approval mode. By default the key is
**read-only**, so neither can be changed later. Turn off **Read-only After Creation**
when adding the key to allow edits in the key details; changes are written to the
activity log.


In the key details you can import an OpenSSH certificate (`*-cert.pub`) that matches the
current public key. Ed25519, ECDSA P-256/P-384/P-521, RSA, and ML-DSA-44 + Ed25519 user
and host certificates are supported. Once attached, the agent offers both the plain key
and the certificate identity so clients can use certificate authentication. Certificate
metadata is stored with the key and included in encrypted backups. Clavis checks that the
embedded public key matches the key and displays validity, principals, extensions, and
the CA fingerprint; the server still validates the CA trust chain and certificate
signature. Attaching a certificate does not bypass approval or local authentication.

Software keys are **not exportable by default**. Enable **Allow exporting this key for
migration** when adding the key if you need to move its private key later. This choice
is fixed at creation:

- On: the key details show **Export OpenSSH Private Key…**, and encrypted backups include
  its private material.
- Off: only the public key and metadata can be exported. Encrypted backups restore the
  record but not the private key, so it is marked for re-enrollment.
- Keys created before this option existed keep their previous exportable behaviour.

### Migration and rotation

Clavis marks Ed25519, P-256, and RSA below 3072 bits as **Migration recommended**,
because the 2026-12-01 NSA advisory lists them for replacement. Select the key and use
**Generate Replacement Key…** to create an ECDSA P-384 key (or P-521 / ML-DSA-44 / RSA for
legacy servers) with the same protection, policy, and approval settings.

The old key is never deleted automatically. The sheet shows the new public key and a
four-step checklist: add it to `authorized_keys`, sign in once, remove the old line, then
delete the old key in Clavis. Secure Enclave and YubiKey P-256 keys are labelled
**Hardware limited**. For a YubiKey, you can regenerate the PIV slot with P-384/P-521 in
YubiKey Manager (which replaces the card key), or create a software replacement.

## Settings

Settings is a tabbed window with **General**, **Agent**, **Approval**, **Security**, and
**Backup**. Open it with `Cmd+,`, the app menu, or **More (⋯) → Settings** in the toolbar.
The app menu's **About Clavis** item opens a dedicated window with the version,
repository, and MIT license.

The **General** tab contains:

| Setting | Options | Behavior |
| --- | --- | --- |
| Language | Follow System / 简体中文 / English | Switches immediately, no restart; UI, date formatting, notification actions, and approval panels update together |
| Theme | Follow System / Light / Dark | Applies immediately to the main window, Settings, the menu bar panel, and signature approval windows |
| Menu bar | Always in Menu Bar / Hidden Until Needed / Quit After Use | Controls whether the icon is permanent, appears only for activity, or also ends the interface process |
| Lock reminder | On by default | Keeps the icon visible while the agent is locked or the keychain is not authenticated, even in an auto-hiding mode |
| Display duration | 5–120 seconds (default 15) | How long the icon stays visible in the two non-permanent modes |

- Language and theme default to **Follow System**.
- The language setting only changes Clavis's own UI; it never changes the macOS language.
- English translations use the Chinese source text as the lookup key. Resources live in
  `Clavis/Resources/en.lproj/Localizable.strings`; edit `scripts/generate-strings.py` and
  regenerate to maintain them.
- Settings from older versions without these fields are treated as **Follow System**.
- **Quit After Use** is offered only in **Background** runtime mode; in **In-App** mode
  quitting Clavis stops the agent.

The **Agent** tab controls the listening agent, **Approval** controls timeout/session
reuse/notification behavior, **Security** covers authentication and locking, and
**Backup** handles encrypted export/import.

## Menu bar and background agent

Clavis has two explicit SSH listening modes, chosen under **Settings → Agent → Background
Process**:

- **In-App**: the agent lives and dies with Clavis. Quitting Clavis stops signing, and the
  app does not offer keep-running-after-quit or “Quit After Use”.
- **Background**: the agent runs as a separate process registered as a system login item
  (the same executable with `--agent-daemon`). It starts at login, and opening Clavis
  actively starts it again if it is not running. Closing the window or quitting the UI
  does not interrupt signing.

Switching modes takes effect immediately: Background registers and starts the daemon;
In-App stops it and removes Clavis's own background login item. Both modes use the same
sandbox container and Keychain items but create no SwiftUI/AppKit window. The agent keeps
the socket open, answers `ssh-add -l`, and performs signing after approval.

- **Left-click** the icon opens the panel: **Open Clavis** is in the top-right corner,
  followed by two switches — lock/unlock and stop/start — plus any pending requests.
- **Right-click** opens the menu: **Unlock**, **Start**, **Launch at Login** (checkmarks
  show the active states), then **Settings**, **About 1.5 (6)**, **Restart**, **Quit App**,
  and **Quit Completely**.
- **Restart** restarts the UI and, in Background mode, the background agent too. With no
  external agent it restarts the UI only.
- **Quit App** quits the UI and menu bar icon; the background agent keeps running. With no
  external agent this is the same as **Quit Completely**.
- **Quit Completely** quits the UI and the background agent together.
- The red close button closes the window while the menu bar is set to stay resident. When
  the menu bar is not resident, it also ends the UI process, but never stops the external
  background agent. The Dock menu's **Quit** behaves like **Quit App**.
- **Always in Menu Bar** keeps the UI process and icon alive.
- **Hidden Until Needed** hides the icon after the display duration; the UI process stays available.
- **Quit After Use** (Background mode only) hides the icon and ends the UI process after the duration when the background agent is connected. If the background agent is not available, the UI process stays alive so signing keeps working.
- **Lock reminder** (enabled by default) keeps the icon visible while the agent is locked or the
  keychain is not authenticated, so the warning stays in the menu bar even in an auto-hiding mode.
  Auto-hide and auto-quit resume afterwards, and turning the setting off restores the normal behavior.
- **Agent unavailable / errors first**: when the agent is enabled but neither the background daemon
  nor the in-app fallback can serve signing, the menu bar forces an unavailable icon and red warning.
  A failed background-agent replacement, login-item error, or background connection error also forces
  an error icon and explanation even while the in-app fallback still signs. Error notices override
  auto-hide modes and the lock-reminder switch; in normal operation hidden modes still hide the icon.
  The popover and right-click menu offer **Retry**, **Quit App**, and **Quit Completely**; the UI
  never auto-quits while the agent is unavailable or has an error.
- **Not-authenticated state**: startup performs a read-only probe with no UI, so a login-keychain
  password dialog never appears automatically (and never before you have logged in). If the login
  keychain is locked or an old key ACL does not trust this build, the menu bar shows **Not
  Authenticated** with an **Authenticate** action in the popover and right-click menu. Only that
  explicit action triggers the system authorization and repairs both the current signature and
  partition in one write. Signing with such a software key fails closed and is written to the activity
  log until authentication completes.
- **Background** mode registers Clavis's own LaunchAgent automatically; macOS may ask you to
  allow it under Login Items. Opening Clavis immediately restarts the background agent when
  it is not running. After an in-place app upgrade, the new version detects the old daemon that is
  still running, unregisters and re-registers Clavis's own login item to stop it, and starts a fresh
  daemon without requiring a logout or manual toggle. The right-click **Launch at Login** item
  toggles the main app at login instead.
- When a new signature request needs a UI, the agent wakes Clavis in background mode, so the
  main window stays hidden and only the menu bar/notification appears.
- If the UI cannot be started, the request **fails closed** and is denied.
- `Cmd+Q` ends the UI only. Use **Quit Completely** to stop the background agent too.
- Clavis keeps a single foreground UI instance. Launching it again activates the existing
  window instead of creating a second menu bar item or agent; the background agent is shared.
- Settings changes are sent to the agent immediately; key changes reload in both processes.
- When a debugger is attached (for example, **Run** from Xcode), the agent runs **in-process**.
  A sandboxed child process of a debugged app can abort in `libsecinit` before `main`
  (`SYSCALL_SET_USERLAND_PROFILE`). Run from Finder or a Release build to exercise the
  separate background process.

The panel can show up to four pending requests with **Allow Once**, **Allow & Reuse**, and
**Deny** buttons. YubiKey PINs can be entered directly in the menu bar card.

## Approval and notifications

Each key chooses an approval mode at creation: **Panel + Notification**, **Panel Only**,
**Notification Only**, or **Menu Bar**. Read-only keys cannot change it later.

System notifications fall into two independent kinds:

- **Approval notifications** ask for permission before signing, follow each key's
  approval mode, and can carry action buttons. They can be turned off globally with
  **Enable Approval Notifications** under **Settings → Approval → Approval Notifications**;
  notification-only keys then fall back to the approval panel.
- **Connection-success notifications** are a separate result notification sent after every
  successful signature. They have no action buttons, do not depend on the key's approval
  notification mode or access policy, and are **on by default**. Turn them off under
  **Settings → Approval → Connection Success Notifications**.

Approval notifications can carry action buttons. Clavis registers a `UNNotificationCategory`:

- `Allow Once`
- `Allow & Reuse` (the exact scope is decided by the key policy)
- `Deny`
- Dismiss / close the notification → deny (`.customDismissAction`)

Notifications cannot be the only authorization path: focus modes and summaries may hide
them, action buttons usually require expanding the notification, and a notification cannot
securely collect a YubiKey PIN. Therefore:

- The confirmation panel, notification, and menu bar are all presentation paths. A
  menu-bar-only key can be approved from its menu bar card.
- Clicking Allow in a notification or the menu bar still runs Touch ID / login-password
  authentication (performed by the background agent). Failed authentication never signs.
- Disabled notifications, timeouts, unknown actions, and expired sessions **fail closed**.
- When the app is active and "send approval notifications while in the foreground" is off,
  Clavis forces the panel so requests cannot silently time out.
- **Allow Once** is not bound to Return; it must be clicked explicitly.
- YubiKey requests open the panel for a PIN. The PIN is used only for the current APDU and is never stored.

Global settings can adjust the approval timeout (15–180 s), session reuse (0–300 s, same
client + same key), the approval-notification master switch, connection-success
notifications, notification sound, foreground approval notifications, and password
fallback.

## Access policies

Each key chooses a policy and approval mode **at creation**. By default the key is
read-only, so neither can be changed later.

| Policy | Behavior |
| --- | --- |
| Ask Every Time | Show the approval panel for every signature. |
| Session Reuse | Ask once; the same client is then allowed automatically for the configured session duration. |
| Ask Once, Allow for This Run | Ask once per client, then allow until the background agent stops or the agent locks. |
| Don't Ask | No approval panel. If the key requires authentication, Touch ID / login password is still enforced; otherwise any local process with socket access can sign directly. |
| Deny | Not listed by the agent; all signature requests are denied. |

Notes:

- **Don't Ask** is the highest risk and must be explicitly confirmed at creation. Combined
  with "No Authentication", signatures have no confirmation at all.
- YubiKey PIV requires a PIN for every signature, so it is fixed to **Ask Every Time**;
  other policies never bypass the PIN.
- Session reuse and run grants are bound to **the same client + the same key**; different
  SSH programs (Terminal, VS Code, Fork, etc.) are tracked separately.
- Locking the agent, screen lock, sleep, or quitting Clavis clears all reuse grants.
- Policies are read-only by default; only keys created with editable policies can be
  changed in the key details.
- Old records and backups without the editability field are treated as read-only; old keys
  default to Panel + Notification.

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
- Backups include each key's access policy, approval mode, read-only flag, and export flag.
- Only software keys created with **Allow exporting this key for migration** include
  private material; each such export triggers one local authentication. Other software
  keys contribute only their public key and metadata.
- Exporting a single key from its details writes a plaintext `openssh-key-v1` private key
  with `0600` permissions. Delete the file after migration.
- Secure Enclave private keys are **not** exported; only the public key and metadata are
  backed up, and the record is marked "needs re-enrollment" after import.
- For YubiKey, only the public key, slot, and comment are backed up; the same card works on
  a new Mac.
- Import de-duplicates by public key; corrupt files, newer versions, and weak KDF parameters
  are rejected.
- Backups are never uploaded anywhere.
- Backups containing the new access policies use envelope/payload version 2; older Clavis
  versions ask you to upgrade instead of misparsing them.
- Upgrades do not rewrite existing key policies: an old `allowSession` value is displayed
  with the new "Session Reuse" semantics, other values stay unchanged, and old records
  default to read-only.

Migration checklist:

1. Export a backup and keep the file and passphrase separate.
2. Install Clavis on the new Mac, import the backup, and verify fingerprints.
3. Regenerate Secure Enclave keys on the new Mac and update the server's `authorized_keys`.
4. YubiKey users just insert the original card.
5. On the old Mac, delete the keys and backup files, and remove `SSH_AUTH_SOCK` from shell
   / launchctl configuration.

## Integrations

The toolbar's **More (⋯)** menu opens a dedicated **Third-Party Integrations** window with
copyable snippets for:

- **Terminal (zsh / bash)** — export `SSH_AUTH_SOCK` and add it to your shell profile.
- **GUI apps** — `launchctl setenv SSH_AUTH_SOCK ...`, then fully restart the app.
- **SSH config** — a `Host *` / `IdentityAgent` block for `~/.ssh/config`.
- **Common apps** — notes for VS Code, JetBrains IDEs, Fork / Tower / SourceTree, and
  1Password / Secretive.
- **Verify** — `ssh-add -l` and `ssh -T git@github.com`.

GUI apps do not read your shell configuration:

```bash
launchctl setenv SSH_AUTH_SOCK "$HOME/Library/Containers/me.whynbnb.Clavis/Data/Library/Application Support/Clavis/agent.sock"
```

Then fully quit and reopen the target app. `launchctl setenv` applies to processes started
afterwards and must be run again after a reboot, or persisted with a LaunchAgent.

`IdentityAgent` takes precedence over `SSH_AUTH_SOCK`. If `~/.ssh/config` already points at
Secretive, 1Password, or another agent, replace that `IdentityAgent` or scope the entries
per `Host`. Keep the quotes around the socket path because the App Sandbox container path
contains a space.
