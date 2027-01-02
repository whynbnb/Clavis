# Troubleshooting

**English** · [简体中文](TROUBLESHOOTING.zh-CN.md)

## `ssh-add -l` reports `error fetching identities: invalid format`

The client is usually talking to an old or wrong socket. Confirm that `SSH_AUTH_SOCK`
exactly matches the path shown in **Overview**, then restart the agent.

## `ssh-add -l` says `The agent has no identities`

- The key's "List this key in the agent" option is off.
- The key is in `needsReenrollment` state.
- The key policy is **Deny**.
- The agent is locked.

## Signing waits forever

Check whether notifications are disabled and the app is in the background; Clavis forces
the panel. If the panel is closed, the request is treated as denied.

## Touch ID does not appear

- The key policy is **Don't Ask** with no authentication requirement.
- "Touch ID Only" is selected but no fingerprint is enrolled.
- A Session Reuse or Allow for This Run grant is still valid.

## YubiKey not found

- Make sure YubiKey Manager is installed and a P-256, P-384, or P-521 key exists in slot 9A / 9C / 9D / 9E.
- The first access may require allowing smartcard permission.
- PIN / PUK are managed by the YubiKey and never stored by Clavis.

## Importing an OpenSSH private key fails

- **Incorrect passphrase** — re-enter it; the passphrase is never stored, so a typo only
  affects the current import.
- **Unsupported cipher** — every OpenSSH private-key cipher listed by `ssh -Q cipher`
  is supported; only future or non-OpenSSH algorithms report this error.
- `openssh-key-v1`, traditional PEM (PKCS#1 RSA / SEC1 EC), and PKCS#8 private keys
  (unencrypted or passphrase-protected) are accepted. Other formats such as PuTTY `.ppk`
  or OpenPGP are not.

## Keychain asks for authorization at startup or asks for the password repeatedly

Clavis no longer shows the login-keychain password dialog automatically at startup, and
never shows it before login completes. Startup only performs a read-only probe with no UI.
If the login keychain is locked, or an old key ACL does not trust the current build, the menu
bar shows **Not Authenticated**. Only clicking **Authenticate** in the popover or right-click
menu triggers the system authorization and repairs both the current signature and partition
in one write; later reads do not prompt again. Signing with that key fails closed and is
recorded in the activity log until authentication completes.

If several legacy keys exist, the first Authenticate action may ask for the login keychain
password once per legacy key; this happens only once. Ad-hoc designated requirements use the
binary cdhash, which changes on every rebuild; keep a stable developer certificate (with the
same Team and Bundle ID) for long-lived Keychain grants. Keys and backups are unaffected.

## Launch at login fails

- **Approval pending** — macOS accepted the registration but waits for you to allow it in
  **System Settings → General → Login Items**. The switch turns back off until then.
- **`Operation not permitted`** — macOS keeps one background-task record per bundle
  identifier and remembers the app's location. If Clavis previously ran from another
  folder (for example an Xcode build directory), that stale record blocks the new copy.
  Remove the old Clavis entry in Login Items and try again, or keep a single copy in
  `/Applications`.
- If no old entry is listed, reset the login-item database and restart the Mac:
  `sudo sfltool resetbtm`. This resets login items for every app, so re-enable the others
  afterwards.
- Ad-hoc builds change their designated requirement on every rebuild; a stable signing
  identity is better for long-lived login items. The background agent is a separate
  `SMAppService.agent(plistName:)` registration and may need its own approval.

## The menu bar icon is missing

- **Hidden Until Needed** and **Quit After Use** hide the icon after the display duration.
  A new signature request or opening Clavis shows it again.
- **Quit After Use** also ends the UI process only when the background agent is connected; otherwise Clavis keeps the UI process alive so signing continues.
- If the agent is completely unavailable, the menu bar icon is forced visible with a red
  warning and Retry / Quit controls.
- Check that Clavis is running and no second copy is holding the single-instance lock.

## The background agent is not running separately

When a debugger is attached (for example, **Run** in Xcode), Clavis keeps the agent
in-process. A sandboxed child process of a debugged app can abort in `libsecinit` before
`main`. Run the app from Finder or a Release build to exercise the separate background
process.

After upgrading the app, an old daemon may still be running. Opening the new version
detects the old build and replaces it by re-registering Clavis's own login item. If automatic
replacement fails, the menu bar forces **Background Agent Replacement Failed** with the reason
even while the in-app fallback still signs (errors outrank hidden menu-bar modes; normal
operation stays hidden), plus **Retry** and **Quit Completely** controls.

## Still stuck?

Open an issue at [whynbnb/Clavis](https://github.com/whynbnb/Clavis/issues). For security
problems, use
[GitHub Security Advisories](https://github.com/whynbnb/Clavis/security/advisories/new).
