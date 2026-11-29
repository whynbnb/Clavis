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

- Make sure YubiKey Manager is installed and a P-256 key exists in slot 9A / 9C / 9D / 9E.
- The first access may require allowing smartcard permission.
- PIN / PUK are managed by the YubiKey and never stored by Clavis.

## Keychain asks for authorization after a rebuild

Ad-hoc designated requirements use the binary cdhash, which changes on every rebuild.
Enter the login keychain password and click "Always Allow" on the first key read; keys and
backups are unaffected. Use a stable developer certificate or provisioning profile to
reduce prompts.

## Launch at login fails

`SMAppService.mainApp` needs a stable signing identity; ad-hoc or unsigned builds may fail
to register. The background-agent login item is a separate
`SMAppService.agent(plistName:)` registration and may require approval in System Settings →
General → Login Items.

## The menu bar icon is missing

- **Hidden Until Needed** and **Quit After Use** hide the icon after the display duration.
  A new signature request or opening Clavis shows it again.
- **Quit After Use** also ends the UI process; the background agent keeps listening.
- Check that Clavis is running and no second copy is holding the single-instance lock.

## The background agent is not running separately

When a debugger is attached (for example, **Run** in Xcode), Clavis keeps the agent
in-process. A sandboxed child process of a debugged app can abort in `libsecinit` before
`main`. Run the app from Finder or a Release build to exercise the separate background
process.

## Still stuck?

Open an issue at [whynbnb/Clavis](https://github.com/whynbnb/Clavis/issues). For security
problems, use
[GitHub Security Advisories](https://github.com/whynbnb/Clavis/security/advisories/new).
