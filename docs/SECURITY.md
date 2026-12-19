# Security Model

**English** · [简体中文](SECURITY.zh-CN.md)

Clavis is designed around one rule: **a signature happens only after a local decision**.
The SSH socket is a transport, not the security boundary.

## Protected

- **Keys at rest** — Secure Enclave private keys are not exportable; Keychain private keys
  have access control (Data Protection Keychain or the file-based fallback); PIV private
  keys stay on the card.
- **Memory** — software keys are read only briefly for signing and non-interactive access
  checks and buffers are wiped with `memset_s`; plaintext backup material is erased immediately.
- **Isolation** — App Sandbox, no network entitlement, socket `0600`, and independent
  policies per key.
- **Authentication** — `LAContext` enforces the key's authentication mode;
  `.biometryCurrentSet` accepts only the currently enrolled fingerprints. Even when the
  file-based Keychain fallback cannot use access control, in-app LocalAuthentication still runs.
- **Client identification** — `LOCAL_PEERPID` provides the PID, then
  `SecCodeCopyGuestWithAttributes` / code-signing information provides the client name,
  signing identifier, and PID, all written to the audit log.
- **Client grant identity** — team-signed processes use signing identifier + Team ID;
  ad-hoc or teamless processes are keyed by code-directory hash so a spoofed identifier
  cannot inherit grants.
- **Audit** — signing, denial, timeout, locking, key add/remove, and backup import/export
  are written to a local JSONL file.
- **Locking** — manual lock, screen lock, and sleep immediately cancel pending requests
  and clear session grants and `LAContext` reuse; approval is revalidated against lock,
  cancellation, and the current key policy before signing.
- **Keychain authorization** — startup and background probes never show a Keychain password
  dialog. When authorization is needed the menu bar shows a not-authenticated state; the user
  clicks Authenticate to trigger system authorization and repair legacy ACLs, avoiding startup
  prompts and repeated password entry.

## Not protected

- Malware that already controls your user session (it can spoof UI, read the clipboard, or
  log keystrokes).
- A malicious client that you deliberately approve.
- Screen recording or abuse of Accessibility permissions.
- Compromised Secure Enclave / YubiKey firmware (outside the app's scope).
- "Remote approval" when notifications are disabled: Clavis has no remote channel.

## Key storage and authentication

- **Secure Enclave P-256** — the private key never leaves the Secure Enclave. Requires a
  provisioning profile with `com.apple.application-identifier`; without one the option is
  disabled in the add-key sheet. Not exportable, so migration means generating a new key.
- **Software Ed25519 / ECDSA / RSA / ML-DSA-44 + Ed25519** — stored in the Keychain. With a provisioning
  profile the Data Protection Keychain applies `kSecAttrAccessControl` / Touch ID ACLs.
  With ad-hoc signing the file-based Keychain fallback uses
  `WhenUnlockedThisDeviceOnly`, and LocalAuthentication runs in-app before each use.
  RSA keys are stored as PKCS#1 DER and signed with `rsa-sha2-256` / `rsa-sha2-512`
  according to the agent request flags; import, restore, and generation are limited to
  2048–4096 bits. ML-DSA-44 + Ed25519 uses vendored libcrux (MIT) for composite
  signatures matching OpenSSH's `ssh-mldsa44-ed25519` format.
- **YubiKey PIV P-256/P-384/P-521** — CryptoTokenKit + PIV APDU; the PIN is used for the current APDU
  only and never stored. Every signature requires the PIN, so PIV keys always use
  **Ask Every Time**. Before signing, the card public key must match the record and the
  returned signature is verified.

The agent caps queued approval work both globally and per client, so one process cannot
fill every panel or consume the whole concurrency budget.

SSH certificates are public-key metadata attached to a key record and must match the
record's public key. The agent may offer the certificate identity, but signing still uses
the underlying private key and goes through the same approval, local authentication, and
policy checks. The server remains responsible for validating the certificate CA chain.

Private-key export is opt-in per key at creation and immutable. A new software key is
non-exportable by default; enabling export includes it in single-key OpenSSH export and
encrypted backups. Single-key export writes a plaintext `openssh-key-v1` file with `0600`
permissions after local authentication. Backups of non-exportable keys contain only the
public key and metadata.

New keys should prefer **ECDSA P-384/P-521**. The NSA advisory of 2026-12-01 lists
Ed25519 and 256-bit elliptic curves for replacement, and upstream OpenSSH has moved
its default key generation to P-384. Ed25519, P-256, and RSA (3072 bits or more)
remain supported for compatibility and transition, but are not the default choice.

Clavis marks Ed25519, P-256, and RSA below 3072 bits for migration and can generate a
P-384/P-521 replacement with the same policy. Rotation never deletes the old key; the
user confirms the new key works before removing the old `authorized_keys` entry.

## Sandbox and entitlements

```
com.apple.security.app-sandbox
com.apple.security.files.user-selected.read-write
com.apple.security.smartcard
```

There is no `com.apple.security.network.client`, so the app cannot make network requests.
The SSH socket lives inside the App Sandbox container with mode `0600`. Other processes
owned by the same user can still connect and send requests, which is why every signature
goes through the approval path.

## Signing and provisioning

The repository is ad-hoc signed by default and contains no developer certificate, Team ID,
or personal information.

- **With a provisioning profile** (`com.apple.application-identifier`): the Data Protection
  Keychain is used, `kSecAttrAccessControl` / Touch ID ACLs apply, and **Secure Enclave keys work**.
- **Ad-hoc or no profile**: Clavis falls back to the file-based Keychain. It rejects
  `kSecAttrAccessControl` (`errSecMissingEntitlement -34018`), so software keys use
  `WhenUnlockedThisDeviceOnly` and in-app LocalAuthentication. **Secure Enclave keys cannot
  be persisted; the add-key sheet disables them and explains why.**
- For distribution, use Developer ID + notarization with a provisioning profile so the Data
  Protection Keychain and Secure Enclave are available.

Build and signing commands are in [Development](DEVELOPMENT.md#signing-and-hardening).

## Passkeys / WebAuthn

Clavis uses **YubiKey PIV** for hardware support (CryptoTokenKit + PIV APDU), not
WebAuthn/passkeys. An SSH agent needs raw P-256 ECDSA signatures, which PIV provides;
WebAuthn assertion formats are not SSH-compatible. The private key always stays inside the
YubiKey.

## Known limitations

- FIDO2 `sk-*` hardware keys are not supported; YubiKey hardware signing is provided
  through PIV.
- Secure Enclave private keys cannot be backed up; this is a hardware design constraint.
- There is no remote approval; Clavis has no network access.
- `ssh-add -x` can lock the agent; unlocking must be authenticated inside Clavis, and
  `ssh-add -X` is refused.
- Notification actions cannot collect a PIN, so PIV requests return to the panel.
- Builds without a provisioning profile cannot create Secure Enclave keys; software
  Ed25519 / P-256 keys still work.
- Without a profile, software keys have no Keychain ACL and authentication is handled by
  in-app LocalAuthentication. This is a development fallback; distribution builds should
  use a profile.
- The default build is ad-hoc signed; configure a provisioning profile when you need
  Secure Enclave / Data Protection Keychain.
- Notarization is not configured; a Developer ID flow is required before public distribution.

## Reporting

Please report security issues through
[GitHub Security Advisories](https://github.com/whynbnb/Clavis/security/advisories/new)
instead of a public issue.
