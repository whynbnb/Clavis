# Vendored cryptography

`libcrux_internal.h` is the combined C header extracted from
[libcrux](https://github.com/cryspen/libcrux) and distributed by OpenSSH
(`libcrux_internal.h`, revision noted at the top of the file). It is MIT
licensed; the license text is preserved in the header.

`MLDSA44Bridge.c` is a small Clavis wrapper that exposes seeded ML-DSA-44 key
generation, signing, and verification to Swift. Clavis uses it only to implement
OpenSSH's `ssh-mldsa44-ed25519` composite key type; Ed25519 operations use
CryptoKit.
