#ifndef CLAVIS_MLDSA44_BRIDGE_H
#define CLAVIS_MLDSA44_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Expands a 32-byte seed into an ML-DSA-44 public key (1312 bytes).
int clavis_mldsa44_keypair_from_seed(uint8_t pk[1312], const uint8_t seed[32]);

/// Signs a message with context using ML-DSA-44 expanded from sk_seed. The
/// randomness argument makes signatures hedged; pass 32 random bytes.
int clavis_mldsa44_sign_seeded(uint8_t sig[2420],
                               const uint8_t *msg, size_t msglen,
                               const uint8_t *ctx, size_t ctxlen,
                               const uint8_t sk_seed[32],
                               const uint8_t rnd[32]);

/// Verifies an ML-DSA-44 signature. Returns 0 when valid, -1 otherwise.
int clavis_mldsa44_verify(const uint8_t sig[2420],
                          const uint8_t *msg, size_t msglen,
                          const uint8_t *ctx, size_t ctxlen,
                          const uint8_t pk[1312]);

#ifdef __cplusplus
}
#endif

#endif /* CLAVIS_MLDSA44_BRIDGE_H */
