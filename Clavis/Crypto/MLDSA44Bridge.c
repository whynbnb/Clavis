#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "MLDSA44Bridge.h"

static void fatal_f(const char *message)
{
    fprintf(stderr, "libcrux fatal: %s\n", message);
    abort();
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wreturn-type"
#pragma clang diagnostic ignored "-Wsometimes-uninitialized"
#pragma clang diagnostic ignored "-Wunused-function"
#pragma clang diagnostic ignored "-Wunused-variable"
#include "libcrux_internal.h"
#pragma clang diagnostic pop

static void secure_zero(void *pointer, size_t length)
{
    volatile uint8_t *bytes = (volatile uint8_t *)pointer;
    while (length-- > 0)
        *bytes++ = 0;
}

int clavis_mldsa44_keypair_from_seed(uint8_t pk[1312], const uint8_t seed[32])
{
    libcrux_mldsa44_keypair_rnd rnd;
    libcrux_mldsa44_keypair keypair;

    memcpy(rnd.data, seed, 32);
    keypair = libcrux_ml_dsa_ml_dsa_44_portable_generate_key_pair(rnd);
    memcpy(pk, keypair.verification_key.data, 1312);
    secure_zero(&keypair, sizeof(keypair));
    secure_zero(&rnd, sizeof(rnd));
    return 0;
}

int clavis_mldsa44_sign_seeded(uint8_t sig[2420],
                               const uint8_t *msg, size_t msglen,
                               const uint8_t *ctx, size_t ctxlen,
                               const uint8_t sk_seed[32],
                               const uint8_t rnd[32])
{
    libcrux_mldsa44_keypair_rnd key_rnd;
    libcrux_mldsa44_keypair keypair;
    libcrux_mldsa44_sign_rnd sign_rnd;
    libcrux_mldsa44_message message = { (uint8_t *)msg, msglen };
    libcrux_mldsa44_message context = { (uint8_t *)ctx, ctxlen };
    libcrux_mldsa44_sign_result result;
    int status = -1;

    memcpy(key_rnd.data, sk_seed, 32);
    keypair = libcrux_ml_dsa_ml_dsa_44_portable_generate_key_pair(key_rnd);
    memcpy(sign_rnd.data, rnd, 32);
    result = libcrux_ml_dsa_ml_dsa_44_portable_sign(&keypair.signing_key,
        message, context, sign_rnd);
    if (result.tag == LIBCRUX_RESULT_OK) {
        memcpy(sig, result.val.case_Ok.data, 2420);
        status = 0;
    }
    secure_zero(&keypair, sizeof(keypair));
    secure_zero(&key_rnd, sizeof(key_rnd));
    secure_zero(&sign_rnd, sizeof(sign_rnd));
    secure_zero(&result, sizeof(result));
    return status;
}

int clavis_mldsa44_verify(const uint8_t sig[2420],
                          const uint8_t *msg, size_t msglen,
                          const uint8_t *ctx, size_t ctxlen,
                          const uint8_t pk[1312])
{
    libcrux_mldsa44_pk verification_key;
    libcrux_mldsa44_signature signature;
    libcrux_mldsa44_message message = { (uint8_t *)msg, msglen };
    libcrux_mldsa44_message context = { (uint8_t *)ctx, ctxlen };
    libcrux_mldsa44_verify_result result;

    memcpy(verification_key.data, pk, 1312);
    memcpy(signature.data, sig, 2420);
    result = libcrux_ml_dsa_ml_dsa_44_portable_verify(&verification_key,
        message, context, &signature);
    return result.tag == LIBCRUX_RESULT_OK ? 0 : -1;
}
