#include "wg_crypto.h"

void crypto_zero(void *dest, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)dest;
    while (len--) *p++ = 0;
}

bool crypto_equal(const void *a, const void *b, size_t size) {
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    uint8_t neq = 0;
    for (size_t i = 0; i < size; i++) neq |= (uint8_t)(x[i] ^ y[i]);
    return neq == 0;
}

/* The primitives themselves, compiled as one unit. */
#include "crypto/refc/blake2s.c"
#include "crypto/refc/chacha20.c"
#include "crypto/refc/poly1305-donna.c"
#include "crypto/refc/chacha20poly1305.c"
#include "crypto/refc/x25519.c"
