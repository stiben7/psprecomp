
#ifndef PSPRECOMP_AES_H
#define PSPRECOMP_AES_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AES_BLOCK_SIZE 16
#define AES_MAX_ROUNDS 14

typedef struct {
    uint32_t rk[4 * (AES_MAX_ROUNDS + 1)];
    int      rounds;
} aes_ctx;

int aes_init(aes_ctx *ctx, const uint8_t *key, int key_bits);

void aes_encrypt_block(const aes_ctx *ctx, const uint8_t in[16], uint8_t out[16]);
void aes_decrypt_block(const aes_ctx *ctx, const uint8_t in[16], uint8_t out[16]);

void aes_cbc_encrypt(const aes_ctx *ctx, const uint8_t iv[16],
                     const uint8_t *in, uint8_t *out, size_t len);
void aes_cbc_decrypt(const aes_ctx *ctx, const uint8_t iv[16],
                     const uint8_t *in, uint8_t *out, size_t len);

#ifdef __cplusplus
}
#endif

#endif
