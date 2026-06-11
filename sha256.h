#ifndef SHA256_H
#define SHA256_H

#include <stdint.h>
#include <stdio.h>

extern const uint32_t H0[8];
extern const uint32_t K[64];

typedef struct {
    uint8_t  data[64];
    uint32_t datalen;
    uint64_t bitlen;
    uint32_t state[8];
} SHA256_CTX;

void sha256_init(SHA256_CTX *ctx);
void sha256_update(SHA256_CTX *ctx, const uint8_t *data, size_t len);
void sha256_final(SHA256_CTX *ctx, uint8_t hash[32]);

void sha256_transform(SHA256_CTX *ctx, const uint8_t data[64]);
void message_schedule(const uint8_t bloco[64], uint32_t W[64]);

uint8_t *ler_entrada(size_t *tamanho);
uint8_t *aplicar_padding(const uint8_t *msg, size_t len, size_t *num_blocos);
void print_hash(uint8_t hash[32]);
void mostrar_schedule(uint32_t W[64]);
void mostrar_bytes(const uint8_t *data, size_t len);

#endif