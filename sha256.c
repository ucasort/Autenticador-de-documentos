#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "sha256.h"

const uint32_t H0[8] = {
    0x6a09e667,
    0xbb67ae85,
    0x3c6ef372,
    0xa54ff53a,
    0x510e527f,
    0x9b05688c,
    0x1f83d9ab,
    0x5be0cd19
};

const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define SHR(x, n) ((x) >> (n))

#define SIG0(x) (ROTR(x, 7) ^ ROTR(x, 18) ^ (SHR(x, 3)))
#define SIG1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ SHR(x, 10))

#define CH(x,y,z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))

#define EP0(x) (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define EP1(x) (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))

uint8_t *ler_entrada(size_t *tamanho){
    size_t cap = 1024;
    size_t len = 0;

    uint8_t *buf = malloc(cap);
    if (!buf) {
        *tamanho = 0;
        return NULL;
    }

    int c;
    while ((c = getchar()) != EOF && c != '\n'){
        if(len + 1 >= cap){
            cap *= 2;
            uint8_t *tmp = realloc(buf, cap);
            if (!tmp) {
                free(buf);
                *tamanho = 0;
                return NULL;
            }
            buf = tmp;
        }

        buf[len++] = (uint8_t)c;
    }

    *tamanho = len;
    return buf;
}

uint8_t *aplicar_padding(const uint8_t *msg, size_t len, size_t *num_blocos){
    uint64_t bit_len = (uint64_t)len * 8;

    size_t novo_len = len + 1;
    while (novo_len % 64 != 56) novo_len++;
    novo_len += 8;

    uint8_t *buf = calloc(novo_len, 1);

    memcpy(buf, msg, len);

    buf[len] = 0x80;
    buf[novo_len - 8] = (uint8_t)(bit_len >> 56);
    buf[novo_len - 7] = (uint8_t)(bit_len >> 48);
    buf[novo_len - 6] = (uint8_t)(bit_len >> 40);
    buf[novo_len - 5] = (uint8_t)(bit_len >> 32);
    buf[novo_len - 4] = (uint8_t)(bit_len >> 24);
    buf[novo_len - 3] = (uint8_t)(bit_len >> 16);
    buf[novo_len - 2] = (uint8_t)(bit_len >>  8);
    buf[novo_len - 1] = (uint8_t)(bit_len      );

    *num_blocos = novo_len / 64;
    return buf;
}

void message_schedule(const uint8_t bloco[64], uint32_t W[64]){
    int i;

    for (i = 0; i < 16; i++){
        W[i] = ((uint32_t)bloco[i*4] << 24) | ((uint32_t)bloco[i*4 + 1] << 16)
             | ((uint32_t)bloco[i*4 + 2] << 8) | ((uint32_t)bloco[i*4 + 3]);
    }

    for (i = 16; i < 64; i++){
        W[i] = SIG1(W[i-2]) + W[i-7] + SIG0(W[i-15]) + W[i-16];
    }
}

void sha256_transform(SHA256_CTX *ctx, const uint8_t data[64]){
    uint32_t a, b, c, d, e, f, g, h;
    uint32_t t1, t2, W[64];
    int i;

    for (i = 0; i < 16; i++) {
        W[i] = ((uint32_t)data[i*4]     << 24)
             | ((uint32_t)data[i*4 + 1] << 16)
             | ((uint32_t)data[i*4 + 2] <<  8)
             | ((uint32_t)data[i*4 + 3]);
    }

    for (i = 16; i < 64; i++) {
        W[i] = SIG1(W[i-2]) + W[i-7] + SIG0(W[i-15]) + W[i-16];
    }

    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    for (i = 0; i < 64; i++) {
        t1 = h + EP1(e) + CH(e,f,g) + K[i] + W[i];
        t2 = EP0(a) + MAJ(a,b,c);

        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

void sha256_init(SHA256_CTX *ctx){
    ctx->datalen = 0;
    ctx->bitlen  = 0;

    ctx->state[0] = 0x6a09e667;
    ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372;
    ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f;
    ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab;
    ctx->state[7] = 0x5be0cd19;
}

void sha256_update(SHA256_CTX *ctx, const uint8_t *data, size_t len){
    size_t i;

    for (i = 0; i < len; i++) {
        ctx->data[ctx->datalen++] = data[i];

        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

void sha256_final(SHA256_CTX *ctx, uint8_t hash[32]){
    uint32_t i = ctx->datalen;

    uint32_t datalen_original = ctx->datalen;

    ctx->data[i++] = 0x80;

    if (i > 56) {
        while (i < 64)
            ctx->data[i++] = 0x00;
        sha256_transform(ctx, ctx->data);
        i = 0;
    }

    while (i < 56)
        ctx->data[i++] = 0x00;

    ctx->bitlen += datalen_original * 8;
    ctx->data[63] = (uint8_t)(ctx->bitlen      );
    ctx->data[62] = (uint8_t)(ctx->bitlen >>  8);
    ctx->data[61] = (uint8_t)(ctx->bitlen >> 16);
    ctx->data[60] = (uint8_t)(ctx->bitlen >> 24);
    ctx->data[59] = (uint8_t)(ctx->bitlen >> 32);
    ctx->data[58] = (uint8_t)(ctx->bitlen >> 40);
    ctx->data[57] = (uint8_t)(ctx->bitlen >> 48);
    ctx->data[56] = (uint8_t)(ctx->bitlen >> 56);

    sha256_transform(ctx, ctx->data);

    for (i = 0; i < 4; i++) {
        hash[i]      = (ctx->state[0] >> (24 - i*8)) & 0xFF;
        hash[i +  4] = (ctx->state[1] >> (24 - i*8)) & 0xFF;
        hash[i +  8] = (ctx->state[2] >> (24 - i*8)) & 0xFF;
        hash[i + 12] = (ctx->state[3] >> (24 - i*8)) & 0xFF;
        hash[i + 16] = (ctx->state[4] >> (24 - i*8)) & 0xFF;
        hash[i + 20] = (ctx->state[5] >> (24 - i*8)) & 0xFF;
        hash[i + 24] = (ctx->state[6] >> (24 - i*8)) & 0xFF;
        hash[i + 28] = (ctx->state[7] >> (24 - i*8)) & 0xFF;
    }
}

void print_hash(uint8_t hash[32])
{
    for (int i = 0; i < 32; i++) {
        printf("%02x", hash[i]);
    }
    printf("\n");
}

void mostrar_schedule(uint32_t W[64])
{
    for (int i = 0; i < 64; i++) {
        printf("W[%2d] = 0x%08X\n", i, W[i]);
    }
}

void mostrar_bytes(const uint8_t *data, size_t len){
    printf("Entrada: %zu byte(s)\n", len);
    for (size_t i = 0; i < len; i++){
        printf(" '%c' = 0x%02x = ", (char)data[i], data[i]);
        for (int b = 7; b >= 0; b--)
            printf("%d", (data[i] >> b) & 1);
        printf("\n");
    }
}