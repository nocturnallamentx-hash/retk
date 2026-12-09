/* SPDX-License-Identifier: Apache-2.0 */
#include <string.h>

#include "loader/internal.h"

static const uint32_t retk_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
    0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
    0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
    0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
    0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
    0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
    0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
    0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t retk_rotr32(uint32_t value, unsigned count)
{
    return (value >> count) | (value << (32u - count));
}

typedef struct {
    uint32_t state[8];
    uint64_t total_bytes;
    uint8_t  block[64];
    size_t   block_used;
} retk_sha256_ctx_t;

static void retk_sha256_init(retk_sha256_ctx_t *ctx)
{
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->total_bytes = 0;
    ctx->block_used = 0;
}

static void retk_sha256_compress(retk_sha256_ctx_t *ctx, const uint8_t *block)
{
    uint32_t w[64];
    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];
    unsigned index;

    for (index = 0; index < 16; index++) {
        const uint8_t *p = block + (size_t)index * 4u;

        w[index] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                   ((uint32_t)p[2] << 8) | (uint32_t)p[3];
    }
    for (index = 16; index < 64; index++) {
        uint32_t s0 = retk_rotr32(w[index - 15], 7) ^
                      retk_rotr32(w[index - 15], 18) ^
                      (w[index - 15] >> 3);
        uint32_t s1 = retk_rotr32(w[index - 2], 17) ^
                      retk_rotr32(w[index - 2], 19) ^
                      (w[index - 2] >> 10);

        w[index] = w[index - 16] + s0 + w[index - 7] + s1;
    }

    for (index = 0; index < 64; index++) {
        uint32_t s1 = retk_rotr32(e, 6) ^ retk_rotr32(e, 11) ^
                      retk_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + retk_sha256_k[index] + w[index];
        uint32_t s0 = retk_rotr32(a, 2) ^ retk_rotr32(a, 13) ^
                      retk_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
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

static void retk_sha256_update(retk_sha256_ctx_t *ctx, const uint8_t *data,
                               size_t length)
{
    ctx->total_bytes += (uint64_t)length;

    while (length > 0u) {
        size_t room = 64u - ctx->block_used;
        size_t take = length < room ? length : room;

        memcpy(ctx->block + ctx->block_used, data, take);
        ctx->block_used += take;
        data += take;
        length -= take;
        if (ctx->block_used == 64u) {
            retk_sha256_compress(ctx, ctx->block);
            ctx->block_used = 0;
        }
    }
}

static void retk_sha256_final(retk_sha256_ctx_t *ctx, uint8_t digest[32])
{
    uint64_t bit_length = ctx->total_bytes * 8u;
    uint8_t pad = 0x80u;
    uint8_t zero = 0u;
    unsigned index;

    retk_sha256_update(ctx, &pad, 1u);
    while (ctx->block_used != 56u) {
        retk_sha256_update(ctx, &zero, 1u);
    }
    for (index = 0; index < 8; index++) {
        ctx->block[56u + index] =
            (uint8_t)((bit_length >> (8u * (7u - index))) & 0xffu);
    }
    retk_sha256_compress(ctx, ctx->block);
    ctx->block_used = 0;

    for (index = 0; index < 8; index++) {
        uint32_t word = ctx->state[index];

        digest[index * 4u] = (uint8_t)((word >> 24) & 0xffu);
        digest[index * 4u + 1u] = (uint8_t)((word >> 16) & 0xffu);
        digest[index * 4u + 2u] = (uint8_t)((word >> 8) & 0xffu);
        digest[index * 4u + 3u] = (uint8_t)(word & 0xffu);
    }
}

void retk_sha256_buffer(const uint8_t *data, size_t length, uint8_t digest[32])
{
    retk_sha256_ctx_t ctx;

    retk_sha256_init(&ctx);
    if (length > 0u) {
        retk_sha256_update(&ctx, data, length);
    }
    retk_sha256_final(&ctx, digest);
}

/*
 * FIPS 180-4 padding above is written for a streaming context. `total_bytes`
 * is incremented by the padding bytes themselves, which only matters for the
 * final length field: the padding loop runs after the length is captured, so
 * the digest stays correct.
 */
