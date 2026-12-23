/*
 * Copyright (C) 2025-2026 - ARIS Alliance
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <string.h>
#include "arisr_sec.h"

static void ecb(const struct AES_ctx *k, uint8_t b[16]) { AES_ECB_encrypt(k, b); }

/* ---- CMAC (RFC 4493) and KDF ------------------------------------------- */

static void dbl(uint8_t b[16])
{
    uint8_t carry = (uint8_t)(b[0] >> 7);
    for (int i = 0; i < 15; i++) b[i] = (uint8_t)((b[i] << 1) | (b[i + 1] >> 7));
    b[15] = (uint8_t)((b[15] << 1) ^ (carry ? 0x87 : 0));
}

void arisr_cmac(const uint8_t key[16], const uint8_t *msg, size_t len, uint8_t mac[16])
{
    struct AES_ctx k;
    uint8_t sub[16] = {0}, x[16] = {0};

    AES_init_ctx(&k, key);
    ecb(&k, sub);
    dbl(sub);
    while (len > 16) {
        for (int i = 0; i < 16; i++) x[i] ^= msg[i];
        ecb(&k, x);
        msg += 16;
        len -= 16;
    }
    if (len < 16) {
        dbl(sub);
        x[len] ^= 0x80;
    }
    for (size_t i = 0; i < len; i++) x[i] ^= msg[i];
    for (int i = 0; i < 16; i++) x[i] ^= sub[i];
    ecb(&k, x);
    memcpy(mac, x, 16);
}

void arisr_kdf(const uint8_t key[16], const char *label, const uint8_t ctx[4], uint8_t out[16])
{
    uint8_t m[32];
    size_t n = 0;

    m[n++] = 1;                                     /* counter */
    while (*label && n < sizeof m - 8) m[n++] = (uint8_t)*label++;
    m[n++] = 0;
    memcpy(m + n, ctx, 4);
    n += 4;
    m[n++] = 0;
    m[n++] = 128;                                   /* output length in bits */
    arisr_cmac(key, m, n, out);
}

/* ---- GCM ---------------------------------------------------------------- */

/* Constant time multiplication in GF(2^128); no tables, 0 bytes of extra RAM. */
static void gmul(uint8_t x[16], const uint8_t h[16])
{
    uint32_t z[4] = {0}, v[4];

    for (int i = 0; i < 4; i++)
        v[i] = (uint32_t)h[4 * i] << 24 | (uint32_t)h[4 * i + 1] << 16 | (uint32_t)h[4 * i + 2] << 8 | h[4 * i + 3];
    for (int i = 0; i < 128; i++) {
        uint32_t m = 0u - ((uint32_t)(x[i >> 3] >> (7 - (i & 7))) & 1u);
        uint32_t r = 0u - (v[3] & 1u);
        for (int j = 0; j < 4; j++) z[j] ^= v[j] & m;
        v[3] = v[3] >> 1 | v[2] << 31;
        v[2] = v[2] >> 1 | v[1] << 31;
        v[1] = v[1] >> 1 | v[0] << 31;
        v[0] = (v[0] >> 1) ^ (r & 0xE1000000u);
    }
    for (int i = 0; i < 16; i++) x[i] = (uint8_t)(z[i >> 2] >> (24 - 8 * (i & 3)));
}

static void ghash(uint8_t y[16], const uint8_t h[16], const uint8_t *d, size_t len)
{
    while (len) {
        size_t n = len < 16 ? len : 16;
        for (size_t i = 0; i < n; i++) y[i] ^= d[i];
        gmul(y, h);
        d += n;
        len -= n;
    }
}

static void gcm_tag(const arisr_net_t *net, const uint8_t *nonce, const uint8_t *aad, size_t aad_len,
                    const uint8_t *ct, size_t len, uint8_t tag[16])
{
    uint8_t y[16] = {0}, l[16] = {0}, j0[16] = {0};

    ghash(y, net->h, aad, aad_len);
    ghash(y, net->h, ct, len);
    for (int i = 0; i < 4; i++) {                   /* lengths in bits; always < 2^32 here */
        l[4 + i]  = (uint8_t)((uint32_t)(aad_len * 8) >> (24 - 8 * i));
        l[12 + i] = (uint8_t)((uint32_t)(len * 8) >> (24 - 8 * i));
    }
    ghash(y, net->h, l, 16);
    memcpy(j0, nonce, ARISR_GCM_NONCE);
    j0[15] = 1;
    ecb(&net->gcm, j0);
    for (int i = 0; i < 16; i++) tag[i] = y[i] ^ j0[i];
}

static void gcm_ctr(const arisr_net_t *net, const uint8_t *nonce, uint8_t *d, size_t len)
{
    for (uint32_t c = 2; len; c++) {
        uint8_t ks[16];
        size_t n = len < 16 ? len : 16;
        memcpy(ks, nonce, ARISR_GCM_NONCE);
        for (int i = 0; i < 4; i++) ks[12 + i] = (uint8_t)(c >> (24 - 8 * i));
        ecb(&net->gcm, ks);
        for (size_t i = 0; i < n; i++) d[i] ^= ks[i];
        d += n;
        len -= n;
    }
}

void arisr_gcm_seal(const arisr_net_t *net, const uint8_t *nonce, const uint8_t *aad, size_t aad_len,
                    uint8_t *data, size_t len, uint8_t *tag)
{
    uint8_t t[16];
    gcm_ctr(net, nonce, data, len);
    gcm_tag(net, nonce, aad, aad_len, data, len, t);
    memcpy(tag, t, ARISR_GCM_TAG);
}

ARISR_ERR arisr_gcm_open(const arisr_net_t *net, const uint8_t *nonce, const uint8_t *aad, size_t aad_len,
                         uint8_t *data, size_t len, const uint8_t *tag)
{
    uint8_t t[16], diff = 0;
    gcm_tag(net, nonce, aad, aad_len, data, len, t);
    for (int i = 0; i < ARISR_GCM_TAG; i++) diff |= (uint8_t)(t[i] ^ tag[i]);
    if (diff) return kARISR_ERR_AUTH;
    gcm_ctr(net, nonce, data, len);
    return kARISR_OK;
}

void arisr_net_init(arisr_net_t *net, const uint8_t id[4], const uint8_t key[16])
{
    memset(net, 0, sizeof *net);
    memcpy(net->id, id, 4);
    if (!key) return;                               /* public network: ARISR_SEC_NONE */

    uint8_t d[16];
    net->sec    = ARISR_SEC_GCM;
    net->sig_v1 = key[15];
    memcpy(net->key, key, 16);
    arisr_kdf(key, "ARISR3-SIG", id, d);
    net->sig_v3 = d[0];
    arisr_kdf(key, "ARISR3-ENC", id, d);
    AES_init_ctx(&net->gcm, d);
    ecb(&net->gcm, net->h);
}

/* ---- administration ------------------------------------------------------ */

static void admin_net(arisr_net_t *n, const uint8_t key[16], bool answer, const uint8_t serial[6], uint8_t nonce[ARISR_GCM_NONCE])
{
    static const uint8_t none[4];
    uint8_t k[16];
    arisr_kdf(key, "ARISR3-ADM", none, k);
    AES_init_ctx(&n->gcm, k);
    memset(n->h, 0, 16);
    AES_ECB_encrypt(&n->gcm, n->h);
    memset(nonce, 0, ARISR_GCM_NONCE);
    nonce[0] = answer;
    memcpy(nonce + 6, serial, 6);
}

size_t arisr_admin_seal(const uint8_t key[16], bool answer, const uint8_t mac[6], uint64_t serial, const uint8_t *body, size_t len, uint8_t *out)
{
    arisr_net_t n;
    uint8_t nonce[ARISR_GCM_NONCE];
    for (int i = 0; i < 6; i++) out[i] = (uint8_t)(serial >> (40 - 8 * i));
    memcpy(out + 6, body, len);
    admin_net(&n, key, answer, out, nonce);
    arisr_gcm_seal(&n, nonce, mac, 6, out + 6, len, out + 6 + len);
    return len + ARISR_ADMIN_EXTRA;
}

int arisr_admin_open(const uint8_t key[16], bool answer, const uint8_t mac[6], uint8_t *msg, size_t len, uint64_t *serial)
{
    arisr_net_t n;
    uint8_t nonce[ARISR_GCM_NONCE];
    if (len < ARISR_ADMIN_EXTRA) return -1;
    len -= ARISR_ADMIN_EXTRA;
    admin_net(&n, key, answer, msg, nonce);
    if (arisr_gcm_open(&n, nonce, mac, 6, msg + 6, len, msg + 6 + len) != kARISR_OK) return -1;
    *serial = 0;
    for (int i = 0; i < 6; i++) *serial = *serial << 8 | msg[i];
    return (int)len;
}
