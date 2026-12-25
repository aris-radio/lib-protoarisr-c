/*
 * Copyright (C) 2025-2026 - ARIS Alliance
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <string.h>
#include "arisr_frame.h"
#include "lib_arisr_crypt.h"
#include "lib_arisr_interface.h"
#include "lib_arisr.h"

/* CTRL2 bits defined by v3 */
#define C2_FEAT (1ul << 23)
#define C2_NEG  (1ul << 22)
#define C2_FREQ (1ul << 21)
#define C2_SEC  18
#define C2_TTL  14
#define C2_ATT  11
#define C2_URG  (1ul << 10)
#define C2_NHP  (1ul << 9)
#define C2_PAD  6
#define C2_AAD  (C2_FEAT | C2_NEG | C2_FREQ | (7ul << C2_SEC) | C2_URG)   /* immutable end to end */

#define CRC_LEN 2
#define CTR_LEN 4

/* Where things are inside an encoded chunk */
typedef struct {
    size_t relay, ctrl2, crch, data, dlen, end;
    uint32_t c1, c2;
} layout_t;

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static void put_crc(uint8_t *at, const uint8_t *from, size_t len)
{
    uint16_t c = ARISR_crypt_crc16_calculate(from, (ARISR_UINT32)len);
    at[0] = (uint8_t)(c >> 8);
    at[1] = (uint8_t)c;
}

static bool crc_ok(const uint8_t *at, const uint8_t *from, size_t len)
{
    uint8_t c[2];
    put_crc(c, from, len);
    return c[0] == at[0] && c[1] == at[1];
}

static uint8_t sig_byte(const arisr_net_t *net, uint8_t ver)
{
    return ver >= ARISR_VER_3 ? net->sig_v3 : net->sig_v1;
}

size_t arisr_frame_capacity(uint8_t n_extra)
{
    /* outer 24 + R 6 + CTRL2 4 + CRC 2 + CRC 2 + ID 4 = 42 */
    size_t fixed = 42 + 6u * n_extra;
    if (n_extra > ARISR_MAX_EXTRA || fixed >= ARISR_MTU) return 0;
    size_t data = (ARISR_MTU - fixed) & ~(size_t)7;
    size_t meta = 6 + CTR_LEN + ARISR_GCM_TAG;
    return data > meta ? data - meta : 0;
}

/* The associated data covers every field a relay is not allowed to change. */
static size_t build_aad(const arisr_net_t *net, const uint8_t *frame, const layout_t *l, uint8_t *aad)
{
    size_t n = 0, addr = l->relay - 12;             /* O, D and X are contiguous */
    memcpy(aad, net->id, 4);
    n += 4;
    wr32(aad + n, l->c1 & ~(uint32_t)ARISR_CTRL_FROM_MASK);
    n += 4;
    wr32(aad + n, l->c2 & (uint32_t)C2_AAD);
    n += 4;
    memcpy(aad + n, frame + 12, addr);
    return n + addr;
}

#define AAD_MAX (12 + 12 + 6 * ARISR_MAX_EXTRA)

static void build_nonce(const uint8_t origin[6], const uint8_t ctr[4], uint8_t nonce[ARISR_GCM_NONCE])
{
    memcpy(nonce, origin, 6);
    nonce[6] = nonce[7] = 0;
    memcpy(nonce + 8, ctr, 4);
}

size_t arisr_frame_encode(const arisr_net_t *net, const arisr_frame_t *f, uint8_t *out, size_t cap)
{
    layout_t l;
    size_t meta = (f->has_next ? 6u : 0u) + CTR_LEN + (net->sec == ARISR_SEC_GCM ? ARISR_GCM_TAG : 0u);
    size_t raw = meta + f->len, dlen = (raw + 7) & ~(size_t)7, p;

    if (f->n_extra > ARISR_MAX_EXTRA || f->seq > ARISR_SEQ_MAX || f->id > 127 || f->opt > 7 ||
        f->ttl > 15 || f->attempt > 7 || (f->len && !f->payload) || dlen > 2040)
        return 0;

    l.relay = 24 + 6u * f->n_extra;
    l.ctrl2 = l.relay + (f->relayed ? 6 : 0);
    l.crch  = l.ctrl2 + 4;
    l.data  = l.crch + CRC_LEN;
    l.end   = l.data + dlen + CRC_LEN;
    if (l.end + 4 > cap || l.end + 4 > ARISR_MTU) return 0;

    l.c1 = (uint32_t)ARISR_VER_3 << 28 | (uint32_t)f->n_extra << 20 | (uint32_t)f->opt << 17 |
           (uint32_t)f->relayed << 16 | (uint32_t)f->seq << 10 | (uint32_t)f->ack_req << 9 |
           (uint32_t)f->more << 8 | (uint32_t)f->id << 1 | 1u;
    l.c2 = (uint32_t)(dlen / 8) << 24 | C2_FEAT | (f->neg ? C2_NEG : 0) | (f->freq ? C2_FREQ : 0) |
           (uint32_t)net->sec << C2_SEC | (uint32_t)f->ttl << C2_TTL | (uint32_t)f->attempt << C2_ATT |
           (f->urgent ? C2_URG : 0) | (f->has_next ? C2_NHP : 0) | (uint32_t)(dlen - raw) << C2_PAD;

    memcpy(out, net->id, 4);
    for (int i = 0; i < 4; i++) out[4 + i] = (uint8_t)(ARISR_PROTO_ARIS_TEXT[i] + net->sig_v3);
    wr32(out + 8, l.c1);
    memcpy(out + 12, f->origin, 6);
    memcpy(out + 18, f->dest, 6);
    for (int i = 0; i < f->n_extra; i++) memcpy(out + 24 + 6 * i, f->extra[i], 6);
    if (f->relayed) memcpy(out + l.relay, f->relay, 6);
    wr32(out + l.ctrl2, l.c2);
    put_crc(out + l.crch, out, l.crch);

    p = l.data;
    if (f->has_next) { memcpy(out + p, f->next, 6); p += 6; }
    uint8_t *ctr = out + p;
    wr32(ctr, f->counter);
    p += CTR_LEN;
    if (f->len) memcpy(out + p, f->payload, f->len);
    if (net->sec == ARISR_SEC_GCM) {
        uint8_t aad[AAD_MAX], nonce[ARISR_GCM_NONCE];
        build_nonce(f->origin, ctr, nonce);
        arisr_gcm_seal(net, nonce, aad, build_aad(net, out, &l, aad), out + p, f->len, out + p + f->len);
        p += ARISR_GCM_TAG;
    }
    p += f->len;
    memset(out + p, 0, dlen - raw);
    put_crc(out + l.data + dlen, out + l.data, dlen);
    memcpy(out + l.end, net->id, 4);
    return l.end + 4;
}

static ARISR_ERR parse_header(const arisr_net_t *net, const uint8_t *b, size_t len, arisr_frame_t *f, layout_t *l)
{
    ARISR_UINT32 total;
    memset(f, 0, sizeof *f);

    if (len < 12) return kARISR_ERR_TRUNCATED;
    if (memcmp(b, net->id, 4) != 0) return kARISR_ERR_NOT_SAME_ID;
    l->c1  = rd32(b + 8);
    f->ver = (uint8_t)(l->c1 >> 28);
    for (int i = 0; i < 4; i++)
        if (b[4 + i] != (uint8_t)(ARISR_PROTO_ARIS_TEXT[i] + sig_byte(net, f->ver))) return kARISR_ERR_NOT_SAME_ARIS;
    if (f->ver == 0 || f->ver > ARISR_VER_3) return kARISR_ERR_BAD_VERSION;

    ARISR_ERR e = ARISR_proto_check_length(b, (ARISR_UINT32)len, &total);
    if (e != kARISR_OK) return e;
    if (f->ver == ARISR_VER_3 && total != len) return kARISR_ERR_TRUNCATED;      /* neither less nor more */

    f->n_extra = (uint8_t)(l->c1 >> 20);
    f->opt     = (l->c1 >> 17) & 7;
    f->relayed = (l->c1 >> 16) & 1;
    f->seq     = (l->c1 >> 10) & 63;
    f->ack_req = (l->c1 >> 9) & 1;
    f->more    = (l->c1 >> 8) & 1;
    f->id      = (l->c1 >> 1) & 127;
    l->relay = 24 + 6u * f->n_extra;
    l->ctrl2 = l->relay + (f->relayed ? 6 : 0);
    l->crch  = l->ctrl2 + ((l->c1 & 1) ? 4 : 0);
    if (!crc_ok(b + l->crch, b, l->crch)) return kARISR_ERR_NOT_SAME_CRC_HEADER;

    l->c2   = (l->c1 & 1) ? rd32(b + l->ctrl2) : 0;
    l->dlen = (l->c2 >> 24) * 8;
    l->data = l->crch + CRC_LEN;
    l->end  = total - 4;
    if (memcmp(b + l->end, net->id, 4) != 0) return kARISR_ERR_NOT_SAME_END;
    if (f->n_extra > ARISR_MAX_EXTRA) return kARISR_ERR_NO_RESOURCES;

    memcpy(f->origin, b + 12, 6);
    if (f->ver == ARISR_VER_3 && (f->origin[0] & 1)) return kARISR_ERR_NULL_ORIGIN;      /* a group cannot speak */
    memcpy(f->dest, b + 18, 6);
    for (int i = 0; i < f->n_extra; i++) memcpy(f->extra[i], b + 24 + 6 * i, 6);
    if (f->relayed) memcpy(f->relay, b + l->relay, 6);
    f->neg  = (l->c2 & C2_NEG) != 0;
    f->freq = (l->c2 & C2_FREQ) != 0;
    if (f->ver < ARISR_VER_3) return kARISR_OK;

    if (!(l->c2 & C2_FEAT)) return kARISR_ERR_INVALID_ARGUMENT;
    f->sec      = (l->c2 >> C2_SEC) & 7;
    f->ttl      = (l->c2 >> C2_TTL) & 15;
    f->attempt  = (l->c2 >> C2_ATT) & 7;
    f->urgent   = (l->c2 & C2_URG) != 0;
    f->has_next = (l->c2 & C2_NHP) != 0;
    if (l->dlen < CTR_LEN + (f->has_next ? 6u : 0u)) return kARISR_ERR_TRUNCATED;
    if (!crc_ok(b + l->data + l->dlen, b + l->data, l->dlen)) return kARISR_ERR_NOT_SAME_CRC_DATA;
    if (f->has_next) memcpy(f->next, b + l->data, 6);
    f->counter = rd32(b + l->data + (f->has_next ? 6 : 0));
    return kARISR_OK;
}

ARISR_ERR arisr_frame_peek(const arisr_net_t *net, const uint8_t *buf, size_t len, arisr_frame_t *f)
{
    layout_t l;
    return parse_header(net, buf, len, f, &l);
}

/* v1/v2 payload: AES-128-ECB + PKCS#7 with the network key */
static ARISR_ERR open_legacy(const arisr_net_t *net, uint8_t *b, const layout_t *l, arisr_frame_t *f)
{
    struct AES_ctx k;
    uint8_t *d = b + l->data, pad;

    if (l->dlen == 0) return kARISR_OK;
    if (!crc_ok(d + l->dlen, d, l->dlen)) return kARISR_ERR_NOT_SAME_CRC_DATA;
    if (l->dlen % 16) return kARISR_ERR_CANNOT_DECRYPT;
    AES_init_ctx(&k, net->key);
    for (size_t i = 0; i < l->dlen; i += 16) AES_ECB_decrypt(&k, d + i);
    pad = d[l->dlen - 1];
    if (pad == 0 || pad > 16) return kARISR_ERR_INVALID_PADDING;
    for (int i = 1; i <= pad; i++)
        if (d[l->dlen - i] != pad) return kARISR_ERR_INVALID_PADDING;
    f->payload = d;
    f->len = (uint16_t)(l->dlen - pad);
    return kARISR_OK;
}

ARISR_ERR arisr_frame_decode(const arisr_net_t *net, uint8_t *buf, size_t len, arisr_frame_t *f)
{
    layout_t l;
    ARISR_ERR e = parse_header(net, buf, len, f, &l);
    if (e != kARISR_OK) return e;
    if (f->ver < ARISR_VER_3) return open_legacy(net, buf, &l, f);

    if (f->sec != net->sec) return kARISR_ERR_AUTH; /* no downgrade to clear text */
    size_t pad  = (l.c2 >> C2_PAD) & 7;
    size_t meta = (f->has_next ? 6u : 0u) + CTR_LEN + (f->sec == ARISR_SEC_GCM ? ARISR_GCM_TAG : 0u) + pad;
    if (l.dlen < meta) return kARISR_ERR_TRUNCATED;
    for (size_t i = 1; i <= pad; i++)               /* unauthenticated bytes must not carry anything */
        if (buf[l.data + l.dlen - i]) return kARISR_ERR_INVALID_PADDING;

    uint8_t *ctr = buf + l.data + (f->has_next ? 6 : 0), *pt = ctr + CTR_LEN;
    f->len = (uint16_t)(l.dlen - meta);
    if (f->sec == ARISR_SEC_GCM) {
        uint8_t aad[AAD_MAX], nonce[ARISR_GCM_NONCE];
        build_nonce(f->origin, ctr, nonce);
        e = arisr_gcm_open(net, nonce, aad, build_aad(net, buf, &l, aad), pt, f->len, pt + f->len);
        if (e != kARISR_OK) return e;
    }
    f->payload = pt;
    return kARISR_OK;
}

size_t arisr_frame_forward(const arisr_net_t *net, const uint8_t *in, size_t len, const uint8_t relay[6],
                           const uint8_t *next, uint8_t ttl, uint8_t *out, size_t cap)
{
    arisr_frame_t f;
    layout_t l;
    if (parse_header(net, in, len, &f, &l) != kARISR_OK || f.ver != ARISR_VER_3) return 0;

    const uint8_t *core = in + l.data + (f.has_next ? 6 : 0);
    size_t core_len = l.dlen - (f.has_next ? 6u : 0u) , pad = (l.c2 >> C2_PAD) & 7;
    if (core_len < pad) return 0;
    core_len -= pad;

    size_t raw = core_len + (next ? 6 : 0), dlen = (raw + 7) & ~(size_t)7;
    size_t ctrl2 = l.relay + 6, data = ctrl2 + 4 + CRC_LEN, total = data + dlen + CRC_LEN + 4;
    if (total > cap || total > ARISR_MTU) return 0;

    uint32_t c2 = l.c2 & ~((0xFFul << 24) | (15ul << C2_TTL) | C2_NHP | (7ul << C2_PAD));
    c2 |= (uint32_t)(dlen / 8) << 24 | (uint32_t)(ttl & 15) << C2_TTL | (next ? C2_NHP : 0) |
          (uint32_t)(dlen - raw) << C2_PAD;

    memcpy(out, in, l.relay);
    wr32(out + 8, l.c1 | (uint32_t)ARISR_CTRL_FROM_MASK);
    memcpy(out + l.relay, relay, 6);
    wr32(out + ctrl2, c2);
    put_crc(out + ctrl2 + 4, out, ctrl2 + 4);
    size_t p = data;
    if (next) { memcpy(out + p, next, 6); p += 6; }
    memcpy(out + p, core, core_len);
    memset(out + p + core_len, 0, dlen - raw);
    put_crc(out + data + dlen, out + data, dlen);
    memcpy(out + total - 4, net->id, 4);
    return total;
}
