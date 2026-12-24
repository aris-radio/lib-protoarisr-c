/*
 * Copyright (C) 2025-2026 - ARIS Alliance
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "arisr_region.h"
#include "arisr_sim.h"
#include "lib_arisr.h"

static int checks, fails;
static const char *only;        /* argv[1]: run just the tests whose name contains it */
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); } } while (0)
#define RUN(f) do { if (only && !strstr(#f, only)) break; int b = fails; f(); printf("%s %s\n", fails == b ? "ok  " : "FAIL", #f); } while (0)

static void hex(const char *s, uint8_t *o) { for (; *s; s += 2) { unsigned v; sscanf(s, "%2x", &v); *o++ = (uint8_t)v; } }

static uint32_t xs(uint32_t *r) { *r ^= *r << 13; *r ^= *r >> 17; *r ^= *r << 5; return *r; }

/* ---- crypto: published vectors ---- */

static void test_crc(void)
{
    const uint8_t a[] = "123456789", b[] = { 1, 2, 3, 4 };
    CHECK(ARISR_crypt_crc16_calculate(a, 9) == 0x29B1);        /* CRC-16/IBM-3740 check value */
    CHECK(ARISR_crypt_crc16_calculate(b, 4) == 0x89C3);        /* example of the thesis, 10.1.1 */
}

static void test_cmac(void)     /* RFC 4493 */
{
    uint8_t k[16], m[64], t[16], e[16];
    hex("2b7e151628aed2a6abf7158809cf4f3c", k);
    hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710", m);
    arisr_cmac(k, m, 0, t);  hex("bb1d6929e95937287fa37d129b756746", e); CHECK(!memcmp(t, e, 16));
    arisr_cmac(k, m, 16, t); hex("070a16b46b4d4144f79bdd9dd04a287c", e); CHECK(!memcmp(t, e, 16));
    arisr_cmac(k, m, 40, t); hex("dfa66747de9ae63030ca32611497c827", e); CHECK(!memcmp(t, e, 16));
    arisr_cmac(k, m, 64, t); hex("51f0bebf7e3b9d92fc49741779363cfe", e); CHECK(!memcmp(t, e, 16));
}

static void test_gcm(void)      /* McGrew & Viega test case 4 (60 bytes + AAD) */
{
    arisr_net_t n;
    uint8_t k[16], iv[12], aad[20], p[60], c[60], t[16], d[60];
    memset(&n, 0, sizeof n);
    hex("feffe9928665731c6d6a8f9467308308", k);
    hex("cafebabefacedbaddecaf888", iv);
    hex("feedfacedeadbeeffeedfacedeadbeefabaddad2", aad);
    hex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39", p);
    hex("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091", c);
    hex("5bc94fbc3221a5db94fae95ae7121a47", t);
    AES_init_ctx(&n.gcm, k);
    AES_ECB_encrypt(&n.gcm, n.h);
    uint8_t tag[ARISR_GCM_TAG];
    memcpy(d, p, 60);
    arisr_gcm_seal(&n, iv, aad, 20, d, 60, tag);
    CHECK(!memcmp(d, c, 60));
    CHECK(!memcmp(tag, t, ARISR_GCM_TAG));
    CHECK(arisr_gcm_open(&n, iv, aad, 20, d, 60, tag) == kARISR_OK && !memcmp(d, p, 60));
    tag[3] ^= 1;
    memcpy(d, c, 60);
    CHECK(arisr_gcm_open(&n, iv, aad, 20, d, 60, tag) == kARISR_ERR_AUTH && !memcmp(d, c, 60));
}

/* ---- codec ---- */

static const uint8_t ID[4] = { 0x00, 0x11, 0x22, 0x33 };
static const uint8_t KEY[16] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };

static arisr_frame_t sample(const uint8_t *p, uint16_t len)
{
    arisr_frame_t f = { .opt = 0, .seq = 5, .id = 110, .ack_req = true, .ttl = 7, .counter = 0x01020304, .payload = p, .len = len,
                        .origin = { 0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E }, .dest = { 0xFA, 0x16, 0x3E, 0x2F, 0xEC, 0xA8 } };
    return f;
}

static void test_roundtrip(void)
{
    arisr_net_t net;
    uint8_t p[200], out[255], fw[255];
    for (int i = 0; i < 200; i++) p[i] = (uint8_t)(i * 7);
    for (int pub = 0; pub < 2; pub++) {
        arisr_net_init(&net, ID, pub ? NULL : KEY);
        for (int extra = 0; extra <= ARISR_MAX_EXTRA; extra++)
            for (int len = 0; len <= (int)arisr_frame_capacity((uint8_t)extra); len++) {
                arisr_frame_t f = sample(p, (uint16_t)len), g;
                f.n_extra = (uint8_t)extra;
                for (int i = 0; i < extra; i++) f.extra[i][5] = (uint8_t)i;
                f.has_next = len & 1;
                f.next[0] = 0x42;
                size_t n = arisr_frame_encode(&net, &f, out, sizeof out);
                CHECK(n > 0);
                uint8_t relay[6] = { 2, 2, 2, 2, 2, 2 }, next[6] = { 4, 4, 4, 4, 4, 4 };
                size_t m = arisr_frame_forward(&net, out, n, relay, (len & 2) ? next : NULL, 6, fw, sizeof fw);
                CHECK(m > 0);
                CHECK(arisr_frame_decode(&net, out, n, &g) == kARISR_OK && g.len == len && !memcmp(g.payload, p, (size_t)len));
                CHECK(g.id == 110 && g.seq == 5 && g.ack_req && !g.more && g.ttl == 7 && g.counter == 0x01020304 && !g.relayed);
                /* a relay changes hop fields and the end-to-end tag must still verify */
                CHECK(arisr_frame_decode(&net, fw, m, &g) == kARISR_OK && g.len == len && !memcmp(g.payload, p, (size_t)len));
                CHECK(g.relayed && g.relay[0] == 2 && g.ttl == 6 && g.has_next == !!(len & 2) && g.n_extra == extra);
            }
    }
}

static void fix_crcs(uint8_t *b, size_t n)       /* an attacker recomputes the CRCs */
{
    size_t h = 24 + 6u * (((unsigned)b[8] << 4 | b[9] >> 4) & 0xFF) + ((b[9] & 1) ? 6 : 0) + 4;
    if (h + 2 > n) return;
    uint16_t c = ARISR_crypt_crc16_calculate(b, (uint32_t)h);
    b[h] = (uint8_t)(c >> 8); b[h + 1] = (uint8_t)c;
    size_t d = (size_t)b[h - 4] * 8;
    if (h + 2 + d + 2 > n) return;
    c = ARISR_crypt_crc16_calculate(b + h + 2, (uint32_t)d);
    b[h + 2 + d] = (uint8_t)(c >> 8); b[h + 3 + d] = (uint8_t)c;
}

static void test_tamper(void)
{
    arisr_net_t net, other;
    uint8_t out[255], b[255];
    arisr_frame_t f = sample((const uint8_t *)"open the valve", 14), g;
    arisr_net_init(&net, ID, KEY);
    size_t n = arisr_frame_encode(&net, &f, out, sizeof out);
    int accepted = 0;
    for (size_t bit = 0; bit < n * 8; bit++) {
        memcpy(b, out, n);
        b[bit / 8] ^= (uint8_t)(1 << (bit & 7));
        CHECK(arisr_frame_decode(&net, b, n, &g) != kARISR_OK);      /* CRC catches every single bit error */
        memcpy(b, out, n);
        b[bit / 8] ^= (uint8_t)(1 << (bit & 7));
        fix_crcs(b, n);
        if (!memcmp(b, out, n)) continue;                            /* the bit was in a CRC */
        if (arisr_frame_decode(&net, b, n, &g) == kARISR_OK) {
            accepted++;                                          /* only hop fields may change */
            CHECK(!memcmp(g.origin, f.origin, 6) && !memcmp(g.dest, f.dest, 6) && g.id == f.id && g.seq == f.seq &&
                  g.counter == f.counter && g.len == f.len && !memcmp(g.payload, "open the valve", 14) && g.ack_req);
        }
    }
    CHECK(accepted > 0 && accepted < 40);
    uint8_t k2[16];
    memcpy(k2, KEY, 16);
    k2[0] ^= 1;                                                      /* same last byte: v1 signature could not tell */
    arisr_net_init(&other, ID, k2);
    memcpy(b, out, n);
    CHECK(arisr_frame_decode(&other, b, n, &g) != kARISR_OK);
    arisr_net_init(&other, ID, NULL);                                /* no downgrade to clear text */
    n = arisr_frame_encode(&other, &f, b, sizeof b);
    memcpy(b + 4, out + 4, 4);
    fix_crcs(b, n);
    CHECK(arisr_frame_decode(&net, b, n, &g) == kARISR_ERR_AUTH);
}

static void test_legacy(void)
{
    /* chunk built by the v1 library, decoded by the new codec */
    ARISR_CHUNK c;
    uint8_t *raw = NULL, d[41];
    uint32_t len = 0;
    memset(&c, 0, sizeof c);
    for (int i = 0; i < 41; i++) d[i] = (uint8_t)i;
    memcpy(c.id, ID, 4);
    memcpy(c.aris, "ARIS", 4);
    c.ctrl.version = 2; c.ctrl.sequence = 1; c.ctrl.identifier = 110; c.ctrl.more_header = 1;
    c.origin[1] = 0x1A; c.destinationA[0] = 0xFA;
    c.data = d; c.ctrl2.data_length = 41;
    CHECK(ARISR_proto_build(&raw, &len, &c, KEY) == kARISR_OK);
    arisr_net_t net;
    arisr_frame_t f;
    arisr_net_init(&net, ID, KEY);
    for (uint32_t cut = 0; cut < len; cut++) {
        ARISR_CHUNK x;
        uint8_t *copy = malloc(cut ? cut : 1), id[4];                /* exact size: ASan sees any overread */
        memcpy(copy, raw, cut);
        memcpy(id, ID, 4);
        CHECK(ARISR_proto_parse_n(&x, copy, cut, KEY, id) != kARISR_OK);
        CHECK(arisr_frame_decode(&net, copy, cut, &f) != kARISR_OK);
        free(copy);
    }
    CHECK(arisr_frame_decode(&net, raw, len, &f) == kARISR_OK && f.ver == 2 && f.len == 41 && !memcmp(f.payload, d, 41));
    free(raw);
}

static void test_fuzz(void)
{
    arisr_net_t net;
    arisr_frame_t f, g;
    uint32_t r = 12345;
#define R() xs(&r)
    arisr_net_init(&net, ID, KEY);
    int ok = 0;
    for (int i = 0; i < 200000; i++) {
        uint8_t t[255], p[190] = {0};
        f = sample(p, (uint16_t)(R() % 190));
        f.has_next = R() & 1;
        size_t n = arisr_frame_encode(&net, &f, t, sizeof t);
        if (!n) continue;
        for (int k = (int)(R() % 6) + 1; k; k--) t[8 + R() % (n - 8)] = (uint8_t)R();
        n = R() % 3 ? n : R() % (n + 1);
        fix_crcs(t, n);
        uint8_t *b = malloc(n ? n : 1), fw[255], relay[6] = {0};
        memcpy(b, t, n);
        arisr_frame_forward(&net, b, n, relay, NULL, 3, fw, sizeof fw);
        ok += arisr_frame_decode(&net, b, n, &g) == kARISR_OK;
        ARISR_CHUNK c;
        uint8_t id[4];
        memcpy(id, ID, 4);
        if (ARISR_proto_parse_n(&c, b, (uint32_t)n, KEY, id) == kARISR_OK) ARISR_proto_chunk_clean(&c);
        free(b);
    }
    CHECK(ok >= 0);
}

static void test_airtime(void)
{
    /* Semtech calculator: SF7/125k/4:5, 8 symbol preamble, explicit header, CRC */
    CHECK(arisr_airtime_us(7, 125000, 5, 51) == 102656);
    CHECK(arisr_airtime_us(12, 125000, 5, 51) == 2465792);
    CHECK(arisr_airtime_us(7, 125000, 5, 255) == 399616);
    CHECK(arisr_airtime_us(5, 125000, 5, 10) == 0);
}

/* ---- network, on the simulator ---- */

enum { NODE = ARISR_ROLE_NODE, RELAY = ARISR_ROLE_RELAY, REPEATER = ARISR_ROLE_REPEATER, COURIER = ARISR_ROLE_COURIER };
#define US 2        /* ARISR_US915: no duty cycle, keeps the scenarios short */

static int messages(int node, const char *text, int *hops)
{
    int c = 0, total = sim_event_count(), from = total > SIM_EVENTS ? total - SIM_EVENTS : 0;
    for (int i = from; i < total; i++) {
        sim_event_t *e = sim_event(i);
        if (e->type == SIM_EVT_MESSAGE && e->node == node && e->len == (int)strlen(text) && !memcmp(e->raw, text, strlen(text))) {
            c++;
            if (hops) *hops = e->ttl;
        }
    }
    return c;
}

static int count_evt(int type, int node)
{
    int c = 0, total = sim_event_count(), from = total > SIM_EVENTS ? total - SIM_EVENTS : 0;
    for (int i = from; i < total; i++) c += sim_event(i)->type == type && (node < 0 || sim_event(i)->node == node);
    return c;
}

static int text(int from, int to, const char *s, int flags) { return sim_send(from, to, (const uint8_t *)s, (int)strlen(s), flags); }

static int R_;       /* comfortable hop distance */
static void setup(uint32_t seed, int region) { sim_reset(seed, 7, region, 290, 10000); R_ = sim_range_m() * 7 / 10; }

static void test_point_to_point(void)
{
    setup(1, US);
    sim_add(0, 0, NODE, 1, 0, 1);
    sim_add(R_, 0, NODE, 1, 0, 1);
    sim_step(3000);
    CHECK(sim_route_next(0, 1) == 1 && sim_route_next(1, 0) == 0);
    CHECK(text(0, 1, "hola", ARISR_SEND_RELIABLE) >= 0);
    sim_step(3000);
    CHECK(messages(1, "hola", NULL) == 1);
    CHECK(count_evt(ARISR_EVT_SENT, 0) == 1);
    CHECK(sim_srtt(0, 1) > 0);
}

static void test_isolation(void)       /* thesis 11.3: a ghost node hears everything and gets nothing */
{
    setup(2, US);
    sim_add(0, 0, NODE, 1, 0, 1);
    sim_add(R_, 0, NODE, 1, 0, 1);
    sim_add(R_ / 2, 10, NODE, 9, 0, 1);
    sim_step(3000);
    text(0, -1, "secret", 0);
    sim_step(2000);
    CHECK(messages(1, "secret", NULL) == 1);
    CHECK(messages(2, "secret", NULL) == 0);
    CHECK(sim_node(2)->stats.foreign > 0 && sim_node(2)->stats.rx == 0);
}

static void test_mesh_line(void)
{
    int hops = 0;
    setup(3, US);
    for (int i = 0; i < 5; i++) sim_add(i * R_, 0, i % 4 ? RELAY : NODE, 1, 0, 1);
    sim_step(60000);
    CHECK(sim_route_next(0, 4) == 1);
    CHECK(text(0, 4, "four hops", ARISR_SEND_RELIABLE) >= 0);
    sim_step(20000);
    CHECK(messages(4, "four hops", &hops) == 1 && hops == 4);
    CHECK(count_evt(ARISR_EVT_SENT, 0) == 1);
    CHECK(text(2, 0, "x", 0) == -(int)kARISR_ERR_ROLE);              /* thesis 11.2.5: relays never originate */
}

static void test_repeater(void)
{
    setup(4, US);
    sim_add(0, 0, NODE, 1, 0, 0);
    sim_add(R_, 0, REPEATER, 1, 0, 0);
    sim_add(2 * R_, 0, NODE, 1, 0, 0);
    sim_step(5000);
    CHECK(text(0, 2, "via repeater", ARISR_SEND_RELIABLE) >= 0);
    sim_step(15000);
    CHECK(messages(2, "via repeater", NULL) == 1);
    CHECK(count_evt(ARISR_EVT_SENT, 0) == 1);
}

static void test_self_healing(void)
{
    /* diamond: 0 - {1,2} - 3 */
    setup(5, US);
    sim_add(0, 0, NODE, 1, 0, 1);
    sim_add(R_ * 9 / 10, R_ / 3, RELAY, 1, 0, 1);
    sim_add(R_ * 9 / 10, -R_ / 3, RELAY, 1, 0, 1);
    sim_add(R_ * 18 / 10, 0, NODE, 1, 0, 1);
    sim_step(40000);
    int via = sim_route_next(0, 3);
    CHECK(via == 1 || via == 2);
    sim_power(via, 0);
    CHECK(text(0, 3, "still here", ARISR_SEND_RELIABLE) >= 0);
    sim_step(40000);
    CHECK(messages(3, "still here", NULL) == 1);
    CHECK(count_evt(ARISR_EVT_SENT, 0) == 1);
    CHECK(sim_route_next(0, 3) == 3 - via);
}

static void test_fragmentation(void)
{
    static uint8_t big[ARISR_MAX_MSG];
    for (int i = 0; i < ARISR_MAX_MSG; i++) big[i] = (uint8_t)(i * 13 + (i >> 8));
    setup(6, US);
    sim_add(0, 0, NODE, 1, 0, 1);
    sim_add(R_, 0, NODE, 1, 0, 1);
    sim_step(3000);
    int h = sim_send(0, 1, big, ARISR_MAX_MSG, ARISR_SEND_RELIABLE);
    CHECK(h >= 0);
    sim_step(60000);
    int got = 0;
    for (int i = 0; i < sim_event_count() && i < SIM_EVENTS; i++) {
        sim_event_t *e = sim_event(i);
        if (e->type == SIM_EVT_MESSAGE && e->node == 1) got += e->len == ARISR_MAX_MSG && e->id == (int32_t)sim_hash(big, ARISR_MAX_MSG);
    }
    CHECK(got == 1);
    CHECK(sim_send(0, 1, big, ARISR_MAX_MSG + 1, 0) == -(int)kARISR_ERR_BUFFER_OVERFLOW);
}

static void test_multicast_urgent(void)
{
    setup(7, US);
    for (int i = 0; i < 4; i++) sim_add(i * 100, 0, NODE, 1, 0, 1);
    sim_step(5000);
    int32_t to[3] = { 1, 2, 3 };
    CHECK(sim_send_multi(0, to, 3, (const uint8_t *)"all of you", 10, ARISR_SEND_URGENT) >= 0);
    sim_step(10000);
    for (int i = 1; i < 4; i++) CHECK(messages(i, "all of you", NULL) == 1);
    CHECK(count_evt(ARISR_EVT_ACKED, 0) >= 3 && count_evt(ARISR_EVT_SENT, 0) == 1);
    /* one of them is dead: the sender must find out */
    sim_power(3, 0);
    sim_send_multi(0, to, 3, (const uint8_t *)"again", 5, ARISR_SEND_URGENT);
    sim_step(120000);
    CHECK(count_evt(ARISR_EVT_FAILED, 0) == 1);
    CHECK(messages(1, "again", NULL) == 1);
}

static void test_courier(void)
{
    setup(8, US);
    sim_add(0, 0, NODE, 1, 0, 1);
    sim_add(R_, 0, COURIER, 1, 2, 1);
    sim_add(2 * R_, 0, NODE, 2, 0, 1);
    sim_add(R_, 200, COURIER, 1, 2, 1);          /* a second one: no duplicates allowed */
    sim_step(15000);
    CHECK(text(0, 2, "no route across networks", 0) >= 0);
    sim_step(5000);
    CHECK(messages(2, "no route across networks", NULL) == 0);
    CHECK(sim_send_courier(0, 2, 2, (const uint8_t *)"hello net B", 11) >= 0);
    sim_step(30000);
    CHECK(messages(2, "hello net B", NULL) == 1);
    for (int i = 0; i < sim_event_count() && i < SIM_EVENTS; i++)
        if (sim_event(i)->type == SIM_EVT_MESSAGE && sim_event(i)->node == 2) CHECK(sim_event(i)->peer == 0);
}

static void test_courier_journey(void)
{
    /* The courier arrives after 40 minutes, travels 40 more out of everybody's range, and then delivers */
    setup(8, ARISR_EU868);
    sim_add(0, 0, NODE, 1, 0, 1);
    sim_add(40 * R_, 0, COURIER, 1, 2, 1);
    sim_add(80 * R_, 0, NODE, 2, 0, 1);
    sim_step(20000);
    CHECK(sim_send_courier(0, 2, 2, (const uint8_t *)"by road", 7) >= 0);
    sim_step(2400000);
    CHECK(sim_node(0)->tx[0].used);
    sim_move(1, R_, 0);
    sim_step(40000);
    CHECK(!sim_node(0)->tx[0].used);                 /* in the hands of the courier */
    sim_move(1, 40 * R_, 0);
    sim_step(2400000);
    CHECK(messages(2, "by road", NULL) == 0);
    sim_move(1, 79 * R_, 0);
    sim_step(40000);
    CHECK(messages(2, "by road", NULL) == 1);
    CHECK(!sim_node(1)->tx[0].used && !sim_node(1)->tx[1].used);
}

static void test_replay(void)
{
    static uint8_t cap[255];
    int len = 0;
    setup(9, US);
    sim_add(0, 0, NODE, 1, 0, 1);
    sim_add(R_, 0, NODE, 1, 0, 1);
    sim_step(3000);
    int from = sim_event_count();
    text(0, 1, "unlock", ARISR_SEND_RELIABLE);
    sim_step(3000);
    for (int i = from; i < sim_event_count() && !len; i++)
        if (sim_event(i)->type == SIM_EVT_TX_START && sim_event(i)->node == 0) {
            len = sim_event(i)->len;
            memcpy(cap, sim_event(i)->raw, (size_t)len);
        }
    CHECK(len > 0);
    for (int i = 0; i < 50; i++) { sim_inject(1, cap, len); sim_step(50); }
    CHECK(messages(1, "unlock", NULL) == 1);
    for (int i = 0; i < 70; i++) { text(0, 1, "n", ARISR_SEND_RELIABLE); sim_step(700); }     /* older than the window */
    uint32_t before = sim_node(1)->stats.replay;
    sim_inject(1, cap, len);
    CHECK(sim_node(1)->stats.replay == before + 1);
}

/* What an attacker records: every chunk of that kind sent by a node since an event */
static int record(int from, int node, int opt, uint8_t cap[][255], int *len, int max)
{
    int c = 0;
    for (int i = from; i < sim_event_count() && c < max; i++) {
        sim_event_t *e = sim_event(i);
        if (e->type != SIM_EVT_TX_START || e->node != node || ((e->raw[9] >> 1) & 7) != opt) continue;
        len[c] = e->len;
        memcpy(cap[c++], e->raw, (size_t)e->len);
    }
    return c;
}

static void test_replay_after_restart(void)
{
    static uint8_t cap[8][255];
    int len[8];
    setup(15, US);
    for (int i = 0; i < 3; i++) sim_add(i * R_, 0, NODE, 1, 0, 1);
    sim_step(20000);
    int from = sim_event_count();
    for (int i = 0; i < 5; i++) { text(0, 1, "unlock", ARISR_SEND_RELIABLE); sim_step(2000); }
    int n = record(from, 0, ARISR_OPT_DATA, cap, len, 8);
    CHECK(n == 5 && messages(1, "unlock", NULL) == 5);
    for (int round = 0; round < 3; round++) {           /* several restarts, with and without neighbours to help */
        sim_power(1, 0);
        if (round == 1) { sim_power(0, 0); sim_power(2, 0); }
        sim_step(1000);
        sim_power(1, 1);
        for (int k = 0; k < 40; k++) { sim_inject(1, cap[k % n], len[k % n]); sim_step(k < 20 ? 20 : 500); }
        CHECK(messages(1, "unlock", NULL) == 5);
        if (round == 1) { sim_power(0, 1); sim_power(2, 1); }
        sim_step(20000);
        char m[8] = "real0";
        m[4] = (char)('0' + round);
        text(0, 1, m, ARISR_SEND_RELIABLE);
        sim_step(5000);
        CHECK(messages(1, m, NULL) == 1);
    }
}

static void test_replay_forgotten_peer(void)
{
    static uint8_t cap[1][255];
    int len[1];
    setup(16, US);
    sim_add(0, 0, NODE, 1, 0, 1);
    sim_add(R_, 0, NODE, 1, 0, 1);
    sim_step(5000);
    int from = sim_event_count();
    text(0, 1, "unlock", ARISR_SEND_RELIABLE);
    sim_step(2000);
    CHECK(record(from, 0, ARISR_OPT_DATA, cap, len, 1) == 1 && messages(1, "unlock", NULL) == 1);
    /* the table fills up and that node has to leave it */
    arisr_node_t *n = sim_node(1);
    sim_power(0, 0);
    sim_step(60000);
    for (int i = 0; i < ARISR_MAX_PEERS; i++) {
        arisr_peer_t *p = &n->peers[i];
        if (p->used && !memcmp(p->mac, sim_node(0)->cfg.mac, 6)) continue;
        p->used = p->synced = true;
        p->mac[0] = 2; p->mac[1] = 99; p->mac[5] = (uint8_t)i;
        p->heard = (uint32_t)sim_now();
    }
    int other = sim_add(R_, R_ / 2, NODE, 1, 0, 1);
    sim_step(20000);
    bool gone = true;
    for (int i = 0; i < ARISR_MAX_PEERS; i++) gone &= !(n->peers[i].used && !memcmp(n->peers[i].mac, sim_node(0)->cfg.mac, 6));
    CHECK(gone);
    sim_inject(1, cap[0], len[0]);
    sim_step(3000);
    CHECK(messages(1, "unlock", NULL) == 1);
    text(other, 1, "hi", ARISR_SEND_RELIABLE);
    sim_step(3000);
    CHECK(messages(1, "hi", NULL) == 1);
}

static void test_replay_ack(void)
{
    /* A recorded acknowledgement must not confirm a later message with the same number */
    static uint8_t cap[1][255];
    int len[1];
    setup(17, US);
    sim_add(0, 0, NODE, 1, 0, 1);
    sim_add(R_, 0, NODE, 1, 0, 1);
    sim_step(5000);
    int from = sim_event_count();
    uint8_t id = sim_node(0)->next_id;
    text(0, 1, "first", ARISR_SEND_RELIABLE);
    sim_step(2000);
    CHECK(record(from, 1, ARISR_OPT_ACK, cap, len, 1) == 1 && count_evt(ARISR_EVT_SENT, 0) == 1);
    sim_power(1, 0);
    sim_power(0, 0);
    sim_step(100);
    sim_power(0, 1);                                    /* forgets the window of node 1, which is off */
    sim_step(3000);
    sim_node(0)->next_id = id;
    text(0, 1, "second", ARISR_SEND_RELIABLE);
    for (int i = 0; i < 40; i++) { sim_step(100); sim_inject(0, cap[0], len[0]); }
    CHECK(count_evt(ARISR_EVT_SENT, 0) == 1);
}

static void test_freshness_question(void)
{
    /* The counters of the origin are behind the floor of the destination: it has to ask */
    for (int kind = 0; kind < 3; kind++) {
        static uint8_t cap[8][255];
        int len[8];
        setup(18 + (uint32_t)kind, US);
        for (int i = 0; i < 4; i++) sim_add(i * R_, 0, NODE, 1, 0, 1);
        sim_step(30000);
        CHECK(sim_route_next(0, 3) == 1);
        sim_node(3)->floor = sim_node(0)->counter + 500;
        int from = sim_event_count();
        if (kind == 2) sim_send(0, -1, (const uint8_t *)"late", 4, 0);
        else text(0, 3, "late", ARISR_SEND_RELIABLE);
        if (kind == 1) {                                /* the answer is lost once */
            for (int k = 0; k < 400 && !count_evt(ARISR_EVT_RETRY, 0); k++) {
                sim_node(3)->floor = sim_node(0)->counter + 500;
                sim_step(10);
                for (int i = 0; i < ARISR_MAX_PEERS; i++) if (k < 100) sim_node(3)->peers[i].ask_ctr = 0;
            }
        }
        sim_step(15000);
        CHECK(messages(3, "late", NULL) == 1);
        if (kind != 2) CHECK(count_evt(ARISR_EVT_SENT, 0) == 1 && count_evt(ARISR_EVT_FAILED, 0) == 0);
        /* neither the message nor the answer work again */
        int n = record(from, 0, ARISR_OPT_DATA, cap, len, 4), a = record(from, 0, ARISR_OPT_SYNC, cap + n, len + n, 8 - n);
        CHECK(n > 0 && a > 0);
        if (kind == 2) sim_step(10000);                 /* nobody confirms a broadcast: it counts as recent for 20 s */
        sim_power(3, 0);
        sim_power(3, 1);
        sim_node(3)->floor = sim_node(0)->counter + 500;
        for (int r = 0; r < 10; r++) for (int k = 0; k < n + a; k++) { sim_inject(3, cap[k], len[k]); sim_step(r ? 3000 : 30); }
        CHECK(messages(3, "late", NULL) == 1);
    }
}

static bool has_key(int i, const uint8_t k[16]) { return !memcmp(sim_node(i)->nets[0].key, k, 16); }

static void test_rekey(void)
{
    uint8_t key[16] = "the next key";
    char m[8] = "m00";
    setup(31, US);
    for (int i = 0; i < 5; i++) sim_add(i * R_, 0, i == 2 ? RELAY : NODE, 1, 0, 1);
    sim_add(R_, R_ / 3, NODE, 1, 0, 1);                                    /* 5: stolen, nobody gives it the next key */
    sim_step(60000);
    CHECK(arisr_node_use_next_key(sim_node(0), 0, (uint32_t)sim_now()) != kARISR_OK);
    for (int i = 0; i < 5; i++) CHECK(arisr_node_next_key(sim_node(i), 0, key) == kARISR_OK);
    sim_step(30000);
    for (int i = 0; i < 5; i++) CHECK(!has_key(i, key));
    sim_power(3, 0);                                                       /* off during the change */
    int sent = 0, got = 0;
    for (int k = 0; k < 20; k++) {                                         /* the traffic does not stop */
        if (k == 5) CHECK(arisr_node_use_next_key(sim_node(0), 0, (uint32_t)sim_now()) == kARISR_OK);
        m[1] = (char)('0' + k / 10); m[2] = (char)('0' + k % 10);
        text(k & 1, !(k & 1), m, ARISR_SEND_RELIABLE);
        sim_step(1500);
        sent++; got += messages(!(k & 1), m, NULL);
    }
    CHECK(got == sent);
    CHECK(has_key(0, key) && has_key(1, key) && has_key(2, key) && !has_key(4, key) && !has_key(5, key));
    sim_power(3, 1);
    CHECK(arisr_node_next_key(sim_node(3), 0, key) == kARISR_OK);          /* the module had stored it */
    sim_step(90000);
    CHECK(has_key(3, key) && has_key(4, key) && !has_key(5, key));
    text(0, 4, "far", ARISR_SEND_RELIABLE);
    sim_step(8000);
    CHECK(messages(4, "far", NULL) == 1);
    text(5, 0, "grace", ARISR_SEND_RELIABLE);                              /* the previous key still works for a while */
    sim_step(8000);
    CHECK(messages(0, "grace", NULL) == 1 && has_key(0, key));
    for (int i = 0; i < 40; i++) sim_step(100000);
    for (int i = 0; i < 5; i++) CHECK(sim_node(i)->alt_for == 0);
    text(5, 0, "stolen", ARISR_SEND_RELIABLE);
    sim_step(20000);
    text(0, -1, "secret", 0);
    sim_step(5000);
    text(0, 4, "after", ARISR_SEND_RELIABLE);
    sim_step(8000);
    CHECK(messages(0, "stolen", NULL) == 0);
    CHECK(messages(5, "secret", NULL) == 0);
    CHECK(messages(1, "secret", NULL) == 1);
    CHECK(messages(4, "after", NULL) == 1);
}

static void test_other_radio(void)     /* the network does not depend on LoRa */
{
    CHECK(arisr_phy_fsk50.airtime_us(60) == 11520 && arisr_airtime_us(7, 125000, 5, 60) > 9 * 11520);
    sim_reset(33, 7, 0, 290, 10000);
    int lora = sim_range_m();
    sim_reset(33, 0, 0, 290, 10000);                                       /* EU868, with its duty cycle */
    R_ = sim_range_m() * 7 / 10;
    CHECK(sim_range_m() < lora / 2 && sim_range_m() > lora / 6);           /* faster, but it does not reach as far */
    for (int i = 0; i < 5; i++) sim_add(i * R_, 0, i & 1 ? RELAY : NODE, 1, 0, 1);
    sim_step(60000);
    CHECK(sim_route_metric(0, 4) >= 4);
    static uint8_t big[900];
    for (int i = 0; i < 900; i++) big[i] = (uint8_t)(i * 7);
    int from = sim_event_count(), got = 0;
    CHECK(sim_send(0, 4, big, 900, ARISR_SEND_RELIABLE) >= 0);
    for (int k = 0; k < 40 && !got; k++) {
        sim_step(100);
        for (; from < sim_event_count(); from++) if (sim_event(from)->type == SIM_EVT_MESSAGE && sim_event(from)->node == 4) got = sim_event(from)->id == (int)sim_hash(big, 900);
    }
    CHECK(got);                                                            /* 900 bytes over 4 hops in less than 4 s */
}

static int typed(int node, int type, const char *body)
{
    int c = 0;
    for (int i = sim_event_count() > SIM_EVENTS ? sim_event_count() - SIM_EVENTS : 0; i < sim_event_count(); i++) {
        sim_event_t *e = sim_event(i);
        c += e->type == SIM_EVT_MESSAGE && e->node == node && e->opt == type && e->len == (int)strlen(body) && !memcmp(e->raw, body, strlen(body));
    }
    return c;
}

static void test_typed(void)
{
    static uint8_t b[602] = { 0x01, 0x23 };
    setup(34, US);
    for (int i = 0; i < 3; i++) sim_add(i * R_, 0, NODE, 1, 0, 1);
    sim_step(30000);
    CHECK(sim_send(0, 2, (const uint8_t *)"\x01\x23maker", 7, ARISR_SEND_RELIABLE | ARISR_SEND_TYPED) >= 0);
    sim_step(3000);
    CHECK(sim_send(0, -1, (const uint8_t *)"\x00\x01", 2, ARISR_SEND_TYPED) >= 0);
    CHECK(sim_send(0, 2, b, 1, ARISR_SEND_TYPED) < 0);
    sim_step(3000);
    text(0, 2, "plain", ARISR_SEND_RELIABLE);
    sim_step(3000);
    CHECK(typed(2, 0x123, "maker") == 1 && typed(1, 1, "") == 1 && typed(2, 1, "") == 1 && typed(2, 0, "plain") == 1);
    for (int i = 2; i < 602; i++) b[i] = (uint8_t)i;
    CHECK(sim_send(0, 2, b, 602, ARISR_SEND_RELIABLE | ARISR_SEND_TYPED) >= 0);
    int from = sim_event_count(), got = 0;
    sim_step(8000);
    for (int i = from; i < sim_event_count(); i++) got += sim_event(i)->type == SIM_EVT_MESSAGE && sim_event(i)->node == 2 && sim_event(i)->opt == 0x123 && sim_event(i)->id == (int)sim_hash(b + 2, 600);
    CHECK(got == 1);
}

static void test_admin(void)
{
    uint8_t k[16] = "admin", other[16] = "other", mac[6] = { 2, 1, 1, 1, 1, 1 }, m2[6] = { 2, 1, 1, 1, 1, 2 }, b[40], c[40];
    uint64_t s = 0;
    size_t n = arisr_admin_seal(k, false, mac, 0x123456789ABCull, (const uint8_t *)"order", 5, b);
    CHECK(n == 5 + ARISR_ADMIN_EXTRA && memcmp(b + 6, "order", 5));
#define OPEN(key, dir, who, len) (memcpy(c, b, n), arisr_admin_open(key, dir, who, c, len, &s))
    CHECK(OPEN(k, false, mac, n) == 5 && !memcmp(c + 6, "order", 5) && s == 0x123456789ABCull);
    CHECK(OPEN(other, false, mac, n) < 0 && OPEN(k, true, mac, n) < 0 && OPEN(k, false, m2, n) < 0 && OPEN(k, false, mac, n - 1) < 0 && OPEN(k, false, mac, 3) < 0);
    for (size_t i = 0; i < n * 8; i++) { b[i / 8] ^= (uint8_t)(1 << (i & 7)); CHECK(OPEN(k, false, mac, n) < 0); b[i / 8] ^= (uint8_t)(1 << (i & 7)); }
#undef OPEN
    setup(32, US);                                                         /* a relay has no user, but it takes orders */
    for (int i = 0; i < 3; i++) sim_add(i * R_, 0, i == 1 ? RELAY : NODE, 1, 0, 1);
    sim_step(30000);
    text(0, 1, "user", ARISR_SEND_RELIABLE);
    text(0, 1, "order", ARISR_SEND_RELIABLE | ARISR_SEND_ADMIN);
    sim_step(15000);
    CHECK(messages(1, "user", NULL) == 0 && messages(1, "order", NULL) == 1);
    CHECK(text(1, 0, "x", ARISR_SEND_RELIABLE) < 0 && text(1, 0, "done", ARISR_SEND_RELIABLE | ARISR_SEND_ADMIN) >= 0);
    sim_step(8000);
    CHECK(messages(0, "done", NULL) == 1 && sim_node(1)->tx[0].used == false);
}

static void test_reboot_nonce(void)
{
    /* a node that reboots must never reuse a counter: GCM would collapse */
    setup(10, US);
    sim_add(0, 0, NODE, 1, 0, 1);
    sim_add(R_, 0, NODE, 1, 0, 1);
    uint32_t top = 0;
    for (int i = 0; i < 20; i++) {
        sim_step(4000);
        CHECK(sim_node(0)->counter > top);
        top = sim_node(0)->counter;
        sim_power(0, 0);
        sim_step(100);
        sim_power(0, 1);
        CHECK(sim_node(0)->counter >= top);
    }
    sim_step(3000);
    text(0, 1, "back", ARISR_SEND_RELIABLE);
    sim_step(5000);
    CHECK(messages(1, "back", NULL) == 1);
}

/* Two radios: orders from afar by LoRa in one band, and FSK in another. What one spends does not hold the other back */
static struct { uint32_t us[2], longest[2], n[2]; uint8_t on_air; bool sending; } two;
static bool two_send(void *x, uint8_t net, const uint8_t *b, size_t len)
{
    (void)x; (void)b;
    uint32_t us = net ? arisr_phy_fsk50.airtime_us((uint16_t)len) : arisr_airtime_us(9, 125000, 5, (uint16_t)len);
    two.us[net] += us; two.n[net]++; two.sending = true;
    if (us > two.longest[net]) two.longest[net] = us;
    return true;
}
static uint32_t two_random(void *x) { (void)x; static uint32_t r = 7; return r = r * 1103515245u + 12345u; }
static bool two_reserve(void *x, uint32_t c) { (void)x; (void)c; return true; }
static void two_message(void *x, const arisr_msg_t *m) { (void)x; (void)m; }

static void two_hour(const arisr_link_t *b, uint32_t busy_a, uint32_t busy_b)     /* one hour with as much as fits */
{
    static arisr_node_t n;
    const arisr_ops_t ops = { .radio_send = two_send, .random = two_random, .reserve_counters = two_reserve, .on_message = two_message };
    const arisr_region_t *g = arisr_region(ARISR_EU869);
    arisr_node_cfg_t c = { .mac = { 2, 0, 0, 0, 0, 1 }, .n_nets = 2, .sf = 9, .cr = g->cr, .bw_hz = g->bw_hz, .duty_permille = g->duty_permille,
                           .nets = { { { 'F', 'A', 'R', '1' }, { 1 }, false }, { { 'N', 'E', 'A', 'R' }, { 2 }, false } }, .link_b = b };
    uint8_t body[100] = { 0 };
    memset(&two, 0, sizeof two);
    CHECK(arisr_node_init(&n, &c, &ops, NULL, 1, 0) == kARISR_OK);
    for (uint32_t t = 0; t < 3600000; t += 10) {
        if (busy_a && t % busy_a == 0) arisr_node_send(&n, 0, &ARISR_BROADCAST, 1, body, sizeof body, 0, t);
        if (busy_b && t % busy_b == 0) arisr_node_send(&n, 1, &ARISR_BROADCAST, 1, body, sizeof body, 0, t);
        two.sending = false;
        arisr_node_poll(&n, t);
        if (two.sending) arisr_node_tx_done(&n, t + 5);
    }
}

static void test_two_links(void)
{
    const arisr_region_t *g = arisr_region(ARISR_EU869), *h = arisr_region(ARISR_EU868);
    CHECK(ARISR_EU869 == 7 && g && g->freq_hz == 869525000 && g->duty_permille == 100 && g->eirp_dbm <= 29);
    const arisr_link_t fsk = { .duty_permille = h->duty_permille, .phy = &arisr_phy_fsk50, .own_band = true };
    two_hour(&fsk, 200, 200);                                                   /* both saturated: each one has its own allowance */
    printf("     two bands: %u and %u ms of 360000 and 36000\n", two.us[0] / 1000, two.us[1] / 1000);
    CHECK(two.us[0] <= 360000000u && two.us[0] > 300000000u);
    CHECK(two.us[1] <= 36000000u && two.us[1] > 26000000u);
    CHECK(two.longest[0] > 10 * two.longest[1]);
    uint32_t alone = two.n[1];
    two_hour(&fsk, 200, 0);                                                     /* a full LoRa side leaves the beacons of the other alone */
    CHECK(two.n[1] >= 50 && alone > 1000);
    arisr_link_t shared = { .duty_permille = g->duty_permille, .phy = &arisr_phy_fsk50 };
    two_hour(&shared, 200, 200);                                                /* the same band: one allowance for both */
    CHECK(two.us[0] + two.us[1] <= 360000000u && two.us[0] + two.us[1] > 300000000u);
}

static void test_duty_cycle(void)
{
    setup(11, ARISR_EU868);
    sim_add(0, 0, NODE, 1, 0, 0);
    sim_add(R_, 0, NODE, 1, 0, 0);
    static uint8_t b[1500];
    uint32_t last = 0, worst = 0, hour[61] = {0};
    for (int m = 0; m < 180; m++) {
        for (int s = 0; s < 12; s++) { sim_send(0, 1, b, sizeof b, 0); sim_step(5000); }
        hour[m % 61] = sim_node(0)->stats.airtime_ms;
        last = m >= 60 ? hour[(m + 1) % 61] : 0;
        uint32_t used = sim_node(0)->stats.airtime_ms - last;
        if (used > worst) worst = used;
    }
    CHECK(worst <= 36000 && worst > 25000);                          /* 1 % of an hour, and actually used */
}

static void test_large_mesh(void)
{
    /* 100 nodes scattered at random, sparse unicast traffic */
    uint32_t r = 77;
    setup(12, US);
    int side = R_ * 4, sent = 0, got = 0;
    for (int i = 0; i < 100; i++) sim_add((int)(R() % (unsigned)side), (int)(R() % (unsigned)side), i % 4 ? NODE : RELAY, 1, 0, 1);
    for (int i = 0; i < 100; i++) sim_node(i)->cfg.hello_ms = 60000;
    sim_step(180000);
    for (int i = 0; i < 100; i++) {
        int a = (int)(R() % 100), b = (int)(R() % 100);
        if (a % 4 == 0 || b % 4 == 0 || a == b) continue;
        char m[16];
        snprintf(m, sizeof m, "msg-%d", i);
        if (text(a, b, m, ARISR_SEND_RELIABLE) < 0) continue;
        int ok = 0;
        sent++;
        for (int k = 0; k < 80; k++) { sim_step(100); if (messages(b, m, NULL)) ok = 1; }     /* longer steps overflow the event ring */
        got += ok;
    }
    uint32_t collisions = 0;
    for (int i = 0; i < 100; i++) collisions += sim_node(i)->stats.retries;
    printf("     100 nodes: %d/%d delivered within 8 s, %u retransmissions\n", got, sent, collisions);
    /* with fewer table entries than nodes, part of the traffic is flooded */
    CHECK(sent > 30 && got * 100 >= sent * 90);
}

static void test_dense_duty(void)
{
    /* 60 nodes in a 1 % duty cycle band: beacons alone must not use up the airtime */
    uint32_t r = 5;
    setup(4, ARISR_EU868);
    for (int i = 0; i < 60; i++) {
        sim_add((i % 11) * R_ * 3 / 4 + (int)(R() % (unsigned)(R_ / 5)), i / 11 * R_ * 3 / 4 + (int)(R() % (unsigned)(R_ / 5)), NODE, 1, 0, 1);
        sim_node(i)->cfg.hello_ms = 60000;
    }
    sim_step(400000);
    int sent = 0, got = 0;
    for (int i = 0; i < 25; i++) {
        int a = (int)(R() % 60), b = (int)(R() % 60);
        char m[16];
        snprintf(m, sizeof m, "duty-%d", i);
        if (a == b || text(a, b, m, ARISR_SEND_RELIABLE) < 0) continue;
        sent++;
        int ok = 0;
        for (int k = 0; k < 150; k++) { sim_step(200); ok |= messages(b, m, NULL) > 0; }     /* faster than this is beyond 1 % */
        got += ok;
    }
    printf("     60 nodes at 1 %%: %d/%d delivered\n", got, sent);
    CHECK(sent > 15 && got * 100 >= sent * (ARISR_MAX_PEERS >= 60 ? 90 : 75));
}

/* ---- failures that the review of version 2.4 found --------------------------- */

static void test_slow_radio(void)      /* a chunk that lasts longer than a tenth of the hourly allowance must go out all the same */
{
    static uint8_t b[2000];
    for (int sf = 11; sf <= 12; sf++) {
        sim_reset(3, sf, ARISR_EU868, 290, 0);
        sim_add(0, 0, NODE, 1, 0, 0);
        sim_add(sim_range_m() / 2, 0, NODE, 1, 0, 0);
        sim_step(60000);
        CHECK(sim_send(0, 1, b, 190, ARISR_SEND_RELIABLE) >= 0);
        sim_step(1000);
        text(0, 1, "short", ARISR_SEND_RELIABLE);
        int sent = 0, arrived = 0;
        for (int k = 0, from = sim_event_count(); k < 6 * 360 && (sent < 2 || arrived < 2); k++) {
            sim_step(10000);
            for (; from < sim_event_count(); from++) {
                const sim_event_t *e = sim_event(from);
                sent += e->type == ARISR_EVT_SENT && e->node == 0;
                arrived += e->type == SIM_EVT_MESSAGE && e->node == 1;
            }
        }
        CHECK(sent == 2 && arrived == 2);

        uint32_t minute[60] = {0}, worst = 0, first = sim_node(0)->stats.airtime_ms;      /* no window of an hour goes over 1 % */
        for (int m = 0; m < 130; m++) {
            sim_send(0, 1, b, sizeof b, 0);
            sim_step(60000);
            uint32_t t = sim_node(0)->stats.airtime_ms;
            if (m >= 60 && t - minute[m % 60] > worst) worst = t - minute[m % 60];
            minute[m % 60] = t;
        }
        printf("     SF%d: at most %u ms in an hour, %u in all\n", sf, worst, sim_node(0)->stats.airtime_ms - first);
        CHECK(worst <= 36000 && worst > 15000);
    }
    sim_reset(3, 12, ARISR_EU868, 290, 0);                          /* the beacon of a relay with neighbours is long too */
    sim_add(0, 0, RELAY, 1, 0, 1);
    for (int i = 0; i < 6; i++) sim_add(100 + i, 0, NODE, 1, 0, 0);
    sim_step(3600000);
    uint32_t before = sim_node(0)->stats.tx;
    sim_step(2 * 3600000);
    CHECK(sim_node(0)->stats.tx > before + 2);
}

/* Returns SENT; *arrived says whether node `to` got the whole message */
static int long_message(int from_node, int to, const uint8_t *b, int len, int steps, int restart_at, int *arrived)
{
    int sent = 0;
    *arrived = 0;
    for (int k = 0, from = sim_event_count(); k < steps && !(sent && *arrived); k++) {
        if (restart_at && k == restart_at) { sim_power(to, 0); sim_step(100); sim_power(to, 1); }
        sim_step(200);
        for (; from < sim_event_count(); from++) {
            const sim_event_t *e = sim_event(from);
            sent |= e->type == ARISR_EVT_SENT && e->node == from_node;
            *arrived |= e->type == SIM_EVT_MESSAGE && e->node == to && e->len == len && e->id == (int)sim_hash(b, len);
        }
    }
    return sent;
}

static void test_sent_means_arrived(void)
{
    static uint8_t b[2048];
    int arrived, cut = 0;
    for (size_t i = 0; i < sizeof b; i++) b[i] = (uint8_t)(i * 7);
    for (int s = 1; s <= 10; s++) {                                 /* the destination restarts in the middle */
        setup((uint32_t)s, US);
        sim_add(0, 0, NODE, 1, 0, 0);
        sim_add(R_, 0, NODE, 1, 0, 0);
        sim_step(60000);
        sim_send(0, 1, b, sizeof b, ARISR_SEND_RELIABLE);
        int sent = long_message(0, 1, b, sizeof b, 600, 2 + s / 2, &arrived);
        CHECK(sent == arrived);
        cut += !sent;
    }
    CHECK(cut > 3);                                                 /* the restart did fall inside */
    for (int sf = 8; sf <= 9; sf++) {                               /* so slow that the duty cycle leaves minutes between two fragments */
        sim_reset(5, sf, ARISR_EU868, 290, 0);
        sim_add(0, 0, NODE, 1, 0, 0);
        sim_add(sim_range_m() / 2, 0, NODE, 1, 0, 0);
        sim_step(300000);
        sim_send(0, 1, b, sizeof b, ARISR_SEND_RELIABLE);
        int sent = long_message(0, 1, b, sizeof b, 5 * 3600 * 2, 0, &arrived);
        CHECK(sent && arrived);
    }
}

static void test_courier_custody(void)     /* a long message, a courier that hears badly and another one next to the origin */
{
    static uint8_t b[700];
    for (int other = 2; other <= 3; other++) {                      /* the other goes to the right network, or to a third one */
        int sent = 0, lost = 0;
        for (int s = 1; s <= 15; s++) {
            int arrived;
            for (size_t i = 0; i < sizeof b; i++) b[i] = (uint8_t)(i * 7 + (size_t)s);
            setup(100 + (uint32_t)s, US);
            int far = sim_range_m() * 95 / 100;
            sim_add(0, 0, NODE, 1, 0, 1);
            sim_add(far, 0, COURIER, 1, 2, 1);
            sim_add(far + R_, 0, NODE, 2, 0, 1);
            sim_add(-R_ / 2, 0, COURIER, 1, other, 1);
            sim_step(15000);
            sim_send_courier(0, 2, 2, b, sizeof b);
            int ok = long_message(0, 2, b, sizeof b, 700, 0, &arrived);
            if (!ok || !arrived) {                                  /* the one next to the origin travels to the other side */
                int before = arrived;
                sim_move(3, far + R_ / 2, R_ / 2);
                for (int k = 0; k < 50 && !(ok && (arrived || before)); k++) {
                    ok |= long_message(0, 2, b, sizeof b, 100, 0, &arrived);
                    before |= arrived;
                }
                arrived = before;
            }
            sent += ok;
            lost += ok && !arrived;
        }
        printf("     second courier to network %d: %d of 15 handed over, %d of them lost\n", other, sent, lost);
        CHECK(sent == 15 && lost == 0);
    }
}

static struct { int sent; uint32_t rnd; } quiet;
static bool quiet_send(void *x, uint8_t net, const uint8_t *b, size_t l) { (void)x; (void)net; (void)b; (void)l; quiet.sent++; return true; }
static uint32_t quiet_rnd(void *x) { (void)x; return quiet.rnd = quiet.rnd * 1103515245u + 12345u; }
static bool quiet_keep(void *x, uint32_t l) { (void)x; (void)l; return true; }

static void test_quiet_month(void)     /* times are compared with a sign: what is 24.9 days old looks like the future */
{
    static arisr_node_t n;
    const arisr_ops_t ops = { .radio_send = quiet_send, .random = quiet_rnd, .reserve_counters = quiet_keep, .on_message = two_message };
    const uint8_t from[6] = { 2, 9, 9, 9, 9, 9 };
    arisr_node_cfg_t c = { .role = ARISR_ROLE_REPEATER, .n_nets = 1, .sf = 7, .cr = 5, .bw_hz = 125000, .mac = { 2, 1, 1, 1, 1, 1 } };
    c.nets[0].id[0] = 0xA1; c.nets[0].key[3] = 7;
    for (int role = 0; role < 2; role++) {                          /* 0 = a repeater, 1 = the routes of a node */
        uint32_t now = 1000, ctr = 5;
        uint8_t b[ARISR_MTU];
        if (role) c.role = ARISR_ROLE_NODE;
        CHECK(arisr_node_init(&n, &c, &ops, NULL, 0, now) == kARISR_OK);
        const uint8_t hello[13] = { 1, 0, 0, 2 };
        for (int days = 0; days < 60; days += 30) {
            if (!role || !days) {
                arisr_frame_t f = { .opt = role ? ARISR_OPT_HELLO : ARISR_OPT_DATA, .ttl = role ? 1 : 7, .counter = ctr++, .payload = hello, .len = role ? 13 : 2 };
                memcpy(f.origin, from, 6);
                memset(f.dest, 0xFF, 6);
                size_t l = arisr_frame_encode(&n.nets[0], &f, b, sizeof b);
                int before = quiet.sent;
                arisr_node_rx(&n, b, l, -50, 10, now);
                for (int i = 0; i < 50; i++) { int k = quiet.sent; now += 100; arisr_node_poll(&n, now); if (quiet.sent > k) arisr_node_tx_done(&n, now + 50); }
                CHECK(role || quiet.sent == before + 1);
                CHECK(!role || arisr_node_route(&n, 0, from, now));
            }
            for (uint32_t k = 0; k < 30 * 86400u; k++) {
                int q = quiet.sent;
                now += 1000;
                arisr_node_poll(&n, now);
                if (quiet.sent > q) arisr_node_tx_done(&n, now + 80);
                if (role && k % 3600 == 3599 && arisr_node_route(&n, 0, from, now)) { CHECK(!"a route to nobody"); return; }
            }
        }
    }
}

/* ---- a network that heals ------------------------------------------------------- */

/* The mesh of the web: A-C-D-H-G, with other ways by B, E and F */
static void web_mesh(uint32_t seed)
{
    static const int xy[8][3] = { { 0, 50, NODE }, { 62, 5, RELAY }, { 62, 95, NODE }, { 124, 45, RELAY }, { 130, 115, NODE }, { 186, 2, NODE }, { 245, 50, NODE }, { 195, 95, RELAY } };
    sim_reset(seed, 7, ARISR_EU868, 290, 10000);
    int u = sim_range_m();
    for (int i = 0; i < 8; i++) sim_add(xy[i][0] * u / 100, xy[i][1] * u / 100, xy[i][2], 1, 0, 1);
    sim_step(60000);
}

static int by_time(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }

static void test_dead_relay(void)      /* a relay of the route dies just before a message: how long until the origin knows that it arrived */
{
    for (int hop = 0; hop < 2; hop++) {
        int took[40], runs = 0, acked = 0;
        for (uint32_t s = 1; s <= 40; s++) {
            web_mesh(s);
            int first = sim_route_next(0, 6), second = first < 0 || first == 6 ? -1 : sim_route_next(first, 6), dead = hop ? second : first;
            if (dead < 0 || dead == 6) continue;
            sim_power(dead, 0);
            sim_step(1000);
            text(0, 6, "still there?", ARISR_SEND_RELIABLE);
            int t0 = sim_now(), ok = 0;
            for (int k = 0; k < 600 && !ok; k++) { sim_step(100); ok = count_evt(ARISR_EVT_SENT, 0); }
            acked += ok != 0;
            took[runs++] = sim_now() - t0;
        }
        qsort(took, (size_t)runs, sizeof *took, by_time);
        printf("     relay %d dead: %d of %d confirmed, half of them in %d ms\n", hop + 1, acked, runs, took[runs / 2]);
        CHECK(runs >= 15 && acked == runs && took[runs / 2] < 9500);
    }
}

static void test_restarted_node(void)  /* its sequence begins again: neither its neighbours nor the others may take it for old news */
{
    int worst = 0;
    for (uint32_t s = 1; s <= 10; s++) {
        setup(s, US);
        for (int i = 0; i < 3; i++) sim_add(i * R_, 0, NODE, 1, 0, 1);
        sim_step(300000);
        sim_power(2, 0);
        sim_step(200);
        sim_power(2, 1);
        int without = 0;
        for (int k = 0; k < 1500; k++) { sim_step(100); without += sim_route_next(0, 2) < 0 || sim_route_next(1, 2) != 2; }
        if (without > worst) worst = without;
    }
    printf("     at most %d ms without a route\n", worst * 100);
    CHECK(worst < 150);
}

static void test_dead_node_forgotten(void)     /* its neighbours must not keep it alive by telling each other */
{
    int worst = 0, loops = 0;
    for (uint32_t s = 1; s <= 10; s++) {
        setup(s, US);
        for (int i = 0; i < 4; i++) sim_add((i % 2) * R_, (i / 2) * R_, NODE, 1, 0, 1);
        sim_add(2 * R_, 0, NODE, 1, 0, 1);
        sim_step(120000);
        sim_power(4, 0);
        int last = 0;
        for (int k = 0; k < 3000; k++) {
            sim_step(100);
            for (int i = 0; i < 4; i++) {
                int x = sim_route_next(i, 4);
                if (x < 0) continue;
                last = k;
                loops += x < 4 && sim_route_next(x, 4) == i;
            }
        }
        if (last > worst) worst = last;
    }
    printf("     forgotten after %d ms at most, loops seen: %d\n", worst * 100, loops);
    CHECK(worst < 900);
    CHECK(loops == 0);
}

static void test_message_to_relay(void)        /* a relay does not acknowledge its users: it is not a broken link */
{
    int lost = 0;
    for (uint32_t s = 1; s <= 10; s++) {
        setup(s, US);
        sim_add(0, 0, NODE, 1, 0, 1);
        sim_add(R_, 0, RELAY, 1, 0, 1);
        sim_add(2 * R_, 0, NODE, 1, 0, 1);
        sim_step(60000);
        text(0, 1, "to a relay", ARISR_SEND_RELIABLE);
        for (int k = 0; k < 300; k++) { sim_step(100); lost += sim_route_next(0, 2) < 0; }
        CHECK(count_evt(ARISR_EVT_FAILED, 0) == 1);
    }
    CHECK(lost == 0);
}

static bool same_mac(const uint8_t *a, const uint8_t *b) { return !memcmp(a, b, 6); }
static struct { uint8_t b[8][ARISR_MTU]; size_t len[8]; int n; } wire;
static bool wire_send(void *x, uint8_t net, const uint8_t *b, size_t l)
{
    (void)x; (void)net;
    if (wire.n < 8) { memcpy(wire.b[wire.n], b, l); wire.len[wire.n] = l; }
    wire.n++;
    return true;
}
static void wire_run(arisr_node_t *n, uint32_t *now, uint32_t ms)
{
    for (uint32_t end = *now + ms; *now < end; *now += 5) { int k = wire.n; arisr_node_poll(n, *now); if (wire.n > k) arisr_node_tx_done(n, *now + 1); }
}

static void test_lost_confirmation(void)       /* the previous hop repeats because it did not hear us: it has to be told, and only it */
{
    static arisr_node_t n;
    const arisr_ops_t ops = { .radio_send = wire_send, .random = quiet_rnd, .reserve_counters = quiet_keep, .on_message = two_message };
    const uint8_t me[6] = { 2, 1, 1, 1, 1, 1 }, a[6] = { 2, 9, 9, 9, 9, 1 }, z[6] = { 2, 9, 9, 9, 9, 2 };
    arisr_node_cfg_t c = { .role = ARISR_ROLE_NODE, .relay = true, .n_nets = 1, .sf = 7, .cr = 5, .bw_hz = 125000, .hello_ms = 3600000 };
    memcpy(c.mac, me, 6);
    c.nets[0].id[0] = 0xA1; c.nets[0].key[3] = 7;
    for (int last = 0; last < 2; last++) {                          /* 0 = we forward it, 1 = it is for us */
        uint32_t now = 1000;
        uint8_t b[ARISR_MTU], copy[ARISR_MTU];
        CHECK(arisr_node_init(&n, &c, &ops, NULL, 1000, now) == kARISR_OK);
        for (int i = 0; i < 2; i++) {                               /* two neighbours */
            const uint8_t hello[13] = { 1, 0, 1, 2 };
            arisr_frame_t h = { .opt = ARISR_OPT_HELLO, .ttl = 1, .counter = 2000, .payload = hello, .len = 13 };
            memcpy(h.origin, i ? z : a, 6); memset(h.dest, 0xFF, 6);
            size_t l = arisr_frame_encode(&n.nets[0], &h, b, sizeof b);
            arisr_node_rx(&n, b, l, -50, 10, now);
        }
        wire_run(&n, &now, 60000);
        arisr_frame_t f = { .opt = ARISR_OPT_DATA, .id = 9, .ttl = 7, .ack_req = true, .has_next = true, .counter = 2001, .payload = (const uint8_t *)"hi", .len = 2 }, g;
        memcpy(f.origin, a, 6); memcpy(f.dest, last ? me : z, 6); memcpy(f.next, me, 6);
        size_t l = arisr_frame_encode(&n.nets[0], &f, b, sizeof b);
        memcpy(copy, b, l);
        wire.n = 0;
        arisr_node_rx(&n, b, l, -50, 10, now);
        wire_run(&n, &now, 50);
        CHECK(wire.n == 1);
        if (!last) {                                                /* z passes on what we gave it: we have nothing left to do */
            uint8_t on[ARISR_MTU];
            size_t k = arisr_frame_forward(&n.nets[0], wire.b[0], wire.len[0], z, a, 5, on, sizeof on);
            CHECK(k > 0);
            arisr_node_rx(&n, on, k, -50, 10, now);
            wire_run(&n, &now, 1000);
            CHECK(wire.n == 1);
        }
        memcpy(b, copy, l);
        arisr_node_rx(&n, b, l, -50, 10, now);
        wire_run(&n, &now, 2000);
        CHECK(wire.n == 2);
        CHECK(arisr_frame_peek(&n.nets[0], wire.b[1], wire.len[1], &g) == kARISR_OK);
        if (last) CHECK(g.opt == ARISR_OPT_ACK && same_mac(g.dest, a));
        else CHECK(g.relayed && same_mac(g.relay, me) && g.ttl == 1 && !g.has_next && g.counter == 2001);
    }
}

/* ---- the rest of that review ---------------------------------------------------- */

static void test_abandoned_halves(void)        /* two senders die in the middle: a third one must not wait two minutes */
{
    static uint8_t big[600];
    for (uint32_t s = 1; s <= 6; s++) {
        setup(s, US);
        for (int i = 0; i < 4; i++) sim_add(i * R_ / 4, 0, NODE, 1, 0, 1);
        sim_step(30000);
        for (int who = 1; who <= 2; who++) {
            sim_send(who, 0, big, sizeof big, ARISR_SEND_RELIABLE);
            for (int k = 0; k < 500 && sim_node(who)->tx[0].seq == 0; k++) sim_step(10);
            sim_power(who, 0);
        }
        int halves = 0;
        for (int i = 0; i < ARISR_RX_SLOTS; i++) halves += sim_node(0)->rx[i].used;
        CHECK(halves == 2);
        sim_step(50000);
        CHECK(sim_send(3, 0, big, sizeof big, ARISR_SEND_RELIABLE) >= 0);
        sim_step(15000);
        CHECK(count_evt(ARISR_EVT_SENT, 3) == 1);
    }
}

static void test_two_couriers_and_traffic(void)        /* the second one arrives when many other messages have passed */
{
    int first = 0, again = 0;
    for (uint32_t s = 1; s <= 6; s++) {
        setup(s, US);
        sim_add(0, 0, NODE, 1, 0, 1); sim_add(20 * R_, 0, NODE, 2, 0, 1); sim_add(20 * R_, R_ / 2, NODE, 2, 0, 1);
        sim_add(R_ / 2, 0, COURIER, 1, 2, 1); sim_add(0, R_ / 2, COURIER, 1, 2, 1);
        sim_step(30000);
        sim_send_courier(0, 1, 2, (const uint8_t *)"custody", 7);
        sim_step(15000);
        sim_move(3, 20 * R_, R_);
        sim_step(60000);
        first += messages(1, "custody", NULL) == 1;
        for (int i = 0; i < 60; i++) { text(2, 1, "x", ARISR_SEND_RELIABLE); sim_step(2000); }
        int before = sim_stat(1, 3);
        sim_move(4, 20 * R_ + R_ / 2, R_);
        sim_step(120000);
        again += sim_stat(1, 3) - before;
    }
    CHECK(first == 6);
    CHECK(again == 0);
}

static void test_one_way_link(void)            /* A hears D, D does not hear A: B must do it, and not after three useless attempts each time */
{
    int took[160], n = 0;
    for (uint32_t s = 1; s <= 8; s++) {
        setup(s, US);
        int r = sim_range_m();
        sim_add(0, 0, NODE, 1, 0, 1); sim_add(r * 45 / 100, r / 4, NODE, 1, 0, 1); sim_add(r * 62 / 100, 0, NODE, 1, 0, 1);
        sim_deafen(0, 2);
        sim_step(60000);
        for (int m = 0; m < 20; m++) {
            int had = sim_stat(2, 3), t0 = sim_now();
            text(0, 2, "y", ARISR_SEND_RELIABLE);
            for (int k = 0; k < 600 && sim_stat(2, 3) == had; k++) sim_step(20);
            CHECK(sim_stat(2, 3) == had + 1);
            took[n++] = sim_now() - t0;
            sim_step(12000);
        }
    }
    qsort(took, (size_t)n, sizeof *took, by_time);
    printf("     half in %d ms, nine of ten in %d ms\n", took[n / 2], took[n * 9 / 10]);
    CHECK(took[n / 2] < 400);
}

static void test_group_cannot_speak(void)
{
    arisr_net_t net;
    uint8_t b[ARISR_MTU];
    arisr_frame_t f = { .opt = ARISR_OPT_DATA, .ttl = 7, .counter = 5, .payload = (const uint8_t *)"hi", .len = 2 }, g;
    arisr_net_init(&net, (const uint8_t *)"ARIS", (const uint8_t *)"0123456789abcdef");
    memset(f.dest, 0xFF, 6);
    f.origin[5] = 1;
    for (int group = 0; group < 2; group++) {
        f.origin[0] = (uint8_t)(2 | group);
        size_t l = arisr_frame_encode(&net, &f, b, sizeof b);
        CHECK(l > 0);
        CHECK((arisr_frame_peek(&net, b, l, &g) == kARISR_OK) == !group);
        CHECK((arisr_frame_decode(&net, b, l, &g) == kARISR_OK) == !group);
    }
}

static void test_silent_neighbour_is_told(void)
{
    setup(3, US);
    sim_add(0, 0, NODE, 1, 0, 1); sim_add(R_, 0, NODE, 1, 0, 1);
    sim_step(60000);
    int before = count_evt(ARISR_EVT_ROUTE, 0);
    CHECK(sim_route_next(0, 1) == 1);
    sim_power(1, 0);
    sim_step(120000);
    CHECK(sim_route_next(0, 1) < 0 && count_evt(ARISR_EVT_ROUTE, 0) == before + 1);     /* once */
}

static void test_restarts_do_not_refill(void)          /* one long chunk at most is what each restart allows at once */
{
    for (int sf = 7; sf <= 12; sf++) {
        sim_reset(1, sf, ARISR_EU868, 290, 10000);
        sim_add(0, 0, NODE, 1, 0, 1);
        CHECK(sim_node(0)->duty_us[0] <= arisr_airtime_us((uint8_t)sf, 125000, 5, ARISR_MTU) && sim_node(0)->duty_us[0] > 0);
    }
}

int main(int argc, char **argv)
{
    only = argc > 1 ? argv[1] : NULL;
    RUN(test_crc); RUN(test_cmac); RUN(test_gcm);
    RUN(test_roundtrip); RUN(test_tamper); RUN(test_legacy); RUN(test_fuzz); RUN(test_airtime);
    RUN(test_point_to_point); RUN(test_isolation); RUN(test_mesh_line); RUN(test_repeater); RUN(test_self_healing);
    RUN(test_fragmentation); RUN(test_multicast_urgent); RUN(test_courier); RUN(test_courier_journey); RUN(test_replay); RUN(test_replay_after_restart); RUN(test_replay_forgotten_peer);
    RUN(test_replay_ack); RUN(test_freshness_question); RUN(test_rekey); RUN(test_admin); RUN(test_other_radio); RUN(test_typed); RUN(test_reboot_nonce);
    RUN(test_duty_cycle); RUN(test_two_links); RUN(test_large_mesh); RUN(test_dense_duty);
    RUN(test_slow_radio); RUN(test_sent_means_arrived); RUN(test_courier_custody); RUN(test_quiet_month);
    RUN(test_dead_relay); RUN(test_restarted_node); RUN(test_dead_node_forgotten); RUN(test_message_to_relay); RUN(test_lost_confirmation);
    RUN(test_abandoned_halves); RUN(test_two_couriers_and_traffic); RUN(test_one_way_link); RUN(test_group_cannot_speak); RUN(test_silent_neighbour_is_told); RUN(test_restarts_do_not_refill);
    printf("%d checks, %d failures\n", checks, fails);
    return fails != 0;
}
