/*
 * Copyright (C) 2025-2026 - ARIS Alliance
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <string.h>
#include "arisr_region.h"
#include "arisr_sim.h"

typedef struct { bool used, on; int x, y; uint32_t poll, nvm; uint8_t net_a; arisr_node_t n; } snode_t;
typedef struct { bool live; int node; uint32_t start, end; int len; uint8_t buf[ARISR_MTU]; } stx_t;

#define TXS 256
static snode_t nodes[SIM_MAX_NODES];
static stx_t   txs[TXS];
static int     tx_at, n_nodes, S_sf, S_region, S_hello, events_n;
static uint32_t now_ms, rng;
static int     deaf_from = -1, deaf_to = -1;
static float   S_n;                       /* path loss exponent */
static sim_event_t events[SIM_EVENTS];

static uint32_t rnd32(void) { rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; return rng; }

/* 10*log10(x) without libm: the simulator also builds as freestanding WebAssembly */
static float db(float x)
{
    union { float f; uint32_t u; } v = { .f = x < 1e-30f ? 1e-30f : x };
    int e = (int)(v.u >> 23) - 127;
    v.u = (v.u & 0x7FFFFF) | 0x3F800000;
    float m = v.f, y = (m - 1) / (m + 1), y2 = y * y;
    float ln = 2 * y * (1 + y2 * (1.f / 3 + y2 * (1.f / 5 + y2 * (1.f / 7 + y2 / 9))));
    return 3.0102999566f * (float)e + 4.3429448190f * ln;
}

/* sf 0 = FSK at 50 kbit/s, received in 167 kHz */
static float noise_dbm(void) { return -174.f + 6.f + db(S_sf ? (float)arisr_region((uint8_t)S_region)->bw_hz : 167e3f); }
static int floor_q4(void) { return S_sf ? arisr_snr_floor_q4((uint8_t)S_sf) : arisr_phy_fsk50.floor_q4; }

static float mean_dbm(int a, int b)
{
    float dx = (float)(nodes[a].x - nodes[b].x), dy = (float)(nodes[a].y - nodes[b].y), d2 = dx * dx + dy * dy;
    if (d2 < 1) d2 = 1;
    /* free space at 1 m for ~900 MHz = 31.5 dB */
    return (float)arisr_region((uint8_t)S_region)->eirp_dbm - 31.5f - S_n * db(d2) / 2;
}

static sim_event_t *emit(int type, int node)
{
    sim_event_t *e = &events[events_n++ % SIM_EVENTS];
    memset(e, 0, sizeof *e);
    e->t = (int32_t)now_ms;
    e->type = type;
    e->node = node;
    e->peer = -1;
    return e;
}

static int mac_node(const uint8_t *m)
{
    static const uint8_t p[4] = { 0x02, 0x41, 0x52, 0x49 };
    int i = m[4] << 8 | m[5];
    return memcmp(m, p, 4) == 0 && i < n_nodes ? i : -1;
}

static void node_mac(int i, uint8_t *m) { m[0] = 2; m[1] = 0x41; m[2] = 0x52; m[3] = 0x49; m[4] = (uint8_t)(i >> 8); m[5] = (uint8_t)i; }

static void net_cfg(int k, arisr_net_cfg_t *c)
{
    memset(c, 0, sizeof *c);
    c->id[0] = 0xA1; c->id[1] = 0x15; c->id[3] = (uint8_t)k;
    for (int i = 0; i < 16; i++) c->key[i] = (uint8_t)(k * 31 + i * 17 + 5);
}

uint32_t sim_hash(const uint8_t *d, int len)
{
    uint32_t h = 2166136261u;
    while (len-- > 0) h = (h ^ *d++) * 16777619u;
    return h;
}

static int idx(void *ctx) { return (int)((snode_t *)ctx - nodes); }

static bool op_send(void *ctx, uint8_t net, const uint8_t *buf, size_t len)
{
    (void)net;
    stx_t *t = &txs[tx_at];
    if (t->live) return false;
    const arisr_region_t *r = arisr_region((uint8_t)S_region);
    tx_at = (tx_at + 1) % TXS;
    t->live = true;
    t->node = idx(ctx);
    t->start = now_ms;
    t->end = now_ms + (S_sf ? arisr_airtime_us((uint8_t)S_sf, r->bw_hz, r->cr, (uint16_t)len) : arisr_phy_fsk50.airtime_us((uint16_t)len)) / 1000 + 1;
    t->len = (int)len;
    memcpy(t->buf, buf, len);
    sim_event_t *e = emit(SIM_EVT_TX_START, t->node);
    e->len = (int32_t)len;
    e->handle = (int32_t)(t->end - t->start);
    memcpy(e->raw, buf, len);
    return true;
}

static bool op_busy(void *ctx, uint8_t net)
{
    (void)net;
    for (int i = 0; i < TXS; i++)
        if (txs[i].live && txs[i].start < now_ms && nodes[txs[i].node].on &&
            4 * (mean_dbm(txs[i].node, idx(ctx)) - noise_dbm()) > floor_q4()) return true;
    return false;
}

static uint32_t op_rand(void *ctx) { (void)ctx; return rnd32(); }
static bool op_nvm(void *ctx, uint32_t limit) { ((snode_t *)ctx)->nvm = limit; return true; }

static void op_msg(void *ctx, const arisr_msg_t *m)
{
    sim_event_t *e = emit(SIM_EVT_MESSAGE, idx(ctx));
    e->peer = mac_node(m->origin);
    e->net = m->net;
    e->ttl = m->hops;
    e->opt = m->type;
    e->len = m->len;
    e->id = (int32_t)sim_hash(m->data, m->len);
    memcpy(e->raw, m->data, m->len < 256 ? m->len : 256);
}

static void op_evt(void *ctx, const arisr_evt_t *v)
{
    sim_event_t *e = emit((int)v->type, idx(ctx));
    e->peer = mac_node(v->mac);
    e->net = v->net;
    e->handle = v->handle;
    e->err = (int32_t)v->err;
    if (v->frame) {
        e->opt = v->frame->opt;
        e->seq = v->frame->seq;
        e->id = v->frame->id;
        e->ttl = v->frame->ttl;
        e->attempt = v->frame->attempt;
    }
}

static const arisr_ops_t ops = { op_send, op_busy, op_rand, op_nvm, op_msg, op_evt };

void sim_reset(uint32_t seed, int sf, int region, int path_loss_x100, int hello_ms)
{
    memset(nodes, 0, sizeof nodes);
    memset(txs, 0, sizeof txs);
    rng = seed ? seed : 1;
    S_sf = sf; S_region = region; S_n = (float)path_loss_x100 / 100.f; S_hello = hello_ms;
    n_nodes = events_n = tx_at = 0;
    now_ms = 1000;
    deaf_from = deaf_to = -1;
}

int sim_add(int x, int y, int role, int net_a, int net_b, int relay)
{
    if (n_nodes >= SIM_MAX_NODES) return -1;
    snode_t *s = &nodes[n_nodes];
    const arisr_region_t *r = arisr_region((uint8_t)S_region);
    arisr_node_cfg_t c = { .role = (arisr_role_t)role, .relay = relay, .n_nets = role == ARISR_ROLE_COURIER ? 2 : 1,
                           .hello_ms = (uint32_t)S_hello, .sf = (uint8_t)S_sf, .phy = S_sf ? NULL : &arisr_phy_fsk50, .cr = r->cr, .bw_hz = r->bw_hz,
                           .duty_permille = r->duty_permille, .lat_e7 = y * 90, .lon_e7 = x * 90 };
    node_mac(n_nodes, c.mac);
    net_cfg(net_a, &c.nets[0]);
    if (c.n_nets == 2) net_cfg(net_b, &c.nets[1]);
    s->x = x; s->y = y; s->used = s->on = true; s->poll = now_ms; s->net_a = (uint8_t)net_a;
    if (arisr_node_init(&s->n, &c, &ops, s, 0, now_ms) != kARISR_OK) { s->used = false; return -1; }
    return n_nodes++;
}

void sim_deafen(int from, int to) { deaf_from = from; deaf_to = to; }
void sim_move(int i, int x, int y) { nodes[i].x = x; nodes[i].y = y; }

void sim_power(int i, int on)
{
    snode_t *s = &nodes[i];
    if (on && !s->on) {
        arisr_node_cfg_t c = s->n.cfg;
        arisr_node_init(&s->n, &c, &ops, s, s->nvm, now_ms);
        s->poll = now_ms;
    }
    s->on = on;
}

int sim_send_multi(int from, const int32_t *to, int n, const uint8_t *data, int len, int flags)
{
    uint8_t d[ARISR_MAX_DESTS][6];
    if (n < 1 || n > ARISR_MAX_DESTS || !nodes[from].on) return -(int)kARISR_ERR_INVALID_ARGUMENT;
    for (int i = 0; i < n; i++) {
        if (to[i] < 0) memcpy(d[i], ARISR_BROADCAST, 6);
        else node_mac(to[i], d[i]);
    }
    nodes[from].poll = now_ms;
    return arisr_node_send(&nodes[from].n, 0, (const uint8_t (*)[6])d, (uint8_t)n, data, (uint16_t)len, (uint8_t)flags, now_ms);
}

int sim_send(int from, int to, const uint8_t *data, int len, int flags)
{
    int32_t d = to;
    return sim_send_multi(from, &d, 1, data, len, flags);
}

int sim_send_courier(int from, int to, int dst_net, const uint8_t *data, int len)
{
    arisr_net_cfg_t c;
    uint8_t m[6];
    if (!nodes[from].on) return -(int)kARISR_ERR_INVALID_ARGUMENT;
    net_cfg(dst_net, &c);
    node_mac(to, m);
    nodes[from].poll = now_ms;
    return arisr_node_send_courier(&nodes[from].n, 0, c.id, m, data, (uint16_t)len, now_ms);
}

static void tx_end(stx_t *t)
{
    sim_event_t *e = emit(SIM_EVT_TX_END, t->node);
    e->len = t->len;
    t->live = false;
    bool sender_on = nodes[t->node].on;
    if (sender_on) {
        arisr_node_tx_done(&nodes[t->node].n, now_ms);
        nodes[t->node].poll = now_ms;
    }
    for (int r = 0; r < n_nodes && sender_on; r++) {
        if (r == t->node || !nodes[r].on) continue;
        float p = mean_dbm(t->node, r) + ((float)(rnd32() % 1000) + (float)(rnd32() % 1000) - 1000) / 250.f;
        float snr = p - noise_dbm();
        if (4 * snr < floor_q4() || (t->node == deaf_from && r == deaf_to)) continue;
        bool lost = false;
        for (int i = 0; i < TXS && !lost; i++) {
            const stx_t *o = &txs[i];
            if (o == t || o->end == 0 || o->end <= t->start || o->start >= t->end) continue;
            lost = o->node == r || mean_dbm(o->node, r) > p - 6;
        }
        if (lost) {
            e = emit(SIM_EVT_COLLISION, r);
            e->peer = t->node;
            continue;
        }
        uint8_t b[ARISR_MTU];
        memcpy(b, t->buf, (size_t)t->len);
        int s = (int)(S_sf && snr > 12 ? 12 : snr > 100 ? 100 : snr);  /* the SX1276 saturates around there with LoRa */
        arisr_node_rx(&nodes[r].n, b, (size_t)t->len, (int16_t)p, (int8_t)s, now_ms);
        nodes[r].poll = now_ms;
    }
}

void sim_step(int ms)
{
    while (ms-- > 0) {
        now_ms++;
        for (int i = 0; i < TXS; i++) if (txs[i].live && txs[i].end <= now_ms) tx_end(&txs[i]);
        for (int i = 0; i < n_nodes; i++)
            if (nodes[i].on && (int32_t)(now_ms - nodes[i].poll) >= 0)
                nodes[i].poll = now_ms + arisr_node_poll(&nodes[i].n, now_ms);
    }
}

int sim_now(void) { return (int)now_ms; }

int sim_range_m(void)
{
    int lo = 1, hi = 1000000;
    float budget = (float)arisr_region((uint8_t)S_region)->eirp_dbm - 31.5f - noise_dbm() - (float)floor_q4() / 4;
    while (lo < hi) {
        int mid = (lo + hi + 1) / 2;
        if (S_n * db((float)mid) <= budget) lo = mid; else hi = mid - 1;
    }
    return lo;
}

int sim_event_count(void) { return events_n; }
sim_event_t *sim_event(int i) { return &events[i % SIM_EVENTS]; }

static const arisr_peer_t *route(int node, int dst)
{
    uint8_t m[6];
    node_mac(dst, m);
    const arisr_peer_t *r = arisr_node_route(&nodes[node].n, 0, m, now_ms);
    return r || nodes[node].n.cfg.n_nets < 2 ? r : arisr_node_route(&nodes[node].n, 1, m, now_ms);
}

int sim_route_next(int node, int dst) { const arisr_peer_t *r = route(node, dst); return r ? mac_node(r->next) : -1; }
int sim_route_metric(int node, int dst) { const arisr_peer_t *r = route(node, dst); return r ? r->metric : -1; }
int sim_srtt(int node, int dst) { const arisr_peer_t *r = route(node, dst); return r ? (int)r->srtt : 0; }
int sim_stat(int node, int which) { return (int)((const uint32_t *)&nodes[node].n.stats)[which]; }
arisr_node_t *sim_node(int node) { return &nodes[node].n; }

void sim_inject(int node, const uint8_t *raw, int len)
{
    uint8_t b[ARISR_MTU];
    if (len > ARISR_MTU) return;
    memcpy(b, raw, (size_t)len);
    arisr_node_rx(&nodes[node].n, b, (size_t)len, -80, 8, now_ms);
    nodes[node].poll = now_ms;
}
