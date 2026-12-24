/*
 * Copyright (C) 2025-2026 - ARIS Alliance
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <string.h>
#include "arisr_node.h"
#include "arisr_region.h"

const uint8_t ARISR_BROADCAST[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

enum { TX_READY, TX_QUEUED, TX_WAIT_ACK };
enum { HELLO_REQUEST = 0, HELLO_BEACON = 1 };

#define COUNTER_BLOCK   ARISR_COUNTER_BLOCK
#define COUNTER_SANE    0xF0000000u /* nobody drags the network to the end of its counters */
#define COURIER_HDR     17          /* src_net 4, src_mac 6, dst_net 4, reserved 1, tag 2 */
#define HELLO_FIXED     13
#define HELLO_ROUTE     8
#define RX_SLOT_MS      120000u     /* a message with no news for longer gives its place to another */
#define OLD_MS          0x40000000u /* 12 days: older times are kept at this age, so that LATER() does not take them for future ones */
#define HOUR_US(duty)   (3600000u * (duty))         /* what an hour allows */
#define SENT_KEPT       ((int)(sizeof ((arisr_node_t *)0)->sent / sizeof ((arisr_node_t *)0)->sent[0]))
#define LATER(a, b)     ((int32_t)((a) - (b)) > 0)
#define DUE(t, now)     (!LATER(t, now))

static bool same(const uint8_t *a, const uint8_t *b) { return memcmp(a, b, 6) == 0; }
static bool is_bcast(const uint8_t *m) { return same(m, ARISR_BROADCAST); }
static uint32_t rnd(arisr_node_t *n, uint32_t max) { return max ? n->ops->random(n->ctx) % max : 0; }

/* The radio of a network: 1 only if the second one has its own */
static int link_of(const arisr_node_t *n, uint8_t net) { return n->cfg.link_b && net == 1; }

static uint32_t airtime_us(const arisr_node_cfg_t *c, uint8_t net, size_t len)
{
    if (c->link_b && net == 1) {
        const arisr_link_t *l = c->link_b;
        return l->phy ? l->phy->airtime_us((uint16_t)len) : arisr_airtime_us(l->sf, l->bw_hz, l->cr, (uint16_t)len);
    }
    return c->phy ? c->phy->airtime_us((uint16_t)len) : arisr_airtime_us(c->sf, c->bw_hz, c->cr, (uint16_t)len);
}
static uint32_t airtime_ms(const arisr_node_t *n, uint8_t net, size_t len) { return airtime_us(&n->cfg, net, len) / 1000 + 1; }

static uint16_t duty_of(const arisr_node_t *n, uint8_t net) { return link_of(n, net) ? n->cfg.link_b->duty_permille : n->cfg.duty_permille; }

/* Size of an acknowledgement in the worst case: relayed and with next hop */
#define ACK_BYTES 66                /* 36 + data(6 + 4 + 1 + 8 -> 24) + 6 */
#define ACK_LEN   5                 /* kind and counter of the chunk acknowledged */
#define HOP_SENDS 3                 /* transmissions of a chunk by each hop */
#define HELLO_MS(n) ((n)->cfg.hello_ms)

static void event(arisr_node_t *n, arisr_evt_type_t t, ARISR_ERR err, uint8_t net, int handle,
                  const uint8_t *mac, const arisr_frame_t *f)
{
    if (!n->ops->on_event) return;
    arisr_evt_t e = { .type = t, .err = err, .net = net, .handle = handle, .frame = f };
    if (mac) memcpy(e.mac, mac, 6);
    n->ops->on_event(n->ctx, &e);
}

static void drop(arisr_node_t *n, ARISR_ERR err, uint8_t net, const arisr_frame_t *f)
{
    n->stats.dropped++;
    event(n, ARISR_EVT_DROP, err, net, -1, f ? f->origin : NULL, f);
}

static bool is_message(const arisr_frame_t *f) { return f->opt == ARISR_OPT_DATA || f->opt == ARISR_OPT_COURIER || f->opt == ARISR_OPT_ADMIN || f->opt == ARISR_OPT_TYPED; }

/* ---- counters ------------------------------------------------------------ */

static bool take_counter(arisr_node_t *n, uint32_t *out)
{
    if (n->counter >= n->counter_limit) {
        if (n->counter > UINT32_MAX - COUNTER_BLOCK) return false;      /* key exhausted: rekey */
        if (!n->ops->reserve_counters(n->ctx, n->counter + COUNTER_BLOCK)) return false;
        n->counter_limit = n->counter + COUNTER_BLOCK;
    }
    *out = n->counter++;
    return true;
}

/* The counters of a network advance together, as a logical clock: each node starts a message above the highest one
 * it has heard. Not while another message is on its way: it would look too old to its destination. */
static void catch_up(arisr_node_t *n)
{
    for (int i = 0; i < ARISR_TX_SLOTS; i++) if (n->tx[i].used && !n->tx[i].courier) return;
    if (n->clock >= n->counter) n->counter = n->clock + 1;
}

/* Before accepting a message: after a restart its counter must be below the floor */
static bool commit(arisr_node_t *n, uint32_t ctr)
{
    if (ctr < n->counter_limit) return true;
    if (ctr > COUNTER_SANE || !n->ops->reserve_counters(n->ctx, ctr + COUNTER_BLOCK)) return false;
    n->counter_limit = ctr + COUNTER_BLOCK;
    return true;
}

/* ---- peers and routes ----------------------------------------------------- */

static arisr_peer_t *peer_find(const arisr_node_t *n, uint8_t net, const uint8_t *mac)
{
    for (int i = 0; i < ARISR_MAX_PEERS; i++) {
        const arisr_peer_t *p = &n->peers[i];
        if (p->used && p->net == net && same(p->mac, mac)) return (arisr_peer_t *)p;
    }
    return NULL;
}

static bool route_ok(const arisr_peer_t *p, uint32_t now)
{
    return p && p->metric < ARISR_METRIC_INF && LATER(p->route_until, now);
}

/* Moves a time that passed long ago, before the clock goes round it */
static void keep_past(uint32_t *t, uint32_t now) { if ((int32_t)(now - *t) > (int32_t)OLD_MS) *t = now - OLD_MS; }

static arisr_peer_t *peer_get(arisr_node_t *n, uint8_t net, const uint8_t *mac, uint32_t now)
{
    arisr_peer_t *p = peer_find(n, net, mac), *old = NULL;
    if (p) return p;
    for (int i = 0; i < ARISR_MAX_PEERS; i++) {
        p = &n->peers[i];
        if (!p->used) { old = p; break; }
        /* evict first peers without a route, then remote ones, then those that never sent us a message, then the longest silent */
        int kp = route_ok(p, now) + (route_ok(p, now) && p->neighbour), ko = old ? route_ok(old, now) + (route_ok(old, now) && old->neighbour) : 3;
        if (kp < ko || (kp == ko && (old->synced != p->synced ? old->synced : LATER(old->heard, p->heard)))) old = p;
    }
    if (old->used && old->synced && old->ctr_top >= n->floor) n->floor = old->ctr_top + 1;  /* its window goes with it */
    memset(old, 0, sizeof *old);
    old->used = true;
    old->net = net;
    old->metric = ARISR_METRIC_INF;
    old->heard = now;
    memcpy(old->mac, mac, 6);
    return old;
}

static bool peer_room(const arisr_node_t *n, uint32_t now)
{
    for (int i = 0; i < ARISR_MAX_PEERS; i++) if (!n->peers[i].used || !route_ok(&n->peers[i], now)) return true;
    return false;
}

const arisr_peer_t *arisr_node_route(const arisr_node_t *n, uint8_t net, const uint8_t mac[6], uint32_t now)
{
    const arisr_peer_t *p = peer_find(n, net, mac);
    return route_ok(p, now) ? p : NULL;
}

/* Replay protection: 64 counters window per origin */
static bool ctr_fresh(const arisr_peer_t *p, uint32_t ctr)
{
    if (!p->ctr_mask || ctr > p->ctr_top) return true;
    uint32_t d = p->ctr_top - ctr;
    return d < 64 && !((p->ctr_mask >> d) & 1);
}

static bool ctr_seen(const arisr_peer_t *p, uint32_t ctr)       /* seen for sure, not just too old */
{
    uint32_t d = p->ctr_top - ctr;
    return p->ctr_mask && ctr <= p->ctr_top && d < 64 && ((p->ctr_mask >> d) & 1);
}

static void ctr_mark(arisr_peer_t *p, uint32_t ctr)
{
    if (!p->ctr_mask) {
        p->ctr_top = ctr;
        p->ctr_mask = 1;
    } else if (ctr > p->ctr_top) {
        uint32_t d = ctr - p->ctr_top;
        p->ctr_mask = d < 64 ? (p->ctr_mask << d) | 1 : 1;
        p->ctr_top = ctr;
    } else if (p->ctr_top - ctr < 64) {
        p->ctr_mask |= 1ull << (p->ctr_top - ctr);
    }
}

static int  band_of(const arisr_node_t *n, uint8_t net) { return link_of(n, net) && n->cfg.link_b->own_band; }
static bool duty_limited(const arisr_node_t *n, uint8_t net) { return duty_of(n, net) && duty_of(n, net) < 1000; }

/* What a band may spend at once: a tenth of what an hour allows, or the longest chunk if that is more */
static uint32_t duty_cap(const arisr_node_t *n, int band)
{
    uint32_t cap = 0;
    for (uint8_t i = 0; i < n->cfg.n_nets; i++) {
        if (band_of(n, i) != band || !duty_limited(n, i)) continue;
        uint32_t tenth = HOUR_US(duty_of(n, i)) / 10, longest = airtime_us(&n->cfg, i, ARISR_MTU);
        if (tenth > cap) cap = tenth;
        if (longest > cap) cap = longest;
        if (cap > HOUR_US(duty_of(n, i)) / 2) cap = HOUR_US(duty_of(n, i)) / 2;
    }
    return cap;
}

/* Beacons may take half of the duty cycle: the rest belongs to the messages. In a dense network a beacon
 * is long, so that they are spaced out and routes have to live longer. */
static uint32_t hello_period(const arisr_node_t *n, uint8_t net)
{
    return HELLO_MS(n) > n->hello_gap[net] ? HELLO_MS(n) : n->hello_gap[net];
}

static uint32_t route_life(const arisr_node_t *n, uint8_t net) { return hello_period(n, net) * 7 / 2 * (n->hello_rounds ? n->hello_rounds : 1); }

static uint8_t link_cost(const arisr_node_t *n, uint8_t net, int8_t snr)
{
    const arisr_phy_t *phy = link_of(n, net) ? n->cfg.link_b->phy : n->cfg.phy;
    int margin_q4 = 4 * snr - (phy ? phy->floor_q4 : arisr_snr_floor_q4(link_of(n, net) ? n->cfg.link_b->sf : n->cfg.sf));
    /* Two solid hops must beat one at the edge of the range, where every other chunk is lost */
    return margin_q4 >= 40 ? 1 : margin_q4 >= 24 ? 2 : margin_q4 >= 16 ? 5 : margin_q4 >= 8 ? 9 : 16;
}

static void hello_soon(arisr_node_t *n, uint32_t now, uint32_t spread)
{
    for (int i = 0; i < n->cfg.n_nets; i++) {
        uint32_t at = now + airtime_ms(n, (uint8_t)i, 100) + rnd(n, spread), gap = n->hello_last[i];
        gap += HELLO_MS(n) / 10 > n->hello_gap[i] ? HELLO_MS(n) / 10 : n->hello_gap[i];
        if (LATER(gap, at)) at = gap + rnd(n, spread);  /* at most ten triggered beacons per period */
        if (LATER(n->hello_at[i], at)) n->hello_at[i] = at;
    }
}

static void route_broken(arisr_node_t *n, arisr_peer_t *p)
{
    p->metric = ARISR_METRIC_INF;
    p->neighbour = false;
    p->news = true;
    p->seqno |= 1;                                      /* odd: broken by an intermediary (DSDV) */
    event(n, ARISR_EVT_ROUTE, kARISR_OK, p->net, -1, p->mac, NULL);
}

/* Every route through a neighbour that stopped answering becomes invalid. If we still hear it, the link may work in one direction only:
 * each time it costs more, until something gets through, so that another way is preferred if there is one. */
static void link_broken(arisr_node_t *n, uint8_t net, const uint8_t *next, uint32_t now)
{
    bool changed = false;
    arisr_peer_t *q = peer_find(n, net, next);
    if (q) q->distrust = q->distrust ? 32 : 16;
    for (int i = 0; i < ARISR_MAX_PEERS; i++) {
        arisr_peer_t *p = &n->peers[i];
        if (!route_ok(p, now) || !p->used || p->net != net || !same(p->next, next)) continue;
        route_broken(n, p);
        changed = true;
    }
    if (changed) hello_soon(n, now, airtime_ms(n, net, 100) * 4);
}

/* ---- duplicate suppression ------------------------------------------------ */

static uint32_t frame_hash(const arisr_frame_t *f)
{
    uint32_t h = 2166136261u;
    const uint8_t tail[6] = { (uint8_t)(f->counter >> 24), (uint8_t)(f->counter >> 16), (uint8_t)(f->counter >> 8),
                              (uint8_t)f->counter, f->attempt, f->opt };
    for (int i = 0; i < 6; i++) h = (h ^ f->origin[i]) * 16777619u;
    for (int i = 0; i < 6; i++) h = (h ^ tail[i]) * 16777619u;
    return h ? h : 1;
}

static bool seen_before(const arisr_node_t *n, uint32_t h)
{
    for (int i = 0; i < ARISR_SEEN; i++) if (n->seen[i] == h) return true;
    return false;
}

static void remember(arisr_node_t *n, uint32_t h)
{
    n->seen[n->seen_at] = h;
    n->seen_at = (uint8_t)((n->seen_at + 1) % ARISR_SEEN);
}

/* ---- air queue ------------------------------------------------------------ */

static arisr_air_t *air_alloc(arisr_node_t *n, uint8_t net)
{
    if (n->cfg.link_b) {                                /* a radio that waits leaves room for the other */
        int mine = 0;
        for (int i = 0; i < ARISR_AIRQ; i++) mine += n->air[i].used && n->air[i].net == net && !(n->air[i].confirm && n->air[i].sent);
        if (mine >= ARISR_AIRQ - 2) return NULL;
    }
    for (int i = 0; i < ARISR_AIRQ; i++)
        if (!n->air[i].used) {
            memset(&n->air[i], 0, offsetof(arisr_air_t, buf));
            n->air[i].tx_slot = -1;
            return &n->air[i];
        }
    for (int i = 0; i < ARISR_AIRQ; i++)                /* already sent once, only waiting for its confirmation */
        if (n->air[i].confirm && n->air[i].sent && i != n->on_air) {
            n->air[i].used = false;
            return air_alloc(n, net);
        }
    return NULL;
}

/* ---- hop by hop reliability ------------------------------------------------ */
/* A relay that passes a chunk on is heard by whoever gave it to it: that is the confirmation,
 * no extra traffic needed. The last hop is confirmed by the end to end acknowledgement. */

static void hop_expect(arisr_air_t *a, const arisr_frame_t *f, const uint8_t *next)
{
    a->confirm = f->opt != ARISR_OPT_HELLO && (f->ack_req || !same(next, f->dest));
    memcpy(a->next, next, 6);
}

static uint32_t hop_rto(arisr_node_t *n, uint8_t net, size_t len)
{
    return airtime_ms(n, net, len) + airtime_ms(n, net, ACK_BYTES) + 60 + rnd(n, airtime_ms(n, net, len));
}

static void hop_done(arisr_node_t *n, int i)
{
    arisr_peer_t *p = peer_find(n, n->air[i].net, n->air[i].next);
    if (p) p->hop_fail = p->distrust = 0;
    if (i == n->on_air) n->air[i].confirm = false;      /* freed when the radio finishes */
    else n->air[i].used = false;
}

static void hop_confirm(arisr_node_t *n, uint8_t net, const arisr_frame_t *f)
{
    uint32_t h = frame_hash(f);
    for (int i = 0; i < ARISR_AIRQ; i++) {
        arisr_air_t *a = &n->air[i];
        arisr_frame_t g;
        if (!a->used || !a->confirm || !a->sent || a->net != net) continue;
        if (a->seen == h) {
            if (f->relayed && same(f->relay, a->next)) hop_done(n, i);
        } else if (f->opt == ARISR_OPT_ACK && arisr_frame_peek(&n->nets[net], a->buf, a->len, &g) == kARISR_OK &&
                   g.opt != ARISR_OPT_ACK && g.id == f->id && g.seq == f->seq && same(g.origin, f->dest) && same(g.dest, f->origin))
            hop_done(n, i);
        else if (f->opt == ARISR_OPT_SYNC && arisr_frame_peek(&n->nets[net], a->buf, a->len, &g) == kARISR_OK &&
                 same(g.origin, f->dest) && same(g.dest, f->origin) &&
                 (f->ack_req ? is_message(&g) : g.opt == ARISR_OPT_SYNC && g.id == f->id))
            hop_done(n, i);                             /* it arrived: a question about it, or the answer to ours */
    }
}

/* A relay has no user and does not acknowledge its messages: that silence is not a broken link */
static bool hop_owed(const arisr_node_t *n, const arisr_air_t *a)
{
    arisr_frame_t g;
    return arisr_frame_peek(&n->nets[a->net], a->buf, a->len, &g) != kARISR_OK || !same(a->next, g.dest) || !is_message(&g) || g.opt == ARISR_OPT_ADMIN;
}

/* Nobody took it over. Whoever carries it floods it: the others have not seen it yet. The origin of a message has more attempts */
static void hop_salvage(arisr_node_t *n, arisr_air_t *a, uint32_t now)
{
    arisr_frame_t g;
    uint8_t b[ARISR_MTU];
    size_t len;
    a->used = false;
    if (arisr_frame_peek(&n->nets[a->net], a->buf, a->len, &g) != kARISR_OK || same(a->next, g.dest)) return;
    if (is_message(&g) && same(g.origin, n->cfg.mac)) {
        for (int i = 0; i < ARISR_TX_SLOTS; i++)
            if (n->tx[i].used && n->tx[i].net == a->net && n->tx[i].counter == g.counter) n->tx[i].avoid = true;
        return;
    }
    if (!(len = arisr_frame_forward(&n->nets[a->net], a->buf, a->len, n->cfg.mac, NULL, g.ttl, b, sizeof b))) return;
    memcpy(a->buf, b, len);
    a->len = (uint16_t)len;
    a->used = a->flood = true;
    a->confirm = false;
    a->sent = a->dups = 0;
    a->at = now;
}

/* The origin starts another attempt or gives up: its previous copy is of no use */
static void hop_forget(arisr_node_t *n)
{
    for (int i = 0; i < ARISR_AIRQ; i++)
        if (n->air[i].used && n->air[i].confirm && n->air[i].sent && i != n->on_air && same(n->air[i].buf + 12, n->cfg.mac))
            n->air[i].used = false;
}

/* Encodes a chunk of our own and queues it. */
static ARISR_ERR air_own(arisr_node_t *n, uint8_t net, arisr_frame_t *f, uint32_t at, int8_t slot, uint32_t now)
{
    arisr_air_t *a = air_alloc(n, net);
    if (!a) return kARISR_ERR_NO_RESOURCES;

    memcpy(f->origin, n->cfg.mac, 6);
    const arisr_peer_t *r = f->n_extra || is_bcast(f->dest) || (slot >= 0 && n->tx[slot].avoid) ? NULL : arisr_node_route(n, net, f->dest, now);
    f->has_next = r != NULL;
    if (r) memcpy(f->next, r->next, 6);
    a->len = (uint16_t)arisr_frame_encode(&n->nets[net], f, a->buf, sizeof a->buf);
    if (!a->len) return kARISR_ERR_INVALID_ARGUMENT;
    a->used = true;
    a->net = net;
    a->at = at;
    a->tx_slot = slot;
    a->seen = frame_hash(f);
    if (r) hop_expect(a, f, r->next);
    remember(n, a->seen);                               /* do not forward our own echo */
    return kARISR_OK;
}

static void put32(uint8_t *p, int32_t v)
{
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)((uint32_t)v >> (24 - 8 * i));
}

static int32_t get32(const uint8_t *p)
{
    return (int32_t)((uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]);
}

static void send_ack(arisr_node_t *n, uint8_t net, const arisr_frame_t *f, uint32_t now)
{
    arisr_frame_t a = { .opt = ARISR_OPT_ACK, .seq = f->seq, .id = f->id, .attempt = f->attempt, .ttl = ARISR_TTL_DEFAULT };
    uint8_t what[ACK_LEN] = { f->opt };
    uint32_t slot = airtime_ms(n, net, ACK_BYTES), wait = 5;

    memcpy(a.dest, f->origin, 6);
    put32(what + 1, (int32_t)f->counter);               /* never repeats: a recorded acknowledgement is worthless */
    a.payload = what;
    a.len = sizeof what;
    if (is_bcast(f->dest)) wait += rnd(n, 4) * slot;    /* couriers answer in random slots */
    else for (int i = 0; i < f->n_extra; i++)           /* one slot per destination */
        if (same(f->extra[i], n->cfg.mac)) wait += (uint32_t)(i + 1) * (slot + 10);
    if (take_counter(n, &a.counter)) air_own(n, net, &a, now + wait, -1, now);
}

/* ---- HELLO: discovery, neighbours, distance vector ------------------------ */

static bool told(const uint8_t *b, uint8_t count, const uint8_t *mac)
{
    for (int i = 0; i < count; i++) if (same(b + HELLO_FIXED + i * HELLO_ROUTE, mac)) return true;
    return false;
}

static void send_hello(arisr_node_t *n, uint8_t net, uint8_t type, uint32_t now)
{
    uint8_t b[HELLO_FIXED + 21 * HELLO_ROUTE];
    size_t len = HELLO_FIXED;
    uint8_t count = 0;
    int total = 0, last = -1;
    arisr_frame_t f = { .opt = ARISR_OPT_HELLO, .ttl = 1 };

    catch_up(n);
    n->seqno = (uint8_t)(n->seqno + 2);                 /* even: announced by the destination itself */
    b[0] = type;
    b[1] = (uint8_t)n->cfg.role;
    b[2] = n->cfg.relay || n->cfg.role != ARISR_ROLE_NODE;
    b[3] = n->seqno;
    put32(b + 4, n->cfg.lat_e7);
    put32(b + 8, n->cfg.lon_e7);
    /* What changed goes first, then the others in turns */
    for (int k = 0; b[2] && k < 2 * ARISR_MAX_PEERS; k++) {
        int i = (n->hello_from + k) % ARISR_MAX_PEERS;
        arisr_peer_t *p = &n->peers[i];
        bool first = k < ARISR_MAX_PEERS;
        if (!p->used || p->net != net || !p->route_until) continue;
        bool ok = route_ok(p, now);
        if (!ok && !(p->seqno & 1)) continue;           /* silent expiry: nothing to tell */
        total += first;
        if (count >= 21 || p->news != first) continue;
        if (!first && told(b, count, p->mac)) continue;
        p->news = false;
        memcpy(b + len, p->mac, 6);
        b[len + 6] = ok ? p->metric : ARISR_METRIC_INF;
        b[len + 7] = p->seqno;
        len += HELLO_ROUTE;
        count++;
        if (!first) last = i;
    }
    if (last >= 0) n->hello_from = (uint8_t)((last + 1) % ARISR_MAX_PEERS);
    n->hello_rounds = (uint8_t)(1 + total / 21);
    if (duty_limited(n, net))                           /* networks of the same band share what it allows */
        n->hello_gap[net] = airtime_ms(n, net, 42 + len + 16) * 2 * (band_of(n, 1) ? 1u : n->cfg.n_nets) * 1000 / duty_of(n, net);
    b[12] = count;
    memcpy(f.dest, ARISR_BROADCAST, 6);
    f.payload = b;
    f.len = (uint16_t)len;
    if (take_counter(n, &f.counter)) air_own(n, net, &f, now, -1, now);
}

/* DSDV acceptance: newer sequence wins, same sequence needs a better metric */
static bool route_update(arisr_node_t *n, uint8_t net, const uint8_t *dst, const uint8_t *next, uint8_t metric,
                         uint8_t seqno, uint32_t now)
{
    arisr_peer_t *p = peer_find(n, net, dst);
    bool had = route_ok(p, now);
    int8_t newer = p ? (int8_t)(seqno - p->seqno) : 1;
    bool itself = same(dst, next);                      /* its own beacon: it is there, whatever its number says */

    if (metric >= ARISR_METRIC_INF) {                   /* poisoned: only if we depend on that hop */
        if (!had || !same(p->next, next) || newer < 0) return false;
        p->metric = ARISR_METRIC_INF;
        p->seqno = seqno;
        p->news = true;
        event(n, ARISR_EVT_ROUTE, kARISR_OK, net, -1, dst, NULL);
        return true;
    }
    if (had) {
        bool same_hop = same(p->next, next);
        if (newer < 0 && !itself) return false;
        /* hysteresis: a fresher but clearly worse path does not displace a live one */
        if (!same_hop && metric >= p->metric && (newer <= 0 || metric > p->metric + 2) && newer <= 4) return false;
    } else if (p && p->route_until && newer <= 0 && !itself && !LATER(now, p->route_until + 3 * hello_period(n, net))) {
        return false;
    }
    if (!p) {
        /* Table full of live routes: keep them. Unknown destinations are reached by flooding,
         * evicting would only make every node re-announce the same routes for ever. */
        if (!itself && !peer_room(n, now)) return false;
        p = peer_get(n, net, dst, now);
    }
    bool changed = !had || !same(p->next, next) || p->metric != metric;
    memcpy(p->next, next, 6);
    p->metric = metric;
    if (newer > 0 || itself) {                          /* the same news from somebody else does not prove that it is alive */
        p->route_until = now + route_life(n, net);
        if (!p->route_until) p->route_until = 1;
        p->lapsed = false;
    }
    if (newer > 0) p->seqno = seqno;                    /* after a restart it learns from us where its numbers were */
    p->news |= changed && n->hello_gap[net];            /* order only matters when beacons are scarce */
    if (changed) event(n, ARISR_EVT_ROUTE, kARISR_OK, net, -1, dst, NULL);
    return !had;
}

static void on_hello(arisr_node_t *n, uint8_t net, const arisr_frame_t *f, int16_t rssi, int8_t snr, uint32_t now)
{
    const uint8_t *b = f->payload;
    if (f->len < HELLO_FIXED || f->len < HELLO_FIXED + b[12] * HELLO_ROUTE) {
        drop(n, kARISR_ERR_TRUNCATED, net, f);
        return;
    }
    arisr_peer_t *p = peer_get(n, net, f->origin, now);
    bool is_new = !p->neighbour || now - p->hello > hello_period(n, net) * 5 / 2;            /* or it is back */
    if (now - p->hello > hello_period(n, net) * 5 / 2) p->distrust = 0;                      /* it was away: another chance */
    p->neighbour = true;
    p->authenticated = f->sec != ARISR_SEC_NONE;
    p->role = b[1];
    p->rssi = rssi;
    uint32_t gap = now - p->hello, period = hello_period(n, net);
    if (is_new || !p->hello) p->snr = snr;
    else {
        int d = snr - p->snr;
        p->snr = (int8_t)(p->snr + (d + (d > 0 ? 3 : -3)) / 4 - (gap > period + period / 2 ? 3 : 0));
    }
    p->hello = now;
    p->lat_e7 = get32(b + 4);
    p->lon_e7 = get32(b + 8);
    uint8_t cost = (uint8_t)(link_cost(n, net, (int8_t)(p->snr - (is_new ? 2 : 0))) + p->distrust);   /* one beacon proves little */
    if (p->distrust) p->distrust--;
    bool news = route_update(n, net, f->origin, f->origin, cost, b[3], now);
    for (int i = 0; i < b[12]; i++) {
        const uint8_t *r = b + HELLO_FIXED + i * HELLO_ROUTE;
        if (same(r, n->cfg.mac)) {                      /* we restarted, or somebody gave us up: a higher number corrects it */
            if ((int8_t)(r[7] - n->seqno) > 0) {
                n->seqno = r[7] & 0xFE;
                hello_soon(n, now, airtime_ms(n, net, 150) * 6);
            }
            continue;
        }
        uint8_t m = r[6] >= ARISR_METRIC_INF || r[6] + cost >= ARISR_METRIC_INF ? ARISR_METRIC_INF : (uint8_t)(r[6] + cost);
        news |= route_update(n, net, r, f->origin, m, r[7], now);
    }
    if (is_new) {
        event(n, ARISR_EVT_PEER, kARISR_OK, net, -1, f->origin, f);
        for (int i = 0; i < ARISR_TX_SLOTS; i++) {      /* what the couriers were waiting for */
            arisr_tx_t *t = &n->tx[i];
            uint32_t at = now + airtime_ms(n, net, 100) * 2 + rnd(n, airtime_ms(n, net, 100) * 4);
            if (t->used && t->courier && t->net == net && t->state == TX_WAIT_ACK && t->attempt &&
                (!t->broadcast || p->role == ARISR_ROLE_COURIER) && LATER(t->deadline, at)) t->deadline = at;
        }
    }
    if (is_new || news || b[0] == HELLO_REQUEST) hello_soon(n, now, airtime_ms(n, net, 150) * 6);
}

/* ---- sending messages ----------------------------------------------------- */

static uint16_t chunk_size(const arisr_tx_t *t) { return (uint16_t)arisr_frame_capacity((uint8_t)(t->n_dest - 1)); }

static uint8_t chunk_count(const arisr_tx_t *t)
{
    uint16_t c = chunk_size(t);
    return (uint8_t)(t->len ? (t->len + c - 1) / c : 1);
}

/* With two radios, each one can have all the slots but one */
static arisr_tx_t *tx_free(arisr_node_t *n, uint8_t net)
{
    arisr_tx_t *t = NULL;
    int mine = 0;
    for (int i = 0; i < ARISR_TX_SLOTS; i++) {
        if (!n->tx[i].used) t = t ? t : &n->tx[i];
        else mine += n->tx[i].net == net;
    }
    return n->cfg.link_b && ARISR_TX_SLOTS > 1 && mine >= ARISR_TX_SLOTS - 1 ? NULL : t;
}

static int queue_msg(arisr_node_t *n, uint8_t net, const uint8_t (*dests)[6], uint8_t n_dest, const uint8_t *hdr,
                     uint16_t hdr_len, const uint8_t *data, uint16_t len, uint8_t flags, uint32_t now)
{
    arisr_tx_t *t;
    if (net >= n->cfg.n_nets || !n_dest || n_dest > ARISR_MAX_DESTS || (len && !data)) return -(int)kARISR_ERR_INVALID_ARGUMENT;
    if ((n->cfg.role == ARISR_ROLE_RELAY && !(flags & ARISR_SEND_ADMIN)) || n->cfg.role == ARISR_ROLE_REPEATER) return -(int)kARISR_ERR_ROLE;
    if ((flags & ARISR_SEND_TYPED) && len < 2) return -(int)kARISR_ERR_INVALID_ARGUMENT;
    if ((uint32_t)len + hdr_len > ARISR_MAX_MSG) return -(int)kARISR_ERR_BUFFER_OVERFLOW;
    if (!(t = tx_free(n, net))) return -(int)kARISR_ERR_NO_RESOURCES;

    memset(t, 0, offsetof(arisr_tx_t, data));
    memcpy(t->dest, dests, 6u * n_dest);
    t->n_dest = n_dest;
    t->len = (uint16_t)(len + hdr_len);
    if (chunk_count(t) > ARISR_SEQ_MAX + 1 || chunk_size(t) == 0) return -(int)kARISR_ERR_BUFFER_OVERFLOW;
    if (hdr_len) memcpy(t->data, hdr, hdr_len);
    if (len) memcpy(t->data + hdr_len, data, len);
    t->net = net;
    t->courier = hdr_len != 0;
    t->opt = t->courier ? ARISR_OPT_COURIER : flags & ARISR_SEND_ADMIN ? ARISR_OPT_ADMIN : flags & ARISR_SEND_TYPED ? ARISR_OPT_TYPED : ARISR_OPT_DATA;
    t->broadcast = is_bcast(dests[0]);
    t->urgent = (flags & ARISR_SEND_URGENT) && n_dest > 1;
    t->ack_req = t->courier || (!t->broadcast && (flags & (ARISR_SEND_RELIABLE | ARISR_SEND_URGENT)));
    t->id = n->next_id;
    n->next_id = (uint8_t)((n->next_id + 1) & 127);
    t->handle = n->next_handle;
    n->next_handle = (n->next_handle + 1) & 0x7FFF;
    t->state = TX_READY;
    t->deadline = t->since = now;
    catch_up(n);
    if (!take_counter(n, &t->counter)) return -(int)kARISR_ERR_NO_RESOURCES;
    t->used = true;
    return t->handle;
}

int arisr_node_send(arisr_node_t *n, uint8_t net, const uint8_t (*dests)[6], uint8_t n_dest,
                    const uint8_t *data, uint16_t len, uint8_t flags, uint32_t now)
{
    return queue_msg(n, net, dests, n_dest, NULL, 0, data, len, flags, now);
}

int arisr_node_send_courier(arisr_node_t *n, uint8_t net, const uint8_t dst_net[4], const uint8_t dest[6],
                            const uint8_t *data, uint16_t len, uint32_t now)
{
    /* Custody transfer: any courier that belongs to dst_net acknowledges and takes over.
     * The final destination travels in the header, the chunk itself is a network broadcast. */
    uint8_t h[COURIER_HDR + 6];
    if (net >= n->cfg.n_nets) return -(int)kARISR_ERR_INVALID_ARGUMENT;
    memcpy(h, n->nets[net].id, 4);
    memcpy(h + 4, n->cfg.mac, 6);
    memcpy(h + 10, dst_net, 4);
    h[14] = 0;
    h[15] = (uint8_t)(n->counter >> 8);
    h[16] = (uint8_t)n->counter;
    memcpy(h + COURIER_HDR, dest, 6);
    return queue_msg(n, net, (const uint8_t (*)[6])ARISR_BROADCAST, 1, h, sizeof h, data, len, ARISR_SEND_RELIABLE, now);
}

static uint32_t rto(const arisr_node_t *n, const arisr_tx_t *t, size_t frame_len, uint32_t now)
{
    const arisr_peer_t *p = peer_find(n, t->net, t->dest[0]);
    uint32_t slots = t->courier ? 5 : t->urgent ? t->n_dest : 1;
    uint32_t base = airtime_ms(n, t->net, frame_len) + (airtime_ms(n, t->net, ACK_BYTES) + 10) * slots, wait;

    if (p && p->srtt && !t->courier && !t->urgent) {
        wait = p->srtt + 4 * p->rttvar;
        uint32_t spare = airtime_ms(n, t->net, frame_len) * 2 + 100;            /* one repetition inside the path */
        if (wait < p->srtt + spare) wait = p->srtt + spare;
        if (wait < base) wait = base;
    } else {
        uint32_t hops = route_ok(p, now) ? 1u + p->metric / 2u : 3;     /* unknown path: assume flooding */
        wait = 30 + base * (hops > 6 ? 6 : hops) * 2;
    }
    return wait << (t->attempt > 3 ? 3 : t->attempt);
}

/* Nobody around to take the message: ever longer pauses. Meeting somebody new ends them, see on_hello. */
static uint32_t custody_pause(const arisr_node_t *n, const arisr_tx_t *t)
{
    uint32_t k = t->tries > 3 ? t->tries - 3u : 0, wait = hello_period(n, t->net) << (k > 5 ? 5 : k);
    return wait > 600000 ? 600000 : wait;
}

static void tx_finish(arisr_node_t *n, arisr_tx_t *t, ARISR_ERR err, uint32_t now)
{
    (void)now;
    t->used = false;
    if (err != kARISR_OK) n->stats.failed++;
    event(n, err == kARISR_OK ? ARISR_EVT_SENT : ARISR_EVT_FAILED, err, t->net, t->handle, t->dest[0], NULL);
}

static void tx_next_chunk(arisr_node_t *n, arisr_tx_t *t, uint32_t now)
{
    t->attempt = 0;
    t->no_rtt = false;
    t->tries = 0;
    t->acked_mask = 0;
    t->avoid = false;
    hop_forget(n);
    if (++t->seq >= chunk_count(t)) {
        tx_finish(n, t, kARISR_OK, now);
        return;
    }
    if (!take_counter(n, &t->counter)) {
        tx_finish(n, t, kARISR_ERR_NO_RESOURCES, now);
        return;
    }
    t->state = TX_READY;
    t->deadline = now;
}

static void note_sent(arisr_node_t *n, uint32_t ctr, uint32_t now)
{
    int k = n->sent_at;
    for (int i = 0; i < SENT_KEPT; i++) if (n->sent[i].ctr == ctr) k = i;
    if (k == n->sent_at) n->sent_at = (uint8_t)((k + 1) % SENT_KEPT);
    n->sent[k].ctr = ctr;
    n->sent[k].at = now;
}

static void tx_run(arisr_node_t *n, int slot, uint32_t now)
{
    arisr_tx_t *t = &n->tx[slot];
    if (t->state == TX_WAIT_ACK && DUE(t->deadline, now)) {
        hop_forget(n);
        t->attempt++;
        if (t->courier) {
            if (t->tries < UINT16_MAX) t->tries++;
            if (now - t->since > ARISR_CUSTODY_MS) { tx_finish(n, t, kARISR_ERR_GENERIC, now); return; }
            if (t->attempt > 7 || n->counter - t->counter > 48) {       /* field full or counter old: take a new one */
                if (!take_counter(n, &t->counter)) { tx_finish(n, t, kARISR_ERR_NO_RESOURCES, now); return; }
                if (t->tries > 7) t->seq = 0;           /* who had the first fragments is gone: another courier needs them all */
                t->attempt = 1;
            }
        } else if (t->attempt >= ARISR_MAX_ATTEMPTS) {
            tx_finish(n, t, kARISR_ERR_GENERIC, now);
            return;
        }
        n->stats.retries++;
        event(n, ARISR_EVT_RETRY, kARISR_OK, t->net, t->handle, t->dest[0], NULL);
        if (t->attempt == 3 && t->n_dest == 1) {        /* give up on that next hop, look for another path */
            arisr_peer_t *p = peer_find(n, t->net, t->dest[0]);
            if (route_ok(p, now)) { route_broken(n, p); hello_soon(n, now, airtime_ms(n, t->net, 100) * 4); }
        }
        t->state = TX_READY;
        t->deadline = now + rnd(n, airtime_ms(n, t->net, 60));
    }
    if (t->state != TX_READY || !DUE(t->deadline, now)) return;

    uint16_t c = chunk_size(t), off = (uint16_t)(t->seq * c);
    arisr_frame_t f = {
        .opt = t->opt,
        .seq = t->seq, .id = t->id, .ack_req = t->ack_req, .more = t->seq + 1 < chunk_count(t),
        .ttl = ARISR_TTL_DEFAULT, .attempt = t->attempt, .urgent = t->urgent,
        .n_extra = (uint8_t)(t->n_dest - 1), .counter = t->counter,
        .payload = t->data + off, .len = (uint16_t)(t->len - off < c ? t->len - off : c),
    };
    memcpy(f.dest, t->dest[0], 6);
    memcpy(f.extra, t->dest + 1, 6u * f.n_extra);
    if (!t->ack_req || t->n_dest > 1) note_sent(n, t->counter, now);    /* the others are over when acknowledged */
    if (air_own(n, t->net, &f, now, (int8_t)slot, now) == kARISR_OK) t->state = TX_QUEUED;
    else t->deadline = now + 50;                        /* queue full: try again */
}

static void on_ack(arisr_node_t *n, uint8_t net, const arisr_frame_t *f, uint32_t now)
{
    for (int i = 0; i < ARISR_TX_SLOTS; i++) {
        arisr_tx_t *t = &n->tx[i];
        if (!t->used || t->net != net || !t->ack_req || t->id != f->id || t->seq != f->seq || t->state == TX_QUEUED) continue;
        if (f->len < ACK_LEN || f->payload[0] != t->opt ||
            (uint32_t)get32(f->payload + 1) != t->counter) continue;
        int who = t->courier ? 0 : -1;                  /* any courier may take custody */
        for (int d = 0; d < t->n_dest && who < 0; d++) if (same(t->dest[d], f->origin)) who = d;
        if (who < 0) continue;

        event(n, ARISR_EVT_ACKED, kARISR_OK, net, t->handle, f->origin, f);
        arisr_peer_t *p = peer_find(n, net, f->origin);
        if (p && f->attempt == t->attempt && !t->courier && t->n_dest == 1 && !t->no_rtt) {   /* attempt echoed: no Karn ambiguity */
            uint32_t rtt = now - t->sent_at;
            if (!p->srtt) { p->srtt = rtt ? rtt : 1; p->rttvar = rtt / 2; }
            else {
                uint32_t d = rtt > p->srtt ? rtt - p->srtt : p->srtt - rtt;
                p->rttvar = (3 * p->rttvar + d) / 4;
                p->srtt = (7 * p->srtt + rtt) / 8;
                if (!p->srtt) p->srtt = 1;
            }
        }
        t->acked_mask |= (uint16_t)(1u << who);
        /* Several destinations: the first one is enough unless the message is urgent */
        if (t->urgent ? t->acked_mask == (1u << t->n_dest) - 1 : (t->acked_mask & 1)) tx_next_chunk(n, t, now);
        return;
    }
}

/* ---- receiving messages ---------------------------------------------------- */

static void deliver(arisr_node_t *n, uint8_t net, const arisr_frame_t *f, const uint8_t *data, uint16_t len, uint32_t now)
{
    arisr_msg_t m = { .net = net, .data = data, .len = len, .authenticated = f->sec == ARISR_SEC_GCM, .admin = f->opt == ARISR_OPT_ADMIN,
                      .hops = f->ver >= ARISR_VER_3 && f->ttl <= ARISR_TTL_DEFAULT ? (uint8_t)(ARISR_TTL_DEFAULT - f->ttl + 1) : 1 };
    memcpy(m.origin, f->origin, 6);
    memcpy(m.dest, f->dest, 6);
    memcpy(m.origin_net, n->nets[net].id, 4);

    if (f->opt == ARISR_OPT_COURIER) {
        if (len < COURIER_HDR + 6) return;
        const uint8_t *dst_net = data + 10, *dst = data + COURIER_HDR;
        if (memcmp(dst_net, n->nets[net].id, 4) != 0) { /* we are the courier: take it to the other side */
            for (uint8_t o = 0; o < n->cfg.n_nets; o++) {
                if (memcmp(n->nets[o].id, dst_net, 4) != 0) continue;
                if (same(dst, n->cfg.mac)) break;       /* addressed to the courier itself */
                uint8_t to[1][6];
                memcpy(to[0], dst, 6);
                int h = queue_msg(n, o, (const uint8_t (*)[6])to, 1, data, COURIER_HDR + 6, data + COURIER_HDR + 6,
                                  (uint16_t)(len - COURIER_HDR - 6), ARISR_SEND_RELIABLE, now);
                if (h >= 0) event(n, ARISR_EVT_COURIER, kARISR_OK, o, h, dst, f);
                else drop(n, (ARISR_ERR)-h, o, f);
                return;
            }
        }
        if (!same(dst, n->cfg.mac)) return;
        uint32_t h = 2166136261u;                       /* several couriers may bring the same message */
        for (int i = 0; i < COURIER_HDR; i++) h = (h ^ data[i]) * 16777619u;
        for (size_t i = 0; i < sizeof n->brought / 4; i++) if (n->brought[i] == h) return;
        n->brought[n->brought_at] = h;
        n->brought_at = (uint8_t)((n->brought_at + 1) % (sizeof n->brought / 4));
        memcpy(m.origin_net, data, 4);
        memcpy(m.origin, data + 4, 6);
        memcpy(m.dest, dst, 6);
        m.data = data + COURIER_HDR + 6;
        m.len = (uint16_t)(len - COURIER_HDR - 6);
    }
    if (f->opt == ARISR_OPT_TYPED) {
        if (len < 2) return;
        m.typed = true;
        m.type = (uint16_t)(data[0] << 8 | data[1]);
        m.data = data + 2;
        m.len = (uint16_t)(len - 2);
    }
    n->stats.delivered++;
    event(n, ARISR_EVT_DELIVERED, kARISR_OK, net, -1, m.origin, f);
    n->ops->on_message(n->ctx, &m);
}

/* A courier must be able to queue the message before it accepts custody. */
static bool courier_has_room(arisr_node_t *n, uint8_t from) { return tx_free(n, !from) != NULL; }

/* How long the next fragment may take: its sender may be waiting for its duty cycle, up to three times for each jump */
static uint32_t rx_life(const arisr_node_t *n, uint8_t net)
{
    if (!duty_limited(n, net)) return RX_SLOT_MS;
    return RX_SLOT_MS + 3 * (uint32_t)((uint64_t)airtime_us(&n->cfg, net, ARISR_MTU) * 3600000u / (HOUR_US(duty_of(n, net)) - duty_cap(n, band_of(n, net))));
}

/* A message half received gives up its place to another one when its sender has most likely given up. If it had not, it is told that it failed */
static uint32_t rx_patience(const arisr_node_t *n, uint8_t net)
{
    uint32_t t = 20000 + 60 * airtime_ms(n, net, ARISR_MTU);
    return duty_limited(n, net) || t > RX_SLOT_MS ? RX_SLOT_MS : t;
}

/* The origin sends a fragment when somebody has the one before, and takes the answer to the last one for the whole message. So that
 * answer is only for who has them all. Several destinations without urgency: only the first one decides. */
static bool answers_for_all(const arisr_node_t *n, const arisr_frame_t *f)
{
    return f->ack_req && (f->urgent || !f->n_extra || same(f->dest, n->cfg.mac));
}

/* Returns false if the chunk could not be kept: it must not be acknowledged. */
static bool reassemble(arisr_node_t *n, uint8_t net, const arisr_frame_t *f, uint32_t now)
{
    arisr_rx_t *r = NULL, *spare = NULL, *idle = NULL;
    if (f->seq == 0 && !f->more) {
        deliver(n, net, f, f->payload, f->len, now);
        return true;
    }
    for (int i = 0; i < ARISR_RX_SLOTS; i++) {
        arisr_rx_t *s = &n->rx[i];
        if (!s->used) { spare = s; continue; }
        if (s->net == net && s->id == f->id && s->opt == f->opt && same(s->origin, f->origin)) r = s;
        else if (now - s->touched > rx_patience(n, s->net) && (!idle || now - s->touched > now - idle->touched)) idle = s;
    }
    if (r && now - r->touched > rx_life(n, net)) { r->used = false; spare = r; r = NULL; }
    if (f->seq && answers_for_all(n, f) && (!r || (~r->have & ((1ull << f->seq) - 1)))) return false;
    if (!spare) spare = idle;
    if (!r) {
        if (!spare || !f->more) return false;           /* the chunk size is learnt from a non final chunk */
        r = spare;
        memset(r, 0, offsetof(arisr_rx_t, data));
        r->used = true;
        r->net = net;
        r->id = f->id;
        r->opt = f->opt;
        r->chunk = f->len;
        r->last = 0xFF;
        memcpy(r->origin, f->origin, 6);
    }
    uint32_t off = (uint32_t)f->seq * r->chunk;
    if ((f->more && f->len != r->chunk) || f->len > r->chunk || off + f->len > ARISR_MAX_MSG) {
        r->used = false;
        return false;
    }
    memcpy(r->data + off, f->payload, f->len);
    r->have |= 1ull << f->seq;
    r->touched = now;
    if (!f->more) {
        r->last = f->seq;
        r->len = (uint16_t)(off + f->len);
    }
    if (r->last != 0xFF && r->have == (r->last == 63 ? ~0ull : (1ull << (r->last + 1)) - 1)) {
        r->used = false;
        deliver(n, net, f, r->data, r->len, now);
    }
    return true;
}

static bool for_me(const arisr_node_t *n, const arisr_frame_t *f)
{
    if (is_bcast(f->dest) || same(f->dest, n->cfg.mac)) return true;
    for (int i = 0; i < f->n_extra; i++) if (same(f->extra[i], n->cfg.mac)) return true;
    return false;
}

/* It was passed on already, and whoever gave it to us did not hear it: once more, only for its ears */
static void say_again(arisr_node_t *n, uint8_t net, uint32_t h, const uint8_t *raw, size_t len, uint32_t now)
{
    arisr_air_t *a = air_alloc(n, net);
    if (!a || !(a->len = (uint16_t)arisr_frame_forward(&n->nets[net], raw, len, n->cfg.mac, NULL, 1, a->buf, sizeof a->buf))) return;
    a->used = true;
    a->net = net;
    a->seen = h;
    a->at = now + 2 + rnd(n, 10);
}

static void forward(arisr_node_t *n, uint8_t net, const arisr_frame_t *f, const uint8_t *raw, size_t len, uint32_t now)
{
    uint32_t h = frame_hash(f);
    bool repeater = n->cfg.role == ARISR_ROLE_REPEATER;

    if (seen_before(n, h)) {                            /* somebody else already did it: maybe we need not */
        bool waiting = false;
        for (int i = 0; i < ARISR_AIRQ; i++) {
            arisr_air_t *a = &n->air[i];
            if (!a->used || a->seen != h) continue;
            waiting = true;
            if (a->flood && i != n->on_air && ++a->dups >= 2) a->used = false;
        }
        if (!waiting && !repeater && f->has_next && same(f->next, n->cfg.mac) && f->ttl > 1 && !same(f->origin, n->cfg.mac)) say_again(n, net, h, raw, len, now);
        return;
    }
    if (f->ttl <= 1) return;
    if (!repeater && f->has_next && !same(f->next, n->cfg.mac)) return;

    arisr_air_t *a = air_alloc(n, net);
    if (!a) { drop(n, kARISR_ERR_NO_RESOURCES, net, f); return; }

    const uint8_t *next = NULL;
    if (repeater) next = f->has_next ? f->next : NULL;
    else if (f->has_next) {
        const arisr_peer_t *r = arisr_node_route(n, net, f->dest, now);
        /* no route, or it would go straight back: fall back to flooding */
        if (r && !same(r->next, f->relayed ? f->relay : f->origin)) next = r->next;
    }
    a->len = (uint16_t)arisr_frame_forward(&n->nets[net], raw, len, n->cfg.mac, next, (uint8_t)(f->ttl - 1), a->buf, sizeof a->buf);
    if (!a->len) { drop(n, kARISR_ERR_BUFFER_OVERFLOW, net, f); return; }
    remember(n, h);
    a->used = true;
    a->net = net;
    a->flood = !next || repeater;
    a->seen = h;
    if (next && !repeater) hop_expect(a, f, next);
    a->at = now + 2 + (a->flood ? rnd(n, airtime_ms(n, net, len) * 3) : rnd(n, 10));
    n->stats.forwarded++;
    event(n, ARISR_EVT_FORWARD, kARISR_OK, net, -1, next, f);
}

/* ---- freshness -------------------------------------------------------------- */
/* Without a window (we have just started, or had to forget that node) a recorded chunk looks like a new one. Below the
 * floor it may be one, so the origin is asked and the message waits. It is rare: counters advance together. The counter of the question never repeats and comes back in the
 * answer: a recorded answer does not work either. The answer lists the messages that may still be on their way. */

static uint32_t fresh_ms(const arisr_node_t *n, uint8_t net)
{
    uint32_t t = airtime_ms(n, net, ACK_BYTES) * 12;
    return t < 20000 ? 20000 : t;
}

static void sync_ask(arisr_node_t *n, uint8_t net, arisr_peer_t *p, uint32_t now)
{
    arisr_frame_t q = { .opt = ARISR_OPT_SYNC, .ack_req = true, .ttl = ARISR_TTL_DEFAULT };
    if (!p->ask_ctr || p->ask_try >= 7 || now - p->ask_at > fresh_ms(n, net)) {
        if (!take_counter(n, &p->ask_ctr)) { p->ask_ctr = 0; return; }
        p->ask_try = 0;
    } else p->ask_try++;                                /* the same question again */
    p->ask_at = now;
    q.counter = p->ask_ctr;
    q.attempt = p->ask_try;
    q.id = q.counter & 127;
    memcpy(q.dest, p->mac, 6);
    air_own(n, net, &q, now + 5 + (n->held.used ? rnd(n, airtime_ms(n, net, ACK_BYTES) * 2) : 0), -1, now);
}

static void sync_answer(arisr_node_t *n, uint8_t net, const arisr_frame_t *q, uint32_t now)
{
    uint8_t b[4 + 4 * (ARISR_TX_SLOTS + SENT_KEPT)];
    arisr_frame_t a = { .opt = ARISR_OPT_SYNC, .id = q->id, .attempt = q->attempt, .ttl = ARISR_TTL_DEFAULT, .payload = b };
    size_t len = 4;
    put32(b, (int32_t)q->counter);
    for (int i = 0; i < ARISR_TX_SLOTS; i++) {
        arisr_tx_t *t = &n->tx[i];
        if (!t->used || t->net != net) continue;
        put32(b + len, (int32_t)t->counter);
        len += 4;
        bool asked = t->courier && t->broadcast;
        for (int d = 0; d < t->n_dest; d++) asked |= same(t->dest[d], q->origin);
        if (!asked || t->state != TX_WAIT_ACK) continue;
        t->no_rtt = true;                               /* it has the message: give it time to acknowledge */
        uint32_t until = now + rto(n, t, ARISR_MTU / 2, now);
        if (LATER(until, t->deadline)) t->deadline = until;
    }
    for (int i = 0; i < SENT_KEPT; i++) {
        bool dup = !n->sent[i].ctr || now - n->sent[i].at > fresh_ms(n, net);
        for (size_t k = 4; k < len && !dup; k += 4) dup = (uint32_t)get32(b + k) == n->sent[i].ctr;
        if (dup) continue;
        put32(b + len, (int32_t)n->sent[i].ctr);
        len += 4;
    }
    memcpy(a.dest, q->origin, 6);
    a.len = (uint16_t)len;
    if (take_counter(n, &a.counter)) air_own(n, net, &a, now + 5, -1, now);
}

static void sync_done(arisr_peer_t *p, const arisr_frame_t *f)
{
    p->ctr_top = f->counter;
    p->ctr_mask = ~0ull;                                /* everything older is closed... */
    for (uint16_t k = 4; k + 4 <= f->len; k += 4) {     /* ...but what it says to be on its way */
        uint32_t d = f->counter - (uint32_t)get32(f->payload + k);
        if (d && d < 64) p->ctr_mask &= ~(1ull << d);
    }
    p->synced = true;
    p->ask_ctr = 0;
}

/* Is there still an answer for it in the queue? */
static bool answering(const arisr_node_t *n, uint8_t net, const uint8_t *origin)
{
    arisr_frame_t g;
    for (int i = 0; i < ARISR_AIRQ; i++)
        if (n->air[i].used && n->air[i].net == net && arisr_frame_peek(&n->nets[net], n->air[i].buf, n->air[i].len, &g) == kARISR_OK &&
            (g.opt == ARISR_OPT_ACK || g.opt == ARISR_OPT_SYNC) && same(g.origin, n->cfg.mac) && same(g.dest, origin)) return true;
    return false;
}

/* A chunk for us. Returns false if it is a replay: relays must not spread it either. */
static bool accept(arisr_node_t *n, uint8_t net, const arisr_frame_t *f, const uint8_t *raw, size_t len, uint32_t now)
{
    arisr_peer_t *p = peer_get(n, net, f->origin, now);
    bool transit = f->opt == ARISR_OPT_COURIER && is_bcast(f->dest), message = is_message(f);

    p->heard = now;
    if (f->opt == ARISR_OPT_SYNC && !f->ack_req) {
        if (f->len < 4 || !p->ask_ctr || (uint32_t)get32(f->payload) != p->ask_ctr) return true;
        sync_done(p, f);
        if (n->held.used && n->held.net == net && same(n->held.buf + 12, f->origin)) {
            arisr_frame_t h;
            n->held.used = false;
            if (arisr_frame_decode(&n->nets[net], n->held.buf, n->held.len, &h) == kARISR_OK) accept(n, net, &h, NULL, 0, now);
        }
        return true;
    }
    if (transit && f->seq == 0) {                       /* do we serve that network? */
        bool ours = false;
        for (int o = 0; o < n->cfg.n_nets && f->len >= COURIER_HDR; o++)
            if (o != net && !memcmp(n->nets[o].id, f->payload + 10, 4)) ours = true;
        if (!ours) { drop(n, kARISR_ERR_NO_RESOURCES, net, f); return true; }
    }
    if (message && !p->synced && f->sec != ARISR_SEC_NONE && (f->counter < n->floor || !ctr_fresh(p, f->counter))) {
        uint32_t h = frame_hash(f) ^ 0x5A5A5A5Au;
        if (seen_before(n, h)) return true;             /* one question per attempt: it also tells the last hop that we have it */
        remember(n, h);
        if (raw && (!n->held.used || now - n->held.at > fresh_ms(n, net) || (n->held.net == net && same(n->held.buf + 12, f->origin)))) {
            n->held.used = true;
            n->held.net = net;
            n->held.len = (uint16_t)len;
            n->held.at = now;
            memcpy(n->held.buf, raw, len);
        }
        sync_ask(n, net, p, now);
        return true;
    }
    if (ctr_fresh(p, f->counter)) {
        bool ok = true;
        if (f->opt == ARISR_OPT_ACK) on_ack(n, net, f, now);
        else if (f->opt == ARISR_OPT_SYNC) sync_answer(n, net, f, now);
        else if (message) ok = (f->sec == ARISR_SEC_NONE || commit(n, f->counter)) && !(transit && !f->more && !courier_has_room(n, net)) && reassemble(n, net, f, now);
        if (ok) {
            ctr_mark(p, f->counter);
            if (message && !p->synced) {                /* its window must not reach below the floor */
                for (uint32_t d = 1; d < 64; d++) if (p->ctr_top < n->floor + d) p->ctr_mask |= 1ull << d;
                p->synced = true;
            }
            if (f->ack_req && message) send_ack(n, net, f, now);
        } else drop(n, kARISR_ERR_NO_RESOURCES, net, f);
    } else if (ctr_seen(p, f->counter)) {
        /* A retransmission whose answer got lost, or another copy of a flood */
        bool unheard = f->has_next && same(f->next, n->cfg.mac) && !answering(n, net, f->origin);     /* the last hop repeats */
        if (f->ack_req && (unheard || !seen_before(n, frame_hash(f) ^ 0x5A5A5A5Au))) {
            if (message) send_ack(n, net, f, now);
            else if (f->opt == ARISR_OPT_SYNC) sync_answer(n, net, f, now);
        }
    } else {
        n->stats.replay++;
        drop(n, kARISR_ERR_REPLAY, net, f);
        return false;
    }
    if (f->ack_req) remember(n, frame_hash(f) ^ 0x5A5A5A5Au);           /* one answer per attempt */
    return true;
}

/* ---- change of key --------------------------------------------------------- */

static void swap_keys(arisr_node_t *n)
{
    uint8_t *a = (uint8_t *)&n->nets[n->alt_for - 1], *b = (uint8_t *)&n->alt;
    for (size_t i = 0; i < sizeof n->alt; i++) { uint8_t x = a[i]; a[i] = b[i]; b[i] = x; }
}

static void change_key(arisr_node_t *n, uint8_t net, uint32_t now)
{
    swap_keys(n);
    memcpy(n->cfg.nets[net].key, n->nets[net].key, 16);
    n->alt_old = true;
    n->alt_until = now + ARISR_KEY_GRACE_MS;
    n->hello_at[net] = now + rnd(n, 3000);              /* spread it */
    event(n, ARISR_EVT_KEY, kARISR_OK, net, -1, NULL, NULL);
}

ARISR_ERR arisr_node_next_key(arisr_node_t *n, uint8_t net, const uint8_t key[16])
{
    if (net >= n->cfg.n_nets || n->nets[net].sec == ARISR_SEC_NONE) return kARISR_ERR_INVALID_ARGUMENT;
    if (n->alt_for && n->alt_for != net + 1 && !n->alt_old) return kARISR_ERR_NO_RESOURCES;    /* one change at a time */
    if (!memcmp(n->nets[net].key, key, 16)) return kARISR_OK;                                  /* already in use */
    arisr_net_init(&n->alt, n->nets[net].id, key);
    n->alt_for = (uint8_t)(net + 1);
    n->alt_old = n->alt_in_use = false;
    return kARISR_OK;
}

ARISR_ERR arisr_node_use_next_key(arisr_node_t *n, uint8_t net, uint32_t now)
{
    if (net >= n->cfg.n_nets || n->alt_for != net + 1 || n->alt_old) return kARISR_ERR_INVALID_ARGUMENT;
    change_key(n, net, now);
    return kARISR_OK;
}

static void rx_one(arisr_node_t *n, uint8_t net, uint8_t *buf, size_t len, int16_t rssi, int8_t snr, uint32_t now)
{
    arisr_frame_t f;
    uint8_t raw[ARISR_MTU];
    ARISR_ERR e;

    if (n->cfg.role == ARISR_ROLE_REPEATER) {
        e = arisr_frame_peek(&n->nets[net], buf, len, &f);
        if (e != kARISR_OK || f.ver != ARISR_VER_3) { drop(n, e ? e : kARISR_ERR_BAD_VERSION, net, NULL); return; }
        n->stats.rx++;
        event(n, ARISR_EVT_RX, kARISR_OK, net, -1, f.origin, &f);
        forward(n, net, &f, buf, len, now);
        return;
    }

    memcpy(raw, buf, len);                              /* decoding decrypts in place, relays need the original */
    e = arisr_frame_decode(&n->nets[net], buf, len, &f);
    if (e != kARISR_OK && n->alt_for == net + 1) {
        memcpy(buf, raw, len);
        if (arisr_frame_decode(&n->alt, buf, len, &f) == kARISR_OK && f.sec == ARISR_SEC_GCM) {
            e = kARISR_OK;
            if (n->alt_old) { swap_keys(n); n->alt_in_use = true; }     /* answer it with the key that it has */
            else change_key(n, net, now);
        }
    }
    if (e != kARISR_OK) {
        if (e == kARISR_ERR_AUTH) n->stats.auth_fail++;
        drop(n, e, net, NULL);
        return;
    }
    if (f.sec == ARISR_SEC_GCM && f.counter > n->clock && f.counter < COUNTER_SANE) n->clock = f.counter;
    hop_confirm(n, net, &f);
    if (same(f.origin, n->cfg.mac)) return;             /* echo of our own chunk */
    n->stats.rx++;
    event(n, ARISR_EVT_RX, kARISR_OK, net, -1, f.origin, &f);

    if (f.ver < ARISR_VER_3) {
        if (n->cfg.accept_legacy && f.opt == ARISR_OPT_DATA && for_me(n, &f)) reassemble(n, net, &f, now);
        else drop(n, kARISR_ERR_BAD_VERSION, net, &f);
        return;
    }

    if (f.opt == ARISR_OPT_HELLO) {
        arisr_peer_t *p = peer_find(n, net, f.origin);
        if (p && !ctr_fresh(p, f.counter)) { n->stats.replay++; drop(n, kARISR_ERR_REPLAY, net, &f); return; }
        if (f.relayed) return;                          /* neighbours only */
        ctr_mark(peer_get(n, net, f.origin, now), f.counter);
        peer_get(n, net, f.origin, now)->heard = now;
        on_hello(n, net, &f, rssi, snr, now);
        return;
    }

    bool mine = for_me(n, &f), only_me = same(f.dest, n->cfg.mac) && f.n_extra == 0;
    bool can_forward = n->cfg.relay || n->cfg.role == ARISR_ROLE_RELAY || n->cfg.role == ARISR_ROLE_COURIER;

    if (f.opt == ARISR_OPT_COURIER && is_bcast(f.dest)) {
        /* Only couriers look inside; everybody else just helps to spread it */
        mine = n->cfg.role == ARISR_ROLE_COURIER;
    }
    /* A relay has no user: it only takes orders, with their acknowledgements and questions */
    if (n->cfg.role == ARISR_ROLE_RELAY && f.opt != ARISR_OPT_ADMIN && f.opt != ARISR_OPT_ACK && f.opt != ARISR_OPT_SYNC) mine = false;
    if (mine && !accept(n, net, &f, raw, len, now)) return;
    if (!only_me && can_forward) forward(n, net, &f, raw, len, now);
}

void arisr_node_rx(arisr_node_t *n, uint8_t *buf, size_t len, int16_t rssi, int8_t snr, uint32_t now)
{
    if (len >= 12 && len <= ARISR_MTU)
        for (uint8_t i = 0; i < n->cfg.n_nets; i++)
            if (memcmp(buf, n->nets[i].id, 4) == 0) {
                rx_one(n, i, buf, len, rssi, snr, now);
                if (n->alt_in_use) { swap_keys(n); n->alt_in_use = false; }
                return;
            }
    n->stats.foreign++;                                 /* ghost node or noise: network isolation */
    event(n, ARISR_EVT_DROP, kARISR_ERR_NOT_SAME_ID, 0, -1, NULL, NULL);
}

/* ---- transmitter ----------------------------------------------------------- */

/* Token bucket sized so that no window of one hour exceeds the duty cycle:
 * a burst, see duty_cap(), plus a refill during the hour with the rest. */
static void duty_refill(arisr_node_t *n, uint8_t net, uint32_t now)
{
    int k = band_of(n, net);
    uint32_t dt = now - n->duty_at[k], cap = duty_cap(n, k);                                /* us */
    uint64_t add = (uint64_t)dt * (HOUR_US(duty_of(n, net)) - cap) / 3600000u;
    n->duty_at[k] = now;
    n->duty_us[k] = add > cap - n->duty_us[k] ? cap : n->duty_us[k] + (uint32_t)add;
}

static void air_run(arisr_node_t *n, uint32_t now)
{
    int best = -1;
    if (n->on_air >= 0) {
        if (!DUE(n->on_air_until, now)) return;
        arisr_node_tx_done(n, now);                     /* the radio never reported: do not hang */
    }
    for (int i = 0; i < ARISR_AIRQ; i++)
        if (n->air[i].used && DUE(n->air[i].at, now) && DUE(n->hold_until[link_of(n, n->air[i].net)], now) && (best < 0 || LATER(n->air[best].at, n->air[i].at))) best = i;
    if (best < 0) return;

    arisr_air_t *a = &n->air[best];
    if (a->sent >= HOP_SENDS) {                         /* nobody took it over */
        uint8_t next[6], net = a->net;
        arisr_peer_t *p = peer_find(n, net, a->next);
        memcpy(next, a->next, 6);
        bool silent = p && p->role == ARISR_ROLE_RELAY && !hop_owed(n, a);
        hop_salvage(n, a, now);
        if (p && !silent && ++p->hop_fail >= 2) { p->hop_fail = 0; link_broken(n, net, next, now); }
        return;
    }
    uint32_t us = airtime_us(&n->cfg, a->net, a->len), *hold = &n->hold_until[link_of(n, a->net)];
    int band = band_of(n, a->net);
    if (duty_limited(n, a->net)) {
        duty_refill(n, a->net, now);
        if (n->duty_us[band] < us) {
            *hold = now + (uint32_t)((uint64_t)(us - n->duty_us[band]) * 3600000u / (HOUR_US(duty_of(n, a->net)) - duty_cap(n, band))) + 1;
            return;
        }
    }
    if (n->ops->channel_busy && n->ops->channel_busy(n->ctx, a->net)) {
        *hold = now + 5 + rnd(n, airtime_ms(n, a->net, 80));
        return;
    }
    if (!n->ops->radio_send(n->ctx, a->net, a->buf, a->len)) {
        *hold = now + 20;
        return;
    }
    if (duty_limited(n, a->net)) n->duty_us[band] -= us;
    n->on_air = best;
    n->on_air_until = now + us / 1000 + 500;
    n->stats.tx++;
    n->stats.airtime_ms += us / 1000;
    arisr_frame_t f;
    if (n->ops->on_event && arisr_frame_peek(&n->nets[a->net], a->buf, a->len, &f) == kARISR_OK)
        event(n, ARISR_EVT_TX, kARISR_OK, a->net, -1, f.has_next ? f.next : f.dest, &f);
}

void arisr_node_tx_done(arisr_node_t *n, uint32_t now)
{
    if (n->on_air < 0) return;
    arisr_air_t *a = &n->air[n->on_air];
    n->on_air = -1;
    a->used = a->confirm;
    a->sent++;
    a->at = now + hop_rto(n, a->net, a->len);
    n->hold_until[link_of(n, a->net)] = now + 3 + rnd(n, 12);               /* let the others talk */
    if (a->tx_slot < 0) return;
    arisr_tx_t *t = &n->tx[a->tx_slot];
    a->tx_slot = -1;
    if (!t->used || t->state != TX_QUEUED) return;
    if (t->ack_req) {
        t->state = TX_WAIT_ACK;
        t->sent_at = now;
        t->deadline = now + (t->courier && t->tries >= 3 ? custody_pause(n, t) : rto(n, t, a->len, now));
    } else {
        tx_next_chunk(n, t, now);
        /* without acknowledgements, give relays the time to clear the channel */
        if (t->used) t->deadline = now + airtime_ms(n, a->net, a->len) * 3;
    }
}

uint32_t arisr_node_poll(arisr_node_t *n, uint32_t now)
{
    for (int i = 0; i < 2; i++) keep_past(&n->hold_until[i], now);
    for (int i = 0; i < ARISR_MAX_PEERS; i++) if (n->peers[i].used && n->peers[i].route_until) {
        keep_past(&n->peers[i].route_until, now);
        if (!n->peers[i].route_until) n->peers[i].route_until = 1;
        if (n->peers[i].lapsed || n->peers[i].metric >= ARISR_METRIC_INF || LATER(n->peers[i].route_until, now)) continue;
        n->peers[i].lapsed = true;                      /* nobody has heard of it for too long */
        event(n, ARISR_EVT_ROUTE, kARISR_OK, n->peers[i].net, -1, n->peers[i].mac, NULL);
    }
    for (int i = 0; i < ARISR_RX_SLOTS; i++) if (n->rx[i].used && now - n->rx[i].touched > rx_life(n, n->rx[i].net)) n->rx[i].used = false;
    if (n->alt_for && n->alt_old && DUE(n->alt_until, now)) { memset(&n->alt, 0, sizeof n->alt); n->alt_for = 0; }
    if (n->cfg.role != ARISR_ROLE_REPEATER)
        for (uint8_t i = 0; i < n->cfg.n_nets; i++)
            if (DUE(n->hello_at[i], now)) {
                send_hello(n, i, n->hello_urgent ? HELLO_REQUEST : HELLO_BEACON, now);
                n->hello_last[i] = now;
                n->hello_at[i] = now + hello_period(n, i) - hello_period(n, i) / 10 + rnd(n, hello_period(n, i) / 5);
                if (i + 1 == n->cfg.n_nets) n->hello_urgent = false;
            }
    for (int i = 0; i < ARISR_TX_SLOTS; i++) if (n->tx[i].used) tx_run(n, i, now);
    air_run(n, now);

    uint32_t next = now + 1000;
#define SOONER(t) do { if (LATER(next, (t))) next = (t); } while (0)
    for (int i = 0; i < n->cfg.n_nets && n->cfg.role != ARISR_ROLE_REPEATER; i++) SOONER(n->hello_at[i]);
    for (int i = 0; i < ARISR_TX_SLOTS; i++) if (n->tx[i].used && n->tx[i].state != TX_QUEUED) SOONER(n->tx[i].deadline);
    if (n->on_air >= 0) SOONER(n->on_air_until);
    else for (int i = 0; i < ARISR_AIRQ; i++)
        if (n->air[i].used) {
            uint32_t hold = n->hold_until[link_of(n, n->air[i].net)];
            SOONER(LATER(hold, n->air[i].at) ? hold : n->air[i].at);
        }
#undef SOONER
    return LATER(next, now) ? next - now : 1;
}

ARISR_ERR arisr_node_init(arisr_node_t *n, const arisr_node_cfg_t *cfg, const arisr_ops_t *ops, void *ctx,
                          uint32_t counter, uint32_t now)
{
    if (!cfg->n_nets || cfg->n_nets > ARISR_MAX_NETS || !ops->radio_send || !ops->random || !ops->reserve_counters ||
        !ops->on_message || !airtime_us(cfg, 0, 10) || !airtime_us(cfg, 1, 10))
        return kARISR_ERR_INVALID_ARGUMENT;
    if (is_bcast(cfg->mac) || (cfg->mac[0] & 1)) return kARISR_ERR_NULL_ORIGIN;         /* must be unicast */
    if (cfg->role == ARISR_ROLE_COURIER && cfg->n_nets < 2) return kARISR_ERR_ROLE;
    memset(n, 0, sizeof *n);
    n->cfg = *cfg;
    if (!n->cfg.hello_ms) n->cfg.hello_ms = 60000;
    n->ops = ops;
    n->ctx = ctx;
    n->on_air = -1;
    n->counter = n->counter_limit = n->floor = counter ? counter : 1;
    for (uint8_t i = 0; i < 2; i++) {
        n->duty_at[i] = n->hold_until[i] = now;
        uint32_t cap = duty_cap(n, i), one = airtime_us(cfg, i, ARISR_MTU);
        n->duty_us[i] = one < cap ? one : cap;          /* not the whole burst: who restarts often would use it each time */
    }
    n->next_id = (uint8_t)(ops->random(ctx) & 127);
    n->hello_urgent = true;
    for (int i = 0; i < cfg->n_nets; i++) {
        arisr_net_init(&n->nets[i], cfg->nets[i].id, cfg->nets[i].is_public ? NULL : cfg->nets[i].key);
        n->hello_at[i] = now + rnd(n, 1000);
        n->hello_last[i] = now - n->cfg.hello_ms;
    }
    return kARISR_OK;
}
