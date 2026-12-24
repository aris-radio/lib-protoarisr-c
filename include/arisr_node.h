/*
 * Copyright (C) 2025-2026 - ARIS Alliance
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
/**
 * @file arisr_node.h
 * @brief ARISR network layer: discovery, routing, reliable delivery, roles.
 *
 * Portable and free of dynamic memory. The caller owns the clock and the radio:
 *
 *   - call arisr_node_rx() with every received LoRa packet,
 *   - call arisr_node_tx_done() when a packet handed to ops.radio_send() left the antenna,
 *   - call arisr_node_poll() at least when the time it returned has elapsed.
 *
 * Nothing here is reentrant: call everything from the same context, never from an ISR.
 */
#ifndef ARISR_NODE_H
#define ARISR_NODE_H

#include "arisr_frame.h"
#include "arisr_region.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Memory footprint. The defaults fit an STM32F103C8 (20 KB of RAM). */
#ifndef ARISR_MAX_NETS
#define ARISR_MAX_NETS   2
#endif
#ifndef ARISR_MAX_PEERS
#define ARISR_MAX_PEERS  24
#endif
#ifndef ARISR_MAX_MSG
#define ARISR_MAX_MSG    2048
#endif
#ifndef ARISR_TX_SLOTS
#define ARISR_TX_SLOTS   2
#endif
#ifndef ARISR_RX_SLOTS
#define ARISR_RX_SLOTS   2
#endif
#ifndef ARISR_AIRQ
#define ARISR_AIRQ       6
#endif
#define ARISR_COUNTER_BLOCK 1024u  /* counters of each ops.reserve_counters: one write to flash each, years of life even in a network that never rests */
#ifndef ARISR_SEEN
#define ARISR_SEEN       48
#endif

#ifndef ARISR_KEY_GRACE_MS
#define ARISR_KEY_GRACE_MS 3600000u
#endif
/* How long a node or a courier keeps trying to hand over a message that travels between networks */
#ifndef ARISR_CUSTODY_MS
#define ARISR_CUSTODY_MS (24u * 3600u * 1000u)
#endif

#define ARISR_TTL_DEFAULT  7
#define ARISR_METRIC_INF   64
#define ARISR_MAX_ATTEMPTS 6
#define ARISR_MAX_DESTS    (1 + ARISR_MAX_EXTRA)

typedef enum {
    ARISR_ROLE_NODE,           /* active: origin, destination and, if cfg.relay, relay */
    ARISR_ROLE_RELAY,          /* passive: routes and forwards, never originates user data */
    ARISR_ROLE_REPEATER,       /* passive: repeats valid chunks of its network, no routing, no key use */
    ARISR_ROLE_COURIER         /* active node that also moves messages between its two networks */
} arisr_role_t;

typedef struct {
    uint8_t id[4];
    uint8_t key[16];
    bool    is_public;         /* no key: clear text, only CRC */
} arisr_net_cfg_t;

/** How one network is carried through the air. */
typedef struct {
    uint8_t  sf, cr;
    uint32_t bw_hz;
    uint16_t duty_permille;    /* 0 or 1000 = unlimited */
    const arisr_phy_t *phy;    /* NULL = LoRa with the sf, bw_hz and cr above */
    bool     own_band;         /* only in link_b: another band by law, so its duty cycle is counted apart */
} arisr_link_t;

typedef struct {
    uint8_t  mac[6];
    arisr_role_t role;
    bool     relay;            /* active nodes: also forward other nodes' chunks */
    bool     accept_legacy;    /* deliver v1/v2 chunks (unauthenticated!) */
    uint8_t  n_nets;
    arisr_net_cfg_t nets[ARISR_MAX_NETS];
    int32_t  lat_e7, lon_e7;   /* 0,0 = unknown */
    uint32_t hello_ms;         /* 0 = 60 s */
    uint8_t  sf, cr;
    uint32_t bw_hz;
    uint16_t duty_permille;    /* 0 or 1000 = unlimited */
    const arisr_phy_t *phy;    /* NULL = LoRa with the sf, bw_hz and cr above */
    const arisr_link_t *link_b;/* NULL = both networks alike. If not, the second one has a radio of its own, with this. Must outlive the node */
} arisr_node_cfg_t;

typedef struct {
    uint8_t  net;              /* index in cfg.nets */
    uint8_t  origin[6], dest[6];
    uint8_t  origin_net[4];    /* differs from the local network if a courier brought it */
    bool     authenticated;
    bool     typed;            /* sent with ARISR_SEND_TYPED: `type` says how to read the data */
    uint16_t type;             /* ARISR_TYPE_* */
    bool     admin;            /* sent with ARISR_SEND_ADMIN: for the module, not for its user */
    uint8_t  hops;
    const uint8_t *data;
    uint16_t len;
} arisr_msg_t;

typedef enum {
    ARISR_EVT_TX, ARISR_EVT_RX, ARISR_EVT_DROP, ARISR_EVT_FORWARD, ARISR_EVT_DELIVERED,
    ARISR_EVT_ACKED, ARISR_EVT_RETRY, ARISR_EVT_SENT, ARISR_EVT_FAILED, ARISR_EVT_PEER, ARISR_EVT_ROUTE,
    ARISR_EVT_COURIER,
    ARISR_EVT_KEY              /* the network has moved to the next key: store it as the current one */
} arisr_evt_type_t;

typedef struct {
    arisr_evt_type_t type;
    ARISR_ERR err;             /* DROP / FAILED: reason */
    uint8_t   net;
    int       handle;          /* SENT / FAILED: value returned by the send function */
    uint8_t   mac[6];          /* peer concerned */
    const arisr_frame_t *frame;/* may be NULL */
} arisr_evt_t;

typedef struct {
    bool     (*radio_send)(void *ctx, uint8_t net, const uint8_t *buf, size_t len);
    bool     (*channel_busy)(void *ctx, uint8_t net);                /* optional: CAD */
    uint32_t (*random)(void *ctx);
    /* Must persist `limit` before returning true. Frame counters below it may then be used.
     * On boot pass the persisted value as `counter`: a counter is never used twice. */
    bool     (*reserve_counters)(void *ctx, uint32_t limit);
    void     (*on_message)(void *ctx, const arisr_msg_t *msg);
    void     (*on_event)(void *ctx, const arisr_evt_t *evt);         /* optional */
} arisr_ops_t;

typedef struct {
    bool     used, neighbour, authenticated;
    bool     news;             /* changed since we last announced it */
    uint8_t  net, role, metric, seqno;
    uint8_t  mac[6], next[6];
    uint8_t  hop_fail;         /* consecutive chunks this neighbour did not take over */
    int8_t   snr;              /* smoothed; missed beacons lower it */
    int16_t  rssi;
    int32_t  lat_e7, lon_e7;
    uint32_t heard, hello, route_until;
    uint32_t srtt, rttvar;     /* 0 = no sample yet */
    uint32_t ctr_top;          /* replay window */
    uint64_t ctr_mask;
    bool     synced;           /* the window starts at a counter proved to be recent: its messages can be accepted */
    uint8_t  ask_try;
    bool     lapsed;           /* its route ran out, and it was already told */
    uint8_t  distrust;         /* added to the cost of the link: we hear it, but it did not take what we gave it */
    uint32_t ask_ctr, ask_at;  /* question on its way, 0 = none */
} arisr_peer_t;

typedef struct {
    bool     used, courier, ack_req, urgent, broadcast;
    bool     avoid;            /* the next hop did not take it: the next attempt is a flood */
    bool     no_rtt;           /* the destination had to ask first: its answer says nothing about the path */
    uint8_t  state, net, id, seq, n_dest, attempt, acked;
    uint8_t  dest[ARISR_MAX_DESTS][6];
    uint16_t acked_mask, len;
    int      handle;
    uint32_t counter, sent_at, deadline, since;
    uint8_t  opt;
    uint16_t tries;            /* of a courier message: not limited to ARISR_MAX_ATTEMPTS */
    uint8_t  data[ARISR_MAX_MSG];
} arisr_tx_t;

typedef struct {
    bool     used;
    uint8_t  net, id, opt, last;
    uint8_t  origin[6], dest[6];
    uint16_t chunk, len;
    uint64_t have;
    uint32_t touched;
    uint8_t  data[ARISR_MAX_MSG];
} arisr_rx_t;

typedef struct {
    bool     used, flood;
    bool     confirm;          /* repeat until the next hop is heard passing it on */
    uint8_t  net, dups, sent;
    uint8_t  next[6];
    int8_t   tx_slot;          /* message slot waiting for this chunk, -1 if none */
    uint16_t len;
    uint32_t at, seen;
    uint8_t  buf[ARISR_MTU];
} arisr_air_t;

typedef struct {
    uint32_t tx, rx, forwarded, delivered, retries, failed, dropped, foreign, auth_fail, replay, airtime_ms;
} arisr_stats_t;

typedef struct {
    arisr_node_cfg_t cfg;
    const arisr_ops_t *ops;
    void *ctx;
    arisr_net_t  nets[ARISR_MAX_NETS];
    arisr_net_t  alt;          /* another key of nets[alt_for - 1]: the next one or, after the change, the previous one */
    uint8_t      alt_for;      /* 0 = none */
    bool         alt_old, alt_in_use;
    uint32_t     alt_until;    /* the previous key is forgotten */
    arisr_peer_t peers[ARISR_MAX_PEERS];
    arisr_tx_t   tx[ARISR_TX_SLOTS];
    arisr_rx_t   rx[ARISR_RX_SLOTS];
    arisr_air_t  air[ARISR_AIRQ];
    uint32_t seen[ARISR_SEEN];
    uint32_t brought[16];      /* messages of couriers already delivered: not mixed with the traffic, which would push them out */
    uint8_t  brought_at;
    struct { uint32_t ctr, at; } sent[8];              /* our last messages, for whoever asks */
    uint8_t  sent_at;
    struct { bool used; uint8_t net; uint16_t len; uint32_t at; uint8_t buf[ARISR_MTU]; } held;    /* waiting for an answer */
    uint8_t  seen_at;
    uint8_t  next_id, seqno;
    int      next_handle;
    int      on_air;           /* index in air[], -1 = radio idle */
    uint32_t on_air_until;
    uint32_t counter, counter_limit;
    uint32_t clock;            /* highest counter heard: ours follow it */
    uint32_t floor;            /* what we may have accepted and forgotten is below */
    uint32_t hello_at[ARISR_MAX_NETS], hello_last[ARISR_MAX_NETS];
    bool     hello_urgent;
    uint8_t  hello_from, hello_rounds;                 /* next route to announce; beacons to announce them all */
    uint32_t hello_gap[ARISR_MAX_NETS];                /* least time between beacons allowed by the duty cycle */
    uint32_t duty_us[2], duty_at[2], hold_until[2];    /* of each band; of each radio */
    arisr_stats_t stats;
} arisr_node_t;

/** counter: value persisted by ops.reserve_counters in the previous boot, 0 the first time. */
ARISR_ERR arisr_node_init(arisr_node_t *n, const arisr_node_cfg_t *cfg, const arisr_ops_t *ops, void *ctx,
                          uint32_t counter, uint32_t now);

enum { ARISR_SEND_RELIABLE = 1, ARISR_SEND_URGENT = 2 /* reliable towards every destination */,
       ARISR_SEND_ADMIN = 4 /* one chunk between modules: also reaches relays */,
       ARISR_SEND_TYPED = 8 /* the first two bytes of the data are its type */ };

/* Types: 1 to 0x00FF belong to the standard, 0x0100 to 0xFEFF are given to manufacturers, 0xFF00 and above are free for experiments */
enum { ARISR_TYPE_MEASURES = 1, ARISR_TYPE_COMMANDS = 2, ARISR_TYPE_MAKER = 0x0100, ARISR_TYPE_EXPERIMENT = 0xFF00 };

/**
 * Queues a message. dests is an array of n_dest MAC addresses; FF:FF:FF:FF:FF:FF broadcasts.
 * Returns a handle >= 0 (reported later in SENT/FAILED) or -(ARISR_ERR).
 */
int arisr_node_send(arisr_node_t *n, uint8_t net, const uint8_t (*dests)[6], uint8_t n_dest,
                    const uint8_t *data, uint16_t len, uint8_t flags, uint32_t now);

/** Sends to a node of another network through any courier in range (custody transfer). */
int arisr_node_send_courier(arisr_node_t *n, uint8_t net, const uint8_t dst_net[4], const uint8_t dest[6],
                            const uint8_t *data, uint16_t len, uint32_t now);

/**
 * Change of key without stopping the network. Every node gets the next key with arisr_node_next_key() and goes on using the
 * current one. Then one of them calls arisr_node_use_next_key(): the others change as soon as they hear it (ARISR_EVT_KEY) and
 * still understand the previous key for ARISR_KEY_GRACE_MS. A repeater has to be configured again: it does not receive messages.
 */
ARISR_ERR arisr_node_next_key(arisr_node_t *n, uint8_t net, const uint8_t key[16]);
ARISR_ERR arisr_node_use_next_key(arisr_node_t *n, uint8_t net, uint32_t now);

/** buf is modified (decrypted in place). */
void arisr_node_rx(arisr_node_t *n, uint8_t *buf, size_t len, int16_t rssi, int8_t snr, uint32_t now);
void arisr_node_tx_done(arisr_node_t *n, uint32_t now);

/** Runs timers and the transmit queue. Returns the milliseconds until it has work again. */
uint32_t arisr_node_poll(arisr_node_t *n, uint32_t now);

/** Route lookup, NULL if there is none. */
const arisr_peer_t *arisr_node_route(const arisr_node_t *n, uint8_t net, const uint8_t mac[6], uint32_t now);

extern const uint8_t ARISR_BROADCAST[6];

#ifdef __cplusplus
}
#endif
#endif
