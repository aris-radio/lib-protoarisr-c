/*
 * Copyright (C) 2025-2026 - ARIS Alliance
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
/**
 * @file arisr_frame.h
 * @brief ARISR chunk codec without dynamic memory. Encodes v3, decodes v1/v2/v3.
 *
 * On-air layout (identical outer structure in every version):
 *
 *   ID(4) ARIS(4) CTRL(4) O(6) D(6) X(6*DEST) [R(6)] [CTRL2(4)] CRCH(2) [DATA CRCD(2)] ID(4)
 *
 * v3 always sets MH and FEAT and gives a meaning to the 21 bits that v1 left reserved:
 *
 *   CTRL2: DL(8) FEAT NEG FREQ | SEC(3) TTL(4) ATT(3) URG NHP PAD(3) RES(6)
 *   DATA : [NEXT(6) if NHP] CTR(4) payload [TAG(8) if SEC=GCM] zero padding(PAD)
 */
#ifndef ARISR_FRAME_H
#define ARISR_FRAME_H

#include <stdbool.h>
#include "arisr_sec.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef ARISR_MAX_EXTRA
#define ARISR_MAX_EXTRA 8            /* additional destinations handled per chunk */
#endif
#define ARISR_MTU      255           /* SX1276 LoRa FIFO payload */
#define ARISR_VER_3    3
#define ARISR_SEQ_MAX  63

enum { ARISR_OPT_DATA = 0, ARISR_OPT_ACK = 1, ARISR_OPT_HELLO = 2, ARISR_OPT_COURIER = 3, ARISR_OPT_SYNC = 4, ARISR_OPT_ADMIN = 5, ARISR_OPT_TYPED = 6 };

typedef struct {
    uint8_t  ver, opt, seq, id;
    bool     ack_req;                /* RET: sender retransmits until acknowledged */
    bool     more;                   /* MD */
    bool     relayed;                /* FROM: relay[] is valid */
    bool     has_next;               /* NHP: next[] is valid */
    bool     urgent;                 /* URG: every destination must acknowledge */
    bool     neg, freq;              /* v1 bits, carried untouched */
    uint8_t  sec, ttl, attempt;
    uint8_t  origin[6], dest[6], relay[6], next[6];
    uint8_t  n_extra;                /* DEST: destinations besides dest[] */
    uint8_t  extra[ARISR_MAX_EXTRA][6];
    uint32_t counter;
    const uint8_t *payload;
    uint16_t len;
} arisr_frame_t;

/** Largest payload that fits in one v3 chunk, relays included. */
size_t arisr_frame_capacity(uint8_t n_extra);

/** Encodes a v3 chunk. Returns its size or 0 if the arguments do not fit. */
size_t arisr_frame_encode(const arisr_net_t *net, const arisr_frame_t *f, uint8_t *out, size_t cap);

/**
 * Checks and decodes a chunk. Decryption happens in place, f->payload points into buf.
 * Nothing in buf is trusted: every size is checked against len first.
 */
ARISR_ERR arisr_frame_decode(const arisr_net_t *net, uint8_t *buf, size_t len, arisr_frame_t *f);

/** Structure, ID, signature and header CRC only: what a repeater needs. buf is not modified. */
ARISR_ERR arisr_frame_peek(const arisr_net_t *net, const uint8_t *buf, size_t len, arisr_frame_t *f);

/**
 * Rewrites the per-hop fields (R, TTL, NEXT) of an encoded v3 chunk without touching
 * the end-to-end protected ones. next may be NULL (flooding). Returns the new size or 0.
 */
size_t arisr_frame_forward(const arisr_net_t *net, const uint8_t *in, size_t len, const uint8_t relay[6],
                           const uint8_t *next, uint8_t ttl, uint8_t *out, size_t cap);

#ifdef __cplusplus
}
#endif
#endif
