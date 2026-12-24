/*
 * Copyright (C) 2025-2026 - ARIS Alliance
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
/**
 * @file arisr_sim.h
 * @brief Discrete event simulator: many real arisr_node_t sharing one LoRa channel.
 *
 * The protocol code is exactly the one that runs in the firmware. Only the radio is a
 * model: log-distance path loss, thermal noise, per packet fading, half duplex, collisions
 * with 6 dB capture effect and channel activity detection.
 */
#ifndef ARISR_SIM_H
#define ARISR_SIM_H
#ifndef ARISR_MAX_PEERS
#define ARISR_MAX_PEERS 128         /* nodes with plenty of RAM, as the STM32F4 module */
#endif
#include "arisr_node.h"

#ifndef SIM_MAX_NODES
#define SIM_MAX_NODES 128
#endif
#define SIM_EVENTS 1024

/* All int32 so that JavaScript can read it as an Int32Array */
typedef struct {
    int32_t t, type, node, peer, net, handle, err, opt, seq, id, ttl, attempt, snr, len;
    uint8_t raw[256];
} sim_event_t;                         /* type: arisr_evt_type_t, or SIM_EVT_* */

enum { SIM_EVT_TX_START = 100, SIM_EVT_TX_END, SIM_EVT_COLLISION, SIM_EVT_MESSAGE };

void     sim_reset(uint32_t seed, int sf /* 0 = FSK */, int region, int path_loss_x100, int hello_ms);
int      sim_add(int x_m, int y_m, int role, int net_a, int net_b, int relay);
void     sim_move(int node, int x_m, int y_m);
void     sim_deafen(int from, int to);             /* `to` does not hear `from` any more, in that direction only. -1, -1 = undo */
void     sim_power(int node, int on);              /* switching on reboots the node */
int      sim_send(int from, int to, const uint8_t *data, int len, int flags);   /* to = -1: broadcast */
int      sim_send_multi(int from, const int32_t *to, int n, const uint8_t *data, int len, int flags);
int      sim_send_courier(int from, int to, int dst_net, const uint8_t *data, int len);
void     sim_step(int ms);
int      sim_now(void);
int      sim_range_m(void);                        /* distance at which the mean SNR hits the floor */
int      sim_event_count(void);                    /* total since reset; the ring keeps SIM_EVENTS */
sim_event_t *sim_event(int index);
int      sim_route_next(int node, int dst);        /* -1: no route */
int      sim_route_metric(int node, int dst);
int      sim_stat(int node, int which);            /* index in arisr_stats_t */
int      sim_srtt(int node, int dst);
void     sim_inject(int node, const uint8_t *raw, int len);   /* attacker: deliver raw bytes */
uint32_t sim_hash(const uint8_t *data, int len);              /* SIM_EVT_MESSAGE carries it in id */
arisr_node_t *sim_node(int node);
#endif
