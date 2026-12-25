/*
 * Copyright (C) 2025-2026 - ARIS Alliance
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
/* A node of this library for the examiner in documentation/conformance: chunks and orders are lines of text.
 *
 *   conformance_device [speed] [norelay]
 */
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "arisr_node.h"

static const uint8_t MAC[6] = {0x02, 0x41, 0x52, 0x49, 0x00, 0x02};
static arisr_node_t node;
static uint32_t stored, speed = 1, air_until;       /* `stored` is the permanent memory: a restart does not touch it */
static uint8_t  air[ARISR_MTU];
static size_t   air_len;

static uint32_t now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint32_t)(((uint64_t)t.tv_sec * 1000000u + (uint64_t)t.tv_nsec / 1000u) * speed / 1000u);
}

static void hex(const uint8_t *b, size_t n) { while (n--) printf("%02x", *b++); }

static bool radio_send(void *ctx, uint8_t net, const uint8_t *buf, size_t len)
{
    (void)ctx; (void)net;
    memcpy(air, buf, len);
    air_len = len;
    air_until = now_ms() + arisr_airtime_us(7, 125000, 5, (uint16_t)len) / 1000 + 1;
    return true;
}
static uint32_t rnd(void *ctx) { (void)ctx; return (uint32_t)random(); }
static bool reserve(void *ctx, uint32_t limit) { (void)ctx; stored = limit; return true; }
static void on_message(void *ctx, const arisr_msg_t *m)
{
    (void)ctx;
    printf("got "); hex(m->origin, 6); printf(" "); hex(m->data, m->len); printf("\n");
}
static const arisr_ops_t OPS = { .radio_send = radio_send, .random = rnd, .reserve_counters = reserve, .on_message = on_message };

int main(int argc, char **argv)
{
    static char line[8192];
    static uint8_t b[4096];
    size_t have = 0;
    arisr_node_cfg_t cfg = { .role = ARISR_ROLE_NODE, .relay = argc < 3, .n_nets = 1, .sf = 7, .cr = 5, .bw_hz = 125000 };
    if (argc > 1) speed = (uint32_t)atoi(argv[1]);
    srandom((unsigned)time(NULL));
    memcpy(cfg.mac, MAC, 6);
    memcpy(cfg.nets[0].id, "\xa1\x15\x00\x01", 4);
    for (int i = 0; i < 16; i++) cfg.nets[0].key[i] = (uint8_t)(i * 0x11);
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("can got send restart\n");
    arisr_node_init(&node, &cfg, &OPS, NULL, stored, now_ms());
    for (;;) {
        struct pollfd p = { .fd = 0, .events = POLLIN };
        if (air_len && (int32_t)(now_ms() - air_until) >= 0) {
            printf("air "); hex(air, air_len); printf("\n");
            air_len = 0;
            arisr_node_tx_done(&node, now_ms());
        }
        arisr_node_poll(&node, now_ms());
        /* a radio that is transmitting does not hear: what comes waits outside */
        if (air_len) { usleep(200); continue; }
        char *end = memchr(line, '\n', have);
        if (!end) {
            if (poll(&p, 1, 1) <= 0) continue;
            ssize_t n = read(0, line + have, sizeof line - have);
            if (n <= 0) return 0;
            have += (size_t)n;
            continue;
        }
        *end = 0;
        char *s = strrchr(line, ' ');
        size_t n = 0;
        for (s = s ? s + 1 : line; n < sizeof b && sscanf(s + 2 * n, "%2hhx", &b[n]) == 1; n++) { }
        if (!strncmp(line, "air ", 4)) {
            uint8_t *exact = malloc(n ? n : 1);     /* so that the sanitizer sees one byte too many */
            memcpy(exact, b, n);
            arisr_node_rx(&node, exact, n, -60, 9, now_ms());
            free(exact);
        } else if (!strncmp(line, "send ", 5)) {
            uint8_t to[1][6];
            sscanf(line + 5, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx", &to[0][0], &to[0][1], &to[0][2], &to[0][3], &to[0][4], &to[0][5]);
            arisr_node_send(&node, 0, (const uint8_t (*)[6])to, 1, b, (uint16_t)n, ARISR_SEND_RELIABLE, now_ms());
        } else if (!strcmp(line, "restart")) {
            air_len = 0;
            arisr_node_init(&node, &cfg, &OPS, NULL, stored, now_ms());
        }
        have -= (size_t)(end + 1 - line);
        memmove(line, end + 1, have);
    }
}
