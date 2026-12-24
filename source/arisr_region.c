/*
 * Copyright (C) 2025-2026 - ARIS Alliance
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stddef.h>
#include "arisr_region.h"

static const arisr_region_t regions[ARISR_REGIONS] = {
    /* name     freq        bw      sf cr eirp duty dwell */
    { "EU868", 868300000u, 125000u, 7, 5, 14,   10,   0 },   /* ETSI EN 300 220 band 868.0-868.6, 1 % */
    { "EU433", 433575000u, 125000u, 7, 5, 10,  100,   0 },   /* 433.05-434.79, 10 % */
    { "US915", 914200000u, 500000u, 7, 5, 20, 1000,   0 },   /* FCC 15.247 digital modulation: BW >= 500 kHz */
    { "AU915", 921400000u, 500000u, 7, 5, 20, 1000,   0 },
    { "AS923", 923200000u, 125000u, 7, 5, 13,   10, 400 },
    { "IN865", 865402500u, 125000u, 7, 5, 20, 1000,   0 },
    { "KR920", 922100000u, 125000u, 7, 5, 10, 1000,   0 },   /* listen before talk required */
    { "EU869", 869525000u, 125000u, 9, 5, 27,  100,   0 },   /* EN 300 220 band 869.4-869.65: 500 mW ERP, 10 %. For orders from afar */
};

const arisr_region_t *arisr_region(uint8_t id)
{
    return id < ARISR_REGIONS ? &regions[id] : NULL;
}

uint32_t arisr_airtime_us(uint8_t sf, uint32_t bw_hz, uint8_t cr, uint16_t len)
{
    if (sf < 6 || sf > 12 || bw_hz == 0 || cr < 5 || cr > 8) return 0;
    uint32_t sym_us = (uint32_t)(((uint64_t)1000000u << sf) / bw_hz);
    int ldro = sym_us > 16000;
    int32_t num = 8 * (int32_t)len - 4 * sf + 28 + 16;
    int32_t den = 4 * (sf - 2 * ldro);
    uint32_t n = 8;
    if (num > 0) n += (uint32_t)((num + den - 1) / den) * cr;
    return sym_us * 12 + sym_us / 4 + n * sym_us;            /* 8 + 4.25 preamble symbols */
}

static uint32_t fsk50_us(uint16_t len) { return (5u + 4 + 1 + len + 2) * 160u; }
const arisr_phy_t arisr_phy_fsk50 = { "FSK50", fsk50_us, 8 * 4 };

int16_t arisr_snr_floor_q4(uint8_t sf)
{
    return (int16_t)(-20 - 10 * (sf - 6));                   /* -5 dB at SF6, 2.5 dB per step */
}
