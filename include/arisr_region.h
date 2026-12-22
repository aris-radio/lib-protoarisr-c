/*
 * Copyright (C) 2025-2026 - ARIS Alliance
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
/**
 * @file arisr_region.h
 * @brief Channel plans per regulatory region and LoRa time on air.
 *
 * The table is a conservative starting point, not legal advice: check the rules in
 * force where the device is operated before transmitting.
 */
#ifndef ARISR_REGION_H
#define ARISR_REGION_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *name;
    uint32_t freq_hz;
    uint32_t bw_hz;
    uint8_t  sf;               /* default spreading factor */
    uint8_t  cr;               /* 5..8 = 4/5..4/8 */
    int8_t   eirp_dbm;         /* transmit power limit used by the firmware */
    uint16_t duty_permille;    /* 1000 = no duty cycle limit */
    uint16_t dwell_ms;         /* 0 = no limit per transmission */
} arisr_region_t;

enum { ARISR_EU868, ARISR_EU433, ARISR_US915, ARISR_AU915, ARISR_AS923, ARISR_IN865, ARISR_KR920, ARISR_REGIONS };

const arisr_region_t *arisr_region(uint8_t id);     /* NULL if unknown */

/** LoRa time on air in microseconds (explicit header, CRC on, 8 symbol preamble). */
uint32_t arisr_airtime_us(uint8_t sf, uint32_t bw_hz, uint8_t cr, uint16_t len);

/** Minimum SNR to demodulate a spreading factor, in quarter dB (SX1276 datasheet). */
int16_t arisr_snr_floor_q4(uint8_t sf);

#ifdef __cplusplus
}
#endif
#endif
