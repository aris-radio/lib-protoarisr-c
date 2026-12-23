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

enum { ARISR_EU868, ARISR_EU433, ARISR_US915, ARISR_AU915, ARISR_AS923, ARISR_IN865, ARISR_KR920, ARISR_EU869, ARISR_REGIONS };

const arisr_region_t *arisr_region(uint8_t id);     /* NULL if unknown */

/** LoRa time on air in microseconds (explicit header, CRC on, 8 symbol preamble). */
uint32_t arisr_airtime_us(uint8_t sf, uint32_t bw_hz, uint8_t cr, uint16_t len);

/**
 * What the network layer needs to know about a radio that is not LoRa. Everything else (sending, receiving, listening before
 * talking) goes through arisr_ops_t, so a new radio needs one of these and a driver.
 */
typedef struct {
    const char *name;
    uint32_t (*airtime_us)(uint16_t len);   /* duration of a chunk of len bytes, never 0 */
    int16_t  floor_q4;                      /* SNR below which chunks start to be lost, in quarter dB */
} arisr_phy_t;

/** 2-GFSK, 50 kbit/s, 25 kHz of deviation, whitening, CRC-16: no LoRa. Preamble 5, sync 4, length 1, CRC 2. */
extern const arisr_phy_t arisr_phy_fsk50;

/** Minimum SNR to demodulate a spreading factor, in quarter dB (SX1276 datasheet). */
int16_t arisr_snr_floor_q4(uint8_t sf);

#ifdef __cplusplus
}
#endif
#endif
