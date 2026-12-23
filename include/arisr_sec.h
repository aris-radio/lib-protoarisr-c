/*
 * Copyright (C) 2025-2026 - ARIS Alliance
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
/**
 * @file arisr_sec.h
 * @brief ARISR v3 security: AES-128-GCM, CMAC key derivation, network contexts.
 */
#ifndef ARISR_SEC_H
#define ARISR_SEC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "lib_arisr_aes.h"
#include "lib_arisr_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ARISR_GCM_NONCE 12
#define ARISR_GCM_TAG   8   /* truncated tag carried on air (SP 800-38D allows 64 bit) */

#define ARISR_SEC_NONE 0    /* v3 frame in clear, CRC only */
#define ARISR_SEC_GCM  1    /* v3 frame, AES-128-GCM */

/** Everything a node needs to talk in one network. */
typedef struct {
    uint8_t id[4];
    uint8_t sec;            /* ARISR_SEC_* used for v3 frames */
    uint8_t sig_v1;         /* byte added to "ARIS" in v1/v2 frames: last byte of the key */
    uint8_t sig_v3;         /* idem in v3: byte of a derived key, reveals nothing */
    uint8_t h[16];          /* GHASH key */
    struct AES_ctx gcm;     /* derived encryption key, expanded */
    uint8_t key[16];        /* network key, only used for v1/v2 ECB frames */
} arisr_net_t;

/** key == NULL configures a public network (no encryption, plain "ARIS"). */
void arisr_net_init(arisr_net_t *net, const uint8_t id[4], const uint8_t key[16]);

void arisr_cmac(const uint8_t key[16], const uint8_t *msg, size_t len, uint8_t mac[16]);

/** SP 800-108 KDF in counter mode over CMAC. label is a C string. */
void arisr_kdf(const uint8_t key[16], const char *label, const uint8_t ctx[4], uint8_t out[16]);

/**
 * Orders for one module, sealed with the administration key that only that module and its owner know: SERIAL(6) body TAG(8).
 * mac is the module that receives the orders, also in its answers. serial must grow with each order.
 * out needs len + ARISR_ADMIN_EXTRA bytes. open works in place and returns the length of the body, which starts at msg + 6, or -1.
 */
#define ARISR_ADMIN_EXTRA (6 + ARISR_GCM_TAG)
size_t arisr_admin_seal(const uint8_t key[16], bool answer, const uint8_t mac[6], uint64_t serial, const uint8_t *body, size_t len, uint8_t *out);
int    arisr_admin_open(const uint8_t key[16], bool answer, const uint8_t mac[6], uint8_t *msg, size_t len, uint64_t *serial);

/** In place encryption. tag receives ARISR_GCM_TAG bytes. */
void arisr_gcm_seal(const arisr_net_t *net, const uint8_t nonce[ARISR_GCM_NONCE],
                    const uint8_t *aad, size_t aad_len, uint8_t *data, size_t len, uint8_t *tag);

/** In place decryption. data is left untouched when the tag does not match. */
ARISR_ERR arisr_gcm_open(const arisr_net_t *net, const uint8_t nonce[ARISR_GCM_NONCE],
                         const uint8_t *aad, size_t aad_len, uint8_t *data, size_t len, const uint8_t *tag);

#ifdef __cplusplus
}
#endif
#endif
