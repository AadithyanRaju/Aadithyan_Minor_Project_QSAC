/**
 * @file drbg.h
 * @brief SHAKE-256 DRBG with backtracking resistance and SP 800-90B online health tests.
 */

#ifndef QSAC_DRBG_H
#define QSAC_DRBG_H

#include "crypto_api.h"
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QSAC_DRBG_SEED_BYTES   32
#define QSAC_DRBG_RESEED_LIMIT 1024

typedef struct {
    uint8_t  key[QSAC_DRBG_SEED_BYTES];
    uint64_t reseed_counter;
    uint8_t  initialized;
} qsac_drbg_ctx_t;

typedef struct {
    uint8_t  rct_last_bit;
    uint16_t rct_count;
    uint16_t rct_cutoff;
    uint8_t  apt_anchor_bit;
    uint16_t apt_window_pos;
    uint16_t apt_match_count;
    uint16_t apt_window_size;
    uint16_t apt_cutoff;
    uint32_t failures;
} qsac_health_test_t;

void qsac_drbg_init(qsac_drbg_ctx_t *ctx);
qsac_status_t qsac_drbg_seed(qsac_drbg_ctx_t *ctx,
                             const uint8_t *entropy, size_t entropy_len,
                             const uint8_t *pers, size_t pers_len);
qsac_status_t qsac_drbg_reseed(qsac_drbg_ctx_t *ctx,
                               const uint8_t *entropy, size_t entropy_len);
qsac_status_t qsac_drbg_generate(qsac_drbg_ctx_t *ctx, uint8_t *out, size_t out_len);

void qsac_health_test_init(qsac_health_test_t *ht, uint16_t rct_cutoff,
                           uint16_t apt_window_size, uint16_t apt_cutoff);
qsac_status_t qsac_health_test_feed_bit(qsac_health_test_t *ht, uint8_t bit);
qsac_status_t qsac_health_test_feed_byte(qsac_health_test_t *ht, uint8_t byte);

#ifdef __cplusplus
}
#endif

#endif /* QSAC_DRBG_H */
