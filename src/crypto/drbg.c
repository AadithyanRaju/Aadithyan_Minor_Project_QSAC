/**
 * @file drbg.c
 * @brief SHAKE-256 DRBG with backtracking resistance and SP 800-90B online health tests.
 */

#include "drbg.h"
#include "fips202.h"
#include <string.h>

void qsac_drbg_init(qsac_drbg_ctx_t *ctx)
{
    if (!ctx) {
        return;
    }
    memset(ctx, 0, sizeof(*ctx));
}

qsac_status_t qsac_drbg_seed(qsac_drbg_ctx_t *ctx,
                             const uint8_t *entropy, size_t entropy_len,
                             const uint8_t *pers, size_t pers_len)
{
    if (!ctx || !entropy || entropy_len < 16) {
        return QSAC_ERR_INVALID_PARAM;
    }

    shake256incctx st;
    static const uint8_t domain_sep[] = "QSAC-SHAKE256-DRBG-SEED-v1";
    shake256_inc_init(&st);
    shake256_inc_absorb(&st, domain_sep, sizeof(domain_sep) - 1);
    shake256_inc_absorb(&st, entropy, entropy_len);
    if (pers && pers_len > 0) {
        shake256_inc_absorb(&st, pers, pers_len);
    }
    shake256_inc_finalize(&st);
    shake256_inc_squeeze(ctx->key, sizeof(ctx->key), &st);

    ctx->reseed_counter = 1;
    ctx->initialized = 1;
    return QSAC_OK;
}

qsac_status_t qsac_drbg_reseed(qsac_drbg_ctx_t *ctx,
                               const uint8_t *entropy, size_t entropy_len)
{
    if (!ctx || !entropy || entropy_len < 16) {
        return QSAC_ERR_INVALID_PARAM;
    }
    if (!ctx->initialized) {
        return qsac_drbg_seed(ctx, entropy, entropy_len, NULL, 0);
    }

    shake256incctx st;
    static const uint8_t domain_sep[] = "QSAC-SHAKE256-DRBG-RESEED-v1";
    shake256_inc_init(&st);
    shake256_inc_absorb(&st, domain_sep, sizeof(domain_sep) - 1);
    shake256_inc_absorb(&st, ctx->key, sizeof(ctx->key));
    shake256_inc_absorb(&st, entropy, entropy_len);
    shake256_inc_finalize(&st);
    shake256_inc_squeeze(ctx->key, sizeof(ctx->key), &st);

    ctx->reseed_counter = 1;
    return QSAC_OK;
}

qsac_status_t qsac_drbg_generate(qsac_drbg_ctx_t *ctx, uint8_t *out, size_t out_len)
{
    if (!ctx || !out || out_len == 0) {
        return QSAC_ERR_INVALID_PARAM;
    }
    if (!ctx->initialized) {
        return QSAC_ERR_RNG_FAIL;
    }

    /* Domain-separated SHAKE-256 expansion + forward-secure key ratchet */
    shake256incctx st;
    static const uint8_t domain_sep[] = "QSAC-SHAKE256-DRBG-GEN-v1";
    uint8_t ctr_bytes[8];
    for (int i = 0; i < 8; i++) {
        ctr_bytes[i] = (uint8_t)((ctx->reseed_counter >> (i * 8)) & 0xFF);
    }

    shake256_inc_init(&st);
    shake256_inc_absorb(&st, domain_sep, sizeof(domain_sep) - 1);
    shake256_inc_absorb(&st, ctx->key, sizeof(ctx->key));
    shake256_inc_absorb(&st, ctr_bytes, sizeof(ctr_bytes));
    shake256_inc_finalize(&st);

    /* Squeeze requested output, then ratchet internal key for backtracking resistance */
    shake256_inc_squeeze(out, out_len, &st);
    shake256_inc_squeeze(ctx->key, sizeof(ctx->key), &st);

    ctx->reseed_counter++;
    return QSAC_OK;
}

void qsac_health_test_init(qsac_health_test_t *ht, uint16_t rct_cutoff,
                           uint16_t apt_window_size, uint16_t apt_cutoff)
{
    if (!ht) {
        return;
    }
    memset(ht, 0, sizeof(*ht));
    ht->rct_cutoff = (rct_cutoff > 0) ? rct_cutoff : 41;
    ht->apt_window_size = (apt_window_size > 0) ? apt_window_size : 512;
    ht->apt_cutoff = (apt_cutoff > 0) ? apt_cutoff : 384;
}

qsac_status_t qsac_health_test_feed_bit(qsac_health_test_t *ht, uint8_t bit)
{
    if (!ht) {
        return QSAC_ERR_INVALID_PARAM;
    }
    uint8_t b = bit & 1u;

    /* SP 800-90B Section 4.4.1 Repetition Count Test (RCT) */
    if (ht->rct_count == 0) {
        ht->rct_last_bit = b;
        ht->rct_count = 1;
    } else if (b == ht->rct_last_bit) {
        ht->rct_count++;
        if (ht->rct_count >= ht->rct_cutoff) {
            ht->failures++;
            return QSAC_ERR_RNG_FAIL;
        }
    } else {
        ht->rct_last_bit = b;
        ht->rct_count = 1;
    }

    /* SP 800-90B Section 4.4.2 Adaptive Proportion Test (APT) */
    if (ht->apt_window_pos == 0) {
        ht->apt_anchor_bit = b;
        ht->apt_match_count = 1;
        ht->apt_window_pos = 1;
    } else {
        if (b == ht->apt_anchor_bit) {
            ht->apt_match_count++;
            if (ht->apt_match_count >= ht->apt_cutoff) {
                ht->failures++;
                ht->apt_window_pos = 0;
                return QSAC_ERR_RNG_FAIL;
            }
        }
        ht->apt_window_pos++;
        if (ht->apt_window_pos >= ht->apt_window_size) {
            ht->apt_window_pos = 0;
        }
    }

    return QSAC_OK;
}

qsac_status_t qsac_health_test_feed_byte(qsac_health_test_t *ht, uint8_t byte)
{
    qsac_status_t st = QSAC_OK;
    for (int i = 7; i >= 0; i--) {
        qsac_status_t bit_st = qsac_health_test_feed_bit(ht, (uint8_t)((byte >> i) & 1u));
        if (bit_st != QSAC_OK) {
            st = bit_st;
        }
    }
    return st;
}
