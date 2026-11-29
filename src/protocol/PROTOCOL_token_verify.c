/**
 * @file PROTOCOL_token_verify.c
 * @brief Local post-quantum access-token issuance and verification.
 */

#include "PROTOCOL_token_verify.h"
#include <string.h>
#if defined(QSAC_PLATFORM_PICO)
#include "hardware/timer.h"
#include "pico/unique_id.h"
#endif

#define QSAC_TOKEN_REPLAY_CACHE_SIZE 32

static uint8_t g_authority_pubkey[QSAC_MLDSA_PUBKEY_SIZE];
static uint8_t g_authority_key_loaded = 0;

static uint8_t g_device_id[QSAC_TOKEN_DEVICE_ID_SIZE] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10
};
static uint8_t g_device_id_enforced = 1;

static uint32_t g_clock_base_epoch = 0;
static uint64_t g_clock_base_us = 0;
static uint8_t  g_clock_synced = 0;

static uint8_t g_replay_nonces[QSAC_TOKEN_REPLAY_CACHE_SIZE][QSAC_TOKEN_NONCE_SIZE];
static uint8_t g_replay_valid[QSAC_TOKEN_REPLAY_CACHE_SIZE];
static size_t  g_replay_cursor = 0;

qsac_status_t qsac_token_load_authority_key(const uint8_t *pubkey)
{
    if (!pubkey) {
        return QSAC_ERR_INVALID_PARAM;
    }
    memcpy(g_authority_pubkey, pubkey, QSAC_MLDSA_PUBKEY_SIZE);
    g_authority_key_loaded = 1;
    return QSAC_OK;
}

void qsac_token_init_device_id(void)
{
#if defined(QSAC_PLATFORM_PICO)
    pico_unique_board_id_t uid;
    pico_get_unique_board_id(&uid);
    uint8_t input[12 + PICO_UNIQUE_BOARD_ID_SIZE_BYTES];
    uint8_t digest[32];
    memcpy(input, "QSAC-DEV-ID:", 12);
    memcpy(input + 12, uid.id, PICO_UNIQUE_BOARD_ID_SIZE_BYTES);
    if (qsac_sha256(input, sizeof(input), digest) == QSAC_OK) {
        memcpy(g_device_id, digest, QSAC_TOKEN_DEVICE_ID_SIZE);
    }
#endif
    g_device_id_enforced = 1;
}

qsac_status_t qsac_token_set_device_id(const uint8_t *device_id)
{
    if (!device_id) {
        return QSAC_ERR_INVALID_PARAM;
    }
    memcpy(g_device_id, device_id, QSAC_TOKEN_DEVICE_ID_SIZE);
    g_device_id_enforced = 1;
    return QSAC_OK;
}

const uint8_t *qsac_token_get_device_id(void)
{
    return g_device_id;
}

void qsac_token_reset_replay_cache(void)
{
    memset(g_replay_nonces, 0, sizeof(g_replay_nonces));
    memset(g_replay_valid, 0, sizeof(g_replay_valid));
    g_replay_cursor = 0;
}

qsac_status_t qsac_token_sync_clock(uint32_t epoch_sec)
{
    /* Forward-only monotonic clock: reject backward time rollbacks */
    if (g_clock_synced) {
        uint32_t current = qsac_token_get_clock();
        if (epoch_sec < current) {
            return QSAC_ERR_REPLAY_DETECTED;
        }
    }
    g_clock_base_epoch = epoch_sec;
#if defined(QSAC_PLATFORM_PICO)
    g_clock_base_us = time_us_64();
#else
    g_clock_base_us = 0;
#endif
    g_clock_synced = 1;
    return QSAC_OK;
}

uint32_t qsac_token_get_clock(void)
{
    if (!g_clock_synced) {
        return 0;
    }
#if defined(QSAC_PLATFORM_PICO)
    uint64_t elapsed_sec = (time_us_64() - g_clock_base_us) / 1000000ULL;
    return g_clock_base_epoch + (uint32_t)elapsed_sec;
#else
    return g_clock_base_epoch;
#endif
}

static int is_nonce_replayed(const uint8_t *nonce)
{
    for (size_t i = 0; i < QSAC_TOKEN_REPLAY_CACHE_SIZE; i++) {
        if (g_replay_valid[i] && memcmp(g_replay_nonces[i], nonce, QSAC_TOKEN_NONCE_SIZE) == 0) {
            return 1;
        }
    }
    return 0;
}

static void record_nonce(const uint8_t *nonce)
{
    memcpy(g_replay_nonces[g_replay_cursor], nonce, QSAC_TOKEN_NONCE_SIZE);
    g_replay_valid[g_replay_cursor] = 1;
    g_replay_cursor = (g_replay_cursor + 1) % QSAC_TOKEN_REPLAY_CACHE_SIZE;
}

qsac_status_t qsac_token_issue(const uint8_t *authority_privkey,
                               const qsac_token_payload_t *payload,
                               qsac_access_token_t *out_token)
{
    qsac_status_t status;

    if (!authority_privkey || !payload || !out_token) {
        return QSAC_ERR_INVALID_PARAM;
    }

    memcpy(&out_token->payload, payload, sizeof(qsac_token_payload_t));

    status = qsac_mldsa_sign(authority_privkey,
                             (const uint8_t *)&out_token->payload,
                             sizeof(qsac_token_payload_t),
                             out_token->signature);
    return status;
}

qsac_status_t qsac_token_verify(const qsac_access_token_t *token,
                                uint32_t current_time,
                                uint32_t *permissions)
{
    qsac_status_t status;

    if (!token || !permissions) {
        return QSAC_ERR_INVALID_PARAM;
    }

    if (!g_authority_key_loaded) {
        return QSAC_ERR_KEY_NOT_FOUND;
    }

    /* 1. Verify target device identity binding */
    if (g_device_id_enforced &&
        memcmp(token->payload.device_id, g_device_id, QSAC_TOKEN_DEVICE_ID_SIZE) != 0) {
        return QSAC_ERR_VERIFY_FAIL;
    }

    /* 2. Check token temporal validity (issued_at <= current_time <= expires_at) */
    if (token->payload.issued_at > current_time) {
        return QSAC_ERR_VERIFY_FAIL; /* Token from the future */
    }

    if (token->payload.expires_at < current_time) {
        return QSAC_ERR_VERIFY_FAIL; /* Token expired */
    }

    /* 3. Check replay cache before expensive PQ verify (or after; checking nonce first is O(32)) */
    if (is_nonce_replayed(token->payload.nonce)) {
        return QSAC_ERR_REPLAY_DETECTED;
    }

    /* 4. Verify ML-DSA-44 signature against authority public key */
    status = qsac_mldsa_verify(g_authority_pubkey,
                               (const uint8_t *)&token->payload,
                               sizeof(qsac_token_payload_t),
                               token->signature);
    if (status != QSAC_OK) {
        return QSAC_ERR_VERIFY_FAIL;
    }

    /* 5. Record nonce only after signature verification succeeds */
    record_nonce(token->payload.nonce);

    *permissions = token->payload.permissions;
    return QSAC_OK;
}
