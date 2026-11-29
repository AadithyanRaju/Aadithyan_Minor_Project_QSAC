/**
 * @file pico_crypto_backend.c
 * @brief Software crypto backend for the Raspberry Pi Pico (RP2040).
 *
 * The RP2040 has NO hardware crypto engine and NO HSM/secure enclave.
 * All cryptographic operations run in software on the Cortex-M0+ core.
 *
 * Phase 2 Implementation:
 *   - RNG via RP2040 ring oscillator (ROSC)
 *   - Software ECC P-256 via micro-ecc (ECDH, ECDSA)
 *   - Software AES-256-GCM AEAD
 *   - Software SHA-256, HMAC-SHA-256, and HKDF-SHA-256
 *   - Software SHA-3-256 (FIPS 202)
 *   - Key isolation simulated via software-managed SRAM key vault
 *
 * Phase 3 PQC (ML-KEM-512, ML-DSA-2) remains stubbed until Phase 3.
 */

#ifdef QSAC_PLATFORM_PICO

#include "qsac_features.h"
#include "crypto_api.h"
#include "drbg.h"
#include "fips202.h"
#include "sha256.h"
#include "sha3.h"
#include "aes_gcm.h"
#include "uECC.h"
#include "atecc608b.h"

#include "pico/stdlib.h"
#include "hardware/structs/rosc.h"
#include "hardware/timer.h"

#include <string.h>
#include <stdio.h>

static bool g_atecc_active = false;
static qsac_rng_strategy_t g_rng_strategy = QSAC_RNG_AUTO;
static uint32_t g_rosc_delay_loops = 100;
static qsac_drbg_ctx_t g_drbg;
static qsac_health_test_t g_rosc_ht;

/* Fine-grained RNG instrumentation counters for cost decomposition */
volatile uint64_t g_qsac_bench_rng_us = 0;
volatile uint32_t g_qsac_bench_rng_bytes = 0;
extern volatile uint64_t g_qsac_bench_keccak_us;

/* ----------------------------------------------
 * Key Vault (Simulated HSM on SRAM / Hardware Slot Mirror)
 * ---------------------------------------------- */

#define MAX_KEY_SLOTS 32

typedef struct {
    uint8_t privkey[QSAC_ECC_PRIVKEY_SIZE];
    uint8_t pubkey[QSAC_ECC_PUBKEY_SIZE];
    int     in_use;
    int     hw_slot; /* 1 if stored directly in ATECC608B slot */
} pico_key_slot_t;

static pico_key_slot_t g_key_vault[MAX_KEY_SLOTS] = {0};

/* ----------------------------------------------
 * Random Number Generation & Entropy Strategies
 * ---------------------------------------------- */

static uint8_t rosc_random_byte_delay(uint32_t delay_loops)
{
    uint8_t byte = 0;
    for (int i = 0; i < 8; i++) {
        uint32_t bit = rosc_hw->randombit & 1u;
        byte = (uint8_t)((byte << 1) | (uint8_t)bit);
        for (volatile uint32_t j = 0; j < delay_loops; j++) {}
    }
    return byte;
}

qsac_status_t qsac_rosc_sample_raw(uint8_t *buf, size_t len, uint32_t delay_loops)
{
    if (!buf || len == 0) {
        return QSAC_ERR_INVALID_PARAM;
    }
    for (size_t i = 0; i < len; i++) {
        buf[i] = rosc_random_byte_delay(delay_loops);
    }
    return QSAC_OK;
}

void qsac_set_rosc_delay_loops(uint32_t loops)
{
    g_rosc_delay_loops = loops;
}

static qsac_status_t rosc_conditioned_bytes(uint8_t *buf, size_t len)
{
    /* 2x oversampling from ROSC with SP 800-90B RCT+APT online health tests,
     * conditioned through SHAKE-256. Fails closed if any health test trips. */
    uint8_t raw[64];
    size_t offset = 0;
    while (offset < len) {
        for (size_t i = 0; i < sizeof(raw); i++) {
            uint8_t b = rosc_random_byte_delay(g_rosc_delay_loops);
            if (qsac_health_test_feed_byte(&g_rosc_ht, b) != QSAC_OK) {
                memset(raw, 0, sizeof(raw));
                memset(buf, 0, len);
                return QSAC_ERR_RNG_FAIL;
            }
            raw[i] = b;
        }
        size_t chunk = (len - offset < 32) ? (len - offset) : 32;
        uint8_t digest[32];
        shake256(digest, sizeof(digest), raw, sizeof(raw));
        memcpy(&buf[offset], digest, chunk);
        memset(digest, 0, sizeof(digest));
        offset += chunk;
    }
    memset(raw, 0, sizeof(raw));
    return QSAC_OK;
}

static qsac_status_t atecc_direct_bytes(uint8_t *buf, size_t len)
{
    size_t offset = 0;
    uint8_t rand32[ATECC_RANDOM_SIZE];
    while (offset < len) {
        if (atecc608b_random(rand32) == 0) {
            size_t chunk = (len - offset < ATECC_RANDOM_SIZE) ? (len - offset) : ATECC_RANDOM_SIZE;
            memcpy(&buf[offset], rand32, chunk);
            offset += chunk;
        } else {
            break;
        }
    }
    memset(rand32, 0, sizeof(rand32));
    if (offset < len) {
        return rosc_conditioned_bytes(&buf[offset], len - offset);
    }
    return QSAC_OK;
}

static qsac_status_t seed_drbg_from_sources(void)
{
    uint8_t seed_mat[64];
    uint64_t t_us = time_us_64();
    qsac_status_t st = QSAC_ERR_RNG_FAIL;

    /* Harvest 32B from ATECC608B if active, plus 32B conditioned ROSC (fail closed) */
    if (g_atecc_active && atecc608b_random(seed_mat) == 0) {
        if (rosc_conditioned_bytes(seed_mat + 32, 32) == QSAC_OK) {
            st = qsac_drbg_seed(&g_drbg, seed_mat, sizeof(seed_mat),
                                (const uint8_t *)&t_us, sizeof(t_us));
        } else {
            /* ATECC608B TRNG succeeded; seed with 32B ATECC608B alone */
            st = qsac_drbg_seed(&g_drbg, seed_mat, 32,
                                (const uint8_t *)&t_us, sizeof(t_us));
        }
    } else {
        st = rosc_conditioned_bytes(seed_mat, 64);
        if (st == QSAC_OK) {
            st = qsac_drbg_seed(&g_drbg, seed_mat, sizeof(seed_mat),
                                (const uint8_t *)&t_us, sizeof(t_us));
        }
    }

    memset(seed_mat, 0, sizeof(seed_mat));
    return st;
}

qsac_status_t qsac_set_rng_strategy(qsac_rng_strategy_t strategy)
{
    if (strategy > QSAC_RNG_HYBRID_DRBG) {
        return QSAC_ERR_INVALID_PARAM;
    }
    if (strategy == QSAC_RNG_ATECC_DIRECT && !g_atecc_active) {
        return QSAC_ERR_HSM_FAULT;
    }
    g_rng_strategy = strategy;
    if ((strategy == QSAC_RNG_AUTO || strategy == QSAC_RNG_HYBRID_DRBG) && !g_drbg.initialized) {
        seed_drbg_from_sources();
    }
    return QSAC_OK;
}

qsac_rng_strategy_t qsac_get_rng_strategy(void)
{
    return g_rng_strategy;
}

qsac_status_t qsac_random_bytes(uint8_t *buf, size_t len)
{
    if (!buf || len == 0) {
        return QSAC_ERR_INVALID_PARAM;
    }

    uint64_t t0 = time_us_64();
    uint64_t k0 = g_qsac_bench_keccak_us;
    qsac_status_t st = QSAC_OK;

    switch (g_rng_strategy) {
        case QSAC_RNG_ROSC_RAW:
            st = qsac_rosc_sample_raw(buf, len, g_rosc_delay_loops);
            break;

        case QSAC_RNG_ROSC_CONDITIONED:
            st = rosc_conditioned_bytes(buf, len);
            break;

        case QSAC_RNG_ATECC_DIRECT:
            if (g_atecc_active) {
                st = atecc_direct_bytes(buf, len);
            } else {
                st = rosc_conditioned_bytes(buf, len);
            }
            break;

        case QSAC_RNG_AUTO:
        case QSAC_RNG_HYBRID_DRBG:
        default:
            if (!g_drbg.initialized) {
                st = seed_drbg_from_sources();
            } else if (g_drbg.reseed_counter >= QSAC_DRBG_RESEED_LIMIT) {
                uint8_t reseed_buf[32];
                if (g_atecc_active && atecc608b_random(reseed_buf) == 0) {
                    st = qsac_drbg_reseed(&g_drbg, reseed_buf, sizeof(reseed_buf));
                } else {
                    st = rosc_conditioned_bytes(reseed_buf, sizeof(reseed_buf));
                    if (st == QSAC_OK) {
                        st = qsac_drbg_reseed(&g_drbg, reseed_buf, sizeof(reseed_buf));
                    }
                }
                memset(reseed_buf, 0, sizeof(reseed_buf));
            }
            if (st == QSAC_OK) {
                st = qsac_drbg_generate(&g_drbg, buf, len);
            }
            break;
    }

    /* Exclude Keccak time inside DRBG/conditioning from cryptographic Keccak counter */
    g_qsac_bench_keccak_us = k0;
    g_qsac_bench_rng_us += (time_us_64() - t0);
    g_qsac_bench_rng_bytes += (uint32_t)len;
    return st;
}

static int pico_uecc_rng(uint8_t *dest, unsigned size)
{
    return (qsac_random_bytes(dest, (size_t)size) == QSAC_OK) ? 1 : 0;
}

/* ----------------------------------------------
 * Initialization
 * ---------------------------------------------- */

qsac_status_t qsac_crypto_init(void)
{
    memset(g_key_vault, 0, sizeof(g_key_vault));
    qsac_drbg_init(&g_drbg);
    /* SP 800-90B Section 4.4 cutoffs for H >= 0.5 bits/bit, alpha = 2^-20:
     * RCT C = 1 + ceil(20 / 0.5) = 41; APT W = 512, C = 411. */
    qsac_health_test_init(&g_rosc_ht, 41, 512, 411);
    uECC_set_rng(&pico_uecc_rng);

#if QSAC_FEATURE_ATECC608B
    /* Probe and initialize ATECC608B Cryptographic Co-Processor */
    atecc608b_info_t info;
    if (atecc608b_init(&info) == 0 && info.present) {
        g_atecc_active = true;
        printf("[CRYPTO-PICO] ATECC608B HSM active (Hardware TRNG, Key Vault, ECC P-256, Revision: 0x%08lX)\n",
               (unsigned long)info.revision);
    } else {
        g_atecc_active = false;
        printf("[CRYPTO-PICO] ATECC608B not detected; operating in software emulation (micro-ecc, ROSC)\n");
    }
#else
    g_atecc_active = false;
    printf("[CRYPTO-PICO] ATECC608B feature switch DISABLED; operating in software emulation\n");
#endif

    /* Seed SHAKE-256 DRBG once at boot (fail closed if entropy health test fails) */
    return seed_drbg_from_sources();
}

/* ----------------------------------------------
 * ECC P-256 (ATECC608B Hardware + micro-ecc Fallback)
 * ---------------------------------------------- */

qsac_status_t qsac_ecc_keygen(uint32_t key_id, uint8_t *pubkey)
{
    if (!pubkey || key_id >= MAX_KEY_SLOTS) {
        return QSAC_ERR_INVALID_PARAM;
    }

    if (g_atecc_active && key_id < 16) {
        /* Attempt hardware key generation in ATECC608B slot */
        if (atecc608b_genkey((uint16_t)key_id, pubkey) == 0) {
            memcpy(g_key_vault[key_id].pubkey, pubkey, QSAC_ECC_PUBKEY_SIZE);
            g_key_vault[key_id].in_use = 1;
            g_key_vault[key_id].hw_slot = 1;
            return QSAC_OK;
        }
    }

    /* Software keygen via micro-ecc */
    if (!uECC_make_key(g_key_vault[key_id].pubkey,
                       g_key_vault[key_id].privkey,
                       uECC_secp256r1())) {
        return QSAC_ERR_HSM_FAULT;
    }

    memcpy(pubkey, g_key_vault[key_id].pubkey, QSAC_ECC_PUBKEY_SIZE);
    g_key_vault[key_id].in_use = 1;
    g_key_vault[key_id].hw_slot = 0;
    return QSAC_OK;
}

qsac_status_t qsac_ecdh(uint32_t key_id, const uint8_t *peer_pubkey,
                         uint8_t *shared_secret)
{
    if (!peer_pubkey || !shared_secret || key_id >= MAX_KEY_SLOTS) {
        return QSAC_ERR_INVALID_PARAM;
    }
    if (!g_key_vault[key_id].in_use) {
        return QSAC_ERR_KEY_NOT_FOUND;
    }

    if (g_atecc_active && g_key_vault[key_id].hw_slot && key_id < 16) {
        if (atecc608b_ecdh((uint16_t)key_id, peer_pubkey, shared_secret) == 0) {
            return QSAC_OK;
        }
    }

    if (!uECC_shared_secret(peer_pubkey,
                            g_key_vault[key_id].privkey,
                            shared_secret,
                            uECC_secp256r1())) {
        return QSAC_ERR_HSM_FAULT;
    }

    return QSAC_OK;
}

qsac_status_t qsac_ecdsa_sign(uint32_t key_id, const uint8_t *digest,
                               uint8_t *sig)
{
    if (!digest || !sig || key_id >= MAX_KEY_SLOTS) {
        return QSAC_ERR_INVALID_PARAM;
    }
    if (!g_key_vault[key_id].in_use) {
        return QSAC_ERR_KEY_NOT_FOUND;
    }

    if (g_atecc_active && g_key_vault[key_id].hw_slot && key_id < 16) {
        if (atecc608b_sign((uint16_t)key_id, digest, sig) == 0) {
            return QSAC_OK;
        }
    }

    if (!uECC_sign(g_key_vault[key_id].privkey,
                   digest,
                   32,
                   sig,
                   uECC_secp256r1())) {
        return QSAC_ERR_HSM_FAULT;
    }

    return QSAC_OK;
}

qsac_status_t qsac_ecdsa_verify(const uint8_t *pubkey, const uint8_t *digest,
                                 const uint8_t *sig)
{
    if (!pubkey || !digest || !sig) {
        return QSAC_ERR_INVALID_PARAM;
    }

    if (g_atecc_active) {
        if (atecc608b_verify(pubkey, digest, sig) == 0) {
            return QSAC_OK;
        }
    }

    if (!uECC_verify(pubkey,
                     digest,
                     32,
                     sig,
                     uECC_secp256r1())) {
        return QSAC_ERR_VERIFY_FAIL;
    }

    return QSAC_OK;
}

/* ----------------------------------------------
 * AES-256-GCM (Software)
 * ---------------------------------------------- */

qsac_status_t qsac_aes_gcm_encrypt(const uint8_t *key, const uint8_t *iv,
                                     const uint8_t *aad, size_t aad_len,
                                     const uint8_t *plaintext, size_t pt_len,
                                     uint8_t *ciphertext, uint8_t *tag)
{
    if (!key || !iv || (!plaintext && pt_len > 0) ||
        (!ciphertext && pt_len > 0) || !tag) {
        return QSAC_ERR_INVALID_PARAM;
    }

    int ret = qsac_aes256_gcm_encrypt(key, iv, QSAC_AES_IV_SIZE,
                                      aad, aad_len,
                                      plaintext, pt_len,
                                      ciphertext, tag);
    if (ret != 0) {
        return QSAC_ERR_HSM_FAULT;
    }

    return QSAC_OK;
}

qsac_status_t qsac_aes_gcm_decrypt(const uint8_t *key, const uint8_t *iv,
                                     const uint8_t *aad, size_t aad_len,
                                     const uint8_t *ciphertext, size_t ct_len,
                                     const uint8_t *tag, uint8_t *plaintext)
{
    if (!key || !iv || (!ciphertext && ct_len > 0) ||
        !tag || (!plaintext && ct_len > 0)) {
        return QSAC_ERR_INVALID_PARAM;
    }

    int ret = qsac_aes256_gcm_decrypt(key, iv, QSAC_AES_IV_SIZE,
                                      aad, aad_len,
                                      ciphertext, ct_len,
                                      tag, plaintext);
    if (ret == -2) {
        return QSAC_ERR_VERIFY_FAIL;
    }
    if (ret != 0) {
        return QSAC_ERR_HSM_FAULT;
    }

    return QSAC_OK;
}

/* ----------------------------------------------
 * Hashing
 * ---------------------------------------------- */

qsac_status_t qsac_sha256(const uint8_t *data, size_t len, uint8_t *digest)
{
    if (!data || !digest) {
        return QSAC_ERR_INVALID_PARAM;
    }

    qsac_sha256_hash(data, len, digest);
    return QSAC_OK;
}

qsac_status_t qsac_sha3_256(const uint8_t *data, size_t len, uint8_t *digest)
{
    if (!data || !digest) {
        return QSAC_ERR_INVALID_PARAM;
    }

    qsac_sha3_256_hash(data, len, digest);
    return QSAC_OK;
}

/* ----------------------------------------------
 * HKDF-SHA-256
 * ---------------------------------------------- */

qsac_status_t qsac_hkdf_combine(const uint8_t *ecdh_secret,
                                  const uint8_t *mlkem_secret,
                                  const uint8_t *info, size_t info_len,
                                  uint8_t *session_key)
{
    if (!ecdh_secret || !mlkem_secret || !session_key) {
        return QSAC_ERR_INVALID_PARAM;
    }

    /* Concatenate: IKM = ecdh_secret || mlkem_secret (64 bytes) */
    uint8_t ikm[QSAC_ECC_SHARED_SECRET_SIZE + QSAC_MLKEM_SHARED_SECRET_SIZE];
    memcpy(ikm, ecdh_secret, QSAC_ECC_SHARED_SECRET_SIZE);
    memcpy(ikm + QSAC_ECC_SHARED_SECRET_SIZE, mlkem_secret, QSAC_MLKEM_SHARED_SECRET_SIZE);

    qsac_hkdf_sha256(NULL, 0, ikm, sizeof(ikm), info, info_len, session_key, QSAC_SESSION_KEY_SIZE);
    return QSAC_OK;
}

#endif /* QSAC_PLATFORM_PICO */
