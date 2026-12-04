/**
 * @file BENCHMARKS_runner.c
 * @brief High-precision hardware benchmarking and stack profiling suite for QSAC.
 */

#include "BENCHMARKS_runner.h"
#include "crypto/crypto_api.h"
#include "crypto/aes_gcm.h"
#include "crypto/sha256.h"
#include "crypto/sha3.h"
#include "protocol/PROTOCOL_handshake.h"
#include "protocol/PROTOCOL_token_verify.h"
#include "hal/hal.h"
#include <string.h>
#include <stdio.h>

#if defined(QSAC_PLATFORM_PICO)
#include "pico/stdlib.h"
#include "hardware/timer.h"
#include "hardware/clocks.h"
#define GET_TIME_US() time_us_64()
#define CLOCK_MHZ 125
extern volatile uint64_t g_qsac_bench_rng_us;
extern volatile uint32_t g_qsac_bench_rng_bytes;
extern volatile uint64_t g_qsac_bench_keccak_us;
#else
#include <time.h>
static uint64_t get_host_time_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}
#define GET_TIME_US() get_host_time_us()
#define CLOCK_MHZ 125
static volatile uint64_t g_qsac_bench_rng_us = 0;
static volatile uint32_t g_qsac_bench_rng_bytes = 0;
static volatile uint64_t g_qsac_bench_keccak_us = 0;
#endif

#define STACK_CANARY_WORD 0xA5A5A5A5
#define STACK_PAINT_WORDS 4096

static void paint_stack(void) {
    volatile uint32_t *sp;
    __asm__ volatile ("mov %0, sp" : "=r"(sp));
    for (int i = 16; i < STACK_PAINT_WORDS; i++) {
        *(sp - i) = STACK_CANARY_WORD;
    }
}

static uint32_t measure_stack_usage(void) {
    volatile uint32_t *sp;
    __asm__ volatile ("mov %0, sp" : "=r"(sp));
    uint32_t untouched = 0;
    for (int i = STACK_PAINT_WORDS - 1; i >= 16; i--) {
        if (*(sp - i) == STACK_CANARY_WORD) {
            untouched++;
        } else {
            break;
        }
    }
    return (STACK_PAINT_WORDS - untouched) * sizeof(uint32_t);
}

/* Static workspace */
static uint8_t g_bench_buf1[1024];
static uint8_t g_bench_buf2[1024];
static uint8_t g_bench_buf3[1024];
static uint8_t g_bench_key[64];
static uint8_t g_bench_iv[16];
static uint8_t g_bench_tag[16];
static uint8_t g_bench_hash[32];

static uint8_t g_kem_pk[QSAC_MLKEM_PUBKEY_SIZE];
static uint8_t g_kem_sk[QSAC_MLKEM_PRIVKEY_SIZE];
static uint8_t g_kem_ct[QSAC_MLKEM_CIPHERTEXT_SIZE];
static uint8_t g_kem_ss1[QSAC_MLKEM_SHARED_SECRET_SIZE];
static uint8_t g_kem_ss2[QSAC_MLKEM_SHARED_SECRET_SIZE];

static uint8_t g_dsa_pk[QSAC_MLDSA_PUBKEY_SIZE];
static uint8_t g_dsa_sk[QSAC_MLDSA_PRIVKEY_SIZE];
static uint8_t g_dsa_sig[QSAC_MLDSA_SIG_SIZE];

static uint8_t g_ecc_pk[QSAC_ECC_PUBKEY_SIZE];
static uint8_t g_ecc_ss[QSAC_ECC_SHARED_SECRET_SIZE];
static uint8_t g_ecc_sig[QSAC_ECDSA_SIG_SIZE];

static void run_and_report(const char *name, uint32_t iters, uint32_t data_size,
                           void (*init_fn)(void), void (*op_fn)(void),
                           qsac_benchmark_callback_t callback) {
    qsac_benchmark_record_t rec;
    memset(&rec, 0, sizeof(rec));
    strncpy(rec.name, name, sizeof(rec.name) - 1);
    rec.iterations = iters;
    rec.data_size_bytes = data_size;
    rec.min_cycles = UINT64_MAX;
    rec.max_cycles = 0;

    uint64_t total_cycles = 0;
    uint64_t total_time_us = 0;

    if (init_fn) {
        init_fn();
    }

    paint_stack();

    for (uint32_t i = 0; i < iters; i++) {
        uint64_t t_start = GET_TIME_US();
        op_fn();
        uint64_t t_end = GET_TIME_US();

        uint64_t elapsed_us = t_end - t_start;
        uint64_t cycles = elapsed_us * CLOCK_MHZ;

        total_time_us += elapsed_us;
        total_cycles += cycles;

        if (cycles < rec.min_cycles) rec.min_cycles = cycles;
        if (cycles > rec.max_cycles) rec.max_cycles = cycles;
    }

    rec.avg_cycles = total_cycles / iters;
    rec.avg_time_us = (uint32_t)(total_time_us / iters);
    rec.stack_usage_bytes = measure_stack_usage();

    if (callback) {
        callback(&rec);
    }
}

/* Benchmark Op Functions */
static void op_rng(void) {
    qsac_random_bytes(g_bench_buf1, 32);
}

static void op_sha256_1k(void) {
    qsac_sha256(g_bench_buf1, 1024, g_bench_hash);
}

static void op_sha3_1k(void) {
    qsac_sha3_256(g_bench_buf1, 1024, g_bench_hash);
}

static void op_hkdf(void) {
    qsac_hkdf_sha256(g_bench_buf1, 32, g_bench_buf2, 64, (const uint8_t *)"info", 4, g_bench_key, 32);
}

static void op_aes_gcm_enc_1k(void) {
    qsac_aes_gcm_encrypt(g_bench_key, g_bench_iv, g_bench_iv, 4, g_bench_buf1, 1024, g_bench_buf2, g_bench_tag);
}

static void op_aes_gcm_dec_1k(void) {
    qsac_aes_gcm_decrypt(g_bench_key, g_bench_iv, g_bench_iv, 4, g_bench_buf2, 1024, g_bench_tag, g_bench_buf3);
}

static void op_ecdh_keygen(void) {
    qsac_ecc_keygen(1, g_ecc_pk);
}

static void op_ecdh_secret(void) {
    qsac_ecdh(1, g_ecc_pk, g_ecc_ss);
}

static void op_ecdsa_sign(void) {
    qsac_ecdsa_sign(1, g_bench_hash, g_ecc_sig);
}

static void op_ecdsa_verify(void) {
    qsac_ecdsa_verify(g_ecc_pk, g_bench_hash, g_ecc_sig);
}

static void op_mlkem_keygen(void) {
    qsac_mlkem_keygen(g_kem_pk, g_kem_sk);
}

static void op_mlkem_encaps(void) {
    qsac_mlkem_encaps(g_kem_pk, g_kem_ct, g_kem_ss1);
}

static void op_mlkem_decaps(void) {
    qsac_mlkem_decaps(g_kem_sk, g_kem_ct, g_kem_ss2);
}

static void op_mldsa_keygen(void) {
    qsac_mldsa_keygen(g_dsa_pk, g_dsa_sk);
}

static void op_mldsa_sign(void) {
    qsac_mldsa_sign(g_dsa_sk, g_bench_hash, 32, g_dsa_sig);
}

static void op_mldsa_verify(void) {
    qsac_mldsa_verify(g_dsa_pk, g_bench_hash, 32, g_dsa_sig);
}

static void init_token_bench(void) {
    qsac_mldsa_keygen(g_dsa_pk, g_dsa_sk);
    qsac_token_load_authority_key(g_dsa_pk);
    qsac_access_token_t token;
    memset(&token, 0, sizeof(token));
    memcpy(token.payload.device_id, qsac_token_get_device_id(), QSAC_TOKEN_DEVICE_ID_SIZE);
    token.payload.issued_at = 100;
    token.payload.expires_at = 200;
    token.payload.permissions = 3;
    memset(token.payload.nonce, 0x42, QSAC_TOKEN_NONCE_SIZE);
    qsac_mldsa_sign(g_dsa_sk, (const uint8_t *)&token.payload, sizeof(token.payload), g_dsa_sig);
}

static void op_token_verify(void) {
    qsac_access_token_t token;
    memset(&token, 0, sizeof(token));
    memcpy(token.payload.device_id, qsac_token_get_device_id(), QSAC_TOKEN_DEVICE_ID_SIZE);
    token.payload.issued_at = 100;
    token.payload.expires_at = 200;
    token.payload.permissions = 3;
    memset(token.payload.nonce, 0x42, QSAC_TOKEN_NONCE_SIZE);
    memcpy(token.signature, g_dsa_sig, sizeof(token.signature));
    qsac_token_reset_replay_cache();
    uint32_t perms = 0;
    qsac_token_verify(&token, 150, &perms);
}

void qsac_benchmarks_run_all(qsac_benchmark_callback_t callback) {
    memset(g_bench_buf1, 0x5A, sizeof(g_bench_buf1));
    memset(g_bench_buf2, 0xA5, sizeof(g_bench_buf2));
    memset(g_bench_key, 0x1F, sizeof(g_bench_key));
    memset(g_bench_iv, 0x01, sizeof(g_bench_iv));
    qsac_sha256((const uint8_t *)"QSAC-BENCHMARK", 14, g_bench_hash);

    /* Setup initial ECC key */
    qsac_ecc_keygen(1, g_ecc_pk);

    /* 1. Symmetric & Hash Primitives */
    run_and_report("RNG Active (32B)", 50, 32, NULL, op_rng, callback);
    run_and_report("SHA-256 (1KB)", 20, 1024, NULL, op_sha256_1k, callback);
    run_and_report("SHA-3-256 (1KB)", 20, 1024, NULL, op_sha3_1k, callback);
    run_and_report("HKDF-SHA-256", 50, 64, NULL, op_hkdf, callback);
    run_and_report("AES-256-GCM Enc (1KB)", 20, 1024, NULL, op_aes_gcm_enc_1k, callback);
    run_and_report("AES-256-GCM Dec (1KB)", 20, 1024, NULL, op_aes_gcm_dec_1k, callback);

    /* 2. Classical Asymmetric (ECC P-256) */
    run_and_report("ECDH P-256 KeyGen", 10, 0, NULL, op_ecdh_keygen, callback);
    run_and_report("ECDH P-256 SharedSecret", 10, 0, NULL, op_ecdh_secret, callback);
    run_and_report("ECDSA P-256 Sign", 10, 32, NULL, op_ecdsa_sign, callback);
    run_and_report("ECDSA P-256 Verify", 10, 32, NULL, op_ecdsa_verify, callback);

    /* 3. Post-Quantum KEM (FIPS 203 ML-KEM-512) */
    run_and_report("ML-KEM-512 KeyGen", 30, 0, NULL, op_mlkem_keygen, callback);
    run_and_report("ML-KEM-512 Encaps", 30, 0, NULL, op_mlkem_encaps, callback);
    run_and_report("ML-KEM-512 Decaps", 30, 0, NULL, op_mlkem_decaps, callback);

    /* 4. Post-Quantum Signature (FIPS 204 ML-DSA-44) */
    run_and_report("ML-DSA-44 KeyGen", 20, 0, NULL, op_mldsa_keygen, callback);
    run_and_report("ML-DSA-44 Sign", 50, 32, NULL, op_mldsa_sign, callback);
    run_and_report("ML-DSA-44 Verify", 30, 32, NULL, op_mldsa_verify, callback);

    /* 5. Access Control Token Verification */
    run_and_report("Access Token Verify", 20, sizeof(qsac_token_payload_t), init_token_bench, op_token_verify, callback);
}

void qsac_tvla_run(uint8_t primitive_id, uint8_t class_id, uint16_t count, qsac_tvla_callback_t callback)
{
    if (!callback || count == 0) return;

    if (primitive_id == QSAC_TVLA_PRIMITIVE_MLKEM_DECAPS) {
        static uint8_t pk[QSAC_MLKEM_PUBKEY_SIZE];
        static uint8_t sk[QSAC_MLKEM_PRIVKEY_SIZE];
        static uint8_t ct_valid[QSAC_MLKEM_CIPHERTEXT_SIZE];
        static uint8_t ct_test[QSAC_MLKEM_CIPHERTEXT_SIZE];
        static uint8_t ss[QSAC_MLKEM_SHARED_SECRET_SIZE];

        qsac_mlkem_keygen(pk, sk);
        qsac_mlkem_encaps(pk, ct_valid, ss);

        for (uint16_t i = 0; i < count; i++) {
            if (class_id == 0) {
                memcpy(ct_test, ct_valid, sizeof(ct_test));
            } else {
                memcpy(ct_test, ct_valid, sizeof(ct_test));
                ct_test[i % sizeof(ct_test)] ^= (uint8_t)(0xAA ^ (i & 0xFF));
            }

            uint64_t t0 = GET_TIME_US();
            qsac_mlkem_decaps(sk, ct_test, ss);
            uint64_t t1 = GET_TIME_US();

            uint32_t elapsed_us = (uint32_t)(t1 - t0);
            qsac_tvla_sample_t sample;
            sample.primitive_id = primitive_id;
            sample.class_id = class_id;
            sample.sample_index = i;
            sample.execution_time_us = elapsed_us;
            sample.cpu_cycles = (uint64_t)elapsed_us * CLOCK_MHZ;
            callback(&sample);
        }
    } else if (primitive_id == QSAC_TVLA_PRIMITIVE_MLDSA_VERIFY) {
        static uint8_t pk[QSAC_MLDSA_PUBKEY_SIZE];
        static uint8_t sk[QSAC_MLDSA_PRIVKEY_SIZE];
        static uint8_t sig_valid[QSAC_MLDSA_SIG_SIZE];
        static uint8_t sig_test[QSAC_MLDSA_SIG_SIZE];
        static uint8_t msg[32];
        memset(msg, 0x42, sizeof(msg));

        qsac_mldsa_keygen(pk, sk);
        qsac_mldsa_sign(sk, msg, sizeof(msg), sig_valid);

        for (uint16_t i = 0; i < count; i++) {
            if (class_id == 0) {
                memcpy(sig_test, sig_valid, sizeof(sig_test));
            } else {
                memcpy(sig_test, sig_valid, sizeof(sig_test));
                sig_test[i % sizeof(sig_test)] ^= (uint8_t)(0x55 ^ (i & 0xFF));
            }

            uint64_t t0 = GET_TIME_US();
            qsac_mldsa_verify(pk, msg, sizeof(msg), sig_test);
            uint64_t t1 = GET_TIME_US();

            uint32_t elapsed_us = (uint32_t)(t1 - t0);
            qsac_tvla_sample_t sample;
            sample.primitive_id = primitive_id;
            sample.class_id = class_id;
            sample.sample_index = i;
            sample.execution_time_us = elapsed_us;
            sample.cpu_cycles = (uint64_t)elapsed_us * CLOCK_MHZ;
            callback(&sample);
        }
    } else if (primitive_id == QSAC_TVLA_PRIMITIVE_AES_GCM_DEC) {
        static uint8_t key[32];
        static uint8_t iv[12];
        static uint8_t aad[4];
        static uint8_t pt[256];
        static uint8_t ct[256];
        static uint8_t tag_valid[16];
        static uint8_t tag_test[16];
        static uint8_t out[256];

        memset(key, 0x11, sizeof(key));
        memset(iv, 0x22, sizeof(iv));
        memset(aad, 0x33, sizeof(aad));
        memset(pt, 0x44, sizeof(pt));

        qsac_aes_gcm_encrypt(key, iv, aad, sizeof(aad), pt, sizeof(pt), ct, tag_valid);

        for (uint16_t i = 0; i < count; i++) {
            if (class_id == 0) {
                memcpy(tag_test, tag_valid, sizeof(tag_test));
            } else {
                memcpy(tag_test, tag_valid, sizeof(tag_test));
                tag_test[i % sizeof(tag_test)] ^= (uint8_t)(0x01 ^ (i & 0x07));
            }

            uint64_t t0 = GET_TIME_US();
            qsac_aes_gcm_decrypt(key, iv, aad, sizeof(aad), ct, sizeof(pt), tag_test, out);
            uint64_t t1 = GET_TIME_US();

            uint32_t elapsed_us = (uint32_t)(t1 - t0);
            qsac_tvla_sample_t sample;
            sample.primitive_id = primitive_id;
            sample.class_id = class_id;
            sample.sample_index = i;
            sample.execution_time_us = elapsed_us;
            sample.cpu_cycles = (uint64_t)elapsed_us * CLOCK_MHZ;
            callback(&sample);
        }
    }
}

/* ----------------------------------------------
 * Cost Decomposition & Tail-Latency Benchmarks
 * ---------------------------------------------- */

#define DECOMP_MAX_ITERS 100

static qsac_handshake_client_ctx_t g_hs_cli_ctx;
static qsac_handshake_server_ctx_t g_hs_srv_ctx;
static qsac_client_hello_t g_hs_cli_hello;
static qsac_server_hello_t g_hs_srv_hello;
static qsac_client_finished_t g_hs_cli_fin;

static void op_hybrid_handshake_full(void) {
    qsac_handshake_client_init(&g_hs_cli_ctx, 1);
    qsac_handshake_client_create_hello(&g_hs_cli_ctx, &g_hs_cli_hello);
    qsac_handshake_server_process_hello_and_respond(
        &g_hs_srv_ctx, 2, g_dsa_sk, &g_hs_cli_hello, &g_hs_srv_hello);
    qsac_handshake_client_process_server_hello(
        &g_hs_cli_ctx, g_dsa_pk, &g_hs_srv_hello, &g_hs_cli_fin);
}

static void sort_u32(uint32_t *arr, uint32_t n) {
    for (uint32_t i = 1; i < n; i++) {
        uint32_t key = arr[i];
        int32_t j = (int32_t)i - 1;
        while (j >= 0 && arr[j] > key) {
            arr[j + 1] = arr[j];
            j--;
        }
        arr[j + 1] = key;
    }
}

static void run_decomp_op(const char *name, uint8_t strategy, uint32_t iters,
                          void (*op_fn)(void), qsac_decomp_callback_t callback) {
    if (iters == 0) return;
    if (iters > DECOMP_MAX_ITERS) iters = DECOMP_MAX_ITERS;

    static uint32_t samples_us[DECOMP_MAX_ITERS];
    uint64_t sum_total = 0;
    uint64_t sum_entropy = 0;
    uint64_t sum_keccak = 0;
    uint64_t sum_rng_bytes = 0;
    uint32_t min_us = UINT32_MAX;
    uint32_t max_us = 0;

    for (uint32_t i = 0; i < iters; i++) {
        g_qsac_bench_rng_us = 0;
        g_qsac_bench_rng_bytes = 0;
        g_qsac_bench_keccak_us = 0;

        uint64_t t0 = GET_TIME_US();
        op_fn();
        uint64_t t1 = GET_TIME_US();

        uint32_t tot = (uint32_t)(t1 - t0);
        uint32_t ent = (uint32_t)g_qsac_bench_rng_us;
        uint32_t kec = (uint32_t)g_qsac_bench_keccak_us;

        samples_us[i] = tot;
        sum_total += tot;
        sum_entropy += ent;
        sum_keccak += kec;
        sum_rng_bytes += g_qsac_bench_rng_bytes;
        if (tot < min_us) min_us = tot;
        if (tot > max_us) max_us = tot;
    }

    sort_u32(samples_us, iters);

    qsac_decomp_record_t rec;
    memset(&rec, 0, sizeof(rec));
    strncpy(rec.name, name, sizeof(rec.name) - 1);
    rec.rng_strategy = strategy;
    rec.iterations = iters;
    rec.avg_total_us = (uint32_t)(sum_total / iters);
    rec.p50_total_us = samples_us[iters / 2];
    uint32_t p95_idx = (iters * 95) / 100;
    if (p95_idx >= iters) p95_idx = iters - 1;
    rec.p95_total_us = samples_us[p95_idx];
    rec.min_total_us = min_us;
    rec.max_total_us = max_us;
    rec.avg_entropy_us = (uint32_t)(sum_entropy / iters);
    rec.avg_keccak_us = (uint32_t)(sum_keccak / iters);
    uint32_t overhead = rec.avg_entropy_us + rec.avg_keccak_us;
    rec.avg_compute_us = (rec.avg_total_us > overhead) ? (rec.avg_total_us - overhead) : 0;
    rec.rng_bytes_per_op = (uint32_t)(sum_rng_bytes / iters);

    if (callback) {
        callback(&rec);
    }
}

void qsac_benchmarks_run_decomposition(uint8_t rng_strategy, qsac_decomp_callback_t callback) {
    if (!callback) return;

    qsac_rng_strategy_t prev = qsac_get_rng_strategy();
    if (qsac_set_rng_strategy((qsac_rng_strategy_t)rng_strategy) != QSAC_OK) {
        return;
    }
    if (rng_strategy == QSAC_RNG_ROSC_CONDITIONED) {
        qsac_set_rosc_delay_loops(100);
    } else {
        qsac_set_rosc_delay_loops(100);
    }

    qsac_sha256((const uint8_t *)"QSAC-DECOMP", 11, g_bench_hash);
    qsac_ecc_keygen(1, g_ecc_pk);
    qsac_mlkem_keygen(g_kem_pk, g_kem_sk);
    qsac_mldsa_keygen(g_dsa_pk, g_dsa_sk);

    run_decomp_op("ML-KEM-512 KeyGen", rng_strategy, 50, op_mlkem_keygen, callback);
    run_decomp_op("ML-KEM-512 Encaps", rng_strategy, 50, op_mlkem_encaps, callback);
    run_decomp_op("ML-KEM-512 Decaps", rng_strategy, 50, op_mlkem_decaps, callback);
    run_decomp_op("ML-DSA-44 KeyGen", rng_strategy, 30, op_mldsa_keygen, callback);
    run_decomp_op("ML-DSA-44 Sign", rng_strategy, 100, op_mldsa_sign, callback);
    run_decomp_op("ML-DSA-44 Verify", rng_strategy, 50, op_mldsa_verify, callback);
    run_decomp_op("ECDH P-256 KeyGen", rng_strategy, 10, op_ecdh_keygen, callback);
    run_decomp_op("ECDH P-256 SharedSecret", rng_strategy, 10, op_ecdh_secret, callback);
    run_decomp_op("Hybrid Handshake Full", rng_strategy, 20, op_hybrid_handshake_full, callback);

    qsac_set_rosc_delay_loops(100);
    qsac_set_rng_strategy(prev);
}

static qsac_tvla_batch_t *g_batch_acc = NULL;

static void tvla_batch_acc_cb(const qsac_tvla_sample_t *sample) {
    if (!g_batch_acc) return;
    double x = (double)sample->execution_time_us;
    g_batch_acc->count++;
    double delta = x - g_batch_acc->mean_us;
    g_batch_acc->mean_us += delta / (double)g_batch_acc->count;
    double delta2 = x - g_batch_acc->mean_us;
    g_batch_acc->m2_us += delta * delta2;
    if (sample->execution_time_us < g_batch_acc->min_us) g_batch_acc->min_us = sample->execution_time_us;
    if (sample->execution_time_us > g_batch_acc->max_us) g_batch_acc->max_us = sample->execution_time_us;
}

void qsac_tvla_run_batch(uint8_t primitive_id, uint8_t class_id, uint32_t count, qsac_tvla_batch_t *out) {
    if (!out || count == 0) return;
    memset(out, 0, sizeof(*out));
    out->primitive_id = primitive_id;
    out->class_id = class_id;
    out->min_us = UINT32_MAX;
    g_batch_acc = out;
    /* Run in chunks of up to 65535 */
    while (count > 0) {
        uint16_t chunk = (count > 65535u) ? 65535u : (uint16_t)count;
        qsac_tvla_run(primitive_id, class_id, chunk, tvla_batch_acc_cb);
        count -= chunk;
    }
    g_batch_acc = NULL;
}

static void welford_push(qsac_tvla_batch_t *acc, uint32_t us) {
    double x = (double)us;
    acc->count++;
    double delta = x - acc->mean_us;
    acc->mean_us += delta / (double)acc->count;
    double delta2 = x - acc->mean_us;
    acc->m2_us += delta * delta2;
    if (us < acc->min_us) acc->min_us = us;
    if (us > acc->max_us) acc->max_us = us;
}

void qsac_tvla_run_interleaved(uint8_t primitive_id, uint32_t count,
                               qsac_tvla_batch_t *out_a, qsac_tvla_batch_t *out_b) {
    if (!out_a || !out_b || count == 0) return;
    memset(out_a, 0, sizeof(*out_a));
    memset(out_b, 0, sizeof(*out_b));
    out_a->primitive_id = primitive_id;
    out_a->class_id = 0;
    out_a->min_us = UINT32_MAX;
    out_b->primitive_id = primitive_id;
    out_b->class_id = 1;
    out_b->min_us = UINT32_MAX;

    if (primitive_id == QSAC_TVLA_PRIMITIVE_MLKEM_DECAPS) {
        static uint8_t pk[QSAC_MLKEM_PUBKEY_SIZE];
        static uint8_t sk[QSAC_MLKEM_PRIVKEY_SIZE];
        static uint8_t ct_valid[QSAC_MLKEM_CIPHERTEXT_SIZE];
        static uint8_t ct_bad[QSAC_MLKEM_CIPHERTEXT_SIZE];
        static uint8_t ss[QSAC_MLKEM_SHARED_SECRET_SIZE];

        qsac_mlkem_keygen(pk, sk);
        qsac_mlkem_encaps(pk, ct_valid, ss);

        for (uint32_t i = 0; i < count; i++) {
            memcpy(ct_bad, ct_valid, sizeof(ct_bad));
            ct_bad[i % sizeof(ct_bad)] ^= (uint8_t)(0xAA ^ (i & 0xFF));

            if ((i & 1u) == 0) {
                uint64_t t0 = GET_TIME_US();
                qsac_mlkem_decaps(sk, ct_valid, ss);
                welford_push(out_a, (uint32_t)(GET_TIME_US() - t0));

                t0 = GET_TIME_US();
                qsac_mlkem_decaps(sk, ct_bad, ss);
                welford_push(out_b, (uint32_t)(GET_TIME_US() - t0));
            } else {
                uint64_t t0 = GET_TIME_US();
                qsac_mlkem_decaps(sk, ct_bad, ss);
                welford_push(out_b, (uint32_t)(GET_TIME_US() - t0));

                t0 = GET_TIME_US();
                qsac_mlkem_decaps(sk, ct_valid, ss);
                welford_push(out_a, (uint32_t)(GET_TIME_US() - t0));
            }
        }
    } else if (primitive_id == QSAC_TVLA_PRIMITIVE_MLDSA_VERIFY) {
        static uint8_t pk[QSAC_MLDSA_PUBKEY_SIZE];
        static uint8_t sk[QSAC_MLDSA_PRIVKEY_SIZE];
        static uint8_t sig_valid[QSAC_MLDSA_SIG_SIZE];
        static uint8_t sig_bad[QSAC_MLDSA_SIG_SIZE];
        static uint8_t msg[32];
        memset(msg, 0x42, sizeof(msg));

        qsac_mldsa_keygen(pk, sk);
        qsac_mldsa_sign(sk, msg, sizeof(msg), sig_valid);

        for (uint32_t i = 0; i < count; i++) {
            memcpy(sig_bad, sig_valid, sizeof(sig_bad));
            sig_bad[i % sizeof(sig_bad)] ^= (uint8_t)(0x55 ^ (i & 0xFF));

            if ((i & 1u) == 0) {
                uint64_t t0 = GET_TIME_US();
                qsac_mldsa_verify(pk, msg, sizeof(msg), sig_valid);
                welford_push(out_a, (uint32_t)(GET_TIME_US() - t0));

                t0 = GET_TIME_US();
                qsac_mldsa_verify(pk, msg, sizeof(msg), sig_bad);
                welford_push(out_b, (uint32_t)(GET_TIME_US() - t0));
            } else {
                uint64_t t0 = GET_TIME_US();
                qsac_mldsa_verify(pk, msg, sizeof(msg), sig_bad);
                welford_push(out_b, (uint32_t)(GET_TIME_US() - t0));

                t0 = GET_TIME_US();
                qsac_mldsa_verify(pk, msg, sizeof(msg), sig_valid);
                welford_push(out_a, (uint32_t)(GET_TIME_US() - t0));
            }
        }
    } else if (primitive_id == QSAC_TVLA_PRIMITIVE_AES_GCM_DEC) {
        /* Fixed-vs-Random with VALID tags on both classes (tests key/GHASH timing) */
        static uint8_t key_a[32], iv_a[12], aad[4], pt_a[256], ct_a[256], tag_a[16];
        static uint8_t key_b[32], iv_b[12], pt_b[256], ct_b[256], tag_b[16], out[256];

        memset(key_a, 0x11, sizeof(key_a));
        memset(iv_a, 0x22, sizeof(iv_a));
        memset(aad, 0x33, sizeof(aad));
        memset(pt_a, 0x44, sizeof(pt_a));
        qsac_aes_gcm_encrypt(key_a, iv_a, aad, sizeof(aad), pt_a, sizeof(pt_a), ct_a, tag_a);

        for (uint32_t i = 0; i < count; i++) {
            /* Deterministic pseudo-random key/iv/pt for Class B (valid tag) */
            for (size_t k = 0; k < sizeof(key_b); k++) key_b[k] = (uint8_t)(0xA5u ^ (i * 17u + k * 31u));
            for (size_t k = 0; k < sizeof(iv_b); k++) iv_b[k] = (uint8_t)(0x5Au ^ (i * 13u + k * 7u));
            for (size_t k = 0; k < sizeof(pt_b); k++) pt_b[k] = (uint8_t)(0x3Cu ^ (i * 29u + k * 3u));
            qsac_aes_gcm_encrypt(key_b, iv_b, aad, sizeof(aad), pt_b, sizeof(pt_b), ct_b, tag_b);

            if ((i & 1u) == 0) {
                uint64_t t0 = GET_TIME_US();
                qsac_aes_gcm_decrypt(key_a, iv_a, aad, sizeof(aad), ct_a, sizeof(pt_a), tag_a, out);
                welford_push(out_a, (uint32_t)(GET_TIME_US() - t0));

                t0 = GET_TIME_US();
                qsac_aes_gcm_decrypt(key_b, iv_b, aad, sizeof(aad), ct_b, sizeof(pt_b), tag_b, out);
                welford_push(out_b, (uint32_t)(GET_TIME_US() - t0));
            } else {
                uint64_t t0 = GET_TIME_US();
                qsac_aes_gcm_decrypt(key_b, iv_b, aad, sizeof(aad), ct_b, sizeof(pt_b), tag_b, out);
                welford_push(out_b, (uint32_t)(GET_TIME_US() - t0));

                t0 = GET_TIME_US();
                qsac_aes_gcm_decrypt(key_a, iv_a, aad, sizeof(aad), ct_a, sizeof(pt_a), tag_a, out);
                welford_push(out_a, (uint32_t)(GET_TIME_US() - t0));
            }
        }
    }
}
