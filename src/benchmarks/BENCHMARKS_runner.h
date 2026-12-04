/**
 * @file BENCHMARKS_runner.h
 * @brief High-precision hardware benchmarking and stack profiling suite for QSAC.
 */

#ifndef BENCHMARKS_RUNNER_H
#define BENCHMARKS_RUNNER_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QSAC_BENCHMARK_NAME_LEN 32

typedef struct {
    char     name[QSAC_BENCHMARK_NAME_LEN];
    uint32_t iterations;
    uint64_t avg_cycles;
    uint64_t min_cycles;
    uint64_t max_cycles;
    uint32_t avg_time_us;
    uint32_t stack_usage_bytes;
    uint32_t data_size_bytes;
} __attribute__((packed)) qsac_benchmark_record_t;

typedef void (*qsac_benchmark_callback_t)(const qsac_benchmark_record_t *record);

void qsac_benchmarks_run_all(qsac_benchmark_callback_t callback);

typedef struct {
    char     name[QSAC_BENCHMARK_NAME_LEN];
    uint8_t  rng_strategy;
    uint32_t iterations;
    uint32_t avg_total_us;
    uint32_t p50_total_us;
    uint32_t p95_total_us;
    uint32_t min_total_us;
    uint32_t max_total_us;
    uint32_t avg_entropy_us;
    uint32_t avg_keccak_us;
    uint32_t avg_compute_us;
    uint32_t rng_bytes_per_op;
} __attribute__((packed)) qsac_decomp_record_t;

typedef void (*qsac_decomp_callback_t)(const qsac_decomp_record_t *record);

void qsac_benchmarks_run_decomposition(uint8_t rng_strategy, qsac_decomp_callback_t callback);

typedef enum {
    QSAC_TVLA_PRIMITIVE_MLKEM_DECAPS = 0,
    QSAC_TVLA_PRIMITIVE_MLDSA_VERIFY = 1,
    QSAC_TVLA_PRIMITIVE_AES_GCM_DEC  = 2,
    QSAC_TVLA_PRIMITIVE_ECDSA_VERIFY = 3
} qsac_tvla_primitive_t;

typedef struct {
    uint8_t  primitive_id;
    uint8_t  class_id;     /* 0 = Fixed / Valid, 1 = Random / Invalid */
    uint16_t sample_index;
    uint32_t execution_time_us;
    uint64_t cpu_cycles;
} __attribute__((packed)) qsac_tvla_sample_t;

typedef void (*qsac_tvla_callback_t)(const qsac_tvla_sample_t *sample);

void qsac_tvla_run(uint8_t primitive_id, uint8_t class_id, uint16_t count, qsac_tvla_callback_t callback);

typedef struct {
    uint8_t  primitive_id;
    uint8_t  class_id;
    uint32_t count;
    double   mean_us;
    double   m2_us; /* Sum of squared deviations for exact variance */
    uint32_t min_us;
    uint32_t max_us;
} __attribute__((packed)) qsac_tvla_batch_t;

void qsac_tvla_run_batch(uint8_t primitive_id, uint8_t class_id, uint32_t count, qsac_tvla_batch_t *out);
void qsac_tvla_run_interleaved(uint8_t primitive_id, uint32_t count, qsac_tvla_batch_t *out_a, qsac_tvla_batch_t *out_b);

#ifdef __cplusplus
}
#endif

#endif /* BENCHMARKS_RUNNER_H */
