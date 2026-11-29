/**
 * @file test_pqc_standalone.c
 * @brief Standalone host test for ML-KEM-512 and ML-DSA-44.
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "acvp_vectors.h"

#if defined(PICO_ON_DEVICE) || defined(PICO_BOARD) || defined(LIB_PICO_STDLIB)
#include "pico/stdlib.h"
#endif

#if __has_include("crypto_api.h")
#include "crypto_api.h"
#include "fips202.h"
#include "CRYPTO_PQC_MLKEM512_kem.h"
#include "CRYPTO_PQC_MLDSA44_sign.h"
#elif __has_include("crypto/crypto_api.h")
#include "crypto/crypto_api.h"
#include "crypto/fips202.h"
#include "crypto/pqc/mlkem512/CRYPTO_PQC_MLKEM512_kem.h"
#include "crypto/pqc/mldsa44/CRYPTO_PQC_MLDSA44_sign.h"
#else
#include "../src/crypto/crypto_api.h"
#include "../src/crypto/fips202.h"
#include "../src/crypto/pqc/mlkem512/CRYPTO_PQC_MLKEM512_kem.h"
#include "../src/crypto/pqc/mldsa44/CRYPTO_PQC_MLDSA44_sign.h"
#endif

/* Host / Test random bytes generator */
qsac_status_t qsac_random_bytes(uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        buf[i] = (uint8_t)(rand() & 0xFF);
    }
    return QSAC_OK;
}

int main(void) {
#if defined(PICO_ON_DEVICE) || defined(PICO_BOARD) || defined(LIB_PICO_STDLIB)
    stdio_init_all();
#endif
    srand(42);
    printf("=== Starting PQC Unit Tests on Host ===\n");

    /* 1. Test FIPS 202 SHA-3 / SHAKE Known-Answer Tests */
    uint8_t digest[32];
    uint8_t digest64[64];
    sha3_256(digest, (const uint8_t *)"", 0);
    const uint8_t sha3_expected[32] = {
        0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66,
        0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61, 0xd6, 0x62,
        0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa,
        0x82, 0xd8, 0x0a, 0x4b, 0x80, 0xf8, 0x43, 0x4a
    };
    if (memcmp(digest, sha3_expected, 32) != 0) {
        printf("[FAIL] SHA3-256 KAT mismatch!\n");
        return 1;
    }
    sha3_512(digest64, (const uint8_t *)"", 0);
    const uint8_t sha3_512_expected[64] = {
        0xa6, 0x9f, 0x73, 0xcc, 0xa2, 0x3a, 0x9a, 0xc5,
        0xc8, 0xb5, 0x67, 0xdc, 0x18, 0x5a, 0x75, 0x6e,
        0x97, 0xc9, 0x82, 0x16, 0x4f, 0xe2, 0x58, 0x59,
        0xe0, 0xd1, 0xdc, 0xc1, 0x47, 0x5c, 0x80, 0xa6,
        0x15, 0xb2, 0x12, 0x3a, 0xf1, 0xf5, 0xf9, 0x4c,
        0x11, 0xe3, 0xe9, 0x40, 0x2c, 0x3a, 0xc5, 0x58,
        0xf5, 0x00, 0x19, 0x9d, 0x95, 0xb6, 0xd3, 0xe3,
        0x01, 0x75, 0x85, 0x86, 0x28, 0x1d, 0xcd, 0x26
    };
    if (memcmp(digest64, sha3_512_expected, 64) != 0) {
        printf("[FAIL] SHA3-512 KAT mismatch!\n");
        return 1;
    }
    shake128(digest, 32, (const uint8_t *)"", 0);
    const uint8_t shake128_expected[32] = {
        0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d,
        0x61, 0x60, 0x45, 0x50, 0x76, 0x05, 0x85, 0x3e,
        0xd7, 0x3b, 0x80, 0x93, 0xf6, 0xef, 0xbc, 0x88,
        0xeb, 0x1a, 0x6e, 0xac, 0xfa, 0x66, 0xef, 0x26
    };
    if (memcmp(digest, shake128_expected, 32) != 0) {
        printf("[FAIL] SHAKE128 KAT mismatch!\n");
        return 1;
    }
    shake256(digest, 32, (const uint8_t *)"", 0);
    const uint8_t shake256_expected[32] = {
        0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13,
        0x23, 0x3b, 0x3f, 0xeb, 0x74, 0x3e, 0xeb, 0x24,
        0x3f, 0xcd, 0x52, 0xea, 0x62, 0xb8, 0x1b, 0x82,
        0xb5, 0x0c, 0x27, 0x64, 0x6e, 0xd5, 0x76, 0x2f
    };
    if (memcmp(digest, shake256_expected, 32) != 0) {
        printf("[FAIL] SHAKE256 KAT mismatch!\n");
        return 1;
    }
    printf("[PASS] FIPS 202 KATs (SHA3-256, SHA3-512, SHAKE128, SHAKE256) matched!\n");

    /* 2. Test ML-KEM-512 (FIPS 203) Official NIST ACVP Vectors */
    printf("\n--- Testing ML-KEM-512 (NIST ACVP FIPS 203) ---\n");
    uint8_t kem_pk[800], kem_sk[1632], kem_ct[768];
    uint8_t ss_alice[32], ss_bob[32], ss_corrupt[32];

    pqcrystals_kyber512_ref_keypair_derand(kem_pk, kem_sk, ACVP_MLKEM512_KG_COINS);
    sha3_256(digest, kem_pk, sizeof(kem_pk));
    if (memcmp(digest, ACVP_MLKEM512_KG_EK_SHA3, 32) != 0) {
        printf("[FAIL] ACVP ML-KEM-512 KeyGen ek mismatch!\n");
        return 1;
    }
    sha3_256(digest, kem_sk, sizeof(kem_sk));
    if (memcmp(digest, ACVP_MLKEM512_KG_DK_SHA3, 32) != 0) {
        printf("[FAIL] ACVP ML-KEM-512 KeyGen dk mismatch!\n");
        return 1;
    }
    pqcrystals_kyber512_ref_enc_derand(kem_ct, ss_alice, ACVP_MLKEM512_ENC_EK, ACVP_MLKEM512_ENC_M);
    sha3_256(digest, kem_ct, sizeof(kem_ct));
    if (memcmp(digest, ACVP_MLKEM512_ENC_C_SHA3, 32) != 0) {
        printf("[FAIL] ACVP ML-KEM-512 Encap ciphertext mismatch!\n");
        return 1;
    }
    if (memcmp(ss_alice, ACVP_MLKEM512_ENC_K, 32) != 0) {
        printf("[FAIL] ACVP ML-KEM-512 Encap shared secret mismatch!\n");
        return 1;
    }
    pqcrystals_kyber512_ref_dec(ss_bob, ACVP_MLKEM512_DEC_C, ACVP_MLKEM512_DEC_DK);
    if (memcmp(ss_bob, ACVP_MLKEM512_DEC_K, 32) != 0) {
        printf("[FAIL] ACVP ML-KEM-512 Decap shared secret mismatch!\n");
        return 1;
    }
    printf("[PASS] NIST ACVP ML-KEM-512 (FIPS 203) KeyGen, Encap & Decap matched!\n");

    /* 3. Test ML-DSA-44 (FIPS 204) Official NIST ACVP Vectors */
    printf("\n--- Testing ML-DSA-44 (NIST ACVP FIPS 204) ---\n");
    uint8_t acvp_dsa_pk[1312], acvp_dsa_sk[2560], acvp_dsa_sig[2420];
    uint8_t zero_rnd[32] = {0};
    size_t acvp_siglen = 0;

    pqcrystals_dilithium2_ref_keypair_derand(acvp_dsa_pk, acvp_dsa_sk, ACVP_MLDSA44_KG_SEED);
    sha3_256(digest, acvp_dsa_pk, sizeof(acvp_dsa_pk));
    if (memcmp(digest, ACVP_MLDSA44_KG_PK_SHA3, 32) != 0) {
        printf("[FAIL] ACVP ML-DSA-44 KeyGen pk mismatch!\n");
        return 1;
    }
    sha3_256(digest, acvp_dsa_sk, sizeof(acvp_dsa_sk));
    if (memcmp(digest, ACVP_MLDSA44_KG_SK_SHA3, 32) != 0) {
        printf("[FAIL] ACVP ML-DSA-44 KeyGen sk mismatch!\n");
        return 1;
    }
    pqcrystals_dilithium2_ref_signature_derand(
        acvp_dsa_sig, &acvp_siglen, ACVP_MLDSA44_SG_MSG, sizeof(ACVP_MLDSA44_SG_MSG),
        zero_rnd, ACVP_MLDSA44_SG_SK);
    sha3_256(digest, acvp_dsa_sig, acvp_siglen);
    if (memcmp(digest, ACVP_MLDSA44_SG_SIG_SHA3, 32) != 0) {
        printf("[FAIL] ACVP ML-DSA-44 SigGen signature mismatch!\n");
        return 1;
    }
    if (pqcrystals_dilithium2_ref_verify(ACVP_MLDSA44_SV_INV_SIG, sizeof(ACVP_MLDSA44_SV_INV_SIG),
                                         ACVP_MLDSA44_SV_INV_MSG, sizeof(ACVP_MLDSA44_SV_INV_MSG),
                                         ACVP_MLDSA44_SV_INV_PK) == 0) {
        printf("[FAIL] ACVP ML-DSA-44 SigVer accepted an invalid signature!\n");
        return 1;
    }
    printf("[PASS] NIST ACVP ML-DSA-44 (FIPS 204) KeyGen, SigGen & SigVer matched!\n");

    /* 4. Test ML-KEM-512 Randomized Roundtrip + Implicit Rejection */

    if (pqcrystals_kyber512_ref_keypair(kem_pk, kem_sk) != 0) {
        printf("[FAIL] ML-KEM KeyGen failed\n");
        return 1;
    }
    printf("[PASS] ML-KEM KeyGen\n");

    if (pqcrystals_kyber512_ref_enc(kem_ct, ss_alice, kem_pk) != 0) {
        printf("[FAIL] ML-KEM Encaps failed\n");
        return 1;
    }
    printf("[PASS] ML-KEM Encaps (ss: %02x%02x%02x%02x...)\n", ss_alice[0], ss_alice[1], ss_alice[2], ss_alice[3]);

    if (pqcrystals_kyber512_ref_dec(ss_bob, kem_ct, kem_sk) != 0) {
        printf("[FAIL] ML-KEM Decaps failed\n");
        return 1;
    }
    printf("[PASS] ML-KEM Decaps (ss: %02x%02x%02x%02x...)\n", ss_bob[0], ss_bob[1], ss_bob[2], ss_bob[3]);

    if (memcmp(ss_alice, ss_bob, 32) != 0) {
        printf("[FAIL] ML-KEM Shared secret mismatch!\n");
        return 1;
    }
    printf("[PASS] ML-KEM Shared secret match!\n");

    kem_ct[0] ^= 0xFF;
    pqcrystals_kyber512_ref_dec(ss_corrupt, kem_ct, kem_sk);
    if (memcmp(ss_alice, ss_corrupt, 32) == 0) {
        printf("[FAIL] ML-KEM Implicit rejection failed (corrupted ct gave same secret)\n");
        return 1;
    }
    printf("[PASS] ML-KEM Implicit rejection on corrupt ciphertext\n");

    /* 3. Test ML-DSA-44 */
    printf("\n--- Testing ML-DSA-44 ---\n");
    uint8_t dsa_pk[1312], dsa_sk[2560], dsa_sig[2420];
    size_t siglen = 0;
    const char *msg = "QSAC Post-Quantum Access Control Token";
    size_t msglen = strlen(msg);

    if (pqcrystals_dilithium2_ref_keypair(dsa_pk, dsa_sk) != 0) {
        printf("[FAIL] ML-DSA KeyGen failed\n");
        return 1;
    }
    printf("[PASS] ML-DSA KeyGen\n");

    if (pqcrystals_dilithium2_ref_signature(dsa_sig, &siglen, (const uint8_t *)msg, msglen, dsa_sk) != 0) {
        printf("[FAIL] ML-DSA Sign failed\n");
        return 1;
    }
    printf("[PASS] ML-DSA Sign (siglen: %zu)\n", siglen);

    if (pqcrystals_dilithium2_ref_verify(dsa_sig, siglen, (const uint8_t *)msg, msglen, dsa_pk) != 0) {
        printf("[FAIL] ML-DSA Verify failed\n");
        return 1;
    }
    printf("[PASS] ML-DSA Verify\n");

    dsa_sig[0] ^= 0x55;
    if (pqcrystals_dilithium2_ref_verify(dsa_sig, siglen, (const uint8_t *)msg, msglen, dsa_pk) == 0) {
        printf("[FAIL] ML-DSA Verify accepted corrupted signature!\n");
        return 1;
    }
    printf("[PASS] ML-DSA Corrupted signature rejected\n");

    dsa_sig[0] ^= 0x55; // restore
    const char *fake_msg = "QSAC Post-Quantum Access Control Fake!";
    if (pqcrystals_dilithium2_ref_verify(dsa_sig, siglen, (const uint8_t *)fake_msg, strlen(fake_msg), dsa_pk) == 0) {
        printf("[FAIL] ML-DSA Verify accepted tampered message!\n");
        return 1;
    }
    printf("[PASS] ML-DSA Tampered message rejected\n");

    printf("\n=== ALL HOST PQC TESTS PASSED! ===\n");
    return 0;
}
