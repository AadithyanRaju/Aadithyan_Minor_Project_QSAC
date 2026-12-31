#!/usr/bin/env bash
# Builds and runs tests/test_handshake_negative.c on the host (no board needed).
# Extra arguments go to the compiler, for example -fsanitize=address,undefined.
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
${CC:-gcc} -std=gnu11 -O1 -g -Wall "$@" -DQSAC_PLATFORM_PICO -DQSAC_PQC_ENABLED -DQSAC_FEATURE_ATECC608B=0 \
    -Itests/host_shim -Isrc -Isrc/crypto -Isrc/crypto/pqc/mlkem512 -Isrc/crypto/pqc/mldsa44 \
    -Isrc/protocol -Ithird_party/micro-ecc \
    tests/test_handshake_negative.c src/protocol/PROTOCOL_handshake.c \
    src/crypto/{pico_crypto_backend,drbg,fips202,sha256,sha3,aes_gcm,tiny_aes,pqc_backend}.c \
    src/crypto/pqc/mlkem512/*.c src/crypto/pqc/mldsa44/*.c third_party/micro-ecc/uECC.c \
    -o "$out/test"
"$out/test"
