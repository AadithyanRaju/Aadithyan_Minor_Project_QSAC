# QSAC Threat Model, Security Boundaries, and Limitations

## 1. System Architecture & Trust Boundaries

QSAC separates the system into three principals:
1. **Authority (Offline Issuer)**: Holds the long-term `ML-DSA-44` authority private key (`auth_sk`) used to sign offline capability tokens.
2. **Host Gateway (`tools/gateway/qsac_server.py`)**: Initiates the hybrid handshake over UART/USB-CDC, holds the server `ML-DSA-44` identity key (`server_sk`), and relays capability tokens and AES-256-GCM commands.
3. **Edge Controller (RP2040 + optional ATECC608B)**: Stores the pinned `server_pk` and `auth_pk`, executes the hybrid handshake, verifies capability tokens locally, and actuates GPIO/door outputs.

```
[Authority] --(offline ML-DSA-44 token)--> [Host Gateway] <---(UART/USB-CDC, untrusted)---> [RP2040] <--(I2C0)--> [ATECC608B]
```

## 2. Adversary Model

- **Dolev-Yao Transport Adversary**: Full control over the UART/USB-CDC link — can eavesdrop, drop, reorder, inject, or bit-flip frames (`OP_CLIENT_HELLO`, `OP_SERVER_HELLO`, `OP_SUBMIT_TOKEN`, `OP_ENCRYPTED_MSG`).
- **Harvest-Now, Decrypt-Later (HNDL) Quantum Adversary**: Records handshake transcripts today and later solves ECDH P-256 using a cryptanalytically relevant quantum computer (CRQC), OR conversely an adversary that breaks ML-KEM-512 while P-256 remains hard.
- **Token Replay & Cross-Device Adversary**: Captures a valid capability token issued for Device A and replays it to Device A within its `[issued_at, expires_at]` window or submits it to Device B.

## 3. Security Goals & Implemented Controls

| Security Property | Mechanism in QSAC | Verification |
| :--- | :--- | :--- |
| **Hybrid Confidentiality** | Ephemeral ECDH P-256 + ML-KEM-512 combined via `HKDF-SHA-256` (`PROTOCOL_handshake.c`) | ProVerif model (`formal/qsac_handshake.pv`) + `SEC-04` |
| **Transcript Authentication** | `ML-DSA-44` signature over `SHA-256("QSAC-TRANSCRIPT-v1:" \|\| nonces \|\| keys \|\| ct)` | ProVerif injective event query + `SEC-04` |
| **Session Integrity & Anti-Replay** | `AES-256-GCM` with monotonic 32-bit `rx_counter` AAD (`PROTOCOL_uart_bridge.c`) | `SEC-09`, `SEC-10` |
| **Token Integrity & Authority Binding** | `ML-DSA-44` signature over 44-byte packed `qsac_token_payload_t` | `SEC-05`, `SEC-06` |
| **Cross-Device Token Rejection** | `qsac_token_verify()` enforces `device_id == g_device_id` (`PROTOCOL_token_verify.c`) | `SEC-11` |
| **Valid-Window Token Replay Defense** | 16-byte `nonce` checked against 32-entry RAM ring buffer after signature verification; `OP_SUBMIT_TOKEN` gated on established session | `SEC-12` (`12/12 PASSED`) |
| **Authenticated Clock & Unique ID** | Forward-only `OP_SYNC_TIME` encrypted under AES-256-GCM session; `device_id` derived from RP2040 unique board ID (`pico_get_unique_board_id`) | `OP_GET_DEVICE_ID`, `OP_SYNC_TIME` |
| **Parser & Framing Robustness** | `0xAA 0x55` sync, `RX_BUFFER_SIZE` bounds check, CRC-16-CCITT, 50 ms inter-byte timeout | `SEC-01`, `SEC-02`, `SEC-03`, `fuzzer.py` |

## 4. Explicit Limitations & Hardware Scope

To avoid overclaiming, the following boundaries are explicitly documented:

1. **ATECC608B Key Isolation Scope**: The Microchip ATECC608B protects **classical** ECC P-256 private keys and provides a hardware TRNG over I2C0. It has no lattice co-processor; therefore, `ML-KEM-512` and `ML-DSA-44` ephemeral/authority keys reside in RP2040 SRAM/Flash, not inside the secure element.
2. **Secure Boot (`src/boot/secure_boot.c`) is a Design Prototype**: The RP2040 lacks a hardware immutable boot ROM root of trust for user-defined PQC keys (unless OTP/flash-lock on RP2350 is used). In `secure_boot.c`, the firmware image header itself is unsigned, and `QSAC_SIG_ALGO_SLHDSA` returns `QSAC_ERR_NOT_IMPLEMENTED`. Secure boot is presented as a software verification prototype, not an enforced hardware root of trust.
3. **Device Clock, Gateway Trust & RAM Replay Cache**: The RP2040 has no battery-backed RTC; `qsac_token_sync_clock()` anchors a monotonic `time_us_64()` offset once synchronized over an authenticated AES-256-GCM session (`OP_SYNC_TIME`, forward-only within a boot). Because the RP2040 loses its clock across power cycles, the gateway is trusted to provide an honest epoch on the first sync after each reboot. The 32-entry token `nonce` replay cache resides in SRAM, so it clears on reboot and evicts entries after 32 newer tokens; persistent flash-backed replay state is needed if cross-reboot replay resistance is required.
4. **Entropy Source Conditioning**: The RP2040 ROSC (`rosc_hw->randombit`) is not an NIST SP 800-90B-validated entropy source. QSAC applies SP 800-90B online health tests (RCT `C=41`, APT `W=512, C=411` for `H >= 0.5`, `alpha = 2^-20`) that fail closed (`QSAC_ERR_RNG_FAIL`) and SHAKE-256 conditioning/DRBG (`src/crypto/drbg.c`). `tools/benchmarks/sp800_90b_entropy.py` provides screening estimators on 131 kbit/setting (`16,384` bytes); NIST's official `SP800-90B_EntropyAssessment` (`ea_non_iid`) C++ suite should be run on `>= 1M` samples across multiple boards and temperatures for formal validation.
5. **Timing Assessment & Constant-Time Scope**: `tools/security/tvla_timing_evaluator.py` performs an interleaved, single-key microsecond-resolution Welch's t-test timing check (`OP_TVLA_INTERLEAVED`, `N=1,000` per class for `ML-KEM-512 Decaps` and `AES-256-GCM`, `N=200` for `ML-DSA-44 Verify`). It is **not** a power or electromagnetic (EM) TVLA and does not prove constant-time execution. Measured results (`tools/security/tvla_results_rp2040.json`):
   - `AES-256-GCM Decrypt (Valid Tags)` with mask-based `ghash_mult()` (`src/crypto/aes_gcm.c`): `6084.46 us` vs `6084.42 us` (`|t| = 0.564`, `PASS`); note that invalid tags still return early before CTR decryption (verify-then-decrypt).
   - `ML-KEM-512 Decaps (Implicit Rej.)`: After eliminating all three `__aeabi_uidiv` (KyberSlash) divisions in `poly_compress`, `poly_tomsg`, and `polyvec_compress_du` (verified `0` calls in ELF disassembly; total Decaps latency improved by `~30 us`), interleaved single-key Decaps still exhibits `12847.33 us` vs `12870.05 us` (`-22.72 us`, `0.18%`, **`|t| = 32.241`, `VARIANCE`**; before fix: `12877.72 us` vs `12899.65 us`, `|t| = 29.100`). **QSAC does not claim constant-time execution for `ML-KEM-512 Decaps`**.
   - `ML-DSA-44 Verify`: `44755.66 us` vs `44719.22 us` (`|t| = 22.183`, `EARLY-EX`, expected on invalid signatures).
6. **PQC Standard Conformance & Lineage**: `src/crypto/pqc/mlkem512/` and `src/crypto/pqc/mldsa44/` are derived from `pq-crystals/kyber` and `pq-crystals/dilithium`, updated to implement **FIPS 203** (`d || k` domain separation, `ss = K`) and **FIPS 204** (`xi || k || l`, `0x00 || 0x00 || M` empty-context prefix, hedged `K || rnd || mu`) and tested against official NIST ACVP-Server vectors (`KeyGen`, `Encap`, `Decap`, `SigGen`, `SigVer`) in `tests/acvp_vectors.h` / `tests/test_pqc_standalone.c` (not FIPS 140-3 / ACVP lab-validated).
