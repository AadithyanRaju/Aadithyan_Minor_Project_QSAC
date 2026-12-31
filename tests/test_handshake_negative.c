/**
 * @file test_handshake_negative.c
 * @brief Valid and invalid handshake cases: expected against actual result.
 *
 * Runs the repository's protocol, ML-KEM, ML-DSA, AES-GCM and original P-256
 * code on the host. The ATECC608B is compiled out, so nothing here is evidence
 * about the secure element, the RP2040 binary or timing.
 *
 * Build and run: tests/run_handshake_negative.sh
 */
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>

#include "crypto/atecc608b.h"
#include "hardware/structs/rosc.h"
#include "protocol/PROTOCOL_handshake.h"

#define ROUNDS 20

/* ---- platform stand-ins ---- */
uint64_t time_us_64(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000u + (uint64_t)t.tv_nsec / 1000u;
}
host_shim_rosc_t *host_shim_rosc(void)
{
    static host_shim_rosc_t r;
    uint8_t b = 0;
    if (getrandom(&b, 1, 0) != 1) { perror("getrandom"); _Exit(2); }
    r.randombit = b & 1u;
    return &r;
}
/* Referenced by the backend but unreachable with the feature disabled. */
int atecc608b_random(uint8_t *o) { (void)o; return -1; }
int atecc608b_genkey(uint16_t s, uint8_t *p) { (void)s; (void)p; return -1; }
int atecc608b_ecdh(uint16_t s, const uint8_t *p, uint8_t *o) { (void)s; (void)p; (void)o; return -1; }
int atecc608b_sign(uint16_t s, const uint8_t *d, uint8_t *o) { (void)s; (void)d; (void)o; return -1; }
int atecc608b_verify(const uint8_t *p, const uint8_t *d, const uint8_t *s) { (void)p; (void)d; (void)s; return -1; }

qsac_status_t qsac_crypto_init(void);

/* ---- session state ---- */
static uint8_t gw_pk[QSAC_MLDSA_PUBKEY_SIZE], gw_sk[QSAC_MLDSA_PRIVKEY_SIZE];
static uint8_t other_pk[QSAC_MLDSA_PUBKEY_SIZE], other_sk[QSAC_MLDSA_PRIVKEY_SIZE];
typedef struct {
    qsac_handshake_client_ctx_t c;
    qsac_handshake_server_ctx_t s;
    qsac_client_hello_t ch;
    qsac_server_hello_t sh;
    qsac_client_finished_t fin;
} session_t;
static session_t a, b;

static int cases, failed;

static void report(const char *side, const char *name, const char *expected, int ok, int n, int last)
{
    cases++;
    if (ok != n) failed++;
    printf("%s | %s | %s | %d/%d as expected (last status %d) | %s\n",
           side, name, expected, ok, n, last, ok == n ? "PASS" : "FAIL");
}
static void need(int cond, const char *what)
{
    if (!cond) { printf("SETUP FAILED: %s\n", what); _Exit(2); }
}
static void hello(session_t *x)
{
    memset(x, 0, sizeof *x);
    need(qsac_handshake_client_init(&x->c, 1) == QSAC_OK, "client init");
    need(qsac_handshake_client_create_hello(&x->c, &x->ch) == QSAC_OK, "client hello");
}
static qsac_status_t respond(session_t *x)
{
    return qsac_handshake_server_process_hello_and_respond(&x->s, 2, gw_sk, &x->ch, &x->sh);
}
static qsac_status_t process(session_t *x, const uint8_t *pk)
{
    return qsac_handshake_client_process_server_hello(&x->c, pk, &x->sh, &x->fin);
}
static void to_server_hello(session_t *x) { hello(x); need(respond(x) == QSAC_OK, "server respond"); }
static void to_finished(session_t *x) { to_server_hello(x); need(process(x, gw_pk) == QSAC_OK, "client process"); }

/* Signs the transcript of (ch, sh) as the genuine gateway would. This isolates
 * the peer-point check: the signature is valid and only the point is bad. */
static void resign(session_t *x)
{
    static const char label[] = "QSAC-TRANSCRIPT-v1:";
    uint8_t buf[sizeof label + 2048], h[32];
    size_t n = 0;
#define ADD(p, l) do { memcpy(buf + n, (p), (l)); n += (l); } while (0)
    ADD(label, sizeof label - 1);
    ADD(x->ch.client_nonce, QSAC_NONCE_SIZE);
    ADD(x->sh.server_nonce, QSAC_NONCE_SIZE);
    ADD(x->ch.ecdh_pubkey, QSAC_ECC_PUBKEY_SIZE);
    ADD(x->sh.ecdh_pubkey, QSAC_ECC_PUBKEY_SIZE);
    ADD(x->ch.mlkem_pubkey, QSAC_MLKEM_PUBKEY_SIZE);
    ADD(x->sh.mlkem_ciphertext, QSAC_MLKEM_CIPHERTEXT_SIZE);
#undef ADD
    need(qsac_sha256(buf, n, h) == QSAC_OK, "hash");
    need(qsac_mldsa_sign(gw_sk, h, sizeof h, x->sh.mldsa_signature) == QSAC_OK, "re-sign");
}
static void flip(uint8_t *p, size_t len, int round)
{
    /* First byte, last byte, then positions spread over the field. */
    size_t i = round == 0 ? 0 : round == 1 ? len - 1 : ((size_t)round * 7919u) % len;
    p[i] ^= (uint8_t)(1u << (round & 7));
}

/* ---- P-256 points ---- */
static const uint8_t P[32] = {
    0xff,0xff,0xff,0xff,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff };
static const uint8_t SQRT_B[32] = { /* (0, SQRT_B) is on the curve */
    0x66,0x48,0x5c,0x78,0x0e,0x2f,0x83,0xd7,0x24,0x33,0xbd,0x5d,0x84,0xa0,0x6b,0xb6,
    0x54,0x1c,0x2a,0xf3,0x1d,0xae,0x87,0x17,0x28,0xbf,0x85,0x6a,0x17,0x4f,0x93,0xf4 };
enum { PT_FLIP, PT_ZERO, PT_FF, PT_P_X, PT_RANDOM, PT_COUNT };
static const char *const PT_NAME[] = {
    "one bit of point changed", "point (0,0)", "all bytes 0xFF",
    "non-canonical x = p (same residue as valid x = 0)", "random 64 bytes" };
static void bad_point(uint8_t *pt, int kind, int round)
{
    switch (kind) {
    case PT_FLIP:   flip(pt, 64, round); break;
    case PT_ZERO:   memset(pt, 0, 64); break;
    case PT_FF:     memset(pt, 0xff, 64); break;
    case PT_P_X:    memcpy(pt, P, 32); memcpy(pt + 32, SQRT_B, 32); break;
    default:        need(getrandom(pt, 64, 0) == 64, "getrandom"); break;
    }
}

int main(void)
{
    int ok, last, r;
    need(qsac_crypto_init() == QSAC_OK, "crypto init");
    need(qsac_mldsa_keygen(gw_pk, gw_sk) == QSAC_OK, "gateway key");
    need(qsac_mldsa_keygen(other_pk, other_sk) == QSAC_OK, "other key");

#define CASE(side, name, expected, setup, act, cond)                      \
    do {                                                                  \
        ok = 0; last = 0;                                                 \
        for (r = 0; r < ROUNDS; r++) { setup; last = (act); ok += (cond) ? 1 : 0; } \
        report(side, name, expected, ok, ROUNDS, last);                   \
    } while (0)
#define DEV_REJECT (last == QSAC_ERR_VERIFY_FAIL && a.c.state == QSAC_HS_STATE_FAILED)
#define GW_REJECT  (last == QSAC_ERR_VERIFY_FAIL && a.s.state == QSAC_HS_STATE_FAILED)

    CASE("both", "valid handshake", "accept, equal keys", to_finished(&a),
         qsac_handshake_server_process_finished(&a.s, &a.fin),
         last == QSAC_OK && a.s.state == QSAC_HS_STATE_ESTABLISHED &&
         a.c.state == QSAC_HS_STATE_ESTABLISHED && !memcmp(a.c.session_key, a.s.session_key, 32));

    CASE("device", "ML-DSA signature changed", "reject",
         to_server_hello(&a); flip(a.sh.mldsa_signature, QSAC_MLDSA_SIG_SIZE, r), process(&a, gw_pk), DEV_REJECT);
    CASE("device", "gateway nonce changed", "reject",
         to_server_hello(&a); flip(a.sh.server_nonce, QSAC_NONCE_SIZE, r), process(&a, gw_pk), DEV_REJECT);
    CASE("device", "gateway ECDH key changed, not re-signed", "reject",
         to_server_hello(&a); flip(a.sh.ecdh_pubkey, QSAC_ECC_PUBKEY_SIZE, r), process(&a, gw_pk), DEV_REJECT);
    CASE("device", "ML-KEM ciphertext changed", "reject",
         to_server_hello(&a); flip(a.sh.mlkem_ciphertext, QSAC_MLKEM_CIPHERTEXT_SIZE, r), process(&a, gw_pk), DEV_REJECT);
    CASE("device", "device nonce changed in transit", "reject",
         hello(&a); flip(a.ch.client_nonce, QSAC_NONCE_SIZE, r); need(respond(&a) == QSAC_OK, "respond"),
         process(&a, gw_pk), DEV_REJECT);
    CASE("device", "incorrect trust anchor", "reject",
         to_server_hello(&a), process(&a, other_pk), DEV_REJECT);
    CASE("device", "ServerHello replayed into a new session", "reject",
         to_finished(&b); hello(&a); a.sh = b.sh, process(&a, gw_pk), DEV_REJECT);
    CASE("device", "ServerHello replayed into its own finished session", "reject, session unchanged",
         to_finished(&a), process(&a, gw_pk),
         last == QSAC_ERR_INVALID_PARAM && a.c.state == QSAC_HS_STATE_ESTABLISHED);

    CASE("gateway", "Finished tag changed", "reject",
         to_finished(&a); flip(a.fin.tag, QSAC_AES_TAG_SIZE, r),
         qsac_handshake_server_process_finished(&a.s, &a.fin), GW_REJECT);
    CASE("gateway", "Finished ciphertext changed", "reject",
         to_finished(&a); flip(a.fin.encrypted_confirmation, QSAC_HANDSHAKE_CONFIRMATION_SIZE, r),
         qsac_handshake_server_process_finished(&a.s, &a.fin), GW_REJECT);
    CASE("gateway", "Finished IV changed", "reject",
         to_finished(&a); flip(a.fin.iv, QSAC_AES_IV_SIZE, r),
         qsac_handshake_server_process_finished(&a.s, &a.fin), GW_REJECT);
    CASE("gateway", "Finished from another session", "reject",
         to_finished(&b); to_finished(&a); a.fin = b.fin,
         qsac_handshake_server_process_finished(&a.s, &a.fin), GW_REJECT);

    for (int k = 0; k < PT_COUNT; k++) {
        char name[96];
        snprintf(name, sizeof name, "P-256: %s, validly signed", PT_NAME[k]);
        CASE("device", name, "reject",
             to_server_hello(&a); bad_point(a.sh.ecdh_pubkey, k, r); resign(&a), process(&a, gw_pk),
             last == QSAC_ERR_HSM_FAULT && a.c.state == QSAC_HS_STATE_FAILED);
        snprintf(name, sizeof name, "P-256: %s, in ClientHello", PT_NAME[k]);
        CASE("gateway", name, "reject",
             hello(&a); bad_point(a.ch.ecdh_pubkey, k, r), respond(&a),
             last == QSAC_ERR_HSM_FAULT && a.s.state == QSAC_HS_STATE_FAILED);
    }

    /* Control: re-signing an untouched ServerHello must still be accepted. */
    CASE("device", "control: untouched ServerHello, re-signed", "accept",
         to_server_hello(&a); resign(&a), process(&a, gw_pk), last == QSAC_OK);

    printf("%d cases, %d failed\n", cases, failed);
    return failed ? 1 : 0;
}
