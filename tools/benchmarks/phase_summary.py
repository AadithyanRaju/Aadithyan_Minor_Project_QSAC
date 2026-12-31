#!/usr/bin/env python3
"""Summarise direct in-handshake timing ('I' rows of the QSAC_MEMBENCH_PHASES build).

Usage: phase_summary.py LOG [--plain SESSIONS_LOG]

share  = (ML-KEM KeyGen + Decaps + ML-DSA Verify) / (hello + process), all
         from the same session. The median of the per-session shares and the
         ratio of the medians are reported separately.
cost   = recorded against unrecorded sessions of the same build, and against
         the 'P' rows of the build without timers when --plain is given.
Medians and quartiles are nearest-rank, as in the other scripts.
"""
import argparse, math, collections
HZ = 125e6
COL = "ec_kg kem_kg dsa_ver ec_ss kem_dec rng sha hkdf aes".split()
def q(v, p):
    v = sorted(v); return v[max(1, math.ceil(p * len(v))) - 1]
def main():
    ap = argparse.ArgumentParser(); ap.add_argument("log"); ap.add_argument("--plain")
    a = ap.parse_args()
    rows = collections.OrderedDict(); bad = 0
    for ln in open(a.log, errors="replace"):
        f = ln.strip().split(",")
        if f[0] != "I": continue
        if len(f) != 18: raise SystemExit("malformed row: " + ln)
        bad += f[17] != "1"
        rows.setdefault((f[1], f[2]), []).append([int(x) for x in f[4:17]])
    plain = collections.defaultdict(list)
    if a.plain:
        for ln in open(a.plain, errors="replace"):
            f = ln.strip().split(",")
            if f[0] == "P": plain[(f[1], f[2])].append(int(f[4]) + int(f[5]))
    ms = lambda c: c / HZ * 1e3
    print("failed sessions:", bad)
    print("| ECDH | lattice | n | total ms | share median % | share IQR % | ratio of medians % | KEM KG | KEM Dec | DSA Ver | ECDH KG | ECDH SS | rest | unrecorded diff % | plain build diff % |")
    print("|" + "---|" * 15)
    for (bk, lv), rs in rows.items():
        rec = [r for r in rs if r[0]]; off = [r for r in rs if not r[0]]
        tot = [r[1] + r[2] for r in rec]; ph = {c: [r[3 + i] for r in rec] for i, c in enumerate(COL)}
        pqc = [x + y + z for x, y, z in zip(ph["kem_kg"], ph["kem_dec"], ph["dsa_ver"])]
        rest = [t - sum(r[3:12]) + sum(r[8:12]) for t, r in zip(tot, rec)]
        sh = [100 * p / t for p, t in zip(pqc, tot)]
        d = lambda ref: f"{100 * (q(tot, .5) / q(ref, .5) - 1):+.2f}" if ref else "-"
        print(f"| {bk} | {lv} | {len(rec)} | {ms(q(tot,.5)):.2f} | {q(sh,.5):.2f} | {q(sh,.25):.2f}-{q(sh,.75):.2f} | {100*q(pqc,.5)/q(tot,.5):.2f} | "
              + " | ".join(f"{ms(q(ph[c],.5)):.2f}" for c in ("kem_kg", "kem_dec", "dsa_ver", "ec_kg", "ec_ss"))
              + f" | {ms(q(rest,.5)):.2f} | {d([r[1] + r[2] for r in off])} | {d(plain[(bk, lv)])} |")
main()
