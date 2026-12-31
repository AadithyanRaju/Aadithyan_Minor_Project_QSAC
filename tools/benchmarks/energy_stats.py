#!/usr/bin/env python3
"""Per-session device energy from an INA219 'E' log: mean, 95% CI, median, IQR.

Usage: energy_stats.py LOG [--shunt-ohm 0.1]

Total is board energy over the two device steps. Net subtracts the sleeping
baseline; it is given for the lowest and highest baseline in the log, because
the baseline drifts. The CI covers run-to-run spread only, not shunt or INA219
gain error, which scale every value alike.
"""
import argparse, math, statistics as st
ap = argparse.ArgumentParser(); ap.add_argument("log"); ap.add_argument("--shunt-ohm", type=float, default=0.1)
a = ap.parse_args()
S, base, bad = {}, [], 0
for ln in open(a.log, errors="replace"):
    p = ln.strip().split(",")
    if p[0] != "E" or len(p) != 11: continue
    us, isr, n, tot, mv, ok = map(int, p[5:])
    if not ok: bad += 1; continue
    if n == 0: continue
    mw = tot / n * 0.010 / a.shunt_ohm * mv / 1000
    if p[1] == "base":
        if p[4] == "sleep": base.append(mw)
    elif p[4].startswith("client"):
        S.setdefault((p[1], p[2]), {}).setdefault(p[3], {})[p[4]] = ((us - isr) / 1e6, mw, n)
q = lambda v, f: sorted(v)[max(1, math.ceil(f * len(v))) - 1]
print("bad records:", bad, "| sleep baseline mW:", ", ".join(f"{b:.1f}" for b in base))
print("| ECDH | lattice | n | total mean mJ | 95% CI | median | IQR | net mJ (high-low baseline) | power mW | min samples hello/finish |")
print("|" + "---|" * 10)
for (b, l), ss in S.items():
    full = [s for s in ss.values() if len(s) == 2]
    t = [sum(x[0] for x in s.values()) for s in full]; e = [sum(x[0] * x[1] for x in s.values()) for s in full]
    m = st.mean(e); ci = 2.01 * st.stdev(e) / math.sqrt(len(e))
    k = [min(s[x][2] for s in full) for x in ("client_hello", "client_finish")]
    print(f"| {b} | {l} | {len(e)} | {m:.2f} | ±{ci:.2f} | {q(e,.5):.2f} | {q(e,.25):.2f}-{q(e,.75):.2f} | {m-max(base)*st.mean(t):.1f}-{m-min(base)*st.mean(t):.1f} | {sum(e)/sum(t):.0f} | {k[0]}/{k[1]} |")
