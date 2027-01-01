#!/usr/bin/env python3
"""Tables, figure and macros that replace estimates with direct measurements.

  corrected_numbers.py --sessions S_LOG --phases I_LOG --energy E_LOG \
      --functions F_SUMMARY_CSV --out paper/generated

Writes tab_sessions.tex (session study with the measured PQC share),
fig_decomp.tex (device time by operation), tab_energy.tex, phase_macros.tex
and energy_macros.tex. Quantiles are nearest-rank.
"""
import argparse, collections, csv, math, os, statistics as st
HZ = 125e6
BK = [("orig", "Orig", "Original software"), ("opt", "Opt", "Optimised software"), ("hw", "Hw", "ATECC608B")]
LV = [("ref", "Ref", "reference"), ("compact", "Cmp", "compact"), ("compactmin", "Min", "compact-min")]
q = lambda v, f: sorted(v)[max(1, math.ceil(f * len(v))) - 1]
ms = lambda c: c / HZ * 1e3
num = lambda x, d: f"{x:,.{d}f}".replace(",", "{,}")
ap = argparse.ArgumentParser()
for o in ("sessions", "phases", "energy", "functions", "out"): ap.add_argument("--" + o, required=True)
a = ap.parse_args()
lines = lambda p: (l.strip().split(",") for l in open(p, errors="replace"))
def write(name, rows): open(os.path.join(a.out, name), "w").write("\n".join(rows) + "\n")

# ---- sessions and direct timing ----
tot, stk = collections.defaultdict(list), collections.defaultdict(list)
for f in lines(a.sessions):
    if f[0] == "P": assert f[6] == "1"; tot[f[1], f[2]].append(ms(int(f[4]) + int(f[5])))
    if f[0] == "K": b, l = f[2].split("_"); stk[b, l].append(int(f[3]))
ph = collections.defaultdict(list)
for f in lines(a.phases):
    if f[0] == "I": assert f[17] == "1"; ph[f[1], f[2]].append([int(x) for x in f[4:17]])
mac = []; M = lambda n, v: mac.append(f"\\newcommand{{\\{n}}}{{{v}}}")
rows, shares, recd, plain, bars = [], [], [], [], {}
for b, B, bl in BK:
    for l, L, ll in LV:
        rec = [r for r in ph[b, l] if r[0]]; off = [r[1] + r[2] for r in ph[b, l] if not r[0]]
        t = [r[1] + r[2] for r in rec]; pq = [r[4] + r[5] + r[7] for r in rec]
        sh = [100 * x / y for x, y in zip(pq, t)]; s = q(sh, .5); shares.append(s)
        recd.append(100 * (q(t, .5) / q(off, .5) - 1)); plain.append(100 * (ms(q(t, .5)) / q(tot[b, l], .5) - 1))
        M(f"D{B}{L}Pqc", f"{s:.1f}"); M(f"D{B}{L}PqcMs", num(ms(q(pq, .5)), 1))
        if l == "compact":  # component medians of per-session fractions
            fr = lambda g: st.mean(100 * g(r) / (r[1] + r[2]) for r in rec)
            bars[b] = (fr(lambda r: r[3] + r[6]), fr(lambda r: r[5]), fr(lambda r: r[4] + r[7]),
                       fr(lambda r: r[1] + r[2] - sum(r[3:8])))
            M(f"D{B}Other", f"{ms(q([r[1] + r[2] - sum(r[3:8]) for r in rec], .5)):.1f}")
        v = tot[b, l]
        rows.append(f"{bl if l == 'ref' else ''} & {ll} & {num(max(stk[b, l]), 0)} & {num(q(v, .5), 2)} & "
                    f"{num(q(v, .25), 2)}--{num(q(v, .75), 2)} & {num(q(v, .95), 2)} & {ms(q(pq, .5)):.2f} & {s:.1f} & "
                    f"{q(sh, .25):.1f}--{q(sh, .75):.1f} \\\\")
    rows.append("\\addlinespace")
write("tab_sessions.tex", rows[:-1])
M("DN", str(len(rec))); M("DPqcMin", f"{min(shares):.1f}"); M("DPqcMax", f"{max(shares):.1f}")
M("DRecMax", f"{max(map(abs, recd)):.1f}"); M("DPlainMax", f"{max(map(abs, plain)):.1f}")
write("phase_macros.tex", mac)
names = ["ECDH (both operations)", "ML-DSA-44 verify", "ML-KEM KeyGen + Decaps", "other"]
cols = ["serC", "serA", "serB", "black!25"]
fig = [r"\definecolor{serA}{HTML}{257de0}\definecolor{serB}{HTML}{f47230}\definecolor{serC}{HTML}{8a8a8a}",
       r"\begin{tikzpicture}",
       r"\begin{axis}[width=0.94\columnwidth, height=3.9cm, xbar stacked, bar width=9pt, xmin=0, xmax=100,",
       r" symbolic y coords={hw,opt,orig}, ytick=data, yticklabels={ATECC608B,Optimised SW,Original SW},",
       r" xlabel={Share of device processing time (\%)}, xmajorgrids, grid style={gray!25}, enlarge y limits=0.3,",
       r" tick label style={font=\scriptsize}, label style={font=\scriptsize}, legend cell align=left,",
       r" legend style={font=\scriptsize, at={(0.5,1.04)}, anchor=south, legend columns=2, draw=none}]"]
for i, (n, c) in enumerate(zip(names, cols)):
    fig += [f"\\addplot+[fill={c}, draw=white] coordinates {{" + " ".join(f"({bars[b][i]:.2f},{b})" for b in ("hw", "opt", "orig")) + "};",
            f"\\addlegendentry{{{n}}}"]
write("fig_decomp.tex", fig + [r"\end{axis}", r"\end{tikzpicture}"])

# ---- energy ----
S, base = collections.defaultdict(dict), []
for p in lines(a.energy):
    if p[0] != "E" or len(p) != 11: continue
    us, isr, n, tt, mv, ok = map(int, p[5:]); assert ok
    if not n: continue
    mw = tt / n * 0.1 * mv / 1000  # 10 uV over 0.1 ohm
    if p[4] == "sleep": base.append(mw)
    if p[4].startswith("client"): S[p[1], p[2]].setdefault(p[3], []).append(((us - isr) / 1e6, mw, n))
mac = []; rows = []; E = {}; T = {}; pw = []; smp = []
for b, B, bl in BK:
    c = []
    for l, L, _ in LV:
        ss = list(S[b, l].values()); assert all(len(s) == 2 for s in ss)
        e = [sum(x[0] * x[1] for x in s) for s in ss]; t = st.mean(sum(x[0] for x in s) for s in ss)
        E[b, l] = m = st.mean(e); T[b, l] = t; pw.append(sum(e) / len(e) / t); smp += [x[2] for s in ss for x in s]
        ci = 2.01 * st.stdev(e) / math.sqrt(len(e))
        M(f"En{B}{L}", f"{m:.1f}"); M(f"En{B}{L}Ci", f"{ci:.1f}")
        c.append(f"{m:.1f}$\\pm${ci:.1f} & {q(e, .5):.1f} ({q(e, .25):.1f}--{q(e, .75):.1f}) & {m - max(base) * t:.1f}--{m - min(base) * t:.1f}")
    for (l, L, ll), x in zip(LV, c): rows.append(f"{bl.replace(' software', ' SW') if l == 'ref' else ''} & {ll} & {x} \\\\")
    rows.append("\\addlinespace")
    M(f"En{B}MinExtraPct", f"{100 * (E[b, 'compactmin'] / E[b, 'compact'] - 1):.1f}"); M(f"En{B}MinExtraMj", f"{E[b, 'compactmin'] - E[b, 'compact']:.1f}")
write("tab_energy.tex", rows[:-1])
M("EnN", str(len(e))); M("EnPowMin", f"{min(pw):.0f}"); M("EnPowMax", f"{max(pw):.0f}")
M("EnSleepMin", f"{min(base):.0f}"); M("EnSleepMax", f"{max(base):.0f}"); M("EnSampMin", str(min(smp)))
r = lambda x, y, d=2: f"{E[x, 'compact'] / E[y, 'compact']:.{d}f}"
M("EnFacOrigOpt", r("orig", "opt", 1)); M("EnFacOrigHw", r("orig", "hw", 1)); M("EnFacOptHw", r("opt", "hw"))
fn = {(x["function"], x["variant"]): float(x["energy_mJ"]) for x in csv.DictReader(open(a.functions))}
pqc = fn["mlkem512_keygen", "ref"] + fn["mlkem512_decaps", "ref"] + fn["mldsa44_verify", "ref"]
rest = pqc + fn["sha256_transcript", "software"] + fn["hkdf_sha256", "software"] + fn["aes256gcm_encrypt_32B", "software"] + 2 * fn["random_32B", "drbg"]
gaps = []
for (b, B, _), v in zip(BK, ("original", "optimised", "atecc608b")):
    ec = fn["ecdh_keygen", v] + fn["ecdh_shared", v]; gaps.append(100 * (1 - (ec + rest) / E[b, "ref"]))
    M(f"EnFn{B}EcdhPct", f"{100 * ec / (ec + rest):.0f}")
M("EnFnGapMin", f"{min(gaps):.0f}"); M("EnFnGapMax", f"{max(gaps):.0f}"); M("EnFnPqcRef", f"{pqc:.1f}")
write("energy_macros.tex", mac)
print("gaps", [round(g, 1) for g in gaps], "samples min", min(smp))
