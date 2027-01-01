#!/usr/bin/env python3
"""Put measured PQC shares into the existing Table VI and Fig. 4 layouts.

Usage: measured_share_layout.py PHASE_LOG GENERATED_DIR INITIAL_SESS_MACROS

Rewrites the last column of tab_sessions_v3col.tex, writes fig_decomp.tex
(original P-256, reference lattice code) and adds the macros DecPqcMeas,
DecEcdhMeas and Init*. INITIAL_SESS_MACROS is session_numbers.py output against
the macros of the image with the 2 KiB stack. Run after session_numbers.py and
corrected_numbers.py.
"""
import collections, math, re, sys
log, gen, old = sys.argv[1:4]
q = lambda v: sorted(v)[math.ceil(.5 * len(v)) - 1]
ms = lambda c: c / 125e6 * 1e3
ph = collections.defaultdict(list)
for l in open(log, errors="replace"):
    f = l.strip().split(",")
    if f[0] == "I" and f[4] == "1": ph[f[1], f[2]].append([int(x) for x in f[5:16]])
order = [(b, l) for b in ("orig", "opt", "hw") for l in ("ref", "compact", "compactmin")]
share = {k: q([100 * (r[3] + r[4] + r[6]) / (r[0] + r[1]) for r in ph[k]]) for k in order}
p = gen + "/tab_sessions_v3col.tex"; rows = open(p).read().splitlines(); i = 0
for n, r in enumerate(rows):
    if "&" in r:
        rows[n] = r.rsplit("&", 1)[0] + f"& {share[order[i]]:.1f} \\\\"; i += 1
assert i == 9; open(p, "w").write("\n".join(rows) + "\n")
R = ph["orig", "ref"]
v = {"other": q([r[0] + r[1] - sum(r[2:7]) for r in R]), "mlkem": q([r[3] + r[6] for r in R]),
     "mldsa": q([r[4] for r in R]), "ecdh": q([r[2] + r[5] for r in R])}
pts = " ".join(f"({ms(c):.2f},{k}) [{ms(c):.1f}]" for k, c in v.items())
p = gen + "/fig_decomp.tex"
open(p, "w").write(r"""\definecolor{serA}{HTML}{257de0}\definecolor{serB}{HTML}{f47230}\definecolor{serC}{HTML}{8a8a8a}

\begin{tikzpicture}
\begin{axis}[
 width=0.5\columnwidth, scale only axis, height=3.2cm, xbar, bar width=7pt, xmode=log, log basis x=10,
 symbolic y coords={other,mlkem,mldsa,ecdh}, ytick=data,
 yticklabels={Everything else,ML-KEM-512 KG+Dec,ML-DSA-44 verify,ECDH P-256},
 xlabel={Median time on device per handshake (ms, log scale)}, xmin=0.5, xmax=40000,
 xmajorgrids, grid style={gray!25}, nodes near coords, nodes near coords style={font=\scriptsize},
 point meta=explicit symbolic, tick label style={font=\scriptsize}, label style={font=\scriptsize},
 enlarge y limits=0.2]
\addplot+[fill=serA, draw=white] coordinates {%s};
\end{axis}
\end{tikzpicture}
""" % pts)
O = dict(re.findall(r"\\newcommand\{\\(\w+)\}\{(.*)\}", open(old).read()))
ec = q([100 * (r[2] + r[5]) / (r[0] + r[1]) for r in R])
with open(gen + "/phase_macros.tex", "a") as f:
    f.write(f"\\newcommand{{\\DecPqcMeas}}{{{share['orig', 'ref']:.1f}}}\n\\newcommand{{\\DecEcdhMeas}}{{{ec:.1f}}}\n")
    for a, b in (("InitDeltaMin", "SessDeltaMin"), ("InitDeltaMax", "SessDeltaMax"),
                 ("InitStackDeltaMin", "SessStackDeltaMin"), ("InitStackDeltaMax", "SessStackDeltaMax")):
        f.write(f"\\newcommand{{\\{a}}}{{{O[b]}}}\n")
