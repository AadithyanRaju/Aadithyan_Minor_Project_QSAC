#!/usr/bin/env python3
"""Summarise qsac_membench logs (S/K/T lines) from corrected-stack runs.

usage: day2_summary.py LOG [LOG ...]
Quantiles are nearest-rank, as in the paper. Signing fits are ordinary least
squares of cycles on the number of attempts.
"""
import math
import sys
from collections import defaultdict


def q(v, p):
    s = sorted(v)
    return s[max(0, math.ceil(p * len(s)) - 1)]


def main(paths):
    for path in paths:
        S, K, tests, warn = defaultdict(list), [], [], []
        done = False
        for line in open(path, errors="replace"):
            f = line.strip().split(",")
            if f[0] == "S" and len(f) == 9 and f[1] != "p256ct_field":
                S[f[1], f[2]].append(tuple(map(int, f[3:])))
            elif f[0] == "K" and len(f) == 5:
                K.append((f[1], f[2], int(f[3]), int(f[4])))
            elif f[0] == "T":
                tests.append(f)
            elif f[0] == "#WARN":
                warn.append(line.strip())
            elif f[0] == "#DONE":
                done = True
        print(f"## {path.split('/')[-1]}\n")
        print(f"complete: {done}; checks passed: {sum('PASS' in t for t in tests)}/{len(tests)}; "
              f"stack warnings: {len(warn)}\n")
        print("| operation | variant | n | median Mcyc | p95 | p99 | median ms | IQR ms |\n|---|---|--:|--:|--:|--:|--:|--:|")
        for (op, var), r in S.items():
            c, us = [x[1] for x in r], [x[2] for x in r]
            print(f"| {op} | {var} | {len(r)} | {q(c,.5)/1e6:.3f} | {q(c,.95)/1e6:.3f} | {q(c,.99)/1e6:.3f} | "
                  f"{q(us,.5)/1e3:.2f} | {(q(us,.75)-q(us,.25))/1e3:.2f} |")
        print("\n| operation | variant | stack B | static B | peak B |\n|---|---|--:|--:|--:|")
        for op, var, st, ws in K:
            print(f"| {op} | {var} | {st} | {ws} | {st+ws} |")
        fit = {}
        for var in ("ref", "compact"):
            r = S.get(("mldsa44_sign", var), [])
            if len({x[5] for x in r}) > 1:
                n, xs, ys = len(r), [x[5] for x in r], [x[1] / 1e6 for x in r]
                mx, my = sum(xs) / n, sum(ys) / n
                b = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sum((x - mx) ** 2 for x in xs)
                fit[var] = (my - b * mx, b)
                print(f"\nsign {var}: {fit[var][0]:.2f} + {b:.2f} k Mcycles, n={n}, mean attempts {mx:.2f}")
        a, b = S.get(("mldsa44_sign", "ref"), []), S.get(("mldsa44_sign", "compact"), [])
        if a and len(a) == len(b):
            print(f"same attempt count in both variants: {sum(x[5] == y[5] for x, y in zip(a, b))}/{len(a)}")
        for v in ("ref", "compact", "compactmin", "ref_ct", "compact_ct", "compactmin_ct", "compact_ct_kasm"):
            h, p = S.get(("hs_client_hello", v)), S.get(("hs_client_finish", v))
            if h and p:
                tot = [x[2] + y[2] for x, y in zip(h, p)]
                print(f"device total {v}: sum of medians {(q([x[2] for x in h],.5)+q([x[2] for x in p],.5))/1e3:.2f} ms; "
                      f"median of paired totals {q(tot,.5)/1e3:.2f} ms (n={len(tot)})")
        print()


if __name__ == "__main__":
    main(sys.argv[1:])
