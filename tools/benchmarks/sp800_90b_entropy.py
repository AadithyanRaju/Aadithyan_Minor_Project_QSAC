#!/usr/bin/env python3
"""
NIST SP 800-90B Non-IID Min-Entropy Estimator & RP2040 ROSC Sweep Tool.

Implements core SP 800-90B Section 6.3 non-IID min-entropy estimators in pure
Python (no numpy/scipy required) and supports live UART capture from the RP2040
firmware via OP_ENTROPY_CAPTURE (0x0F).
"""

import argparse
import collections
import json
import math
import os
import struct
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "gateway")))


def bytes_to_bits(data: bytes) -> list[int]:
    bits = []
    for b in data:
        for shift in range(7, -1, -1):
            bits.append((b >> shift) & 1)
    return bits


def _upper_bound_p(p_hat: float, n: int, z: float = 2.576) -> float:
    """99% upper confidence bound (z = 2.576) per SP 800-90B."""
    if n <= 0:
        return 1.0
    p_u = p_hat + z * math.sqrt(max(0.0, p_hat * (1.0 - p_hat)) / n)
    return min(1.0, max(1e-12, p_u))


def mcv_estimate(bits: list[int]) -> float:
    """SP 800-90B 6.3.1: Most Common Value Estimate (binary)."""
    n = len(bits)
    if n == 0:
        return 0.0
    ones = sum(bits)
    zeros = n - ones
    p_hat = max(ones, zeros) / n
    p_u = _upper_bound_p(p_hat, n)
    return -math.log2(p_u)


def collision_estimate(bits: list[int]) -> float:
    """SP 800-90B 6.3.2: Collision Estimate (binary)."""
    n = len(bits)
    if n < 2:
        return 0.0
    v = 0
    i = 0
    total_len = 0
    while i < n - 1:
        if bits[i] == bits[i + 1]:
            total_len += 2
            v += 1
            i += 2
        elif i + 2 < n:
            total_len += 3
            v += 1
            i += 3
        else:
            break
    if v == 0:
        return 1.0
    x_bar = total_len / v
    # For binary, E[X] = 2*p^2 + 3*2*p*(1-p) = 6p - 4p^2 (min at p=0.5 => E=2.5, max at p=1 => E=2.0)
    # Solve 4p^2 - 6p + x_bar = 0 for p in [0.5, 1.0]
    disc = 36.0 - 16.0 * x_bar
    if disc < 0:
        p = 0.5
    else:
        p = (6.0 + math.sqrt(disc)) / 8.0
        p = min(1.0, max(0.5, p))
    return -math.log2(p)


def markov_estimate(bits: list[int]) -> float:
    """SP 800-90B 6.3.3: Markov Estimate (first-order binary)."""
    n = len(bits)
    if n < 128:
        return 0.0
    c = [[0, 0], [0, 0]]
    for i in range(n - 1):
        c[bits[i]][bits[i + 1]] += 1
    p0 = (sum(c[0]) + 1) / (n - 1 + 2)
    p1 = 1.0 - p0
    t = [[0.0, 0.0], [0.0, 0.0]]
    for a in (0, 1):
        row = c[a][0] + c[a][1]
        if row == 0:
            t[a][0] = t[a][1] = 0.5
        else:
            t[a][0] = _upper_bound_p(c[a][0] / row, row)
            t[a][1] = _upper_bound_p(c[a][1] / row, row)
    d = 128
    # Most probable 128-bit path under upper-bounded transition matrix
    # Using log-probabilities for numerical stability
    log_p = [math.log2(max(1e-12, p0)), math.log2(max(1e-12, p1))]
    for _ in range(d - 1):
        next_log = [-1e18, -1e18]
        for nxt in (0, 1):
            for prev in (0, 1):
                cand = log_p[prev] + math.log2(max(1e-12, t[prev][nxt]))
                if cand > next_log[nxt]:
                    next_log[nxt] = cand
        log_p = next_log
    p_max_log = max(log_p)
    return min(1.0, max(0.0, -p_max_log / d))


def compression_estimate(bits: list[int]) -> float:
    """SP 800-90B 6.3.4: Maurer's Universal Compression Estimate (b=6)."""
    b = 6
    n_blocks = len(bits) // b
    if n_blocks < 200:
        return mcv_estimate(bits)
    d = n_blocks // 2
    v = n_blocks - d
    last_seen = {}
    for i in range(d):
        sym = 0
        for j in range(b):
            sym = (sym << 1) | bits[i * b + j]
        last_seen[sym] = i + 1
    dists = []
    for i in range(d, n_blocks):
        sym = 0
        for j in range(b):
            sym = (sym << 1) | bits[i * b + j]
        prev = last_seen.get(sym, 0)
        dists.append(math.log2((i + 1) - prev))
        last_seen[sym] = i + 1
    x_bar = sum(dists) / len(dists)
    # Approximate mapping from average log2-distance to min-entropy per bit
    # For uniform b=6, E[log2(D)] ~ 5.2177 (6 bits); scale conservatively
    h_est = min(1.0, max(0.0, x_bar / 5.2177))
    return h_est


def t_tuple_estimate(bits: list[int], max_t: int = 16) -> float:
    """SP 800-90B 6.3.5: t-Tuple Estimate."""
    n = len(bits)
    if n < 32:
        return 0.0
    min_h = 1.0
    for t in range(1, min(max_t, n // 4) + 1):
        counts = collections.Counter()
        for i in range(n - t + 1):
            tup = tuple(bits[i : i + t])
            counts[tup] += 1
        q_max = counts.most_common(1)[0][1]
        if q_max < 35 and t > 1:
            break
        p_hat = q_max / (n - t + 1)
        p_u = _upper_bound_p(p_hat, n - t + 1)
        h_t = -math.log2(p_u) / t
        if h_t < min_h:
            min_h = h_t
    return max(0.0, min(1.0, min_h))


def _predictor_eval(correct: int, total: int, run_max: int) -> float:
    if total <= 0:
        return 0.0
    p_global = _upper_bound_p(correct / total, total)
    # SP 800-90B local run-length bound: find p_local in [0.5, 1.0) such that
    # the probability of observing a run of >= run_max in `total` trials is 0.01.
    # Using union bound (total - run_max + 1) * (1 - p) * p^run_max <= 0.01
    # (or 1 - (1 - p^run_max)^(total / run_max) <= 0.01 for small runs).
    p_local = 0.5
    if run_max > 1:
        lo, hi = 0.5, 1.0 - 1e-12
        for _ in range(40):
            mid = 0.5 * (lo + hi)
            # Approx probability of run >= run_max in `total` trials:
            # P(run >= r) ~ 1 - exp(-total * (1 - p) * p^r)
            lam = max(1e-15, total * (1.0 - mid) * (mid ** run_max))
            prob = 1.0 - math.exp(-lam)
            if prob < 0.01:
                lo = mid
            else:
                hi = mid
        p_local = lo
    p_u = max(p_global, p_local)
    return max(0.0, min(1.0, -math.log2(p_u)))


def multimcw_estimate(bits: list[int]) -> float:
    """SP 800-90B 6.3.7: MultiMCW Prediction Estimate (binary)."""
    n = len(bits)
    windows = [63, 255, 1023, 4095]
    scoreboard = [0, 0, 0, 0]
    correct = 0
    total = 0
    run_cur = 0
    run_max = 0
    for i in range(windows[0], n):
        preds = []
        for w in windows:
            start = max(0, i - w)
            slice_bits = bits[start:i]
            ones = sum(slice_bits)
            preds.append(1 if ones * 2 >= len(slice_bits) else 0)
        best_idx = max(range(len(windows)), key=lambda idx: scoreboard[idx])
        pred = preds[best_idx]
        actual = bits[i]
        total += 1
        if pred == actual:
            correct += 1
            run_cur += 1
            if run_cur > run_max:
                run_max = run_cur
        else:
            run_cur = 0
        for idx, p in enumerate(preds):
            if p == actual:
                scoreboard[idx] += 1
    return _predictor_eval(correct, total, run_max)


def lag_estimate(bits: list[int], max_d: int = 16) -> float:
    """SP 800-90B 6.3.8: Lag Prediction Estimate."""
    n = len(bits)
    if n <= max_d + 1:
        return 0.0
    scoreboard = [0] * max_d
    correct = 0
    total = 0
    run_cur = 0
    run_max = 0
    for i in range(max_d, n):
        preds = [bits[i - d - 1] for d in range(max_d)]
        best_idx = max(range(max_d), key=lambda idx: scoreboard[idx])
        pred = preds[best_idx]
        actual = bits[i]
        total += 1
        if pred == actual:
            correct += 1
            run_cur += 1
            if run_cur > run_max:
                run_max = run_cur
        else:
            run_cur = 0
        for idx, p in enumerate(preds):
            if p == actual:
                scoreboard[idx] += 1
    return _predictor_eval(correct, total, run_max)


def assess_min_entropy(data: bytes) -> dict:
    """Run all implemented SP 800-90B estimators on raw byte buffer."""
    bits = bytes_to_bits(data)
    ones_frac = sum(bits) / len(bits) if bits else 0.0
    estimators = {
        "mcv": round(mcv_estimate(bits), 4),
        "collision": round(collision_estimate(bits), 4),
        "markov": round(markov_estimate(bits), 4),
        "compression": round(compression_estimate(bits), 4),
        "t_tuple": round(t_tuple_estimate(bits), 4),
        "multimcw": round(multimcw_estimate(bits), 4),
        "lag": round(lag_estimate(bits), 4),
    }
    min_h = min(estimators.values())
    return {
        "num_bytes": len(data),
        "num_bits": len(bits),
        "ones_fraction": round(ones_frac, 4),
        "min_entropy_per_bit": round(min_h, 4),
        "min_entropy_per_byte": round(min_h * 8.0, 4),
        "estimators": estimators,
    }


def run_self_test() -> bool:
    print("=== SP 800-90B Estimator Self-Test ===")
    # 1. Uniform CSPRNG (os.urandom)
    uniform_data = os.urandom(2048)
    res_u = assess_min_entropy(uniform_data)
    print(f"  Uniform 2KB:     min_H={res_u['min_entropy_per_bit']:.4f} bits/bit  ones={res_u['ones_fraction']:.4f}")
    assert res_u["min_entropy_per_bit"] > 0.75, f"Uniform min_H too low: {res_u}"

    # 2. Biased source (0xFF with 50% prob, 0x00 with 50% prob -> byte-correlated, ~0.125 bits/bit)
    biased_data = bytes([0xFF if (i % 2 == 0) else 0xAA for i in range(2048)])
    res_b = assess_min_entropy(biased_data)
    print(f"  Periodic 0xFF/AA: min_H={res_b['min_entropy_per_bit']:.4f} bits/bit  ones={res_b['ones_fraction']:.4f}")
    assert res_b["min_entropy_per_bit"] < 0.25, f"Periodic min_H too high: {res_b}"

    # 3. Constant source (all zeros)
    const_data = b"\x00" * 2048
    res_c = assess_min_entropy(const_data)
    print(f"  Constant 0x00:   min_H={res_c['min_entropy_per_bit']:.4f} bits/bit  ones={res_c['ones_fraction']:.4f}")
    assert res_c["min_entropy_per_bit"] < 0.01, f"Constant min_H too high: {res_c}"

    print("[PASS] SP 800-90B self-tests passed.")
    return True


def run_uart_sweep(port: str, delays: list[int], num_bytes: int, out_json: str, save_bin_dir: str = None):
    import subprocess
    from qsac_frame import OP_ENTROPY_CAPTURE, OP_ENTROPY_DATA
    from qsac_server import QsacHostServer

    server = QsacHostServer(port=port)
    if not server.connect():
        sys.exit(1)

    dev_id = server.get_device_id().hex()
    try:
        commit = subprocess.check_output(["git", "describe", "--always", "--dirty"], text=True).strip()
    except Exception:
        commit = "unknown"

    if save_bin_dir:
        os.makedirs(save_bin_dir, exist_ok=True)

    results = []
    for d in delays:
        raw_all = bytearray()
        total_us = 0
        remaining = num_bytes
        while remaining > 0:
            chunk = min(2048, remaining)
            payload = struct.pack("<IH", d, chunk)
            server.send_frame(OP_ENTROPY_CAPTURE, payload)
            res = server.receive_frame(OP_ENTROPY_DATA, timeout=15.0)
            if not res:
                print(f"[-] Timeout for delay_loops={d}")
                break
            _, frame_payload = res
            total_us += struct.unpack("<I", frame_payload[:4])[0]
            raw_all.extend(frame_payload[4:])
            remaining -= chunk

        if not raw_all:
            continue
        if save_bin_dir:
            bin_path = os.path.join(save_bin_dir, f"rosc_delay_{d}.bin")
            with open(bin_path, "wb") as bf:
                bf.write(raw_all)

        ent = assess_min_entropy(bytes(raw_all))
        bps = (len(raw_all) * 8 * 1_000_000) / max(1, total_us)
        eff_bps = bps * ent["min_entropy_per_bit"]
        rec = {
            "delay_loops": d,
            "elapsed_us": total_us,
            "throughput_kbps": round(bps / 1000.0, 2),
            "effective_entropy_kbps": round(eff_bps / 1000.0, 2),
            **ent,
        }
        results.append(rec)
        print(
            f"  delay={d:4d} | {len(raw_all):6d} B | {total_us:8d} us | {rec['throughput_kbps']:7.2f} kbps | "
            f"H_min={rec['min_entropy_per_bit']:.4f} b/b | eff={rec['effective_entropy_kbps']:7.2f} kbps"
        )

    out_doc = {
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "git_commit": commit,
            "target": "RP2040 Cortex-M0+ @ 125 MHz",
            "build_type": "Release",
            "compiler_flags": "-O3 -g -DNDEBUG (arm-none-eabi-gcc 15.2.1)",
            "device_id": dev_id,
            "bytes_per_setting": num_bytes,
            "note": "Screening estimators only; use NIST SP800-90B_EntropyAssessment (ea_non_iid) on >=1M samples for formal validation.",
        },
        "sweep": results,
    }
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(out_doc, f, indent=2)
    print(f"[+] Saved entropy sweep results to {out_json}")


def main():
    parser = argparse.ArgumentParser(description="SP 800-90B Min-Entropy & RP2040 ROSC Sweep")
    parser.add_argument("--self-test", action="store_true", help="Run estimator self-tests")
    parser.add_argument("--port", type=str, default=None, help="Pico COM/TTY port for live capture")
    parser.add_argument("--delays", type=int, nargs="+", default=[0, 10, 50, 100, 250, 500, 1000])
    parser.add_argument("--bytes", type=int, default=16384)
    parser.add_argument("--save-bin", type=str, default=None, help="Directory to save raw .bin files for NIST ea_non_iid")
    parser.add_argument("--out", type=str, default="tools/benchmarks/rosc_entropy_sweep.json")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
    elif args.port:
        run_uart_sweep(args.port, args.delays, args.bytes, args.out, args.save_bin)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
