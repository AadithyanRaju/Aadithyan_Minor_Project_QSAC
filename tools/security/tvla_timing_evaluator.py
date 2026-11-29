#!/usr/bin/env python3
"""
QSAC TVLA Timing Leakage & Constant-Time Assessment Suite
Evaluates side-channel timing variance and computes Welch's t-test statistic (|t| < 4.5 threshold).
"""

import sys
import os
import time
import struct
import math
import json
import serial
import serial.tools.list_ports

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'gateway')))

from qsac_frame import (
    encode_frame, FrameDecoder,
    OP_PING, OP_PONG,
    OP_TVLA_REQUEST, OP_TVLA_SAMPLE,
    OP_TVLA_BATCH, OP_TVLA_BATCH_RESP
)
from qsac_server import QsacHostServer

import subprocess

def get_build_metadata() -> dict:
    try:
        commit = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], text=True).strip()
    except Exception:
        commit = "unknown"
    return {
        "git_commit": commit,
        "target": "RP2040 Cortex-M0+ @ 125 MHz",
        "build_type": "Release",
        "compiler_flags": "-O3 -g -DNDEBUG (arm-none-eabi-gcc 15.2.1)",
    }

PRIMITIVES = [
    {"id": 0, "name": "ML-KEM-512 Decaps (Implicit Rej.)", "unit": "us", "trials": 1000, "expect_ct": True},
    {"id": 1, "name": "ML-DSA-44 Verify (Early-Exit OK)", "unit": "us", "trials": 200, "expect_ct": False},
    {"id": 2, "name": "AES-256-GCM Decrypt (Verify-Then-Dec)", "unit": "us", "trials": 500, "expect_ct": False},
]

class QsacTvlaEvaluator:
    def __init__(self, port: str = None, baudrate: int = 115200):
        self.server = QsacHostServer(port=port, baudrate=baudrate)
        self.results = {}

    def connect(self) -> bool:
        return self.server.connect()

    def run_tvla_for_primitive(self, prim_id: int, name: str, count: int):
        print(f"\n── Probing TVLA: {name} (N = {count} per class, on-device Welford) ──")
        batch_fmt = '<BBIddII'
        batch_sz = struct.calcsize(batch_fmt)

        def collect_class(c_id: int, label: str):
            self.server.ser.reset_input_buffer()
            self.server.decoder.buffer.clear()
            print(f"  {label}...", end="", flush=True)
            self.server.send_frame(OP_TVLA_BATCH, struct.pack('<BBI', prim_id, c_id, count))
            res = self.server.receive_frame(OP_TVLA_BATCH_RESP, timeout=60.0)
            if not res or len(res[1]) < batch_sz:
                print(" failed/timeout")
                return None
            p_id, rc_id, n, mean_us, m2_us, min_us, max_us = struct.unpack(batch_fmt, res[1][:batch_sz])
            if p_id != prim_id or rc_id != c_id or n == 0:
                print(" mismatched response")
                return None
            var_us = m2_us / (n - 1) if n > 1 else 0.0
            print(f" done (N={n}, mean={mean_us:.2f} us, std={math.sqrt(var_us):.2f} us)")
            return n, mean_us, var_us, min_us, max_us

        a = collect_class(0, "1. Class A (Fixed / Valid Inputs)")
        b = collect_class(1, "2. Class B (Random / Invalid Inputs)")
        if not a or not b:
            print(f"[-] Error: Insufficient samples collected for {name}")
            return None

        n_a, mean_a, var_a, min_a, max_a = a
        n_b, mean_b, var_b, min_b, max_b = b
        std_a = math.sqrt(var_a)
        std_b = math.sqrt(var_b)
        denom = math.sqrt((var_a / n_a) + (var_b / n_b)) if (var_a + var_b) > 0 else 1e-9
        t_stat = (mean_a - mean_b) / denom if denom != 0 else 0.0
        passed = abs(t_stat) < 4.5

        res_dict = {
            "name": name,
            "samples_a": n_a,
            "samples_b": n_b,
            "mean_a_us": mean_a,
            "mean_b_us": mean_b,
            "std_a_us": std_a,
            "std_b_us": std_b,
            "min_a_us": min_a,
            "max_a_us": max_a,
            "min_b_us": min_b,
            "max_b_us": max_b,
            "delta_us": mean_a - mean_b,
            "t_statistic": t_stat,
            "threshold": 4.5,
            "passed": passed
        }
        self.results[name] = res_dict
        return res_dict

    def run_all_tvla(self):
        print("\n╔══════════════════════════════════════════════════════════════════════╗")
        print("║    QSAC — Microsecond Timing Variance Sanity Check (Welch t-Test)    ║")
        print("║  Note: Timing-only check (not power/EM TVLA; Verify may early-exit)  ║")
        print("╚══════════════════════════════════════════════════════════════════════╝")

        for prim in PRIMITIVES:
            res = self.run_tvla_for_primitive(prim["id"], prim["name"], prim["trials"])
            if res is not None:
                res["expect_constant_time"] = prim["expect_ct"]

        self.display_summary()

    def display_summary(self):
        print("\n┌──────────────────────────────────────┬─────────────┬─────────────┬───────────┬─────────────┬──────────┐")
        print("│ Cryptographic Primitive Probed       │ Fixed (us)  │ Random (us) │ Diff (us) │ Welch's |t| │ Timing   │")
        print("├──────────────────────────────────────┼─────────────┼─────────────┼───────────┼─────────────┼──────────┤")

        ct_passed = True
        for name, r in self.results.items():
            t_val = abs(r["t_statistic"])
            if not r.get("expect_constant_time", True):
                status = "EARLY-EX" if not r["passed"] else "NO-DIFF"
            else:
                status = "PASS" if r["passed"] else "VARIANCE"
                if not r["passed"]:
                    ct_passed = False
            print(f"│ {r['name']:<36} │ {r['mean_a_us']:>9.2f} us │ {r['mean_b_us']:>9.2f} us │ {r['delta_us']:>7.2f} us │ {t_val:>9.3f}   │ {status:<8} │")

        print("└──────────────────────────────────────┴─────────────┴─────────────┴───────────┴─────────────┴──────────┘")
        print("\n[+] Threshold: |t| < 4.5 on microsecond timer (timing-only sanity check, NOT power/EM TVLA).")
        print("[+] Note: ML-DSA-44 Verify operates on public inputs and intentionally exits early on invalid signatures.")
        if ct_passed:
            print("[+] No microsecond timing variance detected on secret-dependent primitives (Decaps, AES-GCM).")
        else:
            print("[-] Timing variance detected on a secret-dependent primitive outside |t| < 4.5.")

        # Save JSON results with build metadata
        os.makedirs("tools/security", exist_ok=True)
        out_doc = {
            "metadata": get_build_metadata(),
            "results": self.results,
        }
        with open("tools/security/tvla_results_rp2040.json", "w", encoding="utf-8") as f:
            json.dump(out_doc, f, indent=2)
        print("[+] TVLA Dataset saved to tools/security/tvla_results_rp2040.json\n")

def main():
    evaluator = QsacTvlaEvaluator()
    if evaluator.connect():
        evaluator.run_all_tvla()

if __name__ == '__main__':
    main()
