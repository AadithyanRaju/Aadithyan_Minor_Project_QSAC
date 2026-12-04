#!/usr/bin/env python3
"""
QSAC Hybrid Handshake Cost Decomposition & Randomness Strategy Analyzer.

1. Live UART mode (--port COMx):
   Sweeps OP_RUN_DECOMPOSITION (0x0E) across RNG strategies on the RP2040:
     - 1: ROSC_RAW
     - 2: ROSC_CONDITIONED
     - 3: ATECC_DIRECT (if ATECC608B present)
     - 4: HYBRID_DRBG (SHAKE-256 DRBG seeded once)
   Collects total, p50, p95, min, max, entropy_us, keccak_us, compute_us, rng_bytes.

2. Offline mode (--offline):
   Decomposes recorded RP2040 silicon numbers in benchmark_results_rp2040.json
   and reconciles discrepancies against physical_check_report.json.
"""

import argparse
import json
import os
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "gateway")))

STRATEGIES = {
    1: "ROSC_RAW",
    2: "ROSC_CONDITIONED",
    3: "ATECC_DIRECT",
    4: "HYBRID_DRBG",
}

# qsac_decomp_record_t: 32s + B + 10I = 32 + 1 + 40 = 73 bytes
DECOMP_STRUCT = "<32sBIIIIIIIIII"
DECOMP_SIZE = struct.calcsize(DECOMP_STRUCT)


def get_build_metadata(device_id: str) -> dict:
    try:
        commit = subprocess.check_output(["git", "describe", "--always", "--dirty"], text=True).strip()
    except Exception:
        commit = "unknown"
    return {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "git_commit": commit,
        "target": "RP2040 Cortex-M0+ @ 125 MHz",
        "build_type": "Release",
        "compiler_flags": "-O3 -g -DNDEBUG (arm-none-eabi-gcc 15.2.1)",
        "device_id": device_id,
    }


def run_live_decomposition(port: str, strategies: list[int], out_json: str):
    from qsac_frame import OP_RUN_DECOMPOSITION, OP_DECOMPOSITION_RPT
    from qsac_server import QsacHostServer

    server = QsacHostServer(port=port)
    if not server.connect():
        sys.exit(1)

    dev_id = server.get_device_id().hex()
    all_results = {}
    for strat in strategies:
        sname = STRATEGIES.get(strat, f"STRAT_{strat}")
        print(f"\n── Running Cost Decomposition: {sname} (strategy={strat}) ──")
        server.ser.reset_input_buffer()
        server.decoder.buffer.clear()
        server.send_frame(OP_RUN_DECOMPOSITION, struct.pack("<B", strat))

        records = []
        while True:
            res = server.receive_frame(OP_DECOMPOSITION_RPT, timeout=180.0)
            if not res:
                print("[-] Timeout waiting for decomposition report")
                break
            _, payload = res
            if len(payload) < DECOMP_SIZE:
                continue
            unpacked = struct.unpack(DECOMP_STRUCT, payload[:DECOMP_SIZE])
            name = unpacked[0].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if name == "DECOMP_COMPLETE":
                break
            rec = {
                "name": name,
                "rng_strategy": sname,
                "iterations": unpacked[2],
                "avg_total_us": unpacked[3],
                "p50_total_us": unpacked[4],
                "p95_total_us": unpacked[5],
                "min_total_us": unpacked[6],
                "max_total_us": unpacked[7],
                "avg_entropy_us": unpacked[8],
                "avg_keccak_us": unpacked[9],
                "avg_compute_us": unpacked[10],
                "rng_bytes_per_op": unpacked[11],
            }
            records.append(rec)
            print(
                f"  {name:24s} | total={rec['avg_total_us']/1000:7.2f} ms "
                f"(p95={rec['p95_total_us']/1000:7.2f}) | "
                f"ent={rec['avg_entropy_us']/1000:6.2f} ms | "
                f"sha3={rec['avg_keccak_us']/1000:6.2f} ms | "
                f"comp={rec['avg_compute_us']/1000:6.2f} ms | "
                f"rng={rec['rng_bytes_per_op']}B"
            )
            if name == "Hybrid Handshake Full":
                # Drain optional DECOMP_COMPLETE marker briefly and proceed
                server.receive_frame(OP_DECOMPOSITION_RPT, timeout=1.0)
                break
        all_results[sname] = records

    out_doc = {
        "metadata": get_build_metadata(dev_id),
        "strategies": all_results,
    }
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(out_doc, f, indent=2)
    print(f"\n[+] Saved live decomposition to {out_json}")


def run_offline_analysis(bench_path: str, phys_path: str):
    with open(bench_path, "r", encoding="utf-8") as f:
        bench = {r["name"]: r for r in json.load(f)}
    with open(phys_path, "r", encoding="utf-8") as f:
        phys_raw = json.load(f)
        phys = {r["name"]: r for r in phys_raw.get("benchmarks", [])}

    rng_32b_ms = bench["RNG ROSC (32B)"]["avg_latency_ms"]
    rng_32b_cyc = bench["RNG ROSC (32B)"]["avg_cycles"]

    print("=== Recorded RP2040 Entropy vs. Compute Decomposition (from benchmark_results_rp2040.json) ===")
    print(f"  Observed 32B RNG call: {rng_32b_ms:.2f} ms ({rng_32b_cyc:,} cycles @ 125 MHz)")
    print("  Note: 43.90 ms/32B matches ATECC608B I2C TRNG latency (wake + 0x1B wait + read).\n")

    kem_kg = bench["ML-KEM-512 KeyGen"]["avg_latency_ms"]
    kem_enc = bench["ML-KEM-512 Encaps"]["avg_latency_ms"]
    kem_dec = bench["ML-KEM-512 Decaps"]["avg_latency_ms"]

    print(f"  ML-KEM-512 KeyGen : {kem_kg:6.2f} ms = ~{2*rng_32b_ms:5.2f} ms RNG (64B) + {kem_kg - 2*rng_32b_ms:5.2f} ms lattice+SHA3 ({100*(2*rng_32b_ms)/kem_kg:.1f}% RNG)")
    print(f"  ML-KEM-512 Encaps : {kem_enc:6.2f} ms = ~{1*rng_32b_ms:5.2f} ms RNG (32B) + {kem_enc - rng_32b_ms:5.2f} ms lattice+SHA3 ({100*rng_32b_ms/kem_enc:.1f}% RNG)")
    print(f"  ML-KEM-512 Decaps : {kem_dec:6.2f} ms =   0.00 ms RNG (0B)  + {kem_dec:5.2f} ms lattice+SHA3 (0.0% RNG)")

    print("\n=== Configuration Reconciliation (benchmark_results_rp2040.json vs physical_check_report.json) ===")
    for name in ["AES-256-GCM Enc (1KB)", "ECDH P-256 KeyGen", "ECDH P-256 SharedSecret", "ML-KEM-512 KeyGen", "ML-DSA-44 Verify"]:
        if name in bench and name in phys:
            b_ms = bench[name]["avg_latency_ms"]
            p_ms = phys[name]["avg_latency_ms"]
            print(f"  {name:24s}: bench={b_ms:7.2f} ms (stack {bench[name]['stack_bytes']:4d}B) | phys={p_ms:7.2f} ms (stack {phys[name]['stack_bytes']:4d}B)")


def main():
    parser = argparse.ArgumentParser(description="QSAC Cost Decomposition Analyzer")
    parser.add_argument("--port", type=str, default=None, help="Pico COM/TTY port for live decomposition")
    parser.add_argument("--strategies", type=int, nargs="+", default=[1, 2, 3, 4])
    parser.add_argument("--out", type=str, default="tools/benchmarks/cost_decomposition_rp2040.json")
    parser.add_argument("--offline", action="store_true", help="Analyze existing RP2040 JSON logs")
    args = parser.parse_args()

    if args.port:
        run_live_decomposition(args.port, args.strategies, args.out)
    elif args.offline:
        run_offline_analysis(
            "tools/benchmarks/benchmark_results_rp2040.json",
            "tools/physical_check_report.json",
        )
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
