#!/usr/bin/env python3
"""
TVLA (Welch's t-test) on ARM Cortex-M4 binary via Ledger-Donjon Rainbow (Multi-Core).
Symmetric comparison of z = y + invNTT(c * s1) compliant with FIPS 204 (ML-DSA-44):
  - Unprotected baseline (pointwise -> invntt -> add -> reduce)
  - Protected Level 1 (mld_sca_poly_mul_invntt_add: on-the-fly masking + shuffling)
  - Protected Level 2 (mld_sca_poly_mul_invntt_add_masked: pre-masked shares + shuffling)

Author: Salvatore Coppa
"""

import argparse
import os
import struct
import time
import gc
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
import numpy as np
from rainbow import HammingWeight, TraceConfig
from rainbow.generics import rainbow_cortexm

# FIPS 204 ML-DSA-44 parameters
MLDSA_N = 256
MLDSA_Q = 8380417
MLDSA_ETA = 2
MLDSA_TAU = 39
MLDSA_GAMMA1 = 1 << 17  # 131072
POLY_BYTES = MLDSA_N * 4  # 256 * sizeof(int32_t) = 1024 bytes

# Dedicated 64 KB emulated SRAM region (0x30000000 - 0x3000FFFF) for test buffers and stack
ADDR_BASE = 0x30000000
ADDR_SIZE = 0x10000
ADDR_OUT = ADDR_BASE + 0x0000
ADDR_S0  = ADDR_BASE + 0x0800
ADDR_S1  = ADDR_BASE + 0x1000
ADDR_CP  = ADDR_BASE + 0x1800
ADDR_Y   = ADDR_BASE + 0x2000
ADDR_SP  = ADDR_BASE + 0xF000

# Per-process emulator instance for multiprocessing workers
_WORKER_EMU = None


def write_poly(emu, addr: int, coeffs: np.ndarray):
    """Writes an mld_poly (256 little-endian int32_t) into emulated SRAM."""
    data = struct.pack("<256i", *[int(x) for x in coeffs])
    emu[addr] = data


def read_poly(emu, addr: int) -> np.ndarray:
    """Reads an mld_poly (256 little-endian int32_t) from emulated SRAM."""
    data = bytes(emu[addr : addr + POLY_BYTES])
    return np.array(struct.unpack("<256i", data), dtype=np.int64)


def poly_to_ntt(emu, coeffs: np.ndarray) -> np.ndarray:
    """Transforms a polynomial to the NTT domain using the target firmware routine."""
    write_poly(emu, ADDR_OUT, coeffs)
    emu["sp"] = ADDR_SP
    emu["lr"] = 0
    emu["r0"] = ADDR_OUT
    emu.start(emu.functions["PQCP_MLDSA_NATIVE_MLDSA44_poly_ntt"], 0)
    return read_poly(emu, ADDR_OUT)


def sample_s1_hat(emu, rng: np.random.Generator) -> np.ndarray:
    """Samples s1 in [-eta, eta] = [-2, 2] (ML-DSA-44) and transforms it to NTT domain."""
    s1 = rng.integers(-MLDSA_ETA, MLDSA_ETA + 1, size=MLDSA_N, dtype=np.int64)
    return poly_to_ntt(emu, s1)


def sample_c_hat(emu, rng: np.random.Generator) -> np.ndarray:
    """Samples sparse challenge c with tau=39 coefficients in {-1, +1} in NTT domain."""
    c = np.zeros(MLDSA_N, dtype=np.int64)
    idx = rng.choice(MLDSA_N, size=MLDSA_TAU, replace=False)
    c[idx] = rng.choice([-1, 1], size=MLDSA_TAU)
    return poly_to_ntt(emu, c)


def sample_y(rng: np.random.Generator) -> np.ndarray:
    """Samples masking nonce y in [-gamma1 + 1, gamma1] = [-131071, 131072] (ML-DSA-44)."""
    return rng.integers(-MLDSA_GAMMA1 + 1, MLDSA_GAMMA1 + 1, size=MLDSA_N, dtype=np.int64)


def split_poly_shares(s_hat: np.ndarray, rng: np.random.Generator):
    """Splits s_hat into two uniform additive shares mod q: s0 + s1 = s_hat (mod q)."""
    s1 = rng.integers(0, MLDSA_Q, size=MLDSA_N, dtype=np.int64)
    s0 = (s_hat - s1) % MLDSA_Q
    return s0, s1


def make_emulator(elf_path: str):
    """Initializes Rainbow Cortex-M4 emulator with register Hamming Weight leakage model."""
    emu = rainbow_cortexm(
        trace_config=TraceConfig(
            register=HammingWeight(),
            ignored_registers={"itstate"},
        ),
        allow_stubs=True,
    )
    emu.load(elf_path)
    emu.emu.mem_map(ADDR_BASE, ADDR_SIZE)

    def stub_randombytes(e):
        out_ptr = e["r0"]
        out_len = e["r1"]
        e[out_ptr] = os.urandom(out_len)
        e["r0"] = 0
        return True

    for addr, fn_name in emu.function_names.items():
        if fn_name in ("mld_randombytes", "randombytes"):
            emu.stubbed_functions[addr] = stub_randombytes
    emu.setup()
    return emu


def run_baseline_once(emu, s1_hat: np.ndarray, cp: np.ndarray, y: np.ndarray, rng=None):
    """Executes unprotected z = y + invNTT(c * s1) and returns (trace, output_poly)."""
    write_poly(emu, ADDR_OUT, s1_hat)
    write_poly(emu, ADDR_CP, cp)
    write_poly(emu, ADDR_Y, y)

    traces = []

    emu.reset_trace()
    emu["sp"] = ADDR_SP
    emu["lr"] = 0
    emu["r0"] = ADDR_OUT
    emu["r1"] = ADDR_CP
    emu.start(emu.functions["PQCP_MLDSA_NATIVE_MLDSA44_poly_pointwise_montgomery"], 0)
    traces.append(np.array([t["register"] for t in emu.trace if "register" in t], dtype=np.float64))

    emu.reset_trace()
    emu["sp"] = ADDR_SP
    emu["lr"] = 0
    emu["r0"] = ADDR_OUT
    emu.start(emu.functions["PQCP_MLDSA_NATIVE_MLDSA44_poly_invntt_tomont"], 0)
    traces.append(np.array([t["register"] for t in emu.trace if "register" in t], dtype=np.float64))

    emu.reset_trace()
    emu["sp"] = ADDR_SP
    emu["lr"] = 0
    emu["r0"] = ADDR_OUT
    emu["r1"] = ADDR_Y
    emu.start(emu.functions["PQCP_MLDSA_NATIVE_MLDSA44_poly_add"], 0)
    traces.append(np.array([t["register"] for t in emu.trace if "register" in t], dtype=np.float64))

    emu.reset_trace()
    emu["sp"] = ADDR_SP
    emu["lr"] = 0
    emu["r0"] = ADDR_OUT
    emu.start(emu.functions["PQCP_MLDSA_NATIVE_MLDSA44_poly_reduce"], 0)
    traces.append(np.array([t["register"] for t in emu.trace if "register" in t], dtype=np.float64))

    full_trace = np.concatenate(traces)
    out_poly = read_poly(emu, ADDR_OUT)
    return full_trace, out_poly


def run_level1_once(emu, s1_hat: np.ndarray, cp: np.ndarray, y: np.ndarray, rng=None):
    """Executes mld_sca_poly_mul_invntt_add(out, s1_hat, cp, y) and returns (trace, output_poly)."""
    write_poly(emu, ADDR_S0, s1_hat)
    write_poly(emu, ADDR_CP, cp)
    write_poly(emu, ADDR_Y, y)

    emu.reset_trace()
    emu["sp"] = ADDR_SP
    emu["lr"] = 0
    emu["r0"] = ADDR_OUT
    emu["r1"] = ADDR_S0
    emu["r2"] = ADDR_CP
    emu["r3"] = ADDR_Y
    emu.start(emu.functions["mld_sca_poly_mul_invntt_add"], 0)

    trace = np.array([t["register"] for t in emu.trace if "register" in t], dtype=np.float64)
    out_poly = read_poly(emu, ADDR_OUT)
    return trace, out_poly


def run_level2_once(emu, s1_hat: np.ndarray, cp: np.ndarray, y: np.ndarray, rng: np.random.Generator):
    """Executes mld_sca_poly_mul_invntt_add_masked(out, s0, s1, cp, y) on pre-masked shares."""
    s0, s1 = split_poly_shares(s1_hat, rng)
    write_poly(emu, ADDR_S0, s0)
    write_poly(emu, ADDR_S1, s1)
    write_poly(emu, ADDR_CP, cp)
    write_poly(emu, ADDR_Y, y)

    # AAPCS: 5th argument (addend = ADDR_Y) placed on 8-byte aligned stack at [sp]
    sp_l2 = ADDR_SP - 8
    emu[sp_l2] = struct.pack("<I", ADDR_Y)

    emu.reset_trace()
    emu["sp"] = sp_l2
    emu["lr"] = 0
    emu["r0"] = ADDR_OUT
    emu["r1"] = ADDR_S0
    emu["r2"] = ADDR_S1
    emu["r3"] = ADDR_CP
    emu.start(emu.functions["mld_sca_poly_mul_invntt_add_masked"], 0)

    trace = np.array([t["register"] for t in emu.trace if "register" in t], dtype=np.float64)
    out_poly = read_poly(emu, ADDR_OUT)
    return trace, out_poly


def _init_worker(elf_path: str):
    """Initializes one Rainbow emulator instance per worker process."""
    global _WORKER_EMU
    _WORKER_EMU = make_emulator(elf_path)


def _worker_chunk(mode: str, n_chunk: int, nominal_len: int, s1_fixed: np.ndarray, cp_fixed: np.ndarray, child_seed):
    """Collects n_chunk Fixed and n_chunk Random traces on a single worker."""
    emu = _WORKER_EMU
    rng = np.random.default_rng(child_seed)
    runners = {
        "baseline": run_baseline_once,
        "level1": run_level1_once,
        "level2": run_level2_once,
    }
    runner = runners[mode]

    sum_f = np.zeros(nominal_len, dtype=np.float64)
    sum_sq_f = np.zeros(nominal_len, dtype=np.float64)
    sum_r = np.zeros(nominal_len, dtype=np.float64)
    sum_sq_r = np.zeros(nominal_len, dtype=np.float64)

    n_f, n_r, skipped = 0, 0, 0
    while n_f < n_chunk or n_r < n_chunk:
        y_fresh = sample_y(rng)
        if n_f <= n_r and n_f < n_chunk:
            tr, _ = runner(emu, s1_fixed, cp_fixed, y_fresh, rng)
            if len(tr) != nominal_len:
                skipped += 1
                continue
            sum_f += tr
            sum_sq_f += tr * tr
            n_f += 1
        elif n_r < n_chunk:
            s1_rand = sample_s1_hat(emu, rng)
            tr, _ = runner(emu, s1_rand, cp_fixed, y_fresh, rng)
            if len(tr) != nominal_len:
                skipped += 1
                continue
            sum_r += tr
            sum_sq_r += tr * tr
            n_r += 1

    return sum_f, sum_sq_f, n_f, sum_r, sum_sq_r, n_r, skipped


def run_tvla(mode: str, elf_path: str, n_traces: int, seed: int = 42, workers: int = 1, chunk_size: int = 25):
    """Runs Non-Specific Fixed-vs-Random TVLA (Welch's t-test) in parallel."""
    t0 = time.perf_counter()
    rng = np.random.default_rng(seed)
    emu = make_emulator(elf_path)

    cp_fixed = sample_c_hat(emu, rng)
    s1_fixed = sample_s1_hat(emu, rng)

    runners = {
        "baseline": run_baseline_once,
        "level1": run_level1_once,
        "level2": run_level2_once,
    }
    runner = runners[mode]

    lengths = []
    for _ in range(5):
        y_warmup = sample_y(rng)
        tr, _ = runner(emu, s1_fixed, cp_fixed, y_warmup, rng)
        lengths.append(len(tr))
    nominal_len = int(min(lengths))
    del emu
    gc.collect()
    print(f"[{mode.upper()}] Nominal trace length: {nominal_len} samples | Workers: {workers}", flush=True)

    chunks = []
    rem = n_traces
    while rem > 0:
        c = min(chunk_size, rem)
        chunks.append(c)
        rem -= c

    ss = np.random.SeedSequence(seed)
    child_seeds = ss.spawn(len(chunks))

    sum_f = np.zeros(nominal_len, dtype=np.float64)
    sum_sq_f = np.zeros(nominal_len, dtype=np.float64)
    sum_r = np.zeros(nominal_len, dtype=np.float64)
    sum_sq_r = np.zeros(nominal_len, dtype=np.float64)
    n_f, n_r, skipped = 0, 0, 0

    with ProcessPoolExecutor(max_workers=workers, initializer=_init_worker, initargs=(elf_path,)) as ex:
        futures = [
            ex.submit(_worker_chunk, mode, c, nominal_len, s1_fixed, cp_fixed, cs)
            for c, cs in zip(chunks, child_seeds)
        ]
        for fut in as_completed(futures):
            sf, sqf, nf, sr, sqr, nr, sk = fut.result()
            sum_f += sf
            sum_sq_f += sqf
            n_f += nf
            sum_r += sr
            sum_sq_r += sqr
            n_r += nr
            skipped += sk
            elapsed = time.perf_counter() - t0
            print(
                f"  Progress {mode}: {n_f + n_r}/{2 * n_traces} traces "
                f"(discarded: {skipped}) | {elapsed:.1f}s",
                flush=True,
            )

    mean_f = sum_f / n_f
    mean_r = sum_r / n_r
    var_f = np.maximum(0.0, (sum_sq_f - (sum_f ** 2) / n_f) / (n_f - 1))
    var_r = np.maximum(0.0, (sum_sq_r - (sum_r ** 2) / n_r) / (n_r - 1))

    denom = np.sqrt((var_f / n_f) + (var_r / n_r))
    t_val = np.divide(mean_r - mean_f, denom, out=np.zeros_like(denom), where=denom > 0)

    exceed_idx = np.where(np.abs(t_val) > 4.5)[0]
    if len(exceed_idx) > 0:
        print(
            f"  [{mode.upper()}] Indices exceeding |t| > 4.5: "
            f"min={exceed_idx[0]}, max={exceed_idx[-1]} (out of {nominal_len})",
            flush=True,
        )

    max_t = float(np.max(np.abs(t_val)))
    exceed_cnt = int(np.sum(np.abs(t_val) > 4.5))
    exceed_pct = 100.0 * exceed_cnt / nominal_len
    total_time = time.perf_counter() - t0
    print(
        f"[{mode.upper()}] Result -> max |t| = {max_t:.2f} | "
        f"points > 4.5: {exceed_cnt}/{nominal_len} ({exceed_pct:.4f}%) | Time: {total_time:.1f}s\n",
        flush=True,
    )
    return t_val, max_t, exceed_pct


def save_plot(results: dict, n_traces: int, pdf_path: Path):
    """Generates and saves a compact IEEE single-column PDF comparison plot."""
    plt.rcParams.update({
        "font.family": "serif",
        "font.serif": ["Times New Roman", "DejaVu Serif"],
        "mathtext.fontset": "stix",
        "font.size": 9.5,
        "axes.titlesize": 9.5,
        "axes.labelsize": 9.5,
        "xtick.labelsize": 8.5,
        "ytick.labelsize": 8.5,
        "legend.fontsize": 8.5,
        "axes.linewidth": 0.75,
        "pdf.fonttype": 42,
        "ps.fonttype": 42,
    })

    def nice_unprot_ticks(max_abs: float):
        if max_abs >= 100:
            step = 100
        elif max_abs >= 60:
            step = 50
        else:
            step = 25
        ylim = max(max_abs * 1.12, step * 1.15)
        return ylim, [-step, 0, step]

    labels = {
        "baseline": "(a) Unprotected Baseline",
        "level1": "(b) Level 1: Masking + Shuffling",
        "level2": "(c) Level 2: Pre-Masked NTT + Shuffling",
    }

    modes = list(results.keys())
    fig_height = 2.55 if len(modes) == 2 else (3.55 if len(modes) == 3 else 1.55)
    fig, axes = plt.subplots(len(modes), 1, figsize=(3.5, fig_height), sharex=False)
    if len(modes) == 1:
        axes = [axes]

    k_formatter = ticker.FuncFormatter(
        lambda x, pos: f"{int(round(x / 1000))}k" if x != 0 else "0"
    )

    handles = None
    for idx, (ax, mode) in enumerate(zip(axes, modes)):
        t_val, _, _ = results[mode]
        t_vals = np.asarray(t_val, dtype=np.float64)

        line_t, = ax.plot(
            t_vals,
            color="#1f1f1f",
            linewidth=0.45,
            rasterized=True,
            label="Welch's $t$-statistic",
        )
        line_th = ax.axhline(
            4.5,
            color="#c0392b",
            linestyle="--",
            linewidth=0.95,
            label=r"Threshold ($\pm 4.5$)",
        )
        ax.axhline(-4.5, color="#c0392b", linestyle="--", linewidth=0.95)

        ax.set_title(labels[mode], pad=2.5)
        ax.set_ylabel(r"$t$-value", labelpad=2.0)
        if idx == len(modes) - 1:
            ax.set_xlabel("Time Samples (Cortex-M4 Instructions)", labelpad=2.5)

        ax.set_xlim(0, len(t_vals))
        ax.xaxis.set_major_locator(ticker.MaxNLocator(nbins=5))
        ax.xaxis.set_major_formatter(k_formatter)

        max_abs = float(np.max(np.abs(t_vals)))
        if mode != "baseline":
            ylim = max(6.8, max_abs * 1.30)
            ax.set_ylim(-ylim, ylim)
            ax.set_yticks([-5, 0, 5])
        else:
            ylim, yticks = nice_unprot_ticks(max_abs)
            ax.set_ylim(-ylim, ylim)
            ax.set_yticks(yticks)

        ax.tick_params(axis="both", pad=2.0)
        ax.grid(True, linestyle=":", linewidth=0.45, alpha=0.6)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        handles = [line_t, line_th]

    fig.legend(
        handles=handles,
        loc="upper center",
        bbox_to_anchor=(0.54, 1.01),
        ncol=2,
        frameon=False,
        handlelength=1.5,
        columnspacing=1.2,
    )

    top_margin = 0.90 if len(modes) == 2 else 0.93
    plt.tight_layout(rect=[0.0, 0.0, 1.0, top_margin], pad=0.25, h_pad=0.55)
    plt.savefig(pdf_path, format="pdf", dpi=300, bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description="Simulated TVLA on Cortex-M4 via Rainbow (ML-DSA-44 FIPS 204)")
    parser.add_argument("--elf", default="../../Debug/stm32-mldsa-sca-hal.elf", help="Path to target .elf binary")
    parser.add_argument("--traces", type=int, default=500, help="Number of traces per class (Fixed and Random)")
    parser.add_argument("--seed", type=int, default=42, help="PRNG seed for reproducibility")
    parser.add_argument("--workers", type=int, default=os.cpu_count() or 1, help="Number of parallel worker processes")
    parser.add_argument("--chunk", type=int, default=25, help="Traces per class per worker chunk")
    parser.add_argument("--out", default="results", help="Output directory for plots and raw data")
    args = parser.parse_args()

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Mathematical equivalence check: baseline == Level 1 == Level 2 (mod q)
    emu = make_emulator(args.elf)
    rng = np.random.default_rng(123)
    s1_t = sample_s1_hat(emu, rng)
    cp_t = sample_c_hat(emu, rng)
    y_t = sample_y(rng)

    _, out_base = run_baseline_once(emu, s1_t, cp_t, y_t)
    emu[ADDR_OUT] = b"\x00" * POLY_BYTES
    _, out_l1 = run_level1_once(emu, s1_t, cp_t, y_t)
    emu[ADDR_OUT] = b"\x00" * POLY_BYTES
    _, out_l2 = run_level2_once(emu, s1_t, cp_t, y_t, rng)

    assert np.all(((out_base - out_l1) % MLDSA_Q) == 0), "ERROR: Baseline and Level 1 outputs differ mod q!"
    assert np.all(((out_base - out_l2) % MLDSA_Q) == 0), "ERROR: Baseline and Level 2 outputs differ mod q!"
    print("Mathematical equivalence PASSED: baseline, Level 1, and Level 2 produce identical z mod q.\n", flush=True)
    del emu
    gc.collect()

    # 2. Parallel TVLA execution
    results = {}
    for mode in ("baseline", "level1", "level2"):
        results[mode] = run_tvla(mode, args.elf, args.traces, seed=args.seed, workers=args.workers, chunk_size=args.chunk)

    # 3. Save raw data
    npz_path = out_dir / f"tvla_data_N{args.traces}_seed{args.seed}.npz"
    np.savez_compressed(
        npz_path,
        t_base=results["baseline"][0],
        t_l1=results["level1"][0],
        t_l2=results["level2"][0],
        n_traces=args.traces,
        seed=args.seed,
    )
    print(f"Raw data saved to: {npz_path}")

    # 4. Save PDF plot
    pdf_path = out_dir / f"tvla_N{args.traces}_seed{args.seed}.pdf"
    save_plot(results, args.traces, pdf_path)
    print(f"PDF plot saved to: {pdf_path}")


if __name__ == "__main__":
    main()