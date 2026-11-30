#!/usr/bin/env python3
"""
TVLA (Welch's t-test) on ARM Cortex-M4 binary via Ledger-Donjon Rainbow (Multi-Core).
Key-setup stage comparison for FIPS 204 ML-DSA-44:
  - Level 1: mld_unpack_sk (clear-text skDecode + NTT of s1, s2, t0)
  - Level 2: mld_sca_sk_refresh (in-place additive share refresh of s1hat, s2hat)

Author: Salvatore Coppa (scoppa@unisa.it)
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
MLDSA_K = 4
MLDSA_L = 4
MLDSA_ETA = 2
MLDSA_SEEDBYTES = 32
MLDSA_TRBYTES = 64
MLDSA_POLYETA_PACKEDBYTES = 96
MLDSA_POLYT0_PACKEDBYTES = 416
MLDSA_SK_BYTES = (
    2 * MLDSA_SEEDBYTES
    + MLDSA_TRBYTES
    + (MLDSA_L + MLDSA_K) * MLDSA_POLYETA_PACKEDBYTES
    + MLDSA_K * MLDSA_POLYT0_PACKEDBYTES
)  # 2560 bytes

# Dedicated 128 KB emulated SRAM region (0x30000000 - 0x3001FFFF)
ADDR_BASE  = 0x30000000
ADDR_SIZE  = 0x20000
ADDR_RHO   = ADDR_BASE + 0x0000   # 32 B
ADDR_TR    = ADDR_BASE + 0x0040   # 64 B
ADDR_KEY   = ADDR_BASE + 0x0080   # 32 B
ADDR_T0HAT = ADDR_BASE + 0x0100   # 4096 B
ADDR_S1HAT = ADDR_BASE + 0x1100   # 4096 B
ADDR_S2HAT = ADDR_BASE + 0x2100   # 4096 B
ADDR_SK    = ADDR_BASE + 0x3100   # 2560 B
ADDR_MSK   = ADDR_BASE + 0x4000   # 20608 B (mld_sca_masked_sk_t)
ADDR_SP    = ADDR_BASE + 0x1F000  # 8-byte aligned stack top

_WORKER_EMU = None
_UNPACK_SK_ADDR = None
_SK_MASK_ADDR = None
_SK_REFRESH_ADDR = None


def pack_polyeta(coeffs: np.ndarray) -> bytes:
    """Bit-packs 256 coefficients in [-2, 2] (eta=2) into 96 bytes (FIPS 204)."""
    t = (MLDSA_ETA - coeffs).astype(np.uint32)
    out = bytearray(MLDSA_POLYETA_PACKEDBYTES)
    for i in range(MLDSA_N // 8):
        v = t[8 * i : 8 * i + 8]
        out[3 * i + 0] = (v[0] | (v[1] << 3) | (v[2] << 6)) & 0xFF
        out[3 * i + 1] = ((v[2] >> 2) | (v[3] << 1) | (v[4] << 4) | (v[5] << 7)) & 0xFF
        out[3 * i + 2] = ((v[5] >> 1) | (v[6] << 2) | (v[7] << 5)) & 0xFF
    return bytes(out)


def sample_sk(rng: np.random.Generator) -> bytes:
    """Generates a syntactically valid FIPS 204 ML-DSA-44 secret key (2560 bytes)."""
    rho = rng.bytes(MLDSA_SEEDBYTES)
    key = rng.bytes(MLDSA_SEEDBYTES)
    tr = rng.bytes(MLDSA_TRBYTES)

    s1_bytes = b"".join(
        pack_polyeta(rng.integers(-MLDSA_ETA, MLDSA_ETA + 1, size=MLDSA_N, dtype=np.int64))
        for _ in range(MLDSA_L)
    )
    s2_bytes = b"".join(
        pack_polyeta(rng.integers(-MLDSA_ETA, MLDSA_ETA + 1, size=MLDSA_N, dtype=np.int64))
        for _ in range(MLDSA_K)
    )
    t0_bytes = rng.bytes(MLDSA_K * MLDSA_POLYT0_PACKEDBYTES)
    return rho + key + tr + s1_bytes + s2_bytes + t0_bytes


def resolve_symbol(emu, suffix: str) -> int:
    """Finds a function address by exact name or suffix match."""
    if suffix in emu.functions:
        return emu.functions[suffix]
    for name, addr in emu.functions.items():
        if name.endswith(suffix):
            return addr
    raise KeyError(f"Symbol ending with '{suffix}' not found in ELF.")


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

    stub_rng = np.random.default_rng()

    def stub_randombytes(e):
        out_ptr = e["r0"]
        out_len = e["r1"]
        if out_len == MLDSA_N * 3:
            # Uniform sampling in [0, q-1] packed in 3 bytes/coeff (avoids 8-poly rejection jitter)
            vals = stub_rng.integers(0, MLDSA_Q, size=MLDSA_N, dtype=np.uint32)
            buf = bytearray(MLDSA_N * 3)
            buf[0::3] = (vals & 0xFF).astype(np.uint8).tobytes()
            buf[1::3] = ((vals >> 8) & 0xFF).astype(np.uint8).tobytes()
            buf[2::3] = ((vals >> 16) & 0x7F).astype(np.uint8).tobytes()
            e[out_ptr] = bytes(buf)
        else:
            e[out_ptr] = os.urandom(out_len)
        e["r0"] = 0
        return True

    for addr, fn_name in emu.function_names.items():
        if fn_name in ("mld_randombytes", "randombytes"):
            emu.stubbed_functions[addr] = stub_randombytes
    emu.setup()
    return emu


def run_unpack_sk_once(emu, sk_bytes: bytes, unpack_addr: int) -> np.ndarray:
    """Executes mld_unpack_sk(rho, tr, key, t0hat, s1hat, s2hat, sk) and returns trace."""
    emu[ADDR_SK] = sk_bytes

    # AAPCS: r0..r3 hold first 4 args; args 5..7 on 8-byte aligned stack
    sp_call = ADDR_SP - 16
    emu[sp_call] = struct.pack("<III", ADDR_S1HAT, ADDR_S2HAT, ADDR_SK)

    emu.reset_trace()
    emu["sp"] = sp_call
    emu["lr"] = 0
    emu["r0"] = ADDR_RHO
    emu["r1"] = ADDR_TR
    emu["r2"] = ADDR_KEY
    emu["r3"] = ADDR_T0HAT
    emu.start(unpack_addr, 0)

    return np.array([t["register"] for t in emu.trace if "register" in t], dtype=np.float64)


def run_sk_refresh_once(emu, sk_bytes: bytes, mask_addr: int, refresh_addr: int) -> np.ndarray:
    """Provisions fresh shares via mld_sca_sk_mask (untraced), then traces mld_sca_sk_refresh."""
    emu[ADDR_SK] = sk_bytes

    # Provisioning (untraced) to obtain fresh uniform shares of sk_bytes
    emu.reset_trace()
    emu["sp"] = ADDR_SP
    emu["lr"] = 0
    emu["r0"] = ADDR_MSK
    emu["r1"] = ADDR_SK
    emu.start(mask_addr, 0)

    # Target operation under TVLA: mld_sca_sk_refresh(msk)
    emu.reset_trace()
    emu["sp"] = ADDR_SP
    emu["lr"] = 0
    emu["r0"] = ADDR_MSK
    emu.start(refresh_addr, 0)

    return np.array([t["register"] for t in emu.trace if "register" in t], dtype=np.float64)


def _init_worker(elf_path: str):
    global _WORKER_EMU, _UNPACK_SK_ADDR, _SK_MASK_ADDR, _SK_REFRESH_ADDR
    _WORKER_EMU = make_emulator(elf_path)
    _UNPACK_SK_ADDR = resolve_symbol(_WORKER_EMU, "unpack_sk")
    _SK_MASK_ADDR = resolve_symbol(_WORKER_EMU, "mld_sca_sk_mask")
    _SK_REFRESH_ADDR = resolve_symbol(_WORKER_EMU, "mld_sca_sk_refresh")


def _worker_chunk(mode: str, n_chunk: int, nominal_len: int, sk_fixed: bytes, child_seed):
    emu = _WORKER_EMU
    rng = np.random.default_rng(child_seed)

    sum_f = np.zeros(nominal_len, dtype=np.float64)
    sum_sq_f = np.zeros(nominal_len, dtype=np.float64)
    sum_r = np.zeros(nominal_len, dtype=np.float64)
    sum_sq_r = np.zeros(nominal_len, dtype=np.float64)

    n_f, n_r, skipped = 0, 0, 0
    while n_f < n_chunk or n_r < n_chunk:
        if n_f <= n_r and n_f < n_chunk:
            if mode == "unpack_sk":
                tr = run_unpack_sk_once(emu, sk_fixed, _UNPACK_SK_ADDR)
            else:
                tr = run_sk_refresh_once(emu, sk_fixed, _SK_MASK_ADDR, _SK_REFRESH_ADDR)
            if len(tr) != nominal_len:
                skipped += 1
                continue
            sum_f += tr
            sum_sq_f += tr * tr
            n_f += 1
        elif n_r < n_chunk:
            sk_rand = sample_sk(rng)
            if mode == "unpack_sk":
                tr = run_unpack_sk_once(emu, sk_rand, _UNPACK_SK_ADDR)
            else:
                tr = run_sk_refresh_once(emu, sk_rand, _SK_MASK_ADDR, _SK_REFRESH_ADDR)
            if len(tr) != nominal_len:
                skipped += 1
                continue
            sum_r += tr
            sum_sq_r += tr * tr
            n_r += 1

    return sum_f, sum_sq_f, n_f, sum_r, sum_sq_r, n_r, skipped


def run_tvla(mode: str, elf_path: str, n_traces: int, seed: int = 42, workers: int = 1, chunk_size: int = 20):
    """Runs Non-Specific Fixed-vs-Random TVLA in parallel."""
    t0 = time.perf_counter()
    rng = np.random.default_rng(seed)
    emu = make_emulator(elf_path)
    unpack_addr = resolve_symbol(emu, "unpack_sk")
    mask_addr = resolve_symbol(emu, "mld_sca_sk_mask")
    refresh_addr = resolve_symbol(emu, "mld_sca_sk_refresh")

    sk_fixed = sample_sk(rng)

    # Warm-up to determine nominal trace length
    if mode == "unpack_sk":
        tr0 = run_unpack_sk_once(emu, sk_fixed, unpack_addr)
    else:
        tr0 = run_sk_refresh_once(emu, sk_fixed, mask_addr, refresh_addr)
    nominal_len = len(tr0)
    print(f"[{mode.upper()}] Nominal trace length: {nominal_len} samples | Workers: {workers}", flush=True)
    del emu
    gc.collect()
    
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
            ex.submit(_worker_chunk, mode, c, nominal_len, sk_fixed, cs)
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


def save_plot(t_unpack, max_u, pct_u, t_ref, max_r, pct_r, n_traces: int, pdf_path: Path):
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

    k_formatter = ticker.FuncFormatter(
        lambda x, pos: f"{int(round(x / 1000))}k" if x != 0 else "0"
    )

    panels = [
        (np.asarray(t_unpack, dtype=np.float64), "(a) Level 1: Clear-Text skDecode + NTT", False),
        (np.asarray(t_ref, dtype=np.float64), "(b) Level 2: Pre-Masked Share Refresh", True),
    ]

    fig, axes = plt.subplots(2, 1, figsize=(3.5, 2.55), sharex=False)
    handles = None

    for idx, (t_vals, title, is_prot) in enumerate(panels):
        ax = axes[idx]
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

        ax.set_title(title, pad=2.5)
        ax.set_ylabel(r"$t$-value", labelpad=2.0)
        if idx == len(panels) - 1:
            ax.set_xlabel("Time Samples (Cortex-M4 Instructions)", labelpad=2.5)

        ax.set_xlim(0, len(t_vals))
        ax.xaxis.set_major_locator(ticker.MaxNLocator(nbins=5))
        ax.xaxis.set_major_formatter(k_formatter)

        max_abs = float(np.max(np.abs(t_vals)))
        if is_prot:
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

    plt.tight_layout(rect=[0.0, 0.0, 1.0, 0.90], pad=0.25, h_pad=0.55)
    plt.savefig(pdf_path, format="pdf", dpi=300, bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description="Key-Setup TVLA on Cortex-M4 via Rainbow (ML-DSA-44)")
    parser.add_argument("--elf", default="../../Debug/stm32-mldsa-sca-hal.elf", help="Path to target .elf binary")
    parser.add_argument("--traces", type=int, default=200, help="Number of traces per class (Fixed and Random)")
    parser.add_argument("--seed", type=int, default=42, help="PRNG seed for reproducibility")
    parser.add_argument("--workers", type=int, default=os.cpu_count() or 1, help="Number of parallel worker processes")
    parser.add_argument("--chunk", type=int, default=20, help="Traces per class per worker chunk")
    parser.add_argument("--out", default="results", help="Output directory for plots and raw data")
    args = parser.parse_args()

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    t_unpack, max_u, pct_u = run_tvla("unpack_sk", args.elf, args.traces, seed=args.seed, workers=args.workers, chunk_size=args.chunk)
    t_ref, max_r, pct_r = run_tvla("sk_refresh", args.elf, args.traces, seed=args.seed, workers=args.workers, chunk_size=args.chunk)

    npz_path = out_dir / f"tvla_keysetup_data_N{args.traces}_seed{args.seed}.npz"
    np.savez_compressed(
        npz_path,
        t_unpack=t_unpack,
        t_ref=t_ref,
        max_u=max_u,
        pct_u=pct_u,
        max_r=max_r,
        pct_r=pct_r,
        n_traces=args.traces,
        seed=args.seed,
    )
    print(f"Raw data saved to: {npz_path}")

    pdf_path = out_dir / f"tvla_keysetup_N{args.traces}_seed{args.seed}.pdf"
    save_plot(t_unpack, max_u, pct_u, t_ref, max_r, pct_r, args.traces, pdf_path)
    print(f"PDF plot saved to: {pdf_path}")


if __name__ == "__main__":
    main()