# stm32-mldsa-sca-hal

[![DOI](https://zenodo.org/badge/github/1482621892.svg)](https://doi.org/10.5281/zenodo.24797476)

Side-Channel Analysis (SCA) resilient C library for **FIPS 204 ML-DSA** on **ARM Cortex-M4** (STM32G4), built on top of `mldsa-native` with a hardware-anchored entropy HAL.

## Overview

Constant-time Post-Quantum Cryptography (PQC) implementations for microcontrollers prevent timing attacks, yet remain vulnerable to first-order power and electromagnetic side-channel attacks (CPA/DPA) on per-signature secret key unpacking (`skDecode` + NTT) and secret polynomial multiplications ($c \cdot s_1$ and $c \cdot s_2$).

This repository provides a fully **FIPS 204-compliant** C99 implementation reusing unmodified `mldsa-native` polynomial and XOF primitives:
- **Level 1 SCA Countermeasures (`lib/mldsa_sca/src/mld_sca.c`):** First-order arithmetic masking ($\bmod q$) combined with Fisher-Yates index shuffling and batch DRBG sampling (`mld_sca_poly_mul_invntt_add`, `mld_sca_poly_mul_invntt_sub`).
- **Level 2 SCA Countermeasures (`lib/mldsa_sca/src/mld_sca_sign.c`):** End-to-end signing over persistently pre-masked secret keys in the NTT domain (`mld_sca_masked_sk_t`, 20.1 KB). Eliminates per-signature `mld_unpack_sk` in clear text via one-time provisioning (`mld_sca_sk_mask`) and per-signature in-place additive share refreshing (`mld_sca_sk_refresh`).
- **Selective Compilation Policy:** Global `-O2` optimization (Link-Time Optimization disabled) across `mldsa-native` and signing control flow, with `-O0` isolated exclusively to `lib/mldsa_sca/src/mld_sca.c` to prevent compiler-induced share recombination.
- **Hardware Entropy HAL (`lib/mldsa_sca/hal/stm32g4/`):** Hardware-anchored CSPRNG combining the STM32G4 on-chip TRNG (384-bit boot seed) with a NIST SP 800-90A AES-256 CTR-DRBG (ST `X-CUBE-CRYPTOLIB` v5.0.0).
- **Instruction-Level Binary TVLA (`validation/rainbow/`):** Multi-core Non-Specific Fixed-vs-Random Welch's $t$-test harness on the compiled Cortex-M4 `.elf` binary via Ledger-Donjon Rainbow.

## Repository Structure

```text
stm32-mldsa-sca-hal/
├── lib/mldsa_sca/              # Portable SCA library (MIT License)
│   ├── inc/                    # Public headers (mld_sca.h)
│   ├── src/                    # Level 1 (mld_sca.c, -O0 isolated) & Level 2 (mld_sca_sign.c)
│   └── hal/stm32g4/            # STM32G4 TRNG + AES-256 CTR-DRBG HAL
├── third_party/mldsa-native/   # Reference FIPS 204 ML-DSA C99 codebase
├── Core/                       # STM32CubeIDE application, DWT & stack-painting profiling
├── Drivers/                    # STM32G4 HAL & CMSIS drivers
├── Middlewares/ST/             # Place ST X-CUBE-CRYPTOLIB here (not distributed)
└── validation/rainbow/         # Python TVLA automation scripts and PDF plots
```

## Build Instructions (STM32CubeIDE)

1. **Install ST `X-CUBE-CRYPTOLIB` v5.0.0 (proprietary dependency):**
   Download [`X-CUBE-CRYPTOLIB`](https://www.st.com/en/embedded-software/x-cube-cryptolib.html#documentation) from STMicroelectronics (under ST SLA) and copy the Cortex-M4 headers and `libSTM32Cryptographic_CM4.a` into:
   ```text
   Middlewares/ST/STM32_Cryptographic/
   ```
2. **Configure Countermeasures (`third_party/mldsa-native/inc/mldsa_native_config.h`):**
   - `MLD_SCA_MASKING_ORDER`: `0` (unprotected baseline) or `1` (1st-order arithmetic masking mod $q$, default).
   - `MLD_SCA_SHUFFLING`: `0` (sequential) or `1` (Fisher-Yates index shuffling, default).
3. **Import and Build:**
   Open the project in STM32CubeIDE (`arm-none-eabi-gcc` 13.3.1, `-O2` project-wide, `-flto` disabled, `-O0` per-file override on `lib/mldsa_sca/src/mld_sca.c`) and run **Project → Build Project** (`Ctrl+B`). The target binary is generated at `Debug/stm32-mldsa-sca-hal.elf`.

## Performance & Memory Footprint (ML-DSA-44, STM32G474RE @ 170 MHz)

Measured on hardware via `DWT->CYCCNT` ($N=100$ deterministic runs for 1-attempt / `KeyGen` / `Verify`, $N=1\,000$ randomized runs), runtime stack painting (`0xA5A5A5A5` canary), and `arm-none-eabi-size` ($1\text{ KB} = 1\,024\text{ B}$):

| Metric | Baseline (`-O2`, `ORDER=0`) | Level 1 (Dynamic, `ORDER=1`) | Level 2 (Pre-Masked, `ORDER=1`) |
| :--- | :---: | :---: | :---: |
| **One-Time Provisioning (`mld_sca_sk_mask`)** | N/A | N/A | 1,925,623 cyc (11.33 ms, 14.3 KB stack) |
| **Sign 1-Attempt (Det., $N=100$ avg)** | 6,772,773 cyc (39.84 ms) | 10,291,729 cyc (60.54 ms, 1.52×) | **9,857,176 cyc (57.98 ms, 1.46×)** *(−4.2% vs. L1)* |
| **Sign Randomized ($N=1\,000$ avg)** | 13,627,500 cyc (80.16 ms) | 20,749,958 cyc (122.06 ms, 1.52×) | **19,386,208 cyc (114.04 ms, 1.42×)** *(−6.6% vs. L1)* |
| **Flash (`.text + .data`)** | 35,064 B (34.2 KB) | 42,144 B (41.2 KB)* | 42,144 B (41.2 KB)* *(+6.9 KB)* |
| **Static SRAM (`.data + .bss`)** | 9,072 B (8.9 KB) | 9,072 B (8.9 KB) | 29,680 B (29.0 KB)† |
| **Peak Signing Stack (Public API)** | 49,968 B (48.8 KB) | 50,976 B (49.8 KB) | **37,552 B (36.7 KB)** *(−26.3% vs. L1)* |
| **Total Peak Signing RAM** | 59,040 B (57.7 KB) | 60,048 B (58.6 KB) | **67,232 B (65.7 KB)**† *(+8.0 KB vs. Base)* |

*\*Combined L1+L2 test binary (`+6.9 KB` over Base). †Standalone Level 2 (`29.0 KB` static + `36.7 KB` stack); the combined L1+L2 test binary allocates an extra `2.4 KB` output buffer for byte-for-byte equivalence checks (`31.4 KB` static, `68.0 KB` total peak RAM). `KeyGen`: 5,030,288 cyc (29.59 ms, 27.4 KB stack); `Verify`: 4,993,389 cyc (29.37 ms, 29.6 KB stack). Level 2 deterministic signatures are verified byte-for-byte identical to Level 1 and pass `PQCP_MLDSA_NATIVE_MLDSA44_verify`.*

## Instruction-Level Binary TVLA Results (Rainbow Cortex-M4)

Non-Specific Fixed-vs-Random Welch's $t$-test on the hybrid `-O2`/`-O0` `.elf` under the noiseless register Hamming Weight model (FIPS 204 ML-DSA-44 distributions, $\vert{}t\vert{} > 4.5$ threshold):

### 1. Secret Polynomial Multiplication ($z = y + \text{invNTT}(c \cdot s_1)$)

| Configuration | Traces / Class ($N$) | Seed | Samples | $\max \vert t \vert$ | Points $> 4.5$ | Discarded |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline (`-O2`)** | 200 | 42 | 30,356 | **74.45** | 14,812 (48.79%) | 0 |
| **Baseline (`-O2`)** | 1,000 | 100 | 30,356 | **169.11** | 16,181 (53.30%) | 0 |
| **Level 1 (Dynamic)** | 200 | 42 | 167,962 | **4.04** | 0 (0.00%) | 127 |
| **Level 1 (Dynamic)** | 1,000 | 100 | 167,962 | **4.37** | 0 (0.00%) | 520 |
| **Level 2 (Pre-Mask)** | 200 | 42 | 123,333 | **4.22** | **0 (0.00%)** | **0** |
| **Level 2 (Pre-Mask)** | 1,000 | 100 | 123,333 | **4.49** | **0 (0.00%)** | **0** |

### 2. Per-Signature Key Setup (`mld_unpack_sk` vs. `mld_sca_sk_refresh`)

| Stage / Function | Traces / Class ($N$) | Seed | Samples | $\max \vert t \vert$ | Points $> 4.5$ |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Level 1 (`mld_unpack_sk`, `-O2`)** | 200 | 42 | 304,078 | **88.33** | 151,800 (49.92%) |
| **Level 2 (`mld_sca_sk_refresh`)** | 200 | 42 | 383,751 | **4.18** | **0 (0.00%)** |

All PDF plots are stored in `validation/rainbow/results/`.

### Reproducing the TVLA Plots

```bash
cd validation/rainbow
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Baseline vs. Level 1 vs. Level 2 (polynomial multiplication)
python tvla_rainbow.py --traces 200 --seed 42 --chunk 25 --workers 8
python tvla_rainbow.py --traces 1000 --seed 100 --chunk 25 --workers 6

# Level 1 vs. Level 2 (per-signature key setup)
python tvla_rainbow_keysetup.py --traces 200 --seed 42 --chunk 25 --workers 6
```

*(Limiting `--workers` to 6–8 avoids Unicorn virtual-memory exhaustion on Windows hosts.)*

## License and Citation

- The SCA library (`lib/mldsa_sca/`), integration glue, profiling harness, and validation scripts (`validation/`) are released under the **MIT License** (see `LICENSE`).
- Third-party components (`third_party/mldsa-native/`, `Drivers/`) retain their respective original open-source licenses.
- STMicroelectronics `X-CUBE-CRYPTOLIB` (CMOX) v5.0.0 is proprietary software governed by the STMicroelectronics SLA and is not redistributed in this repository.
- If you use this repository in academic work, please cite it using the metadata in `CITATION.cff`.

```bibtex
@software{coppa2026_mldsa_sca,
  author  = {Coppa, Salvatore},
  title   = {{stm32-mldsa-sca-hal}: First-Order Side-Channel Protected ML-DSA on ARM Cortex-M4},
  version = {2.0.0},
  month   = dec,
  year    = {2026},
  publisher = {Zenodo},
  doi     = {10.5281/zenodo.24797477},
  url     = {[https://github.com/SalvatoreCoppa/stm32-mldsa-sca-hal](https://github.com/SalvatoreCoppa/stm32-mldsa-sca-hal)}
}
