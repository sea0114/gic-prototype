# GIC Prototype

Code and data for *An Algebraic Framework for Implicit Certificates with Non-Extractability against a Semi-Honest Certification Authority*.

This release (`jisa-round5.1`) includes the P-256 and BLS12-381 G1 implementations, the recorded benchmark batch, and the script and vector figures used in the paper.

## Reproduce Table 5 and Figures 3 and 4

Extract the release ZIP and open its top-level directory. To use Git instead, run `git clone --branch jisa-round5.1 --depth 1 https://github.com/sea0114/gic-prototype.git` and enter `gic-prototype`. Run the following commands in a Python 3.11.14 environment.

```console
python -m pip install -r requirements-round3.txt
python paper/reproduce.py
```

The command uses [the recorded batch](bench/outputs/round3/r3_20261019_01/) without running new benchmarks. It calls [the original aggregation script](bench/aggregate.py) on the raw timing logs, checks the three resulting CSV files against the archived records and prints the results. It then runs [the plotting script](paper/figures_3_4.py) on the recalculated data.

| Paper result | Recalculated file | Reference |
| --- | --- | --- |
| Table 5 | `summary.csv` | [Full-precision means and sample standard deviations](bench/outputs/round3/r3_20261019_01/summary.csv) |
| Figure 3 | `cost_breakdown.pdf` | [Mean operation latency on a logarithmic axis](paper/cost_breakdown.pdf) |
| Figure 4 | `size_footprint.pdf` | [Serialized sizes in bytes](paper/size_footprint.pdf) |

New files go to `bench/reproduced/paper/`. For another run, choose a fresh directory with `--out`. The program compares the two generated PDFs against the reference files above. Use `python paper/reproduce.py --out bench/reproduced/check --exact-pdf` to require byte-for-byte matches. The reference rendering used Python 3.11.14 and Matplotlib 3.10.8 on Windows. Font and backend differences can affect PDF bytes across environments.

The two plotting inputs are [operation means and sample SDs](bench/outputs/round3/r3_20261019_01/cost_breakdown_data.csv) and [serialized lengths](bench/outputs/round3/r3_20261019_01/size_footprint_data.csv). The standalone plotting script reads these files beside it. The wrapper places a copy of the script beside the regenerated inputs. The historical plots inside the measurement batch and `bench/plot_figs.py` preserve the earlier rendering.

## Measurements and provenance

The measurements were collected on 19 October 2026 on an AMD Ryzen 7 3700X with 64 GiB of RAM and Windows 11 Pro 26H2. The software environment used Anaconda CPython 3.11.14, ecdsa 0.19.1 and py-ecc 8.0.0. The original environment and hardware records accompany the raw files. For each operation and implementation, the summary excludes 20 warm-ups and uses all 200 formal trials. The sample variance uses a denominator of 199. Figure 3 plots the unrounded means.

- [Measured source](https://github.com/sea0114/gic-prototype/tree/f125223e7feb66263c6c95d3100a2af7dbd84f17) identifies the implementation and benchmark code used to collect the data.
- [Original archive](https://doi.org/10.5281/zenodo.25416925) preserves [the snapshot with the recorded outputs](https://github.com/sea0114/gic-prototype/tree/e9b1c031ef3e40625faaaad689507b9bc1684825). The implementation and measurement scripts match those of the measured source.
- [This release](https://github.com/sea0114/gic-prototype/releases/tag/jisa-round5.1) retains the original batch and adds the final figure workflow. The batch path and environment file retain their historical names so that the recorded hashes and commands can be traced.

### Files in the measurement batch

| File in the batch directory | Contents |
| --- | --- |
| `schnorr.csv`, `bls.csv` | Integer nanoseconds, operation, instance/curve, lambda, run/source, trial index, warm-up flag, and actual serialization lengths, with 880 rows per instance |
| `schnorr.metadata.json`, `bls.metadata.json` | Commands, timing protocol, timestamps, import locations, source version and hashes, completion status |
| `environment.json`, `hardware.json` | Python build, versions, machine information, and measurement conditions |
| `summary.csv` | Full-precision arithmetic means, sample SDs, counts, minima, and maxima, excluding warm-up |
| `cost_breakdown_data.csv`, `size_footprint_data.csv` | Exact numerical inputs to the two paper figures |
| `figures/cost_breakdown.pdf`, `figures/size_footprint.pdf` | Historical plots from the original measurement batch |
| `validation.json` | Test results and independent raw-data and regeneration checks |

Certificates use six framing bytes, a compressed point and an identity. With the five-byte identity `alice`, certificates occupy 44 bytes on P-256 and 59 bytes on BLS12-381 G1. The corresponding finite public keys occupy 33 and 48 bytes. Each secret scalar uses a fixed-width, big-endian encoding of 32 bytes. The P-256 point at infinity has a one-byte encoding. The tests cover this case. Aggregation flags variable sizes for inspection.

## Optional implementation tests

To run the tests, install the local package in the environment prepared above.

```console
python -m pip install --no-deps -e .
python -m pytest -q tests
```

The tests cover the two prototypes and the benchmark data pipeline. The implementation uses the names `schnorr` for P-256 and `bls` for BLS12-381 G1. The latter operates in G1 without pairings.

## Optional new measurements

Use a Git checkout for new measurements so the runner can record the tested commit. Choose a new run ID and unused output paths. The runner preserves existing CSV and metadata files. After changing source, test and commit the new version before measuring.

On Windows, use PowerShell to record the hardware and software environment before starting the benchmark.

```powershell
./bench/collect_hardware.ps1 -Out bench/outputs/local_001/hardware.json
python bench/record_environment.py --run-id local_001 --hardware-json bench/outputs/local_001/hardware.json --out bench/outputs/local_001/environment.json
```

The collector records selected CPU, memory, and OS fields without account names, serial numbers, or local directory names. On another platform, supply an equivalent sanitized hardware record to `record_environment.py`.

Run P-256 followed by BLS12-381 G1. Each run uses 20 warm-ups and 200 recorded trials with lambda = 128 and the five-byte UTF-8 identity `alice`.

```powershell
python bench/run_bench.py --scheme schnorr --run-id local_001 --out bench/outputs/local_001/schnorr.csv --lam 128 --warmup 20 --reps 200 --id alice
python bench/run_bench.py --scheme bls --run-id local_001 --out bench/outputs/local_001/bls.csv --lam 128 --warmup 20 --reps 200 --id alice
```

Each trial executes **Setup, iCertGen, SKGen, PKRecon**, in that order, reusing its CA key pair and issuance outputs. Each call is timed separately with `time.perf_counter_ns`. Group parameters and imports are initialized once before warm-up. Timed Setup samples a CA secret and computes its public key. Timed issuance includes CA input validation. Timed PKRecon includes certificate decoding, canonical parsing, and all required group/subgroup validation.

After each formal trial, an untimed check compares `KeyGen(sk_U)` with the already timed `PKRecon` result. Serialization-size measurement, CSV writing, and statistical processing are also outside the timers. All 200 formal trials are retained, without outlier removal or selection of faster runs. The metadata files record the command arguments, timestamps, timezone, repository-relative working directory, source version, hashes, and completion status.

To summarize a new batch, pass its two raw CSV files and fresh output paths to `bench/aggregate.py`. The paper-specific plotting script verifies the recorded run ID and source commit.

[Historical material](archive/README.md) includes earlier benchmark batches and the prior prototype. The two implementations evaluated in the paper are research prototypes.
