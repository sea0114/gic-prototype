# GIC: Implicit-Certificate Reproduction Package

Code, measurements, and figure-generation tools for *A Unified Framework for Implicit Certificates under Stronger Adversarial Models*. The package implements the generic implicit-certificate algorithms in Sections 3 and 4 and evaluates the two prime-order key maps from Section 7: **P-256** (`schnorr`) and **BLS12-381 G1** (`bls`). The BLS instance uses G1 operations only, without pairings.

The steps below install the package, check correctness, run measurements, and rebuild the paper's figures. This is a research prototype without deployment-level optimization or a complete PKI lifecycle.

## Installation

Use a Python 3.11.14 environment and run commands from the repository root:

```powershell
git clone https://github.com/sea0114/gic-prototype.git
cd gic-prototype
python -m pip install -r requirements-round3.txt
python -m pip install --no-deps -e .
```

`requirements-round3.txt` pins the measured environment's installed distributions without local paths. The `dl`, `bls`, `bench`, and `dev` extras in `pyproject.toml` describe the dependency groups.

The published measurements used Anaconda CPython 3.11.14, built with MSC v.1929 for 64-bit AMD64; ecdsa 0.19.1; py-ecc 8.0.0; NumPy 2.4.1; pandas 2.3.3; Matplotlib 3.10.8; and pytest 9.0.2. Summaries use Python's `statistics` module; pandas and Matplotlib read the figure inputs and render the plots.

Measurements were collected on 19 October 2026 on an AMD Ryzen 7 3700X (8 physical cores, 16 logical processors), with 64 GiB installed RAM and Windows 11 Pro 26H2, build 26300.9711. Full build, dependency, hardware, clock, source-hash, and timestamp records accompany the published data.

## Test the implementation

```powershell
python -m pytest -q tests
```

The 68 tests cover ordinary reconstruction, full Z_q sampling, controlled zero scalars and identity points, cancellation, canonical encoding round trips, malformed and nonmember inputs, BLS wrong-subgroup rejection, rejection before CA randomness/hash/certificate creation, and benchmark data validation.

`None` represents rejection. `iCertGen_CA` exposes the validated CA-side request boundary; `iCertGen` performs the complete honest issuance used in measurements. Both samplers include zero. P-256 uses SEC1 compressed finite points and `00` for infinity; BLS uses canonical 48-byte compressed G1 points, including infinity. BLS input parsing and certificate decoding check curve membership and multiplication by the unreduced subgroup order. P-256 has cofactor one. `SKGen` uses the user-view components and certificate hash; `PKRecon` decodes and validates before hashing and reconstruction.

## Run a benchmark

Choose a new run ID and new output paths. The runner requires committed source and refuses to overwrite CSV or metadata files. After changing source, run the tests and commit the tested version before measuring. Scripts explicitly import `src/` from their own checkout.

On Windows, capture the execution environment immediately before the benchmark:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File bench/collect_hardware.ps1 -Out bench/outputs/local_001/hardware.json
python bench/record_environment.py --run-id local_001 --hardware-json bench/outputs/local_001/hardware.json --out bench/outputs/local_001/environment.json
```

The collector records selected CPU, memory, and OS fields without account names, serial numbers, or local directory names. On another platform, supply an equivalent sanitized hardware record to `record_environment.py`.

Run P-256 followed by BLS12-381 G1, each with 20 complete warm-up trials and 200 complete formal trials, lambda=128, and UTF-8 identity `alice` (5 bytes):

```powershell
python bench/run_bench.py --scheme schnorr --run-id local_001 --out bench/outputs/local_001/schnorr.csv --lam 128 --warmup 20 --reps 200 --id alice
python bench/run_bench.py --scheme bls --run-id local_001 --out bench/outputs/local_001/bls.csv --lam 128 --warmup 20 --reps 200 --id alice
```

Each trial executes **Setup, iCertGen, SKGen, PKRecon**, in that order, reusing its CA key pair and issuance outputs. Each call is timed separately with `time.perf_counter_ns`. Group parameters and imports are initialized once before warm-up; timed Setup samples a CA secret and computes its public key. Timed issuance includes CA input validation. Timed PKRecon includes certificate decoding, canonical parsing, and all required group/subgroup validation.

After each formal trial, an untimed check compares `KeyGen(sk_U)` with the already timed `PKRecon` result. Serialization-size measurement, CSV writing, and statistical processing are also outside the timers. All 200 formal trials are retained, without outlier removal or selection of faster runs. The metadata files record the command arguments, timestamps, timezone, repository-relative working directory, source version, hashes, and completion status.

## Rebuild statistics and figures

Recalculate the paper's results from its saved raw data into new files:

```powershell
python bench/aggregate.py --in bench/outputs/round3/r3_20261019_01/schnorr.csv bench/outputs/round3/r3_20261019_01/bls.csv --out bench/reproduced/paper_001/summary.csv --cost-data bench/reproduced/paper_001/cost_breakdown_data.csv --size-data bench/reproduced/paper_001/size_footprint_data.csv
python bench/plot_figs.py --cost-data bench/reproduced/paper_001/cost_breakdown_data.csv --size-data bench/reproduced/paper_001/size_footprint_data.csv --out-dir bench/reproduced/paper_001/figures
```

To summarize a new benchmark, replace the two input CSV paths with that batch's `schnorr.csv` and `bls.csv`, and choose new output paths. Aggregation verifies a single run/source, both instances, operation order, and exactly 20 warm-up plus 200 formal observations per operation. Reported statistics exclude warm-up and use the arithmetic mean and sample SD with the n-1 denominator (`ddof=1`); no percentiles are computed. The plotting script reads the saved precise inputs and produces `cost_breakdown.pdf` and `size_footprint.pdf`.

## Published data and versions

The paper uses batch [`r3_20261019_01`](bench/outputs/round3/r3_20261019_01/), stored at `bench/outputs/round3/r3_20261019_01/`. Its directory and lock-file names are preserved for provenance. It used the benchmark arguments above, with this batch ID and output directory, first P-256 and then BLS12-381 G1.

| File in the batch directory | Contents |
| --- | --- |
| `schnorr.csv`, `bls.csv` | Integer nanoseconds, operation, instance/curve, lambda, run/source, trial index, warm-up flag, and actual serialization lengths; 880 rows per instance |
| `schnorr.metadata.json`, `bls.metadata.json` | Commands, timing protocol, timestamps, import locations, source version and hashes, completion status |
| `environment.json`, `hardware.json` | Python build, versions, machine information, and measurement conditions |
| `summary.csv` | Full precision arithmetic means, sample SDs, counts, minima, and maxima, excluding warm-up |
| `cost_breakdown_data.csv`, `size_footprint_data.csv` | Exact numerical inputs to the two paper figures |
| `figures/cost_breakdown.pdf`, `figures/size_footprint.pdf` | Published plots |
| `validation.json` | Test results and independent raw-data and regeneration checks |

Certificates serialize as `b"R=" || compressed_R || b"|id=" || identity`, with 6 framing bytes. Observed finite-point lengths were 33/48 bytes for P-256/BLS G1 public keys and 44/59 bytes for certificates including `alice`. Each secret scalar uses a fixed-width, big-endian encoding of 32 bytes. Raw CSVs also retain reconstruction-component, identity, and framing lengths. P-256's valid identity point has a 1-byte encoding; deterministic tests cover it, and aggregation rejects variable observed sizes so they can be inspected explicitly.

Two immutable commits identify the experiment:

- **Tested source:** [`f125223e7feb66263c6c95d3100a2af7dbd84f17`](https://github.com/sea0114/gic-prototype/tree/f125223e7feb66263c6c95d3100a2af7dbd84f17), fixed after correctness tests passed and before either formal benchmark began.
- **Publication snapshot:** [`e9b1c031ef3e40625faaaad689507b9bc1684825`](https://github.com/sea0114/gic-prototype/tree/e9b1c031ef3e40625faaaad689507b9bc1684825), which adds the results and reproduction documentation. It is also identified by tag [`jisa-round3-comment2-20261019`](https://github.com/sea0114/gic-prototype/tree/jisa-round3-comment2-20261019).

Current `main` reorganizes the reproduction package; it is not the source version measured for the paper. Each raw row and per-instance metadata file identifies the tested source. SHA-256 records capture the actual measured worktree bytes, including line endings.

For a separate checkout of the exact publication snapshot:

```powershell
git clone https://github.com/sea0114/gic-prototype.git gic-prototype-paper
git -C gic-prototype-paper checkout --detach e9b1c031ef3e40625faaaad689507b9bc1684825
```

Use that checkout's README for its historical test selection. The commands earlier on this page target current `main`.

Earlier benchmark CSVs, figures, and the GQ prototype are preserved under [`archive/legacy/`](archive/legacy/); see [`archive/README.md`](archive/README.md). They are outside the active two-instance evaluation. Historical CSV `bits` fields do not specify either curve's bit size. The original scripts and documentation remain available at baseline commit [`d8affab48af8144407704f328b46262fd237d7a9`](https://github.com/sea0114/gic-prototype/tree/d8affab48af8144407704f328b46262fd237d7a9).
