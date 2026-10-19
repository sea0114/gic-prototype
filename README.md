# GIC Prototype

This repository implements the generic implicit-certificate algorithms in Sections 3 and 4 of *A Unified Framework for Implicit Certificates under Stronger Adversarial Models*. The current manuscript evaluates the two prime-order key maps from Section 7: **P-256** (`schnorr`) and **BLS12-381 G1** (`bls`). The BLS instance uses G1 operations only, without pairings.

## Versions and published results

- Tested source: [`f125223e7feb66263c6c95d3100a2af7dbd84f17`](https://github.com/sea0114/gic-prototype/tree/f125223e7feb66263c6c95d3100a2af7dbd84f17).
- Publication version: [`jisa-round3-comment2-20261019`](https://github.com/sea0114/gic-prototype/tree/jisa-round3-comment2-20261019). This tag identifies the later commit containing the data and reproduction documentation. Resolve its full commit SHA with `git rev-parse jisa-round3-comment2-20261019^{commit}`.
- Adopted batch: [`bench/outputs/round3/r3_20261019_01/`](bench/outputs/round3/r3_20261019_01/).

The tested source commit was created after correctness tests passed and before either formal benchmark began. The publication commit adds results and documentation; it was not the commit being measured. Each raw row and per-instance metadata file identifies the tested source. File SHA-256 values record the actual measured worktree bytes, including its line endings.

## Environment and installation

Use a Python 3.11.14 environment and run commands from the repository root. The measured interpreter was Anaconda CPython 3.11.14, built with MSC v.1929 for 64-bit AMD64. Direct packages were ecdsa 0.19.1, py-ecc 8.0.0, NumPy 2.4.1, pandas 2.3.3, Matplotlib 3.10.8, and pytest 9.0.2. Statistics use Python's `statistics` module; pandas and Matplotlib read the figure inputs and render the plots.

```powershell
python -m pip install -r requirements-round3.txt
python -m pip install --no-deps -e .
```

`requirements-round3.txt` pins the installed distributions without local paths. The `dl`, `bls`, `bench`, and `dev` extras in `pyproject.toml` also describe the required dependency groups; the lock file fixes the versions used for this batch.

The measurement host had an AMD Ryzen 7 3700X (8 physical cores, 16 logical processors), 64 GiB installed RAM, and Windows 11 Pro 26H2, build 26300.9711. Full Python build, dependency, hardware, clock, source-hash, and timestamp records are saved in `environment.json`, `hardware.json`, and the two `*.metadata.json` files in the batch directory. These records describe this new batch only.

## Correctness checks

```powershell
python -m pytest -q tests/test_imports.py tests/test_skeleton.py tests/test_correctness_schnorr.py tests/test_correctness_bls.py tests/test_prime_order_alignment.py tests/test_bench_pipeline.py
```

The 68 passing checks cover ordinary reconstruction, full Z_q sampling, controlled zero scalars and identity points, cancellation, canonical encoding round trips, malformed and nonmember inputs, BLS wrong-subgroup rejection, rejection before CA randomness/hash/certificate creation, and benchmark data validation. `None` represents rejection. `iCertGen_CA` exposes the validated CA-side request boundary; `iCertGen` performs the complete honest issuance used in measurements.

Both samplers include zero. P-256 uses SEC1 compressed finite points and `00` for infinity; BLS uses canonical 48-byte compressed G1 points, including infinity. BLS input parsing and certificate decoding check both curve membership and multiplication by the unreduced subgroup order. P-256 has cofactor one. `SKGen` uses the user-view components and certificate hash, while `PKRecon` decodes and validates before hashing and reconstruction.

## Run a new batch

Use a new run ID and new paths. The runner refuses to overwrite CSV or metadata files and requires committed source. The following commands perform 20 complete warm-up trials followed by 200 complete formal trials for each instance, with lambda=128 and UTF-8 identity `alice` (5 bytes):

```powershell
python bench/run_bench.py --scheme schnorr --run-id local_001 --out bench/outputs/round3/local_001/schnorr.csv --lam 128 --warmup 20 --reps 200 --id alice
python bench/run_bench.py --scheme bls --run-id local_001 --out bench/outputs/round3/local_001/bls.csv --lam 128 --warmup 20 --reps 200 --id alice
```

The adopted batch used these same arguments with `r3_20261019_01` in place of `local_001`, first P-256 and then BLS12-381 G1. Complete command arguments, start/end timestamps, timezone, and repository-relative working directories are in the per-instance metadata. Scripts explicitly import `src/` from their own checkout.

Each trial executes **Setup, iCertGen, SKGen, PKRecon**, in that order, reusing its CA key pair and issuance outputs. Each call is timed separately with `time.perf_counter_ns`. Group parameter construction and imports occur once before warm-up; timed Setup samples a CA secret and computes its public key. Timed issuance includes the CA input check; timed PKRecon includes actual certificate decoding, canonical parsing, and all required group/subgroup validation. Every formal trial then checks `KeyGen(SKGen(...)) == PKRecon(...)` using the already timed reconstruction result. Correctness comparison, serialization-size measurement, CSV writing, and statistics occur outside the timers. All formal trials are retained; no outlier removal or selection of faster runs is used.

To capture a new Windows host immediately before measuring, first commit its source and run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File bench/collect_hardware.ps1 -Out bench/outputs/round3/local_001/hardware.json
python bench/record_environment.py --run-id local_001 --hardware-json bench/outputs/round3/local_001/hardware.json --out bench/outputs/round3/local_001/environment.json
```

The PowerShell execution-policy setting applies only to that process. The collector saves selected CPU/memory/OS fields, without account names, serial numbers, or local directory names. On another platform, provide an equivalent sanitized hardware record to `record_environment.py`.

## Raw data, statistics, and figures

Within the adopted batch directory:

| File | Contents |
| --- | --- |
| `schnorr.csv`, `bls.csv` | Integer nanoseconds, operation, instance/curve, lambda, run/source, trial index, warm-up flag, and measured serialization lengths; 880 rows per instance |
| `schnorr.metadata.json`, `bls.metadata.json` | Commands, timing protocol, timestamps, import locations, source version and hashes, completion status |
| `environment.json`, `hardware.json` | Python build, versions, machine information and measurement conditions |
| `summary.csv` | Full precision arithmetic means, sample SDs, counts, minima and maxima, excluding warm-up |
| `cost_breakdown_data.csv`, `size_footprint_data.csv` | Exact numerical inputs to the two manuscript figures |
| `figures/cost_breakdown.pdf`, `figures/size_footprint.pdf` | The two manuscript plots |
| `validation.json` | Test and independent raw-data verification results |

Recalculate from the saved raw data into new files:

```powershell
python bench/aggregate.py --in bench/outputs/round3/r3_20261019_01/schnorr.csv bench/outputs/round3/r3_20261019_01/bls.csv --out bench/reproduced/r3_20261019_01/summary.csv --cost-data bench/reproduced/r3_20261019_01/cost_breakdown_data.csv --size-data bench/reproduced/r3_20261019_01/size_footprint_data.csv
python bench/plot_figs.py --cost-data bench/reproduced/r3_20261019_01/cost_breakdown_data.csv --size-data bench/reproduced/r3_20261019_01/size_footprint_data.csv --out-dir bench/reproduced/r3_20261019_01/figures
```

Aggregation verifies one run/source, both instances, the operation order, and exactly 20 warm-up plus 200 formal observations per operation. The sample SD uses the n-1 denominator (`ddof=1`); no percentiles are computed. Figure generation uses the saved precise inputs. Output paths must be new.

Certificates serialize as `b"R=" || compressed_R || b"|id=" || identity`, with 6 framing bytes. Actual finite-point lengths in this batch were 33/48 bytes for P-256/BLS G1 public keys, 44/59 bytes for certificates including `alice`, and 32 bytes for each secret scalar encoded as fixed-width big-endian. Raw CSVs also retain the reconstruction-component, identity, and framing lengths. P-256's valid identity point has a shorter 1-byte encoding; deterministic tests cover this case, and the aggregator rejects variable observed sizes rather than silently substituting a hard-coded size.

## Historical material

The existing `bench/outputs/*_sec128_v2.csv` files and other earlier results are preserved separately. They are not inputs to the Round 3 statistics or figures; their old `bits` fields do not specify the bit size of either curve. The older GQ code and tests are retained as historical prototype material outside the current two-instance evaluation. The earlier scripts and documentation remain accessible at baseline commit [`d8affab48af8144407704f328b46262fd237d7a9`](https://github.com/sea0114/gic-prototype/tree/d8affab48af8144407704f328b46262fd237d7a9). The current benchmark requires an explicit instance and never defaults to GQ.

This is a research prototype, without deployment-level optimization or a complete PKI lifecycle.
