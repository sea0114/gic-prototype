"""Rebuild Table 5 and Figures 3 and 4 from the stored timing and size records."""
from __future__ import annotations

import argparse
import csv
from pathlib import Path
import shutil
import subprocess
import sys

PAPER = Path(__file__).resolve().parent
BENCH = PAPER.parent / "bench"
BATCH = BENCH / "outputs" / "round3" / "r3_20261019_01"
SUMMARY = "summary.csv"
LATENCY = "cost_breakdown_data.csv"
SIZES = "size_footprint_data.csv"


def rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def report(folder: Path) -> None:
    print("\nTable 5. Mean and sample SD in milliseconds")
    for entry in rows(folder / SUMMARY):
        mean, sd = float(entry["mean_ms"]), float(entry["sample_sd_ms"])
        print(f'{entry["curve"]:16} {entry["op"]:10} {mean:7.3f} +/- {sd:.3f}')
    print("\nFigure 4. Certificate, public key and secret key in bytes")
    for entry in rows(folder / SIZES):
        print(f'{entry["curve"]:16} {entry["icert_len_bytes"]} '
              f'{entry["pk_len_bytes"]} {entry["sk_len_bytes"]}')


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=BENCH / "reproduced" / "paper",
                        help="New directory for the reconstructed CSV and PDF files")
    parser.add_argument("--exact-pdf", action="store_true",
                        help="Require both PDFs to match the archived files byte for byte")
    args = parser.parse_args()
    out = args.out.resolve()
    if out.exists():
        parser.error("The output directory already exists. Use --out with a new path.")
    out.mkdir(parents=True)
    subprocess.run([
        sys.executable, str(BENCH / "aggregate.py"),
        "--in", str(BATCH / "schnorr.csv"), str(BATCH / "bls.csv"),
        "--out", str(out / SUMMARY), "--cost-data", str(out / LATENCY),
        "--size-data", str(out / SIZES),
    ], check=True)
    for name in (SUMMARY, LATENCY, SIZES):
        if rows(out / name) != rows(BATCH / name):
            raise SystemExit(f"Recalculated data differ from {BATCH / name}")
    print("All three CSV files match the stored records.")
    report(out)

    # The original plotting script reads the two CSV files beside it.
    # Run a copy alongside the newly recalculated data.
    script = out / "figures_3_4.py"
    shutil.copyfile(PAPER / script.name, script)
    subprocess.run([sys.executable, str(script), str(out)], check=True)
    mismatches = []
    for name in ("cost_breakdown.pdf", "size_footprint.pdf"):
        exact = (out / name).read_bytes() == (PAPER / name).read_bytes()
        print(f"{name}  " + ("byte-for-byte match" if exact else "PDF bytes differ"))
        if not exact:
            mismatches.append(name)
    if mismatches:
        print("Check the rendering environment and compare the figures in", out)
        if args.exact_pdf:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
