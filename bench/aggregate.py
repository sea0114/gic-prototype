from __future__ import annotations

import argparse
import csv
import statistics
from collections import defaultdict
from pathlib import Path

OPERATIONS = ("Setup", "iCertGen", "SKGen", "PKRecon")
CURVES = {"schnorr": "P-256", "bls": "BLS12-381 G1"}
SIZE_FIELDS = (
    "icert_len_bytes", "pk_len_bytes", "sk_len_bytes",
    "reconstruction_len_bytes", "identity_len_bytes", "framing_len_bytes",
)
INTEGER_FIELDS = ("lambda", "trial", "warmup", "time_ns", *SIZE_FIELDS)
REQUIRED_FIELDS = {"run_id", "source_commit", "scheme", "curve", "op", *INTEGER_FIELDS}


def read_rows(paths: list[Path]) -> list[dict]:
    rows = []
    for path in paths:
        with path.open(newline="", encoding="utf-8") as stream:
            reader = csv.DictReader(stream)
            if not REQUIRED_FIELDS.issubset(reader.fieldnames or []):
                raise ValueError(f"{path.name}: not a current raw benchmark CSV")
            for record in reader:
                rows.append({**record, **{key: int(record[key]) for key in INTEGER_FIELDS}})
    return rows


def summarize(rows: list[dict]) -> tuple[list[dict], list[dict], list[dict]]:
    """Validate one complete 20/200 batch, then use formal rows only (SD: n-1)."""
    if not rows or len({(r["run_id"], r["source_commit"]) for r in rows}) != 1:
        raise ValueError("Inputs must contain exactly one run ID and tested source commit")
    if {r["scheme"] for r in rows} != set(CURVES):
        raise ValueError("Inputs must contain exactly P-256 and BLS12-381 G1")
    groups = defaultdict(list)
    trial_rows = defaultdict(list)
    for row in rows:
        if (row["curve"] != CURVES[row["scheme"]] or row["lambda"] != 128
                or row["op"] not in OPERATIONS or row["warmup"] not in (0, 1)
                or row["time_ns"] <= 0 or any(row[field] < 0 for field in SIZE_FIELDS)):
            raise ValueError("Invalid curve, lambda, operation, warm-up flag, timing, or size")
        if row["icert_len_bytes"] != sum(row[key] for key in ("reconstruction_len_bytes", "identity_len_bytes", "framing_len_bytes")):
            raise ValueError("Certificate size does not match its serialized components")
        groups[(row["scheme"], row["op"], row["warmup"])].append(row)
        trial_rows[(row["scheme"], row["warmup"], row["trial"])].append(row)
    for scheme in CURVES:
        for op in OPERATIONS:
            for warmup, count in ((1, 20), (0, 200)):
                group = groups[(scheme, op, warmup)]
                if len(group) != count or {r["trial"] for r in group} != set(range(count)):
                    raise ValueError(f"{scheme}/{op}: require exactly {count} distinct {'warm-up' if warmup else 'formal'} trials")
    for group in trial_rows.values():
        if [r["op"] for r in group] != list(OPERATIONS):
            raise ValueError("Raw operations must appear in Setup/iCertGen/SKGen/PKRecon order")
        if any(len({r[field] for r in group}) != 1 for field in SIZE_FIELDS):
            raise ValueError("Serialized sizes must agree across each complete trial")

    summary, costs, sizes = [], [], []
    for scheme in CURVES:
        for op in OPERATIONS:
            formal = groups[(scheme, op, 0)]
            values = [r["time_ns"] for r in formal]
            first = formal[0]
            context = {key: first[key] for key in ("run_id", "source_commit", "scheme", "curve", "lambda")}
            mean = statistics.mean(values)
            sample_sd = statistics.stdev(values)  # Sample variance denominator n - 1.
            row = {**context, "op": op, "n": len(values), "mean_ns": mean,
                   "sample_sd_ns": sample_sd, "mean_ms": mean / 1e6,
                   "sample_sd_ms": sample_sd / 1e6, "min_ns": min(values), "max_ns": max(values)}
            summary.append(row)
            costs.append({key: value for key, value in row.items() if key not in ("min_ns", "max_ns")})
        formal_sizes = groups[(scheme, "iCertGen", 0)]
        # Do not silently pick a minimum/representative size if encodings vary.
        # In particular, P-256's valid identity has a shorter SEC1 encoding.
        if any(len({r[field] for r in formal_sizes}) != 1 for field in SIZE_FIELDS):
            raise ValueError(f"{scheme}: observed serialized sizes vary; inspect the raw batch")
        sizes.append({**context, "n": len(formal_sizes), **{field: formal_sizes[0][field] for field in SIZE_FIELDS}})
    return summary, costs, sizes


def write_rows(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate and aggregate one 20-warm-up/200-trial two-instance batch")
    parser.add_argument("--in", dest="inputs", nargs=2, type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="Full precision mean/sample-SD summary")
    parser.add_argument("--cost-data", type=Path, required=True, help="Exact cost_breakdown figure input")
    parser.add_argument("--size-data", type=Path, required=True, help="Exact size_footprint figure input")
    args = parser.parse_args()
    outputs = (args.out, args.cost_data, args.size_data)
    if len({p.resolve() for p in outputs}) != 3 or any(p.exists() for p in outputs):
        parser.error("Choose three distinct new output paths; existing results are never overwritten")
    result = summarize(read_rows(args.inputs))
    for path, records in zip(outputs, result):
        write_rows(path, records)
        print(f"Saved {path}")
    print("Validated 20 complete warm-ups and 200 formal trials per instance; SD uses n-1")


if __name__ == "__main__":
    main()
