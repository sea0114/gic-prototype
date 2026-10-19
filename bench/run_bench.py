from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

# Use this checkout even when an older editable installation is present.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gic.core import PKRecon, SKGen, Setup, iCertGen
from instantiations.schnorr import make_schnorr_params
from instantiations.schnorr.inst import _point_to_bytes_compressed
from instantiations.bls import make_bls_params
from instantiations.bls.inst import _g1_to_bytes_compressed

OPERATIONS = ("Setup", "iCertGen", "SKGen", "PKRecon")
CURVES = {"schnorr": "P-256", "bls": "BLS12-381 G1"}
TAIPEI = timezone(timedelta(hours=8), "Asia/Taipei")
SIZE_FIELDS = (
    "icert_len_bytes", "pk_len_bytes", "sk_len_bytes",
    "reconstruction_len_bytes", "identity_len_bytes", "framing_len_bytes",
)
RAW_FIELDS = (
    "run_id", "source_commit", "scheme", "curve", "lambda", "trial",
    "warmup", "op", "time_ns", *SIZE_FIELDS,
)


@dataclass(frozen=True)
class BenchConfig:
    scheme: str
    lam: int
    warmup: int
    reps: int
    out: Path
    run_id: str
    identity: bytes


def _timed_ns(fn: Callable, *args) -> tuple[object, int]:
    start = time.perf_counter_ns()
    result = fn(*args)
    elapsed = time.perf_counter_ns() - start
    return result, elapsed


def _serialized_sizes(params, scheme: str, certificate: bytes, sk_U, pk_U, identity: bytes):
    """Measure actual encodings outside all operation timers."""
    serialize_point = (
        _point_to_bytes_compressed if scheme == "schnorr" else _g1_to_bytes_compressed
    )
    decoded = params.Decode(certificate)
    if decoded is None or decoded[1] != identity:
        raise RuntimeError("Certificate did not round-trip with the requested identity")
    reconstruction, _ = decoded
    encoded_reconstruction = serialize_point(reconstruction)
    encoded_pk = serialize_point(pk_U)
    # Fixed-width big-endian scalar encoding, derived from the actual group order.
    encoded_sk = sk_U.to_bytes((params.H_ops.q.bit_length() + 7) // 8, "big")
    return {
        "icert_len_bytes": len(certificate),
        "pk_len_bytes": len(encoded_pk),
        "sk_len_bytes": len(encoded_sk),
        "reconstruction_len_bytes": len(encoded_reconstruction),
        "identity_len_bytes": len(identity),
        "framing_len_bytes": len(certificate) - len(encoded_reconstruction) - len(identity),
    }


def _run_generic(cfg: BenchConfig, params, sample_H, source_commit: str) -> None:
    """Run complete trials; only the four public operation calls are timed."""
    cfg.out.parent.mkdir(parents=True, exist_ok=True)
    with cfg.out.open("x", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=RAW_FIELDS)
        writer.writeheader()
        for index in range(cfg.warmup + cfg.reps):
            warmup = int(index < cfg.warmup)
            trial = index if warmup else index - cfg.warmup

            (sk_C, pk_C), t_setup = _timed_ns(Setup, params, sample_H)
            issuance, t_icert = _timed_ns(iCertGen, params, cfg.identity, sk_C, sample_H)
            (certificate, _), (user_certificate, view_U) = issuance
            sk_U, t_skgen = _timed_ns(SKGen, params, view_U, certificate)
            # Decode, canonical parsing, and required group/subgroup checks execute
            # inside PKRecon, within this timer, on every trial.
            pk_U, t_pkrecon = _timed_ns(PKRecon, params, certificate, pk_C)

            # Neither correctness comparisons nor serialization nor CSV I/O is timed.
            if certificate != user_certificate or pk_U is None:
                raise RuntimeError(f"Issuance/reconstruction failed at trial {index}")
            if not warmup and params.keygen(sk_U) != pk_U:
                raise RuntimeError(f"Reconstructed keys differ at formal trial {trial}")
            sizes = _serialized_sizes(params, cfg.scheme, certificate, sk_U, pk_U, cfg.identity)
            common = {
                "run_id": cfg.run_id, "source_commit": source_commit,
                "scheme": cfg.scheme, "curve": CURVES[cfg.scheme], "lambda": cfg.lam,
                "trial": trial, "warmup": warmup, **sizes,
            }
            for op, elapsed in zip(OPERATIONS, (t_setup, t_icert, t_skgen, t_pkrecon)):
                writer.writerow({**common, "op": op, "time_ns": elapsed})
            stream.flush()


def _source_snapshot() -> dict:
    source_paths = ["src", "bench/run_bench.py", "bench/aggregate.py", "bench/plot_figs.py"]
    status = subprocess.check_output(
        ["git", "status", "--porcelain=v1", "--untracked-files=all", "--", *source_paths],
        cwd=ROOT, text=True,
    )
    if status.strip():
        raise RuntimeError("Commit the tested source files before benchmarking")
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    files = sorted((ROOT / "src").rglob("*.py")) + [ROOT / p for p in source_paths[1:]]
    hashes = {
        p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in files
    }
    modules = ("gic.core", "instantiations.schnorr.inst", "instantiations.bls.inst")
    imported_sources = {
        name: Path(sys.modules[name].__file__).resolve().relative_to(ROOT).as_posix()
        for name in modules
    }
    return {"tested_source_commit": commit, "source_sha256": hashes, "imported_sources": imported_sources}


def main() -> None:
    parser = argparse.ArgumentParser(description="P-256 / BLS12-381 G1 complete-trial benchmark")
    parser.add_argument("--scheme", choices=tuple(CURVES), required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--lam", type=int, choices=[128], default=128)
    parser.add_argument("--warmup", type=int, default=20)
    parser.add_argument("--reps", type=int, default=200)
    parser.add_argument("--id", default="alice", help="Identity encoded as UTF-8 (default: alice)")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", args.run_id):
        parser.error("--run-id must contain only letters, digits, dot, underscore, or hyphen")
    if args.warmup < 0 or args.reps < 1:
        parser.error("--warmup must be nonnegative and --reps must be positive")
    output = args.out.resolve()
    try:
        relative_output = output.relative_to(ROOT).as_posix()
        working_directory = Path.cwd().resolve().relative_to(ROOT).as_posix()
    except ValueError:
        parser.error("Run from this checkout and place output inside it")
    metadata_path = output.with_suffix(".metadata.json")
    if output.exists() or metadata_path.exists():
        parser.error("Output or metadata already exists; choose a new run ID and output path")
    snapshot = _source_snapshot()
    cfg = BenchConfig(args.scheme, args.lam, args.warmup, args.reps, output, args.run_id, args.id.encode("utf-8"))
    metadata = {
        **snapshot, "run_id": cfg.run_id, "scheme": cfg.scheme, "curve": CURVES[cfg.scheme],
        "lambda": cfg.lam, "warmup_trials": cfg.warmup, "formal_trials": cfg.reps,
        "timezone": "Asia/Taipei (UTC+08:00)", "started_at": datetime.now(TAIPEI).isoformat(),
        "working_directory_relative_to_checkout": working_directory,
        "command": ["python", "bench/run_bench.py", "--scheme", cfg.scheme, "--run-id", cfg.run_id,
                    "--out", relative_output, "--lam", str(cfg.lam), "--warmup", str(cfg.warmup),
                    "--reps", str(cfg.reps), "--id", args.id],
        "identity": {"text": args.id, "encoding": "UTF-8", "hex": cfg.identity.hex(), "bytes": len(cfg.identity)},
        "operation_order": list(OPERATIONS), "timer": "time.perf_counter_ns",
        "timer_clock": vars(time.get_clock_info("perf_counter")),
        "randomness": "secrets.randbelow(q), uniform over the full Z_q",
        "group_initialization": "Factory/import initialization occurs once, before warm-up and outside Setup timing",
        "setup_timing": "Per-trial CA secret sampling and public-key generation",
        "issuance_timing": "Complete honest user/CA issuance, including CA request validation",
        "pkrecon_timing": "Complete PKRecon, including certificate decoding and required group/subgroup checks",
        "excluded_from_timing": ["CSV I/O", "serialization-size measurements", "formal-trial KeyGen(SKGen(...)) equality check", "statistics"],
        "size_encoding": {"certificate": "b'R=' + compressed reconstruction point + b'|id=' + identity",
                          "public_key": "compressed point (P-256 SEC1, BLS12-381 G1 compressed)",
                          "secret_key": "fixed-width big-endian scalar, ceil(bit_length(q)/8) bytes"},
        "raw_csv": relative_output, "status": "running",
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with metadata_path.open("x", encoding="utf-8") as stream:
        json.dump(metadata, stream, indent=2)
        stream.write("\n")
    try:
        factory = make_schnorr_params if cfg.scheme == "schnorr" else make_bls_params
        params, sample_H = factory(lam=cfg.lam)
        _run_generic(cfg, params, sample_H, snapshot["tested_source_commit"])
        metadata["status"] = "complete"
    except BaseException as error:
        metadata["status"] = "failed"
        metadata["failure_type"] = type(error).__name__
        raise
    finally:
        metadata["finished_at"] = datetime.now(TAIPEI).isoformat()
        with metadata_path.open("w", encoding="utf-8") as stream:
            json.dump(metadata, stream, indent=2)
            stream.write("\n")
    print(f"Saved {relative_output} and its run metadata")


if __name__ == "__main__":
    main()
