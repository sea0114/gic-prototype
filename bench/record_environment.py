"""Record a frozen benchmark source and a sanitized execution environment."""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
from importlib import metadata
import json
from pathlib import Path
import platform
import subprocess
import sys
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--hardware-json", type=Path, required=True,
                        help="Sanitized CPU/memory/OS record collected on this host")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    source_paths = [p for p in git("ls-files").splitlines()
                    if p.endswith((".py", ".ps1")) or p in ("pyproject.toml", "requirements-round3.txt")]
    if git("status", "--porcelain", "--", "src", "tests", "bench/*.py", "bench/*.ps1",
           "pyproject.toml", "requirements-round3.txt"):
        raise SystemExit("Commit benchmark sources and tests before recording the environment")
    import gic.core
    import instantiations.schnorr.inst
    import instantiations.bls.inst

    modules = [gic.core, instantiations.schnorr.inst, instantiations.bls.inst]
    module_paths = {m.__name__: Path(m.__file__).resolve().relative_to(ROOT).as_posix()
                    for m in modules}
    dependencies = {name: metadata.version(name) for name in
                    ("ecdsa", "py-ecc", "numpy", "pandas", "matplotlib", "pytest")}
    hardware = json.loads(args.hardware_json.read_text(encoding="utf-8-sig"))
    record = {
        "run_id": args.run_id,
        "recorded_at": datetime.now(ZoneInfo("Asia/Taipei")).isoformat(),
        "timezone": "Asia/Taipei",
        "working_directory": "repository root",
        "tested_source_commit": git("rev-parse", "HEAD"),
        "source_sha256": {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest()
                          for p in sorted(source_paths)},
        "imported_modules": module_paths,
        "python": {"implementation": platform.python_implementation(),
                   "version": sys.version, "build": platform.python_build(),
                   "compiler": platform.python_compiler(),
                   "architecture": platform.architecture()[0]},
        "direct_dependencies": dependencies,
        "installed_distributions": dict(sorted(
            (d.metadata["Name"], d.version) for d in metadata.distributions()
            if d.metadata["Name"].lower() != "gic-prototype")),
        "hardware": hardware,
        "protocol": {
            "instances_in_order": ["P-256", "BLS12-381 G1"],
            "lambda": 128, "warmup_complete_trials": 20, "formal_complete_trials": 200,
            "operation_order": ["Setup", "iCertGen", "SKGen", "PKRecon"],
            "timer": "time.perf_counter_ns",
            "randomness": "secrets.randbelow(q), using the operating-system random source",
            "identity_utf8": "alice", "identity_hex": b"alice".hex(), "identity_bytes": 5,
            "certificate_framing": "b'R=' || canonical_point || b'|id=' || identity",
            "framing_bytes": 6,
            "hash": "1 + (int.from_bytes(SHA-256(certificate), 'big') mod 2**128)",
            "group_parameters": "Constructed once before warm-up, outside timed Setup",
            "Setup": "CA secret sampling and KeyGen in every complete trial",
            "iCertGen": "Honest user and CA issuance, including CA input validation",
            "SKGen": "Hash certificate and reconstruct certified secret from the user view",
            "PKRecon": "Decode, canonical parsing, curve/subgroup validation, hash and group operations",
            "outside_timers": "Correctness comparison, serialization-length measurements, CSV output, statistics",
            "outlier_policy": "Retain all 200 formal trials; no trimming or run selection",
            "statistics": "Arithmetic mean and sample standard deviation (ddof=1); no percentiles",
        },
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x", encoding="utf-8") as stream:
        json.dump(record, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    print(f"Recorded {args.run_id} at source {record['tested_source_commit']}")


if __name__ == "__main__":
    main()
