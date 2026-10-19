"""Focused checks for measurement ordering, data integrity, and sample statistics."""
import csv
import importlib.util
import math
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load_script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "bench" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


aggregate = _load_script("aggregate")
runner = _load_script("run_bench")


def _synthetic_batch():
    rows = []
    for scheme, curve in aggregate.CURVES.items():
        point_bytes = 33 if scheme == "schnorr" else 48
        for warmup, count in ((1, 20), (0, 200)):
            for trial in range(count):
                for op in aggregate.OPERATIONS:
                    rows.append({
                        "run_id": "synthetic-test", "source_commit": "a" * 40,
                        "scheme": scheme, "curve": curve, "lambda": 128,
                        "op": op, "trial": trial, "warmup": warmup,
                        "time_ns": 10**9 if warmup else trial + 1,
                        "icert_len_bytes": point_bytes + 11,
                        "pk_len_bytes": point_bytes, "sk_len_bytes": 32,
                        "reconstruction_len_bytes": point_bytes,
                        "identity_len_bytes": 5, "framing_len_bytes": 6,
                    })
    return rows


def test_statistics_exclude_warmup_and_use_sample_sd():
    summary, costs, sizes = aggregate.summarize(_synthetic_batch())
    assert len(summary) == len(costs) == 8
    assert len(sizes) == 2
    for row in summary:
        assert row["n"] == 200
        assert row["mean_ns"] == 100.5
        # Exact sample variance for consecutive integers 1,...,200.
        assert row["sample_sd_ns"] == pytest.approx(math.sqrt(200 * 201 / 12))
        assert row["mean_ms"] == 100.5 / 1e6
        assert row["sample_sd_ms"] == row["sample_sd_ns"] / 1e6
        assert row["min_ns"] == 1 and row["max_ns"] == 200
    assert [row["icert_len_bytes"] for row in sizes] == [44, 59]


@pytest.mark.parametrize("corruption", ["missing", "duplicate", "version", "run", "order", "sizes"])
def test_aggregate_rejects_incomplete_or_mixed_data(corruption):
    rows = _synthetic_batch()
    if corruption == "missing":
        rows.pop()
    elif corruption == "duplicate":
        rows.append(rows[-1].copy())
    elif corruption == "version":
        rows[-1]["source_commit"] = "b" * 40
    elif corruption == "run":
        rows[-1]["run_id"] = "another-batch"
    elif corruption == "order":
        rows[-1], rows[-2] = rows[-2], rows[-1]
    else:
        rows[-1]["pk_len_bytes"] = 1
    with pytest.raises(ValueError):
        aggregate.summarize(rows)


def test_summary_csv_is_lossless_and_cannot_overwrite(tmp_path):
    summary, _, _ = aggregate.summarize(_synthetic_batch())
    path = tmp_path / "summary.csv"
    aggregate.write_rows(path, summary)
    with path.open(newline="", encoding="utf-8") as stream:
        loaded = list(csv.DictReader(stream))
    for expected, actual in zip(summary, loaded):
        for key in ("mean_ns", "sample_sd_ns", "mean_ms", "sample_sd_ms"):
            assert float(actual[key]) == expected[key]
    with pytest.raises(FileExistsError):
        aggregate.write_rows(path, summary)


@pytest.mark.parametrize("scheme", ["schnorr", "bls"])
def test_runner_executes_complete_trials_and_records_actual_sizes(tmp_path, monkeypatch, scheme):
    factory = runner.make_schnorr_params if scheme == "schnorr" else runner.make_bls_params
    params, _ = factory(lam=128)
    samples = iter(range(1, 10))  # Three scalars in each of three complete trials.
    events = []
    clock_ticks = iter(range(0, 2400, 100))
    monkeypatch.setattr(runner.time, "perf_counter_ns", lambda: next(clock_ticks))
    for name in runner.OPERATIONS:
        original = getattr(runner, name)

        def wrapped(*args, _name=name, _original=original):
            events.append(_name)
            return _original(*args)

        monkeypatch.setattr(runner, name, wrapped)
    path = tmp_path / f"{scheme}.csv"
    cfg = runner.BenchConfig(scheme, 128, 1, 2, path, "unit-test", b"alice")
    runner._run_generic(cfg, params, lambda: next(samples), "a" * 40)
    assert events == list(runner.OPERATIONS) * 3
    with path.open(newline="", encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 12
    assert [r["warmup"] for r in rows] == ["1"] * 4 + ["0"] * 8
    assert [r["trial"] for r in rows] == ["0"] * 8 + ["1"] * 4
    assert all(r["time_ns"] == "100" for r in rows)
    assert all(r["icert_len_bytes"] == ("44" if scheme == "schnorr" else "59") for r in rows)
    assert all(r["identity_len_bytes"] == "5" and r["framing_len_bytes"] == "6" for r in rows)
    with pytest.raises(FileExistsError):
        runner._run_generic(cfg, params, lambda: 1, "a" * 40)


@pytest.mark.parametrize("scheme", ["schnorr", "bls"])
def test_size_measurement_supports_zero_scalar_and_identity(scheme):
    factory = runner.make_schnorr_params if scheme == "schnorr" else runner.make_bls_params
    params, _ = factory(lam=128)
    identity_point = params.keygen(0)
    certificate = params.Encode(identity_point, b"alice")
    sizes = runner._serialized_sizes(params, scheme, certificate, 0, identity_point, b"alice")
    point_bytes = 1 if scheme == "schnorr" else 48
    assert sizes == {
        "icert_len_bytes": point_bytes + 11, "pk_len_bytes": point_bytes,
        "sk_len_bytes": 32, "reconstruction_len_bytes": point_bytes,
        "identity_len_bytes": 5, "framing_len_bytes": 6,
    }
