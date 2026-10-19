from __future__ import annotations

import argparse
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from matplotlib.patches import Patch

plt.rcParams.update({
    "font.size": 11, "axes.titlesize": 12, "axes.labelsize": 11,
    "legend.fontsize": 10, "xtick.labelsize": 10, "ytick.labelsize": 10,
})
OPERATIONS = ["Setup", "iCertGen", "SKGen", "PKRecon"]
SCHEMES = ["schnorr", "bls"]
SCHEME_LABELS = {"schnorr": "P-256", "bls": "BLS12-381 G1"}
HATCHES = {"schnorr": "///", "bls": "xx"}


def _hatch_legend(ax, labels, hatches, title="", loc="best"):
    handles = []
    for container, label, hatch in zip(ax.containers, labels, hatches):
        color = container.patches[0].get_facecolor()
        for patch in container.patches:
            patch.set_hatch(hatch)
            patch.set_edgecolor("black")
            patch.set_linewidth(0.8)
        handles.append(Patch(facecolor=color, edgecolor="black", hatch=hatch, label=label))
    ax.legend(handles=handles, title=title, frameon=False, loc=loc)


def _save(fig, path: Path):
    fig.tight_layout()
    # Stable metadata keeps regeneration independent of the current wall clock.
    with path.open("xb") as stream:
        fig.savefig(stream, format="pdf", metadata={"CreationDate": None, "ModDate": None})
    plt.close(fig)
    print(f"Saved {path}")


def plot_cost(costs: pd.DataFrame, path: Path):
    pivot = costs.pivot(index="op", columns="scheme", values="mean_ms").reindex(index=OPERATIONS, columns=SCHEMES)
    fig, ax = plt.subplots(figsize=(6.5, 3.8))
    pivot.plot(kind="bar", ax=ax, width=0.75)
    ax.set_ylabel("Latency (ms)")
    ax.set_xlabel("")
    ax.set_title("Mean Latency of Implicit-Certificate Operations")
    ax.grid(axis="y", linestyle="--", linewidth=0.5, alpha=0.7)
    ax.set_xticklabels(ax.get_xticklabels(), rotation=0)
    _hatch_legend(ax, [SCHEME_LABELS[s] for s in SCHEMES], [HATCHES[s] for s in SCHEMES], "Implementation", "upper left")
    _save(fig, path)


def plot_sizes(sizes: pd.DataFrame, path: Path):
    fields = ["icert_len_bytes", "pk_len_bytes", "sk_len_bytes"]
    labels = ["|iCer|", "|pk|", "|sk|"]
    pivot = sizes.set_index("scheme")[fields].reindex(SCHEMES)
    pivot.index = [SCHEME_LABELS[s] for s in SCHEMES]
    fig, ax = plt.subplots(figsize=(6.8, 3.6))
    pivot.rename(columns=dict(zip(fields, labels))).plot(kind="barh", ax=ax)
    ax.set_xlabel("Size (bytes)")
    ax.set_ylabel("")
    ax.set_title("Size Footprint of Public Materials and Keys")
    ax.grid(axis="x", linestyle="--", linewidth=0.5, alpha=0.7)
    _hatch_legend(ax, labels, ["///", "\\\\\\", "xx"])
    _save(fig, path)


def main() -> None:
    parser = argparse.ArgumentParser(description="Rebuild the two manuscript figures from their exact CSV inputs")
    parser.add_argument("--cost-data", type=Path, required=True)
    parser.add_argument("--size-data", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    paths = [args.out_dir / name for name in ("cost_breakdown.pdf", "size_footprint.pdf")]
    if any(path.exists() for path in paths):
        parser.error("Figure output already exists; choose a new output directory")
    costs = pd.read_csv(args.cost_data)
    sizes = pd.read_csv(args.size_data)
    identity_columns = ["run_id", "source_commit", "lambda"]
    if (len(costs) != 8 or len(sizes) != 2 or set(costs["scheme"]) != set(SCHEMES)
            or set(sizes["scheme"]) != set(SCHEMES) or set(costs["op"]) != set(OPERATIONS)
            or not (costs["n"] == 200).all() or not (sizes["n"] == 200).all()
            or not (costs["lambda"] == 128).all()
            or costs[identity_columns].drop_duplicates().shape[0] != 1
            or costs[identity_columns].iloc[0].tolist() != sizes[identity_columns].iloc[0].tolist()
            or sizes[identity_columns].drop_duplicates().shape[0] != 1):
        raise ValueError("Figure inputs must describe the same complete two-instance run")
    args.out_dir.mkdir(parents=True, exist_ok=True)
    plot_cost(costs, paths[0])
    plot_sizes(sizes, paths[1])


if __name__ == "__main__":
    main()
