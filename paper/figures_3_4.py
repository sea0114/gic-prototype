"""Reproduce the two vector plots from the original tables, without rerunning benchmarks.

With Python 3.11.14 and Matplotlib 3.10.8, run
    python figures_3_4.py [output_directory]
Keep both CSVs from bench/outputs/round3/r3_20261019_01/ next to the script.
"""
import csv
import math
import sys
from pathlib import Path

import matplotlib as mpl
mpl.use("Agg")
from matplotlib import pyplot as plt
from matplotlib.ticker import NullLocator

ROOT = Path(__file__).resolve().parent
RUN = "r3_20261019_01"
SOURCE = "f125223e7feb66263c6c95d3100a2af7dbd84f17"
CURVES = (
    ("schnorr", "P-256", "#498fc6", "#183e60", "///"),
    ("bls", r"BLS12-381 $G_1$", "#f6a350", "#743a0b", "xx"),
)
OPS = ("Setup", "iCertGen", "SKGen", "PKRecon")
LENGTHS = ("icert_len_bytes", "pk_len_bytes", "sk_len_bytes")
STYLE = {
    "font.family": "DejaVu Sans", "font.size": 7.5,
    "mathtext.fontset": "dejavusans", "pdf.fonttype": 42,
    "axes.spines.right": False, "axes.spines.top": False,
    "axes.linewidth": .56, "axes.edgecolor": "#24303c",
    "xtick.major.width": 0, "ytick.major.width": .5,
    "ytick.major.size": 2.4, "hatch.linewidth": .43,
    "text.color": "#141c24", "axes.labelcolor": "#141c24",
    "xtick.color": "#141c24", "ytick.color": "#141c24",
}

def rows(filename, count):
    with (ROOT / filename).open(encoding="utf-8-sig", newline="") as f:
        data = list(csv.DictReader(f))
    if len(data) != count or any(
        r["run_id"] != RUN or r["source_commit"] != SOURCE or int(r["n"]) != 200
        for r in data
    ):
        raise ValueError(f"Unexpected input in {filename}")
    return data

def series():
    raw_means = rows("cost_breakdown_data.csv", 8)
    raw_sizes = rows("size_footprint_data.csv", 2)
    means = {(r["scheme"],r["op"]): float(r["mean_ms"]) for r in raw_means}
    sizes = {r["scheme"]: r for r in raw_sizes}
    latency, lengths = {}, {}
    for key, *_ in CURVES:
        latency[key] = [means[key, op] for op in OPS]
        if not all(math.isfinite(v) and .01 < v <= 100 for v in latency[key]):
            raise ValueError("A mean falls outside the logarithmic plot")
        row = sizes[key]
        lengths[key] = [int(row[col]) for col in LENGTHS]
        if lengths[key][0] != sum(int(row[col]) for col in
                ("framing_len_bytes", "reconstruction_len_bytes", "identity_len_bytes")):
            raise ValueError("Inconsistent certificate size")
    return latency, lengths

def plot(filename, data, categories, ylabel, title, log=False):
    fig, ax = plt.subplots(figsize=(3.65, 2.12))
    fig.subplots_adjust(left=.159, bottom=.146, right=.989, top=.818)
    ax.set_axisbelow(True)
    ax.set_xlim(-.53, len(categories)-.47)
    bottom, upper = (.01, 100) if log else (0, 67)
    if log:
        ax.set_yscale("log")
        ax.yaxis.set_minor_locator(NullLocator())
    ticks = [.01, .1, 1, 10, 100] if log else [0, 15, 30, 45, 60]
    ax.set_ylim(bottom, upper)
    ax.set_yticks(ticks, [str(v) for v in ticks], fontsize=7.05)
    ax.grid(axis="y", linewidth=.45, color="#c4cdd6")
    ax.set_ylabel(ylabel, fontsize=7.5)
    ax.yaxis.set_label_coords(-.141, .5)
    ax.set_xticks(range(len(categories)), categories, fontsize=7.6)
    ax.tick_params(axis="x", pad=1.5, length=2)
    ax.tick_params(axis="y", pad=2)
    labels = []
    for j, (key, name, fill, edge, hatch) in enumerate(CURVES):
        values = data[key]
        centers = [i + (j - .5)*.433 for i in range(len(categories))]
        bars = ax.bar(centers, [v-bottom for v in values], width=.356, bottom=bottom,
                      label=name, color=fill, edgecolor=edge, linewidth=.55, hatch=hatch)
        if any(not math.isclose(rect.get_y()+rect.get_height(), value, rel_tol=1e-14)
               for rect, value in zip(bars, values)):
            raise ValueError(f"A bar top differs from the input data in {filename.name}")
        # Table 5 supplies the numeric latencies. Only the sizes carry labels.
        if log:
            continue
        for x, v in zip(centers, values):
            label = str(v)
            labels.append(ax.annotate(
                label, (x, v), xytext=(0, 2.2), textcoords="offset points",
                va="bottom", ha="center", fontsize=6.7,
                bbox=dict(boxstyle="square,pad=0.04", fc="white", ec="none")))
    legend = ax.legend(loc="lower center", bbox_to_anchor=(.5,1.026), ncol=2,
                       borderaxespad=0, borderpad=.12, handlelength=1.75,
                       columnspacing=1.9, frameon=False, handletextpad=.55,
                       fontsize=7.7)
    fig.canvas.draw()
    if tuple(ax.get_ylim()) != (bottom, upper) or list(ax.get_yticks()) != ticks:
        raise ValueError(f"Unexpected y axis in {filename.name}")
    if log:
        ys = [ax.transData.transform((0, tick))[1] for tick in ticks]
        delta = (ys[-1]-ys[0])/4
        if any(not math.isclose(b-a, delta) for a,b in zip(ys,ys[1:])):
            raise ValueError("Logarithmic tick spacing changed")
    if len(labels)!=(0 if log else 6):
        raise ValueError(f"Wrong annotation count in {filename.name}")
    renderer = fig.canvas.get_renderer()
    artists = labels + [legend, ax.yaxis.label] + ax.get_xticklabels() + ax.get_yticklabels()
    boxes = [item.get_window_extent(renderer) for item in artists]
    for i, box in enumerate(boxes):
        if not fig.bbox.contains(*box.min) or not fig.bbox.contains(*box.max):
            raise ValueError(f"Label outside plot in {filename.name}: {i}")
        if any(box.overlaps(other) for other in boxes[:i]):
            raise ValueError(f"Labels overlap in {filename.name}: {i}")
    fig.savefig(filename, format="pdf",
                metadata={"CreationDate":None, "ModDate":None, "Title":title})
    plt.close(fig)

def main(output):
    output.mkdir(parents=True, exist_ok=True)
    latency, sizes = series()
    with mpl.rc_context(STYLE):
        plot(output/"cost_breakdown.pdf", latency, OPS, "Mean latency (ms, log scale)",
             "Mean operation latency in the two prototypes", log=True)
        plot(output/"size_footprint.pdf", sizes, ("Certificate", "Public key", "Secret key"),
             "Size (bytes)", "Serialized certificate and key sizes in the two prototypes")

if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv)>1 else ROOT)
