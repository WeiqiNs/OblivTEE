"""Figures from the JSON files `oblivtee-bench` writes; nothing here measures.

Usage: uv run --with matplotlib python scripts/plots.py results --out figures
"""

import argparse
import json
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch
from matplotlib.ticker import FixedLocator, NullLocator

plt.rcParams.update({"font.size": 11, "axes.titlesize": 12, "legend.fontsize": 10, "figure.dpi": 100})

# One color per store, in every figure.
COLORS = {"Encrypted": "#6e6e6e", "Permuted": "#e08a2c", "PathOram": "#2a9d3a", "CircuitOram": "#d62728"}
LABELS = {
    "Encrypted": "encrypted, fixed rows",
    "Permuted": "encrypted, secret permutation",
    "PathOram": "Path ORAM",
    "CircuitOram": "Circuit ORAM",
}
ORDER = list(LABELS)
DPI = 300


def size_label(bytes_: int) -> str:
    return f"{bytes_ // 1024} KiB" if bytes_ >= 1024 else f"{bytes_} B"


def records_axis(ax, counts: list[int]) -> None:
    """Log-scale x axis with a tick at every measured store size, labelled with thousands separators."""
    ax.set_xscale("log")
    ax.xaxis.set_major_locator(FixedLocator(counts))
    ax.xaxis.set_minor_locator(NullLocator())
    ax.set_xticklabels([f"{c:,}" for c in counts], rotation=35, ha="right")


def attack(results: list[dict], out: Path) -> None:
    """Hero figure: how often the host names the queried record from the storage trace alone."""
    by_store = defaultdict(list)
    for r in results:
        by_store[r["store"]].append(100 * r["accuracy"])
    n, q = results[0]["num_blocks"], results[0]["queries"]
    chance = 100 / n
    no_trace = 100 * results[0]["no_trace_accuracy"]
    fig, ax = plt.subplots(figsize=(7.5, 3.6))
    means = [sum(by_store[s]) / len(by_store[s]) for s in ORDER]
    labels = [LABELS[s] for s in ORDER]
    ax.barh(labels, means, color=[COLORS[s] for s in ORDER], height=0.6)
    for y, (store, mean) in enumerate(zip(ORDER, means, strict=True)):
        if mean > 20:
            ax.text(mean - 1.5, y, f"{mean:.1f}%", va="center", ha="right", color="white", fontweight="bold")
        else:
            ax.plot(mean, y, "o", color=COLORS[store], markersize=8, zorder=3)
            ax.text(mean + 2, y, f"{mean:.2f}% (chance is {chance:.2f}%)", va="center")
    ax.axvline(no_trace, color="k", ls="--", lw=1)
    ax.text(
        no_trace + 1,
        2.5,
        f"guessing the most\npopular record: {no_trace:.1f}%",
        fontsize=9,
        va="center",
        bbox={"facecolor": "white", "edgecolor": "none", "pad": 1},
    )
    ax.invert_yaxis()
    ax.set_xlim(0, 100)
    ax.set_xlabel("queries identified (%)")
    fig.suptitle("Encryption alone exposes the queries; ORAM leaves the attacker at chance", x=0.02, y=1.04, ha="left")
    ax.set_title(
        f"{n:,} records, {q:,} Zipf-distributed queries, host sees only the storage trace",
        fontsize=10,
        loc="left",
        color="#444",
    )
    fig.savefig(out / "attack.png", dpi=DPI, bbox_inches="tight")


def latency(results: list[dict], out: Path) -> None:
    """Per-access latency against store size, one panel per block size: the ORAMs against an encrypted baseline."""
    block_sizes = sorted({r["block_size"] for r in results})
    counts = sorted({r["num_blocks"] for r in results})
    fig, axes = plt.subplots(1, len(block_sizes), figsize=(4.4 * len(block_sizes), 4.2), sharey=True)
    ratios = []
    for ax, block_size in zip(axes, block_sizes, strict=True):
        series = {}
        for store in ("Encrypted", "PathOram", "CircuitOram"):
            rows = sorted(
                (r for r in results if r["store"] == store and r["block_size"] == block_size),
                key=lambda r: r["num_blocks"],
            )
            series[store] = rows
            label = "encrypted baseline" if store == "Encrypted" else LABELS[store]
            ax.plot(
                [r["num_blocks"] for r in rows], [r["mean_us"] for r in rows], "o-", color=COLORS[store], label=label
            )
        largest = series["CircuitOram"][-1]
        ratio = largest["mean_us"] / series["Encrypted"][-1]["mean_us"]
        ratios.extend(
            c["mean_us"] / e["mean_us"] for c, e in zip(series["CircuitOram"], series["Encrypted"], strict=True)
        )
        ax.annotate(
            f"Circuit ORAM ≈ {ratio:,.0f}× baseline",
            xy=(largest["num_blocks"], largest["mean_us"]),
            xytext=(0.06, 0.36),
            textcoords="axes fraction",
            fontsize=9,
            arrowprops={"arrowstyle": "->", "color": "#555"},
        )
        ax.set(yscale="log", title=f"{size_label(block_size)} blocks")
        records_axis(ax, counts)
        ax.set_xlabel("records")
    axes[0].set_ylabel("microseconds per access")
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=3, frameon=False, bbox_to_anchor=(0.5, -0.24))
    fig.suptitle(
        f"Circuit ORAM costs {min(ratios):,.0f} to {max(ratios):,.0f}× an encrypted lookup "
        f"(Path ORAM more), {max(r['mean_us'] for r in results if r['store'] == 'CircuitOram') / 1000:.1f} ms at most",
        x=0.02,
        y=1.03,
        ha="left",
    )
    fig.savefig(out / "latency.png", dpi=DPI, bbox_inches="tight")


def breakdown(results: list[dict], out: Path) -> None:
    """Where an access's time goes at the largest store size: storage I/O against in-VM oblivious work."""
    largest = max(r["num_blocks"] for r in results)
    rows = [r for r in results if r["num_blocks"] == largest and r["store"] in ("PathOram", "CircuitOram")]
    fig, ax = plt.subplots(figsize=(8.5, 3.8))
    labels = [f"{LABELS[r['store']]}\n{size_label(r['block_size'])}" for r in rows]
    colors = [COLORS[r["store"]] for r in rows]
    ax.bar(labels, [r["storage_us"] for r in rows], color=colors, alpha=0.45)
    ax.bar(labels, [r["in_vm_us"] for r in rows], bottom=[r["storage_us"] for r in rows], color=colors)
    legend = [Patch(color="#888", alpha=0.45, label="storage I/O"), Patch(color="#888", label="in-VM oblivious work")]
    ax.set(ylabel="microseconds per access")
    ax.set_title(
        f"Where the time goes at {largest:,} records: Path ORAM in the VM, Circuit ORAM split with storage",
        loc="left",
    )
    ax.tick_params(axis="x", labelsize=9)
    ax.legend(handles=legend, frameon=False)
    fig.savefig(out / "breakdown.png", dpi=DPI, bbox_inches="tight")


def position_map(recursive: list[dict], linear: list[dict], out: Path) -> None:
    """ORAM latency with the linear position map against the recursive one, 64-byte blocks."""
    fig, ax = plt.subplots(figsize=(7, 4.2))
    counts = sorted({r["num_blocks"] for r in linear})
    for store in ("PathOram", "CircuitOram"):
        for rows, style, kind in ((linear, "--", "linear map"), (recursive, "-", "recursive map")):
            pts = sorted(
                (r for r in rows if r["store"] == store and r["block_size"] == 64 and r["num_blocks"] in counts),
                key=lambda r: r["num_blocks"],
            )
            ax.plot(
                [r["num_blocks"] for r in pts],
                [r["mean_us"] for r in pts],
                style,
                marker="o",
                color=COLORS[store],
                label=f"{LABELS[store]}, {kind}",
            )
    ax.set(yscale="log", ylabel="microseconds per access (64 B blocks)")
    records_axis(ax, counts)
    ax.set_xlabel("records")
    ax.set_title("A recursive position map removes the million-record wall (up to 8× faster)", loc="left")
    ax.legend(frameon=False)
    fig.savefig(out / "position_map.png", dpi=DPI, bbox_inches="tight")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("results", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    latency_results = json.loads((args.results / "latency.json").read_text())
    attack(json.loads((args.results / "attack.json").read_text()), args.out)
    latency(latency_results, args.out)
    breakdown(latency_results, args.out)
    linear = args.results / "latency-linear.json"
    if linear.exists():
        position_map(latency_results, json.loads(linear.read_text()), args.out)


if __name__ == "__main__":
    main()
