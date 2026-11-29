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

LABELS = {
    "Encrypted": "Encrypted (fixed rows)",
    "Permuted": "Encrypted (secret permutation)",
    "PathOram": "Path ORAM (doubly oblivious)",
    "CircuitOram": "Circuit ORAM (doubly oblivious)",
}
ORDER = list(LABELS)


def attack(results: list[dict], out: Path) -> None:
    """Hero figure: how often the host names the queried record from the storage trace alone."""
    by_store = defaultdict(list)
    for r in results:
        by_store[r["store"]].append(r["accuracy"])
    no_trace = results[0]["no_trace_accuracy"]
    fig, ax = plt.subplots(figsize=(6.5, 3.6))
    means = [sum(by_store[s]) / len(by_store[s]) for s in ORDER]
    bars = ax.barh([LABELS[s] for s in ORDER], [100 * m for m in means], color=["#c44", "#e83", "#38a", "#3a7"])
    for bar, mean in zip(bars, means, strict=True):
        ax.text(bar.get_width() + 1, bar.get_y() + bar.get_height() / 2, f"{100 * mean:.1f}%", va="center")
    ax.axvline(100 * no_trace, color="k", ls="--", lw=1, label=f"guess the most popular record ({100 * no_trace:.1f}%)")
    ax.invert_yaxis()
    ax.set_xlim(0, 112)
    n, q = results[0]["num_blocks"], results[0]["queries"]
    ax.set_xlabel(f"queries identified from the host's storage trace (%), {n} records, {q} Zipf queries")
    ax.legend(loc="lower right", fontsize=8)
    fig.savefig(out / "attack.png", dpi=150, bbox_inches="tight")


def latency(results: list[dict], out: Path) -> None:
    """Per-access latency against store size, one panel per block size, split into storage and in-VM time."""
    block_sizes = sorted({r["block_size"] for r in results})
    fig, axes = plt.subplots(1, len(block_sizes), figsize=(4.2 * len(block_sizes), 3.6), sharey=True)
    for ax, block_size in zip(axes, block_sizes, strict=True):
        for store in ORDER:
            rows = sorted(
                (r for r in results if r["store"] == store and r["block_size"] == block_size),
                key=lambda r: r["num_blocks"],
            )
            ax.plot([r["num_blocks"] for r in rows], [r["mean_us"] for r in rows], "o-", label=LABELS[store])
        ax.set(xscale="log", yscale="log", title=f"{block_size} B blocks", xlabel="records")
    axes[0].set_ylabel("microseconds per access")
    axes[-1].legend(fontsize=7)
    fig.savefig(out / "latency.png", dpi=150, bbox_inches="tight")

    fig, ax = plt.subplots(figsize=(8.5, 3.8))
    largest = max(r["num_blocks"] for r in results)
    rows = [r for r in results if r["num_blocks"] == largest and r["store"] in ("PathOram", "CircuitOram")]
    labels = [f"{LABELS[r['store']].split(' (')[0]}\n{r['block_size']} B" for r in rows]
    ax.bar(labels, [r["storage_us"] for r in rows], label="storage I/O")
    ax.bar(labels, [r["in_vm_us"] for r in rows], bottom=[r["storage_us"] for r in rows], label="in-VM oblivious work")
    ax.set(ylabel="microseconds per access", title=f"Where the time goes, {largest} records")
    ax.tick_params(axis="x", labelsize=8)
    ax.legend(fontsize=8)
    fig.savefig(out / "breakdown.png", dpi=150, bbox_inches="tight")


def position_map(recursive: list[dict], linear: list[dict], out: Path) -> None:
    """ORAM latency with the linear position map against the recursive one, 64-byte blocks."""
    fig, ax = plt.subplots(figsize=(6.5, 3.8))
    for store, color in (("PathOram", "#2a9d3a"), ("CircuitOram", "#d62728")):
        for rows, style, kind in ((linear, "--", "linear map"), (recursive, "-", "recursive map")):
            pts = sorted(
                (r for r in rows if r["store"] == store and r["block_size"] == 64 and r["num_blocks"] >= 2**14),
                key=lambda r: r["num_blocks"],
            )
            ax.plot(
                [r["num_blocks"] for r in pts],
                [r["mean_us"] for r in pts],
                style,
                marker="o",
                color=color,
                label=f"{LABELS[store].split(' (')[0]}, {kind}",
            )
    ax.set(
        xscale="log",
        yscale="log",
        xlabel="records",
        ylabel="microseconds per access (64 B blocks)",
        title="Position map: linear scan vs recursive ORAM",
    )
    ax.legend(fontsize=8)
    fig.savefig(out / "position_map.png", dpi=150, bbox_inches="tight")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("results", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    attack(json.loads((args.results / "attack.json").read_text()), args.out)
    latency(json.loads((args.results / "latency.json").read_text()), args.out)
    linear = args.results / "latency-linear.json"
    if linear.exists():
        position_map(json.loads((args.results / "latency.json").read_text()), json.loads(linear.read_text()), args.out)


if __name__ == "__main__":
    main()
