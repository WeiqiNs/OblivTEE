"""Figures from the JSON files `oblivtee-bench` writes; nothing here measures.

Each figure is written twice, as `<name>.svg` for light pages and `<name>-dark.svg` for dark ones.

Usage: uv run --with altair --with vl-convert-python python scripts/plots.py results --out figures
"""

import argparse
import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

import altair as alt
import vl_convert as vlc

FONT = "Helvetica, Arial, sans-serif"
COUNT_LABEL = "datum.value >= 1048576 ? (datum.value / 1048576) + 'M' : (datum.value / 1024) + 'K'"
TIME_LABEL = "datum.value >= 1000 ? (datum.value / 1000) + ' ms' : datum.value + ' µs'"


@dataclass(frozen=True)
class Theme:
    suffix: str
    text: str
    muted: str
    grid: str
    baseline: str
    path: str
    circuit: str


LIGHT = Theme("", "#191919", "#666666", "#e6e6e6", "#8a8a8a", "#257de0", "#f47230")
DARK = Theme("-dark", "#efefef", "#9c9c9c", "#333333", "#8a8a8a", "#338ced", "#e76624")


def save(chart: alt.TopLevelMixin, out: Path, name: str, t: Theme) -> None:
    chart = (
        chart.configure(
            font=FONT,
            background="transparent",
            padding={"left": 24, "right": 16, "top": 8, "bottom": 8},
        )
        .configure_view(stroke=None)
        .configure_axis(
            labelColor=t.muted,
            titleColor=t.muted,
            gridColor=t.grid,
            domain=False,
            tickSize=0,
            labelFontSize=11,
            titleFontSize=11,
            titleFontWeight="normal",
            labelPadding=6,
        )
        .configure_legend(
            labelColor=t.text,
            labelFontSize=11,
            symbolType="square",
            orient="top",
            title=None,
            columnPadding=20,
        )
    )
    (out / f"{name}{t.suffix}.svg").write_text(vlc.vegalite_to_svg(chart.to_json()))


def size_label(bytes_: int) -> str:
    return f"{bytes_ // 1024} KiB" if bytes_ >= 1024 else f"{bytes_} B"


def records_x(counts: list[int], title: str) -> alt.X:
    """Log-scale x axis with a tick at every measured store size, labelled 1K, 4K, ... 1M."""
    return alt.X(
        "n:Q",
        title=title,
        scale=alt.Scale(type="log", base=2, nice=False, domain=[min(counts), max(counts)]),
        axis=alt.Axis(values=counts, grid=False, labelExpr=COUNT_LABEL),
    )


def time_y(domain: list[float], field: str = "us") -> alt.Y:
    return alt.Y(
        f"{field}:Q",
        title="time per access",
        scale=alt.Scale(type="log", domain=domain, nice=False),
        axis=alt.Axis(values=[1, 10, 100, 1000], labelExpr=TIME_LABEL),
    )


def lines(rows: list[dict], x: alt.X, domain: list[float], t: Theme, group: list[str]) -> alt.LayerChart:
    """One line per `name` in its row's `color`, named at its right end.

    A row's optional `nudge` scales its label's height, to part labels whose lines end together.
    """
    for r in rows:
        r["label_us"] = r["us"] * r.get("nudge", 1)
    y = time_y(domain)
    base = alt.Chart(alt.Data(values=rows))
    color = alt.Color("color:N", scale=None)
    line = base.mark_line(strokeWidth=2).encode(
        x=x,
        y=y,
        color=color,
        detail="name:N",
        strokeDash=alt.StrokeDash("dash:N", scale=None),
    )
    points = base.mark_circle(size=45, opacity=1).encode(x=x, y=y, color=color)
    label = (
        base.transform_window(rank="rank()", sort=[alt.SortField("n", order="descending")], groupby=group)
        .transform_filter("datum.rank == 1")
        .mark_text(align="left", dx=8, fontSize=11, color=t.text)
        .encode(x=x, y=time_y(domain, "label_us"), text="name:N")
    )
    return line + points + label


def attack(results: list[dict], out: Path, t: Theme) -> None:
    """How often the host names the queried record from the storage trace alone."""
    by_store = defaultdict(list)
    for r in results:
        by_store[r["store"]].append(100 * r["accuracy"])
    mean = {s: sum(v) / len(v) for s, v in by_store.items()}
    oram = "Path or Circuit ORAM"
    rows = [
        {"store": "encrypted, fixed rows", "v": mean["Encrypted"], "color": t.baseline},
        {
            "store": "encrypted, secret permutation",
            "v": mean["Permuted"],
            "color": t.baseline,
        },
        {
            "store": oram,
            "v": (mean["PathOram"] + mean["CircuitOram"]) / 2,
            "color": t.path,
        },
    ]
    for r in rows:
        r["label"] = f"{r['v']:.1f}%" if r["v"] >= 1 else f"{r['v']:.2f}%"
        r["bar"] = max(r["v"], 0.4)  # keep the ORAM bar visible
    no_trace = 100 * results[0]["no_trace_accuracy"]
    y = alt.Y(
        "store:N",
        sort=None,
        title=None,
        axis=alt.Axis(
            labelColor=t.text,
            labelFontSize=12,
            labelPadding=10,
            grid=False,
            labelLimit=300,
        ),
    )
    x = alt.X(
        "bar:Q",
        title="queries the host identifies from the storage trace",
        scale=alt.Scale(domain=[0, 108]),
        axis=alt.Axis(
            values=[0, 25, 50, 75, 100],
            labelExpr="datum.value == 0 ? '0' : datum.value + '%'",
        ),
    )
    base = alt.Chart(alt.Data(values=rows))
    bars = base.mark_bar(cornerRadiusEnd=3, height=22).encode(x=x, y=y, color=alt.Color("color:N", scale=None))
    values = base.mark_text(align="left", dx=6, fontWeight="bold", fontSize=12, color=t.text).encode(
        x="v:Q", y=y, text="label:N"
    )
    marker = alt.Chart(alt.Data(values=[{"x": no_trace, "store": oram}]))
    rule = marker.mark_rule(strokeDash=[3, 3], color=t.muted).encode(x="x:Q")
    note = marker.mark_text(align="left", dx=8, fontSize=11, color=t.muted).encode(
        x="x:Q",
        y=y,
        text=alt.value(f"always guessing the most popular record: {no_trace:.1f}%"),
    )
    save(
        (bars + values + rule + note).properties(width=520, height=130),
        out,
        "attack",
        t,
    )


def latency(results: list[dict], out: Path, t: Theme) -> None:
    """Per-access latency against store size: the ORAMs against an encrypted baseline, one panel per block size."""
    stores = {
        "PathOram": ("Path ORAM", t.path),
        "CircuitOram": ("Circuit ORAM", t.circuit),
        "Encrypted": ("encrypted", t.baseline),
    }
    shown = (64, 4096)
    rows = [
        {
            "name": stores[r["store"]][0],
            "color": stores[r["store"]][1],
            "dash": [1, 0],
            "n": r["num_blocks"],
            "us": r["mean_us"],
            "block": f"{size_label(r['block_size'])} records",
        }
        for r in results
        if r["store"] in stores and r["block_size"] in shown
    ]
    counts = sorted({r["n"] for r in rows})
    chart = (
        lines(
            rows,
            records_x(counts, "records in the store"),
            [0.8, 3000],
            t,
            ["name", "block"],
        )
        .properties(width=300, height=220)
        .facet(
            column=alt.Column(
                "block:N",
                title=None,
                sort=[f"{size_label(b)} records" for b in shown],
                header=alt.Header(
                    labelAnchor="start",
                    labelFontSize=13,
                    labelColor=t.text,
                    labelFontWeight=600,
                ),
            )
        )
        .resolve_axis(y="shared")
        .configure_facet(spacing=100)
    )
    save(chart, out, "latency", t)


def breakdown(results: list[dict], out: Path, t: Theme) -> None:
    """Where an access's time goes at the largest store size: in-VM oblivious work against storage I/O."""
    largest = max(r["num_blocks"] for r in results)
    picked = [r for r in results if r["num_blocks"] == largest and r["store"] in ("PathOram", "CircuitOram")]
    picked.sort(key=lambda r: (r["block_size"], r["store"] != "PathOram"))
    rows, order = [], []
    for r in picked:
        label = f"{'Path' if r['store'] == 'PathOram' else 'Circuit'} ORAM, {size_label(r['block_size'])}"
        order.append(label)
        rows.append(
            {
                "row": label,
                "part": "in-VM oblivious work",
                "ms": r["in_vm_us"] / 1000,
                "k": 0,
            }
        )
        rows.append({"row": label, "part": "storage I/O", "ms": r["storage_us"] / 1000, "k": 1})
    chart = (
        alt.Chart(alt.Data(values=rows))
        .mark_bar(height=20)
        .encode(
            x=alt.X(
                "ms:Q",
                stack="zero",
                title=f"milliseconds per access at {largest:,} records",
            ),
            y=alt.Y(
                "row:N",
                sort=order,
                title=None,
                axis=alt.Axis(labelColor=t.text, grid=False, labelLimit=300),
            ),
            color=alt.Color(
                "part:N",
                scale=alt.Scale(
                    domain=["in-VM oblivious work", "storage I/O"],
                    range=[t.path, t.baseline],
                ),
            ),
            order=alt.Order("k:Q"),
        )
        .properties(width=480, height=34 * len(order))
    )
    save(chart, out, "breakdown", t)


def position_map(recursive: list[dict], linear: list[dict], out: Path, t: Theme) -> None:
    """ORAM latency with the linear position map against the recursive one, 64-byte blocks."""
    counts = sorted({r["num_blocks"] for r in linear})
    rows = []
    for store, name, color in (
        ("PathOram", "Path", t.path),
        ("CircuitOram", "Circuit", t.circuit),
    ):
        for source, kind, dash, nudge in (
            (linear, "linear", [5, 4], 0.85 if store == "PathOram" else 1.15),
            (recursive, "recursive", [1, 0], 1),
        ):
            rows.extend(
                {
                    "name": f"{name}, {kind} map",
                    "color": color,
                    "dash": dash,
                    "nudge": nudge,
                    "n": r["num_blocks"],
                    "us": r["mean_us"],
                }
                for r in source
                if r["store"] == store and r["block_size"] == 64 and r["num_blocks"] in counts
            )
    chart = lines(
        rows,
        records_x(counts, "records in the store (64 B each)"),
        [60, 2500],
        t,
        ["name"],
    )
    save(chart.properties(width=440, height=240), out, "position_map", t)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("results", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    latency_results = json.loads((args.results / "latency.json").read_text())
    attack_results = json.loads((args.results / "attack.json").read_text())
    linear_path = args.results / "latency-linear.json"
    linear = json.loads(linear_path.read_text()) if linear_path.exists() else None
    for theme in (LIGHT, DARK):
        attack(attack_results, args.out, theme)
        latency(latency_results, args.out, theme)
        breakdown(latency_results, args.out, theme)
        if linear is not None:
            position_map(latency_results, linear, args.out, theme)


if __name__ == "__main__":
    main()
