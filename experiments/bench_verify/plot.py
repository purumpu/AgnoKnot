"""Plot time(n) of the pre-flight check from experiments/results/bench_verify.csv: two modes x two series."""

from __future__ import annotations

import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "bench_verify.csv"
FIGURE = ROOT / "figures" / "bench_verify.png"
LIMIT_S = 1.0

MODE_COLOR = {"incremental": "#257de0", "full": "#f47230"}
MODE_LABEL = {"incremental": "інкрементна", "full": "повна"}
SERIES_STYLE = {"growing": ("-", "o"), "fixed": ("--", "s")}
SERIES_LABEL = {"growing": "|W|, |D| ростуть з n", "fixed": "|W| = 30, |D| = 31"}
INK = "#1a1a1a"
INK_2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"


def main() -> None:
    with RESULTS.open() as f:
        rows = list(csv.DictReader(f))

    fig, ax = plt.subplots(figsize=(7.5, 4.6), dpi=200)
    n_max = 0
    for series, (style, marker) in SERIES_STYLE.items():
        for mode, color in MODE_COLOR.items():
            part = [r for r in rows if r["series"] == series and r["mode"] == mode]
            if not part:
                continue
            n = [int(r["n"]) for r in part]
            mean = [float(r["mean_s"]) for r in part]
            std = [float(r["std_s"]) for r in part]
            n_max = max(n_max, n[-1])
            ax.errorbar(n, mean, yerr=std, color=color, linestyle=style, linewidth=2, marker=marker,
                        markersize=7, markeredgecolor="white", markeredgewidth=1.5, capsize=3, elinewidth=1,
                        label=f"{MODE_LABEL[mode]}, {SERIES_LABEL[series]}", zorder=3)
            ax.annotate(f"{mean[-1]:.2f} с".replace(".", ","), (n[-1], mean[-1]), xytext=(8, 0),
                        textcoords="offset points", color=INK, fontsize=8.5, va="center")

    ax.axhline(LIMIT_S, color=INK_2, linewidth=1.2, linestyle=":", zorder=2)
    ax.annotate("НФВ-2: ≤ 1 с", (0, LIMIT_S), xytext=(4, 4), textcoords="offset points",
                color=INK_2, fontsize=9, va="bottom")

    ax.set_xlabel("кількість вузлів n", color=INK_2)
    ax.set_ylabel("час перевірки, с", color=INK_2)
    ax.set_xticks(sorted({int(r["n"]) for r in rows}))
    ax.set_xlim(0, n_max * 1.12)
    ax.set_ylim(0, None)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
    ax.tick_params(colors=INK_2, labelsize=9)
    ax.legend(frameon=False, fontsize=8.5, loc="upper left", labelcolor=INK,
              title="середній час ± σ (30 повторів)", title_fontsize=8.5)

    fig.tight_layout()
    FIGURE.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURE)
    print(FIGURE)


if __name__ == "__main__":
    main()
