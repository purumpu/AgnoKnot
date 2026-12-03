"""Plot time(n) of the pre-flight check from experiments/results/bench_verify.csv."""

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

SERIES = "#257de0"
INK = "#1a1a1a"
INK_2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"


def main() -> None:
    with RESULTS.open() as f:
        rows = list(csv.DictReader(f))
    n = [int(r["n"]) for r in rows]
    mean = [float(r["mean_s"]) for r in rows]
    std = [float(r["std_s"]) for r in rows]

    fig, ax = plt.subplots(figsize=(7, 4.2), dpi=200)
    ax.errorbar(n, mean, yerr=std, color=SERIES, linewidth=2, marker="o", markersize=7,
                markeredgecolor="white", markeredgewidth=1.5, capsize=4, elinewidth=1.2,
                label="середній час ± σ (30 повторів)", zorder=3)
    ax.axhline(LIMIT_S, color=INK_2, linewidth=1.2, linestyle="--", zorder=2)
    ax.annotate("вимога: ≤ 1 с", (n[0], LIMIT_S), xytext=(0, 4), textcoords="offset points",
                color=INK_2, fontsize=9, va="bottom")
    ax.annotate(f"{mean[-1]:.2f} с".replace(".", ","), (n[-1], mean[-1]), xytext=(-8, 6), textcoords="offset points",
                color=INK, fontsize=9, ha="right")

    ax.set_xlabel("кількість вузлів n", color=INK_2)
    ax.set_ylabel("час перевірки, с", color=INK_2)
    ax.set_xticks(n)
    ax.set_xlim(0, n[-1] * 1.04)
    ax.set_ylim(0, None)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
    ax.tick_params(colors=INK_2, labelsize=9)
    ax.legend(frameon=False, fontsize=9, loc="upper left", labelcolor=INK)

    fig.tight_layout()
    FIGURE.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURE)
    print(FIGURE)


if __name__ == "__main__":
    main()
