"""Plot line coverage per module from experiments/results/coverage.csv against the 80 % requirement."""

from __future__ import annotations

import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "coverage.csv"
FIGURE = ROOT / "figures" / "coverage.png"
LIMIT_PCT = 80.0

BAR = "#257de0"
INK = "#1a1a1a"
INK_2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"


def main() -> None:
    with RESULTS.open() as f:
        rows = list(csv.DictReader(f))
    labels = [("усього" if r["module"] == "total" else r["module"]) for r in rows]
    pct = [float(r["coverage_pct"]) for r in rows]
    y = list(range(len(rows)))[::-1]

    fig, ax = plt.subplots(figsize=(7.5, 4.2), dpi=200)
    bars = ax.barh(y, pct, height=0.6, color=BAR, zorder=3)
    bars[-1].set_alpha(0.55)
    for yi, p, r in zip(y, pct, rows):
        ax.annotate(f"{p:.1f}".replace(".", ",") + f" % ({r['statements']} інстр.)", (p, yi), xytext=(6, 0),
                    textcoords="offset points", color=INK, fontsize=8.5, va="center")

    ax.axvline(LIMIT_PCT, color=INK_2, linewidth=1.2, linestyle=":", zorder=4)
    ax.annotate("вимога: ≥ 80 %", (LIMIT_PCT, y[0]), xytext=(-4, 12), textcoords="offset points",
                color=INK_2, fontsize=9, ha="right")

    ax.set_yticks(y, labels)
    ax.set_xlabel("покриття рядків тестами, %", color=INK_2)
    ax.set_xlim(0, 125)
    ax.set_xticks(range(0, 101, 20))
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
    ax.tick_params(colors=INK_2, labelsize=9)

    fig.tight_layout()
    FIGURE.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURE)
    print(FIGURE)


if __name__ == "__main__":
    main()
