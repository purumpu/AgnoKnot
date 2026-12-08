"""Plot the measured deployment time against T(N, k) = ceil(N / k) * t + t0, from deploy_summary.csv."""

from __future__ import annotations

import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "deploy_summary.csv"
FIGURE = ROOT / "figures" / "deploy.png"
COLORS = ["#257de0", "#2f9e8f", "#e8833a", "#8a5cd1", "#c2417a"]  # one per wave size, fixed order

INK = "#1a1a1a"
INK_2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"


def main() -> None:
    with RESULTS.open() as f:
        rows = list(csv.DictReader(f))
    sizes = sorted({int(r["k"]) for r in rows})
    fig, ax = plt.subplots(figsize=(7.5, 4.4), dpi=200)
    for color, k in zip(COLORS, sizes):
        group = sorted((r for r in rows if int(r["k"]) == k), key=lambda r: int(r["n"]))
        n = [int(r["n"]) for r in group]
        measured = [float(r["measured_median_s"]) for r in group]
        low = [m - float(r["measured_min_s"]) for m, r in zip(measured, group)]
        high = [float(r["measured_max_s"]) - m for m, r in zip(measured, group)]
        ax.plot(n, [float(r["model_s"]) for r in group], color=color, linewidth=1.2, linestyle="--", zorder=2)
        ax.errorbar(n, measured, yerr=[low, high], fmt="o", color=color, markersize=5, capsize=3,
                    markeredgecolor="white", markeredgewidth=1, zorder=3, label=f"k = {k}")
        last = group[-1]
        ax.annotate(f"{float(last['error_pct']):+.1f} %".replace(".", ","), (int(last["n"]), measured[-1]),
                    xytext=(8, 0), textcoords="offset points", color=INK, fontsize=7.5, va="center")
    ax.set_xticks(sorted({int(r["n"]) for r in rows}))
    ax.set_yscale("log")
    ax.set_xlabel("кількість пристроїв N (FRR)", color=INK_2)
    ax.set_ylabel("час розгортання, с (лог. шкала)", color=INK_2)
    ax.grid(color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
    ax.tick_params(colors=INK_2, labelsize=8.5)
    ax.legend(title="розмір хвилі = пул", frameon=False, fontsize=8, title_fontsize=8, loc="upper left")
    fig.text(0.01, 0.01, "Точки — медіана вимірювань (риски: мін–макс); пунктир — T(N,k) = ⌈N/k⌉·t + t₀, t узято "
             "при найменшому N з хвилями розміру k; число — відхилення вимірювання від T при найбільшому N.",
             color=INK_2, fontsize=7, wrap=True)
    fig.tight_layout(rect=(0, 0.06, 1, 1))
    FIGURE.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURE)
    print(FIGURE)


if __name__ == "__main__":
    main()
