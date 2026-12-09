"""Plot the measured deployment time against T(N, k) = t0 + sum of c + s * m, one panel per session."""

from __future__ import annotations

import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.ticker import NullFormatter, ScalarFormatter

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
    sessions = list(dict.fromkeys(r["session"] for r in rows))
    sizes = sorted({int(r["k"]) for r in rows})
    fig, axes = plt.subplots(1, len(sessions), figsize=(7.5 if len(sessions) == 1 else 5 * len(sessions), 4.6),
                             dpi=200, sharey=True, squeeze=False)
    for ax, session in zip(axes[0], sessions):
        own = [r for r in rows if r["session"] == session]
        for color, k in zip(COLORS, sizes):
            group = sorted((r for r in own if int(r["k"]) == k), key=lambda r: int(r["n"]))
            if not group:
                continue
            models = {int(r["n"]): float(r["model_s"]) for r in group}
            ax.plot(list(models), list(models.values()), color=color, linewidth=1.2, linestyle="--", marker="_",
                    markersize=12, zorder=2)
            for r in group:
                usual = r["state"] in ("", "I")
                n, measured = int(r["n"]), float(r["measured_median_s"])
                ax.errorbar([n], [measured], yerr=[[measured - float(r["measured_min_s"])],
                                                    [float(r["measured_max_s"]) - measured]],
                            fmt="o", color=color, markersize=5, capsize=3, zorder=3,
                            markerfacecolor=color if usual else "white",
                            markeredgecolor="white" if usual else color, markeredgewidth=1)
                if r["basis"] == "predicted":
                    text = f"{float(r['error_pct']) + 0.0:+.1f} %".replace(".", ",").replace("-0,0", "0,0")
                    ax.annotate(text if usual else f"{r['state']}: {text}", (n, measured), xytext=(10, 0),
                                textcoords="offset points", color=INK if usual else INK_2, fontsize=6.5, va="center")
        ax.set_title(f"сесія {session}", color=INK, fontsize=9)
        ax.set_xticks(sorted({int(r["n"]) for r in own}))
        ax.set_xlim(min(int(r["n"]) for r in own) - 5, max(int(r["n"]) for r in own) + 12)
        ax.set_yscale("log")
        ax.set_yticks([10, 20, 50, 100, 200, 500])
        ax.yaxis.set_major_formatter(ScalarFormatter())
        ax.yaxis.set_minor_formatter(NullFormatter())
        ax.set_xlabel("кількість пристроїв N (FRR)", color=INK_2)
        ax.grid(color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        for side in ("left", "bottom"):
            ax.spines[side].set_color(AXIS)
        ax.tick_params(colors=INK_2, labelsize=8.5)
    axes[0][0].set_ylabel("час розгортання, с (лог. шкала)", color=INK_2)
    handles = [Line2D([], [], color=c, marker="o", markeredgecolor="white", linestyle="--", label=f"k = {k}")
               for c, k in zip(COLORS, sizes)]
    axes[0][0].legend(handles=handles, title="розмір хвилі = пул", frameon=False, fontsize=8, title_fontsize=8,
                      loc="upper left")
    fig.text(0.01, 0.01, "Точки — медіана вимірювань (риски: мін–макс); пунктир і горизонтальні риски — T(N,k) = t₀ + Σ(c + s·mᵢ), "
             "mᵢ — фактичний розмір хвилі, t₀, c, s — з найменшого N сесії; числа — відхилення від T. "
             "Порожні точки — запуски, коли хост працював в іншому стані (II, III), ніж під час калібрування.",
             color=INK_2, fontsize=7, wrap=True)
    fig.tight_layout(rect=(0, 0.08, 1, 1))
    FIGURE.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURE)
    print(FIGURE)


if __name__ == "__main__":
    main()
