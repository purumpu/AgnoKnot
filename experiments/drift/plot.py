"""Plot the level of drift the system gave each manual change against the level of the requirement."""

from __future__ import annotations

import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "drift.csv"
FIGURE = ROOT / "figures" / "drift.png"
LEVELS = ("minor", "significant", "critical")
LEVEL_NAMES = ("незначна", "значна", "критична")
KINDS = {"accounts": "обліковий запис", "access keys": "ключ доступу", "management": "параметр керування",
         "unused port": "невикористаний порт увімкнено", "addressing": "адресація", "routes": "маршрут",
         "vlan": "VLAN", "stp": "STP", "interface state": "стан інтерфейсу", "description": "опис"}

MATCH = "#257de0"
MISS = "#e8833a"
REFUSED = "#8c8c8c"
INK = "#1a1a1a"
INK_2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"


def main() -> None:
    with RESULTS.open() as f:
        rows = list(csv.DictReader(f))
    y = list(range(len(rows)))[::-1]
    fig, ax = plt.subplots(figsize=(7.5, 0.28 * len(rows) + 1.4), dpi=200)
    for yi, r in zip(y, rows):
        ax.scatter(LEVELS.index(r["expected"]), yi, s=120, facecolors="none", edgecolors=INK_2, linewidths=1.2,
                   zorder=3)
        if r["result"] == "not_applied":
            ax.scatter(LEVELS.index(r["expected"]), yi, s=30, marker="x", color=REFUSED, zorder=4)
            ax.annotate("не внесено: пристрій відхилив", (2.4, yi), color=REFUSED, fontsize=7, va="center")
        elif r["found"] in LEVELS:
            ax.scatter(LEVELS.index(r["found"]), yi, s=34, color=MATCH if r["result"] == "match" else MISS, zorder=4)
        else:
            ax.annotate("не прочитано", (2.4, yi), color=MISS, fontsize=7.5, va="center")
    ax.set_yticks(y, [f"{r['device']}: {KINDS[r['kind']]}" for r in rows])
    ax.set_xticks(range(3), LEVEL_NAMES)
    ax.set_xlim(-0.5, 3.6)
    ax.set_ylim(-0.8, len(rows) - 0.2)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
    ax.tick_params(colors=INK_2, labelsize=8)
    ok = sum(r["result"] == "match" for r in rows)
    applied = sum(r["result"] != "not_applied" for r in rows)
    refused = len(rows) - applied
    ax.set_xlabel(f"критичність дрейфу; збіг з вимогою: {ok} з {applied} внесених змін"
                  + (f"; не внесено пристроєм: {refused}" if refused else ""), color=INK_2)
    handles = [plt.Line2D([], [], marker="o", linestyle="", markerfacecolor="none", markeredgecolor=INK_2,
                          markersize=9),
               plt.Line2D([], [], marker="o", linestyle="", color=MATCH, markersize=5),
               plt.Line2D([], [], marker="o", linestyle="", color=MISS, markersize=5),
               plt.Line2D([], [], marker="x", linestyle="", color=REFUSED, markersize=5)]
    ax.legend(handles, ["за вимогою", "система: збіг", "система: розбіжність", "не внесено"], loc="lower center",
              bbox_to_anchor=(0.5, 1.0), ncol=4, frameon=False, fontsize=8)
    fig.tight_layout()
    FIGURE.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURE, bbox_inches="tight")
    print(FIGURE)


if __name__ == "__main__":
    main()
