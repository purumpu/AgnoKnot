"""Plot the lines added to each module for VyOS, from experiments/results/extensibility_diff.csv.

Only rendering and Dry-Run on files are covered; deployment on VyOS was not tested, and the figure says so.
"""

from __future__ import annotations

import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "extensibility_diff.csv"
FIGURE = ROOT / "figures" / "extensibility.png"
MODULES = ("model", "verify", "render", "deploy", "drift", "secrets", "cli")
LABELS = {"model": "model (схема)", "render": "render (шаблон)", "inventory-vyos": "приклад моделі (дані)"}
# The example model is a copy of inventory/ with wan1 on VyOS: platform and Netmiko type.
NOTES = {"inventory-vyos": "\nкопія inventory/,\nу wan1 змінено 2 рядки"}
MUST_STAY = {"verify", "deploy", "drift"}

BAR = "#257de0"
DATA = "#9cc3f0"
INK = "#1a1a1a"
INK_2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"


def main() -> None:
    with RESULTS.open() as f:
        rows = list(csv.DictReader(f))
    lines: dict[str, int] = {}
    for r in rows:
        lines[r["area"]] = lines.get(r["area"], 0) + int(r["added"]) + int(r["deleted"])
    areas = list(MODULES) + sorted(set(lines) - set(MODULES))
    values = [lines.get(a, 0) for a in areas]
    y = list(range(len(areas)))[::-1]

    fig, ax = plt.subplots(figsize=(7.5, 4.2), dpi=200)
    ax.barh(y, values, height=0.6, color=[BAR if a in MODULES else DATA for a in areas], zorder=3)
    for yi, area, v in zip(y, areas, values):
        text = f"{v}" + (" — без змін" if area in MUST_STAY and v == 0 else NOTES.get(area, ""))
        ax.annotate(text, (v, yi), xytext=(6, 0), textcoords="offset points", color=INK, fontsize=8.5, va="center")

    ax.set_yticks(y, [LABELS.get(a, a) for a in areas])
    for label, area in zip(ax.get_yticklabels(), areas):
        if area in MUST_STAY:
            label.set_fontweight("bold")
    ax.set_xlabel("змінені рядки (додані + вилучені) для платформи VyOS", color=INK_2)
    ax.set_xlim(0, max(values) * 1.45)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
    ax.tick_params(colors=INK_2, labelsize=9)

    fig.text(0.01, 0.01, "Генерація і порівняння з файлами. Розгортання на VyOS не перевірялось: "
             "у deploy знадобились би лише платформні частини — команди зчитування і пост-перевірки, "
             "правило видалення рядка, механізм автоповернення.",
             color=INK_2, fontsize=7.5, ha="left", va="bottom", wrap=True)
    fig.tight_layout(rect=(0, 0.06, 1, 1))
    FIGURE.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURE)
    print(FIGURE)


if __name__ == "__main__":
    main()
