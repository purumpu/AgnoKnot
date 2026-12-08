"""Plot the share of tampered records found by the chain check, from experiments/results/journal_summary.csv."""

from __future__ import annotations

import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "journal_summary.csv"
FIGURE = ROOT / "figures" / "journal.png"
LABELS = {"edit": "зміна поля", "remove": "вилучення", "swap": "перестановка",
          "rehash": "зміна з перерахунком\nхешу запису"}

BAR = "#257de0"
INK = "#1a1a1a"
INK_2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"


def main() -> None:
    with RESULTS.open() as f:
        rows = list(csv.DictReader(f))
    y = list(range(len(rows)))[::-1]
    share = [100 * int(r["detected"]) / int(r["trials"]) for r in rows]

    fig, ax = plt.subplots(figsize=(7.5, 3.4), dpi=200)
    ax.barh(y, share, height=0.6, color=BAR, zorder=3)
    for yi, s, r in zip(y, share, rows):
        text = f"{r['detected']} з {r['trials']}"
        if r["missed_positions"]:
            text += f"; не виявлено: запис {r['missed_positions']} (останній)"
        if r["kind"] == "rehash":
            text += "\nномер — наступного запису"
        ax.annotate(text, (s, yi), xytext=(6, 0), textcoords="offset points", color=INK, fontsize=8.5, va="center")

    ax.set_yticks(y, [LABELS[r["kind"]] for r in rows])
    ax.set_xlabel(f"виявлено змін журналу, % (журнал стенда, {rows[0]['source'].split('/')[-1]})", color=INK_2)
    ax.set_xlim(0, 180)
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
