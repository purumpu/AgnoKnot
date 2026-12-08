"""Table of platforms and operations from compat.csv, as a figure."""

from __future__ import annotations

import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "compat.csv"
FIGURE = ROOT / "figures" / "compat.png"
GOOD, BAD, NONE = "#d6e8fb", "#fbe0cc", "#f2f2f2"
INK, INK_2 = "#1a1a1a", "#666666"


def cell(ok: int, total: int, extra: str = "") -> tuple[str, str]:
    if not total:
        return "не запускалось", NONE
    return f"{'так' if ok == total else 'ні'}: {ok} з {total}{extra}", GOOD if ok == total else BAD


def main() -> None:
    with RESULTS.open() as f:
        rows = list(csv.DictReader(f))
    text, colors = [], []
    for r in rows:
        n = {k: int(v) for k, v in r.items() if k != "platform"}
        deployed = n["deploy_ok"] + n["deploy_failed"]
        cells = [cell(n["dry_run_ok"], n["dry_run_total"]),
                 cell(n["deploy_ok"], deployed, f"; відкочено {n['deploy_rolled_back']}" if n["deploy_rolled_back"]
                      else ""),
                 cell(n["audit_ok"], n["audit_total"])]
        text.append([r["platform"], r["devices"]] + [c[0] for c in cells])
        colors.append(["white", "white"] + [c[1] for c in cells])
    fig, ax = plt.subplots(figsize=(9, 0.42 * len(rows) + 1.1), dpi=200)
    ax.axis("off")
    table = ax.table(cellText=text, cellColours=colors, loc="center", cellLoc="left",
                     colLabels=["платформа", "пристроїв", "Dry-Run", "розгортання", "аудит дрейфу"],
                     colWidths=[0.28, 0.09, 0.17, 0.27, 0.19])
    table.auto_set_font_size(False)
    table.set_fontsize(8)
    table.scale(1, 1.5)
    for (row, _), c in table.get_celld().items():
        c.set_edgecolor("#c2c2c2")
        c.get_text().set_color(INK if row else INK_2)
    fig.text(0.01, 0.02, "Число — операції над пристроями платформи за журналами test-lab і exp-faults; "
             "відкочені пристрої з exp-faults рахуються окремо.", color=INK_2, fontsize=7)
    fig.tight_layout()
    FIGURE.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURE)
    print(FIGURE)


if __name__ == "__main__":
    main()
