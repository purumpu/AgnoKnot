"""Plot secrets found per location and the lifetime of Vault tokens, from security_scan.csv and security_tokens.csv."""

from __future__ import annotations

import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
SCAN = ROOT / "results" / "security_scan.csv"
TOKENS = ROOT / "results" / "security_tokens.csv"
FIGURE = ROOT / "figures" / "security.png"
LIMIT_S = 900
LOCATIONS = {"Git history (all commits)": "історія Git", "model (inventory*/)": "модель",
             "working tree (other files)": "інші файли репозиторію", "lab logs (lab/logs)": "журнали стенда",
             "experiment results": "результати експериментів"}

BAR = "#257de0"
INK = "#1a1a1a"
INK_2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"


def style(ax) -> None:
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
    ax.tick_params(colors=INK_2, labelsize=8.5)


def main() -> None:
    with SCAN.open() as f:
        scan = [r for r in csv.DictReader(f) if r["location"] in LOCATIONS]
    with TOKENS.open() as f:
        tokens = [r for r in csv.DictReader(f) if r["lived_s"]]

    fig, (left, right) = plt.subplots(1, 2, figsize=(9, 3.8), dpi=200, gridspec_kw={"width_ratios": [1, 1.1]})
    y = list(range(len(scan)))[::-1]
    found = [int(r["secret_values_found"]) for r in scan]
    left.barh(y, found, height=0.6, color=BAR, zorder=3)
    for yi, r, v in zip(y, scan, found):
        left.annotate(f"{v} (файлів: {r['files']})", (v, yi), xytext=(6, 0), textcoords="offset points",
                      color=INK, fontsize=8, va="center")
    left.set_yticks(y, [LOCATIONS[r["location"]] for r in scan])
    left.set_xlim(0, max(found + [1]) * 4)
    left.set_xticks([0, 1])
    left.set_xlabel("знайдено значень паролів і ключів", color=INK_2)
    left.set_title("сканування після повного циклу", color=INK, fontsize=9.5)
    style(left)

    y = list(range(len(tokens)))[::-1]
    lived = [float(r["lived_s"]) for r in tokens]
    right.barh(y, lived, height=0.6, color=BAR, zorder=3)
    for yi, v in zip(y, lived):
        right.annotate(f"{v:.1f} с".replace(".", ","), (v, yi), xytext=(6, 0), textcoords="offset points",
                       color=INK, fontsize=8, va="center")
    right.axvline(LIMIT_S, color=INK_2, linewidth=1.2, linestyle=":", zorder=4)
    right.annotate("межа 15 хв", (LIMIT_S, y[0] if y else 0), xytext=(-4, 10), textcoords="offset points",
                   color=INK_2, fontsize=8.5, ha="right")
    right.set_yticks(y, [r["role"] for r in tokens])
    right.set_xscale("log")
    right.set_xlim(0.1, LIMIT_S * 2)
    right.set_xlabel("час життя до відкликання, с (лог. шкала)", color=INK_2)
    right.set_title("токени Vault за журналом аудиту", color=INK, fontsize=9.5)
    style(right)

    fig.tight_layout()
    FIGURE.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURE)
    print(FIGURE)


if __name__ == "__main__":
    main()
