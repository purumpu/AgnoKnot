"""Plot where the devices ended after a deployment with faults, and the rollback time, from faults_*.csv."""

from __future__ import annotations

import csv
import statistics
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
SUMMARY = ROOT / "results" / "faults_summary.csv"
RUNS = ROOT / "results" / "faults_runs.csv"
FIGURE = ROOT / "figures" / "faults.png"
STATES = {"target": ("цільова (B)", "#257de0"), "previous": ("попередня (A)", "#2f9e8f"),
          "other": ("інша", "#e8833a"), "unknown": ("не прочитано", "#c2c2c2")}
KINDS = {"command": "помилка команди", "postcheck": "пост-перевірка", "mgmt": "втрата керування"}
PLATFORMS = {"ios": "IOS", "routeros": "RouterOS", "linux": "FRR"}

INK = "#1a1a1a"
INK_2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"


def label(scenario: str) -> str:
    first, second = scenario.split(":")
    if first == "isolation":
        return "1 з 3 у хвилі" if second == "1" else "3 з 3 у хвилі (поріг)"
    return f"{PLATFORMS[first]}: {KINDS[second]}"


def style(ax) -> None:
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
    ax.tick_params(colors=INK_2, labelsize=8.5)


def main() -> None:
    with SUMMARY.open() as f:
        summary = list(csv.DictReader(f))
    with RUNS.open() as f:
        runs = list(csv.DictReader(f))
    scenarios = list(dict.fromkeys(r["scenario"] for r in summary))
    y = list(range(len(scenarios)))[::-1]

    fig, axes = plt.subplots(1, 3, figsize=(11, 0.45 * len(scenarios) + 1.8), dpi=200, sharey=True,
                             gridspec_kw={"width_ratios": [1, 1, 1.1]})
    for ax, group, title in ((axes[0], "faulty", "пристрої зі збоєм"), (axes[1], "other", "решта пристроїв")):
        rows = {r["scenario"]: r for r in summary if r["devices"] == group}
        for yi, scenario in zip(y, scenarios):
            r = rows.get(scenario)
            if not r:
                continue
            left = 0.0
            if not int(r["results"]):
                continue
            for state, (_, color) in STATES.items():
                share = 100 * int(r[state]) / int(r["results"])
                if share:
                    ax.barh(yi, share, left=left, height=0.6, color=color, edgecolor="white", linewidth=1, zorder=3)
                left += share
            invalid = int(r.get("invalid") or 0)
            ax.annotate(f"{r['as_expected']}/{r['results']}" + (f" (+{invalid} недійсн.)" if invalid else ""),
                        (100, yi), xytext=(4, 0), textcoords="offset points", color=INK, fontsize=7.5, va="center")
        ax.set_xlim(0, 135)
        ax.set_xticks(range(0, 101, 25))
        ax.set_title(title, color=INK, fontsize=9.5)
        ax.set_xlabel("частка результатів, %", color=INK_2)
        style(ax)
    axes[0].set_yticks(y, [label(s) for s in scenarios])

    ax = axes[2]
    for yi, scenario in zip(y, scenarios):
        times = [float(r["rollback_s"]) for r in runs
                 if r["scenario"] == scenario and r["rollback_s"] and float(r["rollback_s"]) > 0]  # 0: nothing rolled back
        if times:
            ax.scatter(times, [yi] * len(times), s=14, color="#257de0", alpha=0.6, zorder=3)
            ax.annotate(f"{statistics.median(times):.1f} с".replace(".", ","), (max(times), yi), xytext=(6, 0),
                        textcoords="offset points", color=INK, fontsize=7.5, va="center")
    ax.set_xscale("log")
    ax.set_title("час відкату (медіана)", color=INK, fontsize=9.5)
    ax.set_xlabel("с, лог. шкала", color=INK_2)
    style(ax)

    handles = [plt.Rectangle((0, 0), 1, 1, color=c) for _, c in STATES.values()]
    fig.legend(handles, [n for n, _ in STATES.values()], loc="lower center", ncol=4, frameon=False, fontsize=8.5,
               title="конфігурація пристрою після розгортання B; число — як очікувалось / усього; недійсн. — збій не "
                     "внесено (не входить у частку)", title_fontsize=8.5)
    fig.tight_layout(rect=(0, 0.09, 1, 1))
    FIGURE.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURE)
    print(FIGURE)


if __name__ == "__main__":
    main()
