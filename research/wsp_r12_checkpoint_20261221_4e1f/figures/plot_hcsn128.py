"""Render frozen aggregate counts only; no model, label, optimizer or RNG."""
from pathlib import Path
import json
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent
data = json.loads((ROOT / "HCSN128_AGGREGATE_PLOT_DATA.json").read_text())
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10,
                     "axes.spines.top": False, "axes.spines.right": False,
                     "svg.fonttype": "none"})
fig, (left, right) = plt.subplots(1, 2, figsize=(13.8, 5.8),
                                gridspec_kw={"width_ratios": [1.25, 1]})
fig.subplots_adjust(left=.065, right=.97, bottom=.22, top=.77, wspace=.36)
fig.suptitle("All 126 partial transfers fall below the raw model", x=.065,
             ha="left", y=.97, fontsize=19, fontweight="bold", color="#172C44")
fig.text(.065, .905, "HCSN  |  1,495 exposed development rows  |  128 fixed parameter combinations",
         fontsize=11, color="#596778")
raw = 100 * data["baseline_correct"] / data["rows"]
teacher = 100 * data["teacher_correct"] / data["rows"]
for order in range(8):
    group = [r for r in data["coalitions"] if r["order"] == order]
    for pos, row in enumerate(group):
        shift = 0 if len(group) == 1 else .48 * (pos / (len(group) - 1) - .5)
        color = "#1D6887" if order == 0 else "#15966C" if order == 7 else "#7896AF"
        left.scatter(order + shift, 100 * row["correct"] / data["rows"],
                     s=72 if order in (0, 7) else 24, color=color,
                     alpha=1 if order in (0, 7) else .78, edgecolors="white", linewidths=.35, zorder=3)
left.axhline(raw, color="#1D6887", linestyle="--", linewidth=1.2, alpha=.85)
left.text(.18, raw + 2.0, f"Raw  {raw:.2f}%", color="#1D6887", fontsize=10)
left.text(6.72, teacher + 3, f"Teacher  {teacher:.2f}%", ha="right", color="#127C5A", fontsize=10)
left.set(xlim=(-.5, 7.5), ylim=(0, 100), xticks=list(range(8)),
         xlabel="Number of blocks replaced by aligned teacher weights",
         ylabel="Development accuracy (%)", title="Complete fixed-family evaluation")
left.grid(axis="y", color="#DDE5EC", linewidth=.65, zorder=0)
labels = ["Input", "Cell bias", "Gain logits", "Links", "Initial state", "Readout", "Offset"]
phi = [100 * x["numerator"] / x["denominator"] for x in data["shapley_accuracy"]]
right.barh(range(7), phi, color=["#3386A4" if x >= 0 else "#C77A45" for x in phi], height=.59)
right.axvline(0, color="#607080", linewidth=.85)
right.set(yticks=range(7), yticklabels=labels, xlabel="Shapley share (percentage points)",
          xlim=(-7.8, 12.8), title="Average contribution across all insertion orders")
right.invert_yaxis()
for i, x in enumerate(phi):
    right.text(x + (.2 if x >= 0 else -.2), i, f"{x:+.2f}",
               ha="left" if x >= 0 else "right", va="center", fontsize=10)
right.grid(axis="x", color="#E7ECF0", linewidth=.65, zorder=0)
right.set_axisbelow(True)
fig.text(.065, .105, "Each dot is one original-word combination of the same seven blocks. Teacher training predates this diagnostic.",
         fontsize=9.3, color="#596778")
fig.text(.065, .061, "Shapley values describe this fixed performance table; they are not single-edit gains or physical-mechanism importance.",
         fontsize=9.3, color="#596778")
fig.text(.065, .024, "Source: pinned 128-combination result and exact integer interaction analysis. Plotting adds no model evaluation.",
         fontsize=8.6, color="#788592")
fig.savefig(ROOT / "Hepta_HCSN_128_Interactions_20261221.png", dpi=220, facecolor="white")
fig.savefig(ROOT / "Hepta_HCSN_128_Interactions_20261221.svg", facecolor="white")
