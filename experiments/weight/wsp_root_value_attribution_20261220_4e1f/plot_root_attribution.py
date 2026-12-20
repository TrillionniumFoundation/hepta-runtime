"""Plot already-saved public metrics. No model, simulation, fitting, or data generation."""
from pathlib import Path
import hashlib
import json
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import TwoSlopeNorm
import numpy as np

ROOT = Path(__file__).resolve().parent
INPUTS = {
    "first_batch": ROOT / "plot_inputs" / "FIRST_BATCH_RESULT.json",
    "second_batch": ROOT / "plot_inputs" / "SECOND_BATCH_RESULT.json",
    "factorial": ROOT / "plot_inputs" / "FACTORIAL_RESULT_PUBLIC.json",
}
ENDPOINTS = [("iid", "learned"), ("iid", "independent"), ("ood", "learned"), ("ood", "independent")]
LABELS = ["IID\nlearned", "IID\nindependent", "OOD\nlearned", "OOD\nindependent"]
ARMS = ["000", "001", "010", "011", "100", "101", "110", "111"]


def read_inputs():
    pins = json.loads((ROOT / "ROOT_ATTRIBUTION_PLOT_INPUTS.json").read_text())
    records = {}
    for key, path in INPUTS.items():
        raw = path.read_bytes()
        assert {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()} == pins["files"][key]
        records[key] = json.loads(raw)
    return records, pins


def main():
    records, pins = read_inputs()
    old, new, factorial = [records[k] for k in ("first_batch", "second_batch", "factorial")]
    result = {
        "schema": "wsp.saved-root-attribution.plot.v1",
        "source_pins": pins,
        "scope": "Two separately frozen simulation batches, n=8 worlds per endpoint per batch; factorial is post hoc on the first batch. Shared laws/states are not independent samples.",
        "new_model_calls": 0, "new_DP_calls": 0, "new_optimizer_calls": 0,
        "endpoints": [], "factorial": [],
    }
    for domain, law in ENDPOINTS:
        a = old["aggregate"][domain][law]
        b = new["aggregate"][domain][law]
        assert a["r3"]["n_worlds"] == b["f32_q147"]["n_worlds"] == 8
        oldref = a["r3"]["versus"]["parent"]
        newref = b["f32_q147"]["versus"]["parent"]
        # In each saved batch all edited arms have the same root values.
        assert a["accepted_lp"]["mean_root_utility"] == a["r3"]["mean_root_utility"]
        assert b["f32_q147"]["mean_root_utility"] == b["r3"]["mean_root_utility"]
        result["endpoints"].append({
            "domain": domain, "law": law,
            "first_edited_root_delta": oldref["mean_root_delta"],
            "second_edited_root_delta": newref["mean_root_delta"],
            "first_LP_negative_states_vs_parent": a["accepted_lp"]["versus"]["parent"]["all_state_negative_count"],
            "second_Q147_negative_states_vs_parent": newref["all_state_negative_count"],
            "first_root_increment_LP_over_R3": 0,
            "second_root_increment_Q147_over_R3": b["f32_q147"]["versus"]["r3"]["mean_root_delta"],
        })
    for arm in ARMS:
        row = {"arm": arm, "endpoints": []}
        for domain, law in ENDPOINTS:
            agg = factorial["aggregate"][f"{domain}/{law}"]["arms"][arm]
            negative = sum(w["laws"][law]["all_state_vs_parent"][arm]["negative"]
                           for w in factorial["worlds"] if w["split"] == domain)
            row["endpoints"].append({"domain": domain, "law": law,
                "root_delta": agg["mean_root_delta_vs_parent"], "negative_states_vs_parent": negative})
        result["factorial"].append(row)
    data_path = ROOT / "Hepta_WSP_Root_Value_Attribution_20261220.json"
    data_path.write_text(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2) + "\n")

    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 11,
        "axes.titlesize": 13, "axes.titleweight": "bold", "axes.spines.top": False,
        "axes.spines.right": False, "svg.fonttype": "none", "savefig.facecolor": "white"})
    fig = plt.figure(figsize=(15.5, 12.5))
    grid = fig.add_gridspec(2, 2, height_ratios=(.88, 1.12), hspace=.42, wspace=.31,
        left=.09, right=.95, bottom=.12, top=.87)
    ax1, ax2, ax3, ax4 = [fig.add_subplot(grid[i, j]) for i, j in [(0, 0), (0, 1), (1, 0), (1, 1)]]
    x = np.arange(4)
    first = [r["first_edited_root_delta"]["display_float"] for r in result["endpoints"]]
    second = [r["second_edited_root_delta"]["display_float"] for r in result["endpoints"]]
    for shift, values, color, label in [(-.19, first, "#4355a5", "First frozen batch"),
            (.19, second, "#dd8139", "Second frozen batch")]:
        bars = ax1.bar(x + shift, values, .35, color=color, label=label)
        for bar, val in zip(bars, values):
            ax1.text(bar.get_x() + bar.get_width()/2, val + (.002 if val >= 0 else -.003),
                     f"{val:+.4f}", ha="center", va="bottom" if val >= 0 else "top", fontsize=9)
    ax1.axhline(0, color="#333333", lw=.8)
    ax1.set_xticks(x, LABELS)
    ax1.set_ylim(-.069, .103)
    ax1.set_ylabel("Mean root utility change vs parent")
    ax1.set_title("A  Root outcomes vary across frozen batches", loc="left", pad=14)
    ax1.legend(frameon=False, loc="upper left", fontsize=10)
    ax1.grid(axis="y", alpha=.15)
    ax1.set_axisbelow(True)

    negative1 = [r["first_LP_negative_states_vs_parent"] for r in result["endpoints"]]
    negative2 = [r["second_Q147_negative_states_vs_parent"] for r in result["endpoints"]]
    for shift, values, color in [(-.19, negative1, "#4355a5"), (.19, negative2, "#dd8139")]:
        bars = ax2.bar(x + shift, values, .35, color=color)
        ax2.bar_label(bars, padding=3, fontsize=10)
    ax2.set_xticks(x, LABELS)
    ax2.set_ylim(0, max(negative1 + negative2) * 1.3)
    ax2.set_ylabel("States with value below parent")
    ax2.set_title("B  Positive roots do not remove state losses", loc="left", pad=14)
    ax2.grid(axis="y", alpha=.15)
    ax2.set_axisbelow(True)

    means = np.array([[e["root_delta"]["display_float"] for e in r["endpoints"]]
                      for r in result["factorial"]])
    losses = np.array([[e["negative_states_vs_parent"] for e in r["endpoints"]]
                      for r in result["factorial"]])
    scale = float(np.abs(means).max())
    ax3.imshow(means, cmap="RdBu", norm=TwoSlopeNorm(vmin=-scale, vcenter=0, vmax=scale), aspect="auto")
    ax4.imshow(losses, cmap="Oranges", vmin=0, vmax=losses.max(), aspect="auto")
    for i in range(8):
        for j in range(4):
            ax3.text(j, i, f"{means[i,j]:+.5f}", ha="center", va="center",
                     color="white" if abs(means[i,j]) > .65*scale else "#172033", fontsize=10)
            ax4.text(j, i, str(losses[i,j]), ha="center", va="center",
                     color="white" if losses[i,j] > .72*losses.max() else "#172033", fontsize=11)
    arm_labels = ["000  Parent", "001  B", "010  Q", "011  Q+B", "100  A", "101  A+B", "110  A+Q", "111  A+Q+B"]
    for ax in (ax3, ax4):
        ax.set_xticks(x, LABELS)
        ax.set_yticks(np.arange(8), arm_labels)
        ax.tick_params(length=0, pad=9)
        ax.set_xticks(np.arange(-.5, 4, 1), minor=True)
        ax.set_yticks(np.arange(-.5, 8, 1), minor=True)
        ax.grid(which="minor", color="white", linewidth=2)
        ax.tick_params(which="minor", bottom=False, left=False)
        ax.spines[["left", "bottom"]].set_visible(False)
    ax3.set_title("C  Factorial root changes (first batch only)", loc="left", pad=14)
    ax4.set_title("D  Factorial states below parent", loc="left", pad=14)

    fig.suptitle("Weight edits: root value, generalization, and parameter attribution",
                 x=.09, y=.97, ha="left", fontsize=20, fontweight="bold")
    fig.text(.09, .928, "Saved exact-value results | 8 IID + 8 OOD worlds per batch | Two transition laws per world",
             fontsize=12, color="#4b5563")
    fig.text(.09, .901, "Q147 adds zero root value over R3 in both batches; the second Q147 point is F32-representable in the original F64 Actor.",
             fontsize=11, color="#4b5563")
    fig.text(.09, .062,
        "A = 48 weights on accumulated-charge input; Q = 147 continuation-head weights; B = 49 belief-head weights.\n"
        "A changes shared hidden features. Factorial results describe these fixed substitutions, not independent mechanism effects.\n"
        "The two batches remain separate; state/law counts are not independent samples. No live Trader return or production admission is shown.",
        ha="left", va="center", fontsize=10, color="#4b5563", linespacing=1.6)
    for suffix in ("png", "svg"):
        fig.savefig(ROOT / f"Hepta_WSP_Root_Value_Attribution_20261220.{suffix}", dpi=180)
    plt.close(fig)
    print(json.dumps({"status": "PLOTTED_SAVED_RESULTS_ONLY", "new_model_calls": 0,
        "new_DP_calls": 0, "new_optimizer_calls": 0,
        "outputs": [{"name": p.name, "bytes": p.stat().st_size,
                    "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
                   for p in sorted(ROOT.glob("Hepta_WSP_Root_Value_Attribution_20261220.*"))]}, sort_keys=True))


if __name__ == "__main__":
    main()
