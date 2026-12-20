#!/usr/bin/env python3
"""Draw saved Joint196 results; never import model, optimizer, law, DP, or RNG."""
import argparse
from fractions import Fraction
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import sys

PINS = {
    "fresh_result": (27703, "da84a77da0ebfe4a90d5bc1f6ad3df42879e4de0678ed217a90fc457d9b1f76d"),
    "fresh_analysis": (15772, "743743bd0f2d737b44e7785277ab77f41181f221b2f36fc49e47f674d2bbc7d8"),
    "old_replay": (44298, "ae5acf3b2b4c70ed31e6370ab95748f3d152b391ee113b5e2335b550fb19948d"),
    "old_r3": (55097, "cdcee2b7fb0ace28be97211cdc031be9ba07d9957b890e2800d497730e886bef"),
    "fresh_supervisor": (630, "28de4c58209083216acf9e3a10f9dfa369894af5db0e061b487a783d26b02856"),
    "analysis_supervisor": (736, "b09045d31a26d0e251e4ec52767a7f92e95c10a2afd70f71404ab07c138f6a80"),
}
PROTOCOL_SHA = "27cfaafa504e1f8b2f084b954a037145c159ad27cabe69394bc63afa0f1e0084"
DATA_NAME = "JOINT196_SCIENTIFIC_COMPARISON_DATA.json"
STEM = "JOINT196_SCIENTIFIC_COMPARISON"

def need(condition, message):
    if not condition:
        raise ValueError(message)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def canonical(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()

def save(path, data):
    with path.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())

def exact(value):
    if isinstance(value, str):
        return Fraction(value)
    n, d = int(value["numerator_hex"], 16), int(value["denominator_hex"], 16)
    need(d > 0, "positive exact denominator")
    result = Fraction(n, d)
    need(float(result) == value["display_float"], "stored display value agrees with exact fraction")
    return result

def load_saved(args):
    docs = {}
    for name, (size, digest) in PINS.items():
        path = getattr(args, name)
        need(path is not None, "supply all six original saved input files")
        raw = Path(path).read_bytes()
        need(len(raw) == size and sha(raw) == digest, "fixed saved input identity: " + name)
        docs[name] = json.loads(raw)
    f, a, o, r = (docs[k] for k in ("fresh_result", "fresh_analysis", "old_replay", "old_r3"))
    fs, als = docs["fresh_supervisor"], docs["analysis_supervisor"]
    need(fs["status"] == als["status"] == "COMPLETE", "both whole-process supervisors completed")
    need(fs["worker_result_sha256"] == PINS["fresh_result"][1], "original evaluation result binding")
    need(als["child_RESULT_sha256"] == PINS["fresh_analysis"][1], "original analysis result binding")
    need(f["status"] == "COMPLETE_WORKER_PENDING_SUPERVISOR_ACCOUNTING", "original worker status")
    need(a["status"] == "COMPLETE", "saved derived analysis completed")
    need(f["protocol_sha256"] == a["protocol_sha256"] == PROTOCOL_SHA, "same frozen fresh event")
    need(f["arms"] == ["parent", "reference", "r3", "accepted_lp"], "all frozen arms")
    need(f["counts"]["worlds_completed"] == a["counts"]["worlds"] == 16, "sixteen worlds")

    panel_a = []
    for split in ("iid", "ood"):
        for law in ("learned", "independent"):
            rows = f["aggregate"][split][law]
            vals = {arm: exact(rows[arm]["versus"]["parent"]["mean_root_delta"])
                    for arm in ("reference", "r3", "accepted_lp")}
            need(all(rows[arm]["n_worlds"] == 8 for arm in vals), "eight worlds per endpoint")
            need(len(set(vals.values())) == 1, "shared mean is exact, not rounded coincidence")
            common = vals["r3"]
            need((common < 0) if split == "iid" else (common > 0), "observed endpoint direction")
            panel_a.append({
                "split": split, "law": law, "n_worlds": 8,
                "comparison": "reference = r3 = accepted_lp, each minus parent",
                "mean_root_delta_exact": str(common),
                "mean_root_delta_display": float(common),
                "source_field": f"aggregate.{split}.{law}.r3.versus.parent.mean_root_delta",
            })

    need(o["all_gates_pass"] is True, "original fixed-design LP validation passed")
    old = o["world_summaries"]
    r3 = r["world_summaries"]
    need(len(old) == len(r3) == 33, "thirty-three saved design worlds")
    old_points = []
    for wi, (lpw, rw) in enumerate(zip(old, r3)):
        key = lambda w: (w["world"], w["phase"], w["index"], w["states"])
        need(key(lpw) == key(rw), "same saved world identity and extent")
        need(rw["changed_actions_vs_reference"] == 0, "saved R3/reference action identity")
        for law in ("learned", "independent"):
            b = rw["laws"][law]["vs_reference"]
            need(all(Fraction(b[k]) == 0 for k in ("root_delta_exact", "minimum_state_delta_exact", "maximum_state_delta_exact")),
                 "saved R3/reference all-state value equivalence")
            need(b["improved_states"] == 0 and b["negative_state_indices"] == []
                 and b["unchanged_states"] == rw["states"], "all saved states accounted for")
        delta = Fraction(lpw["laws"]["learned"]["vs_reference"]["root_delta_exact"])
        old_points.append({
            "ordinal": wi + 1, "saved_world": lpw["world"],
            "saved_phase": lpw["phase"], "saved_index": lpw["index"],
            "root_delta_exact": str(delta), "root_delta_display": float(delta),
            "source_field": f"world_summaries[{wi}].laws.learned.vs_reference.root_delta_exact",
        })
    need(sum(Fraction(x["root_delta_exact"]) > 0 for x in old_points) == 1,
         "one positive old design world")
    need(all(Fraction(x["root_delta_exact"]) >= 0 for x in old_points), "no negative old roots")

    fresh = a["per_world"]
    need([(w["split"], w["index"]) for w in fresh] ==
         [(s, i) for s in ("iid", "ood") for i in range(8)], "original sixteen-world order")
    new_points = []
    for wi, w in enumerate(fresh):
        need(all(exact(w["laws"][law]["root_delta"]) == 0 for law in ("learned", "independent")),
             "saved fresh LP-minus-R3 roots all exactly zero")
        delta = exact(w["laws"]["learned"]["root_delta"])
        new_points.append({
            "ordinal": wi + 1, "split": w["split"], "saved_index": w["index"],
            "root_delta_exact": str(delta), "root_delta_display": float(delta),
            "source_field": f"per_world[{wi}].laws.learned.root_delta",
        })

    state_detail = []
    for split in ("iid", "ood"):
        for law in ("learned", "independent"):
            q = a["aggregate"][split][law]
            pos, neg, eq = (q[k] for k in ("all_state_positive_count", "all_state_negative_count", "all_state_equal_count"))
            n = q["states_total_not_sample_size"]
            need(pos + neg + eq == n and neg == 0, "saved state accounting")
            need(pos == (0 if split == "iid" else 2), "saved small OOD effect")
            need(n == (3170 if split == "iid" else 3027), "saved state extent")
            state_detail.append({
                "split": split, "law": law, "improved_states": pos,
                "equal_states": eq, "decreased_states": neg, "states_not_independent_n": n,
            })
    return {
        "schema": "hepta.joint196.saved-scientific-comparison.v1",
        "input_identities": {k: {"bytes": v[0], "sha256": v[1]} for k, v in PINS.items()},
        "fresh_protocol_sha256": PROTOCOL_SHA,
        "panel_a": panel_a,
        "panel_b": {
            "comparison": "accepted_lp minus r3, learned-law root only",
            "old_design": old_points, "fresh_simulation": new_points,
            "old_reference_equals_r3": {
                "source": "old_r3.world_summaries[33]",
                "both_laws_all_saved_state_values_equal": True,
                "changed_actions_vs_reference": 0,
                "warning": "vs_v1 is a different baseline and is not used.",
            },
        },
        "additional_LP_effect_state_detail": state_detail,
        "sample_unit": "world; the two laws and all states are correlated, not additional n",
        "scope": "Descriptive simulated utility. Old design was exposed and informed the candidate; no Trader future data or production admission.",
        "new_scientific_calls": {"model": 0, "Actor": 0, "DP": 0, "RNG": 0, "optimizer": 0},
        "uncertainty_display": "No confidence intervals, error bars, significance claims, or random jitter.",
    }

def draw(data, out):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib import font_manager
    need(data["schema"] == "hepta.joint196.saved-scientific-comparison.v1", "figure data schema")
    need(data["input_identities"] == {k: {"bytes": v[0], "sha256": v[1]} for k, v in PINS.items()},
         "original input digest bindings retained")
    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 11, "axes.titlesize": 14,
        "axes.labelsize": 11, "axes.spines.top": False, "axes.spines.right": False,
        "svg.fonttype": "none", "svg.hashsalt": "hepta-joint196-saved-comparison-20261220-r4",
        "figure.facecolor": "white", "axes.facecolor": "white", "savefig.facecolor": "white",
        "axes.edgecolor": "#7b8794", "text.color": "#182735", "axes.labelcolor": "#253746",
        "xtick.color": "#4a5968", "ytick.color": "#253746",
    })
    fig, (ax, bx) = plt.subplots(1, 2, figsize=(16.5, 7.5),
                               gridspec_kw={"width_ratios": [1.03, 1.12]})
    fig.subplots_adjust(left=.12, right=.975, bottom=.30, top=.79, wspace=.28)
    fig.suptitle("Joint196: mixed new-world baseline results; no added LP root gain",
                 x=.045, y=.955, ha="left", fontsize=19, fontweight="bold")
    fig.text(.045, .902,
             "Frozen model evaluation from saved exact values | each new endpoint has 8 worlds | no model or DP rerun",
             fontsize=11.5, color="#526373")

    vals = [float(Fraction(x["mean_root_delta_exact"])) for x in data["panel_a"]]
    colors = ["#b85d3f" if v < 0 else "#2b7a91" for v in vals]
    ys = [3, 2, 1, 0]
    labels = ["IID\nlearned law", "IID\nindependent law", "OOD\nlearned law", "OOD\nindependent law"]
    ax.set_title("A  New simulations: mean root utility", loc="left", pad=22, fontweight="bold")
    ax.text(0, 1.025, "Reference = R3 = LP at all four plotted means", transform=ax.transAxes,
            fontsize=10.3, color="#526373")
    ax.axvline(0, color="#556574", linewidth=1.2, zorder=1)
    ax.barh(ys, vals, height=.51, color=colors, edgecolor="none", zorder=3)
    for y, v in zip(ys, vals):
        ax.text(v + (.0019 if v >= 0 else -.0019), y, f"{v:+.6f}",
                ha="left" if v >= 0 else "right", va="center", fontsize=11.5, fontweight="bold")
    ax.set_yticks(ys, labels)
    ax.tick_params(axis="y", length=0, pad=11)
    ax.set_xlim(-.071, .020)
    ax.set_ylim(-.65, 3.65)
    ax.set_xticks([-.06, -.04, -.02, 0, .02], ["−0.06", "−0.04", "−0.02", "0", "+0.02"])
    ax.grid(axis="x", color="#e2e7eb", linewidth=.8, zorder=0)
    ax.spines["left"].set_visible(False)
    ax.set_xlabel("Mean root utility difference versus parent\n(n = 8 worlds per endpoint)", labelpad=12)

    old = data["panel_b"]["old_design"]
    new = data["panel_b"]["fresh_simulation"]
    old_x = list(range(1, 34))
    new_x = list(range(39, 55))
    old_y = [float(Fraction(x["root_delta_exact"])) for x in old]
    new_y = [float(Fraction(x["root_delta_exact"])) for x in new]
    bx.set_title("B  Additional LP effect, one dot per world", loc="left", pad=22, fontweight="bold")
    bx.text(0, 1.025, "LP − R3 root utility | learned law only", transform=bx.transAxes,
            fontsize=10.3, color="#526373")
    bx.axvspan(.5, 33.5, color="#b9832f", alpha=.045, zorder=0)
    bx.axvspan(38.5, 54.5, color="#287e98", alpha=.045, zorder=0)
    bx.axhline(0, color="#8b99a6", linewidth=1, zorder=1)
    bx.scatter(old_x, old_y, s=28, color="#b17a26", edgecolors="white", linewidths=.55, zorder=3)
    bx.scatter(new_x[:8], new_y[:8], s=34, color="#287e98", edgecolors="white", linewidths=.55, zorder=3)
    bx.scatter(new_x[8:], new_y[8:], s=32, color="#287e98", edgecolors="white", linewidths=.55, marker="s", zorder=3)
    positive = next(i for i, v in enumerate(old_y) if v > 0)
    bx.annotate("1 of 33 design worlds\n+0.012500",
                xy=(old_x[positive], old_y[positive]), xytext=(12.5, .0126),
                arrowprops={"arrowstyle": "-", "color": "#b17a26", "lw": 1.1},
                ha="left", va="center", fontsize=11, color="#8b5e19", fontweight="bold")
    bx.text(18, .002, "32 / 33 exactly zero", ha="center", fontsize=10.5, color="#8b5e19")
    bx.text(46.5, .004, "16 / 16\nexactly zero", ha="center", fontsize=12,
            color="#1c667d", fontweight="bold")
    bx.set_xlim(-1, 56.5)
    bx.set_ylim(-.0016, .0158)
    bx.set_yticks([0, .005, .010, .015], ["0", "+0.005", "+0.010", "+0.015"])
    bx.set_xticks([17, 46.5], ["Previously exposed design\n33 worlds", "New simulations\n16 worlds (8 IID + 8 OOD)"])
    bx.tick_params(axis="x", length=0, pad=11)
    bx.grid(axis="y", color="#e7ebef", linewidth=.8, zorder=0)
    bx.set_ylabel("LP − R3 root utility", labelpad=11)
    bx.set_xlabel("Saved world order within each group; no random jitter", fontsize=10, labelpad=12)

    fig.text(.045, .168,
             "State-level LP − R3 detail: 2 of 3,027 new OOD states improve under each law; no state decreases in any new world.",
             fontsize=11, color="#253746")
    fig.text(.045, .121,
             "Worlds are the sample unit. Laws and states are correlated. No confidence intervals or significance claims are shown.",
             fontsize=10.5, color="#526373")
    fig.text(.045, .077,
             "Descriptive simulation only. The 33 design worlds informed the candidate; these are not Trader future observations.",
             fontsize=10.5, color="#526373")

    png, svg = out / (STEM + ".png"), out / (STEM + ".svg")
    fig.savefig(png, dpi=220, metadata={"Software": "Matplotlib; saved exact-value figure, no new science"})
    fig.savefig(svg, metadata={"Date": None, "Creator": "Matplotlib; saved exact-value figure",
                              "Description": "Four shared root means versus parent and 33 exposed plus 16 new learned-law LP-minus-R3 world differences; no confidence intervals."})
    plt.close(fig)
    font = Path(font_manager.findfont("DejaVu Sans"))
    return {
        "python_version": sys.version.split()[0], "matplotlib_version": matplotlib.__version__,
        "numpy_version": importlib.metadata.version("numpy"), "backend": "Agg",
        "font": {"filename": font.name, "bytes": font.stat().st_size, "sha256": sha(font.read_bytes())},
        "svg_hashsalt": plt.rcParams["svg.hashsalt"], "svg_date_metadata": None,
        "deterministic_positions": True, "random_jitter": False,
        "new_model_Actor_DP_RNG_optimizer_calls": 0,
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, help="Render the published exact-value dataset without private inputs.")
    for name in PINS:
        parser.add_argument("--" + name.replace("_", "-"), type=Path)
    parser.add_argument("--output-dir", type=Path, required=True, help="New output directory; never overwrite prior renders.")
    args = parser.parse_args()
    need(not args.output_dir.exists(), "use a new render output directory")
    data = json.loads(args.data.read_bytes()) if args.data else load_saved(args)
    args.output_dir.mkdir(parents=True, exist_ok=False)
    save(args.output_dir / DATA_NAME, canonical(data))
    save(args.output_dir / "INPUT_SHA256.json", canonical({
        "schema": "hepta.saved-figure.input-identities.v1", "inputs": data["input_identities"],
        "fresh_protocol_sha256": PROTOCOL_SHA,
        "old_R3_reference_equivalence_source": "old_r3.world_summaries, both saved laws, all33 worlds",
        "new_scientific_calls": {"model": 0, "Actor": 0, "DP": 0, "RNG": 0, "optimizer": 0},
        "source_script_sha256": sha(Path(__file__).read_bytes()),
    }))
    env = draw(data, args.output_dir)
    files = []
    for p in sorted(args.output_dir.iterdir()):
        b = p.read_bytes()
        files.append({"path": p.name, "bytes": len(b), "sha256": sha(b)})
    manifest = {
        "schema": "hepta.saved-figure.render-manifest.v1", "files": files, "self_excluded": True,
        "render_environment": env, "script_sha256": sha(Path(__file__).read_bytes()),
        "data_sha256": sha((args.output_dir / DATA_NAME).read_bytes()),
        "reading_existing_results_is_not_a_new_evaluation": True,
    }
    save(args.output_dir / "RENDER_MANIFEST.json", canonical(manifest))
    print(json.dumps({"output_dir": str(args.output_dir), "files": files, "render_environment": env}, sort_keys=True))

if __name__ == "__main__":
    main()
