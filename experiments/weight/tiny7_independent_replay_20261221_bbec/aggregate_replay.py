#!/usr/bin/env python3
"""Aggregate saved Tiny7 outputs; no model execution, fitting, or selection."""
import csv
import hashlib
import json
import resource
import statistics
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
RUN = BASE / "replay_output"
OUT = BASE / "replay_analysis"
OUT.mkdir(exist_ok=True)
START_WALL, START_CPU = time.perf_counter(), time.process_time()


def read(path):
    return json.loads(path.read_text())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n")


def stats(values):
    values = list(values)
    return {"mean": statistics.mean(values), "sample_sd": statistics.stdev(values) if len(values) > 1 else 0.,
            "min": min(values), "max": max(values), "values": values}


def merge_costs(ledgers):
    names = sorted(set().union(*(ledger.keys() for ledger in ledgers)))
    return {name: {field: stats(ledger.get(name, {}).get(field, 0.) for ledger in ledgers)
                   for field in ("cpu_seconds", "wall_seconds", "calls")} for name in names}


def quality(items):
    keys = ("brier", "ce", "source_clipped_nll", "accuracy", "macro_recall_present_classes", "ece15")
    return {"metrics": {key: stats(item["metrics"][key] for item in items) for key in keys},
            "paired_brier_delta_vs_noop": stats(item["paired_vs_noop"]["mean_brier_delta"] for item in items),
            "paired_ce_delta_vs_noop": stats(item["paired_vs_noop"]["mean_ce_delta"] for item in items),
            "paired_brier_delta_vs_prior": stats(item["paired_vs_train_prior"]["mean_brier_delta"] for item in items),
            "wrong_to_correct_by_seed": [item["paired_vs_noop"]["wrong_to_correct"] for item in items],
            "correct_to_wrong_by_seed": [item["paired_vs_noop"]["correct_to_wrong"] for item in items],
            "class_recall_mean": [statistics.mean(item["metrics"]["recall"][k] for item in items
                                   if item["metrics"]["recall"][k] is not None) for k in range(7)]}


frozen = read(RUN / "FROZEN.json")
summary = read(RUN / "evaluation" / "SUMMARY.json")
old_path = BASE.parent / "TINY7_ORIGINAL_OBSERVED_PROJECTION.json"
old = read(old_path)
seed_entries = frozen["seeds"]
by_seed = {entry["seed"]: {arm["arm"]: arm for arm in entry["arms"]} for entry in summary["seeds"]}
order = frozen["candidate_order"]
assert len(seed_entries) == 3 and len(order) == 15
assert summary["frozen_sha256"] == digest(RUN / "FROZEN.json")
rows, all_fit_ledgers, all_eval_ledgers, all_diagnostics = [], {}, {}, {}
for name in order:
    items = [by_seed[entry["seed"]][name] for entry in seed_entries]
    fit_ledgers = [read(RUN / entry["path"] / "arms" / name / "COSTS.json") for entry in seed_entries]
    eval_ledgers = [read(RUN / "evaluation" / str(entry["seed"]) / name / "COSTS.json") for entry in seed_entries]
    diagnostics = [read(RUN / entry["path"] / "arms" / name / "DIAGNOSTICS.json") for entry in seed_entries]
    all_fit_ledgers[name], all_eval_ledgers[name], all_diagnostics[name] = fit_ledgers, eval_ledgers, diagnostics
    rows.append({"arm": name, **quality(items), "eligible_for_selection": items[0]["eligible_for_selection"],
                 "validation_selections": sum(item["selected_before_test"] for item in items),
                 "fit_costs": merge_costs(fit_ledgers), "evaluation_costs": merge_costs(eval_ledgers),
                 "fit_accounted_cpu_total": stats(sum(scope["cpu_seconds"] for scope in costs.values()) for costs in fit_ledgers),
                 "evaluation_accounted_cpu_total": stats(sum(scope["cpu_seconds"] for scope in costs.values()) for costs in eval_ledgers)})
selected_items = [by_seed[entry["seed"]][entry["selected"]] for entry in seed_entries]
selected = {**quality(selected_items), "by_seed": [{"seed": entry["seed"], "arm": entry["selected"],
             "metrics": by_seed[entry["seed"]][entry["selected"]]["metrics"],
             "paired_vs_noop": by_seed[entry["seed"]][entry["selected"]]["paired_vs_noop"]} for entry in seed_entries]}
old_by_arm = {item["arm"]: item for item in old["metrics"]}
alias = {"ce_same_j_adam1000": "ce_same_j_adam", "brier_same_j_adam1000": "brier_same_j_adam"}
comparisons = []
for row in rows:
    previous = old_by_arm[alias.get(row["arm"], row["arm"])]
    mapping = {"brier": "brier_mean", "ce": "cross_entropy_mean", "accuracy": "accuracy_mean",
               "macro_recall_present_classes": "macro_recall_mean"}
    comparison = {"arm": row["arm"], "old_projection_arm": previous["arm"]}
    for new_key, old_key in mapping.items():
        now, before = row["metrics"][new_key]["mean"], previous[old_key]
        comparison[new_key] = {"old_observed_mean": before, "new_replay_mean": now, "new_minus_old": now - before}
    comparisons.append(comparison)
old_selected_keys = {"brier": "brier", "ce": "cross_entropy", "accuracy": "accuracy",
                     "macro_recall_present_classes": "macro_recall", "ece15": "ece_15"}
selected_comparison = {key: {"old_observed_mean": old["selected_mean"][previous],
                           "new_replay_mean": selected["metrics"][key]["mean"],
                           "new_minus_old": selected["metrics"][key]["mean"] - old["selected_mean"][previous]}
                       for key, previous in old_selected_keys.items()}

same_j = []
for index, entry in enumerate(seed_entries):
    for objective in ("ce", "brier"):
        direct = all_diagnostics[objective + "_ridge"][index]["same_j"]
        adam = all_diagnostics[objective + "_same_j_adam1000"][index]["same_j"]
        same_j.append({"seed": entry["seed"], "objective": objective, "direct": direct, "adam1000": adam,
                       "adam_minus_direct_j_actual": adam["j_actual_stored_direction_direct"] - direct["j_actual_stored_direction_direct"]})
baseline_costs = [read(RUN / entry["path"] / "BASELINE_COSTS.json") for entry in seed_entries]
shared_costs = [read(RUN / entry["path"] / "SHARED_COSTS.json") for entry in seed_entries]
fit_receipt = read(BASE / "fit_observations" / "attempt_001" / "FINISHED.json")
eval_receipt = read(BASE / "evaluate_observations" / "attempt_001" / "FINISHED.json")
verification_path = BASE / "INDEPENDENT_REPLAY_VERIFICATION.json"
verification = read(verification_path)
aggregate = {
    "schema": "hepta.tiny7.independent-replay.aggregate.v1", "candidate_order": order, "arms": rows,
    "selected": selected, "same_j_six_pairs": same_j,
    "costs": {"baseline_by_scope": merge_costs(baseline_costs), "shared_by_scope": merge_costs(shared_costs),
              "global_fit_invocations": [read(p) for p in sorted(RUN.glob("FIT_INVOCATION_COSTS_*.json"))],
              "global_evaluation_shared": read(RUN / "evaluation" / "SHARED_COSTS.json"),
              "fit_whole_call": fit_receipt, "evaluate_whole_call": eval_receipt,
              "fit_plus_evaluate_wall_seconds": fit_receipt["whole_call_wall_seconds"] + eval_receipt["whole_call_wall_seconds"],
              "fit_plus_evaluate_cpu_seconds": fit_receipt["whole_call_total_cpu_seconds"] + eval_receipt["whole_call_total_cpu_seconds"],
              "nested_scopes_must_not_be_added_to_outer_total": True, "agent_inference_cost": None,
              "energy_joules": None, "gpu_seconds": 0,
              "qualification_and_other_research_not_in_fit_evaluate_total": True,
              "schur_and_naive_share_one_geometry_construction_event_per_seed": True},
    "old_projection_comparison": comparisons, "old_selected_mean_comparison": selected_comparison,
    "old_selections": old["selection"], "new_selections": [{"seed": s["seed"], "arm": s["selected"]} for s in seed_entries],
    "old_projection_is_saved_observed_summary_not_original_logits": True,
    "old_raw_checkpoints_or_logits_restored": False, "old_new_paired_row_comparison_available": False,
    "same_protocol_independent_replay_not_bitwise_recovery": True,
    "rng_implementation_differences_retained": True,
    "independent_verification": verification,
    "inputs": {"source_sha256": digest(BASE / "study_replay.py"), "protocol_sha256": digest(BASE / "PROTOCOL.json"),
               "frozen_sha256": digest(RUN / "FROZEN.json"),
               "evaluation_complete_sha256": digest(RUN / "evaluation" / "EVALUATION_COMPLETE.json"),
               "summary_sha256": digest(RUN / "evaluation" / "SUMMARY.json"),
               "old_projection_sha256": digest(old_path), "independent_verification_sha256": digest(verification_path)},
    "population": {"rows_per_seed": 9216, "seed_replicates": 3, "independent_market_rows": 9216,
                   "same_rows_shared_across_seeds": True, "data_revised_previously_researched": True,
                   "test_already_exposed": True, "new_future_holdout": False},
    "limits": {"no_post_test_selection": True, "new_behavior_programming_demonstrated": False,
               "production_adoption": False, "trading_return_evaluated": False,
               "formal_fp_certificate": False, "analysis_model_forwards": 0, "analysis_optimizer_steps": 0}}
write(OUT / "AGGREGATE.json", aggregate)
write(OUT / "OLD_PROJECTION_COMPARISON.json", {"arms": comparisons, "selected": selected_comparison,
                                               "old_selection": old["selection"], "new_selection": aggregate["new_selections"]})


def scope_cpu(row, scope):
    return row["fit_costs"].get(scope, {}).get("cpu_seconds", {}).get("mean", 0.)


flat = []
for row in rows:
    item = {"arm": row["arm"], "eligible": row["eligible_for_selection"], "selected_seeds": row["validation_selections"]}
    item.update({key + "_mean": value["mean"] for key, value in row["metrics"].items()})
    item["brier_seed_sample_sd"] = row["metrics"]["brier"]["sample_sd"]
    item["paired_brier_delta_mean"] = row["paired_brier_delta_vs_noop"]["mean"]
    item.update({scope + "_cpu_mean": scope_cpu(row, scope) for scope in
                 ("construction", "fitting", "scoring", "diagnostics", "store", "selection")})
    item["evaluation_cpu_mean"] = row["evaluation_accounted_cpu_total"]["mean"]
    flat.append(item)
with (OUT / "ARMS_MEAN.csv").open("w", newline="") as stream:
    writer = csv.DictWriter(stream, fieldnames=list(flat[0]))
    writer.writeheader()
    writer.writerows(flat)
all45 = []
for seed_index, entry in enumerate(seed_entries):
    for name in order:
        item = by_seed[entry["seed"]][name]
        record = {"seed": entry["seed"], "arm": name, "selected": item["selected_before_test"],
                  "eligible": item["eligible_for_selection"]}
        record.update({key: item["metrics"][key] for key in
                       ("n", "brier", "ce", "source_clipped_nll", "accuracy", "macro_recall_present_classes", "ece15")})
        record.update({key: item["paired_vs_noop"][key] for key in
                       ("mean_brier_delta", "mean_ce_delta", "wrong_to_correct", "correct_to_wrong", "both_correct", "both_wrong")})
        for scope in ("construction", "fitting", "scoring", "diagnostics", "store", "selection"):
            for unit in ("cpu_seconds", "wall_seconds"):
                record["fit_" + scope + "_" + unit] = all_fit_ledgers[name][seed_index].get(scope, {}).get(unit, 0.)
        for unit in ("cpu_seconds", "wall_seconds"):
            record["evaluation_" + unit] = sum(scope[unit] for scope in all_eval_ledgers[name][seed_index].values())
        all45.append(record)
with (OUT / "ALL_45_ARMS.csv").open("w", newline="") as stream:
    writer = csv.DictWriter(stream, fieldnames=list(all45[0]))
    writer.writeheader()
    writer.writerows(all45)
means = {row["arm"]: row for row in rows}
selected_brier = selected["metrics"]["brier"]["mean"]
selected_delta = selected["paired_brier_delta_vs_noop"]["mean"]
wrong_right = sum(selected["wrong_to_correct_by_seed"])
right_wrong = sum(selected["correct_to_wrong_by_seed"])
lines = ["# Tiny7 固定协议独立复跑：45 个冻结候选的质量与成本", "",
         f"三 seed 均按 validation 冻结选择后才评估历史 test。固定选择平均 Brier 为 **{selected_brier:.12f}**，"
         f"相对 no-op 改变 **{selected_delta:+.12f}**。选择分别为 `head_ce`、`head_ce`、`full_brier`。", "",
         "原源码字节未恢复。本次使用新源码、原冻结协议及同一数据；旧 test 已曝光，且数据来自已研究的 revised 历史。"
         "这是固定协议的独立复跑，不是新未来市场证据，也没有重建旧 checkpoint 或旧日志。", "",
         "## 全部 15 臂质量", "",
         "数值是三个训练 seed 的均值；Brier 对七类求和，CE 为稳定交叉熵。三 seed 共用同一 9,216 行，"
         "不能把 27,648 次预测当成独立市场样本。均值后括号为 Brier 的三 seed 样本标准差，不是泛化置信区间。"
         "每行指标使用实际 F32 logits 和 NumPy float64 统计，不主张与原 Torch float32 指标逐位一致。", "",
         "| 臂 | Brier（seed SD） | ΔBrier vs no-op | CE | Accuracy % | Macro recall % | ECE15 | 被选 seed 数 |",
         "|---|---:|---:|---:|---:|---:|---:|---:|"]
for row in rows:
    metric = row["metrics"]
    label = row["arm"] + (" †" if not row["eligible_for_selection"] else "")
    lines.append(f"| {label} | {metric['brier']['mean']:.12f} ({metric['brier']['sample_sd']:.9f}) | "
                 f"{row['paired_brier_delta_vs_noop']['mean']:+.12f} | {metric['ce']['mean']:.12f} | "
                 f"{metric['accuracy']['mean']*100:.6f} | {metric['macro_recall_present_classes']['mean']*100:.6f} | "
                 f"{metric['ece15']['mean']:.9f} | {row['validation_selections']} |")
lines += ["", "† 参考／反证控制未进入候选选择池：训练先验、置乱标签、两个随机方向、naive drop。"
          "保留这些臂的完整结果；被选择的对象只在合格候选池中按原规则产生。", "",
          "## 固定选择的效应与限制", "",
          f"固定选择的 CE 为 {selected['metrics']['ce']['mean']:.12f}，accuracy 为 "
          f"{selected['metrics']['accuracy']['mean']*100:.6f}%，macro recall 为 "
          f"{selected['metrics']['macro_recall_present_classes']['mean']*100:.6f}%，ECE15 为 "
          f"{selected['metrics']['ece15']['mean']:.9f}。", "",
          f"跨三个 seed 的配对记录合计错误→正确 {wrong_right} 次、正确→错误 {right_wrong} 次；"
          "这些是 seed-行预测计数，不是不同市场事件数。Brier 降低同时伴随 accuracy 和 macro recall 小幅下降，"
          "不支持把结果概括成所有能力全面提升。逐 seed 配对和逐日 Brier 差总和保存在原 SUMMARY 与 AGGREGATE。", "",
          "CE 残差 ridge 的 Brier 改善约 1e-4，Brier 残差 ridge 约 1e-5；两者均未成为 validation 选择。"
          "本次两个同范数随机方向也有小幅 Brier 改善，Brier 随机对照与解析编辑的差距很小。"
          "置乱标签的平均损失恶化，但三 seed 对照不足以证明解析方向具有稳定的端到端优势。", "",
          "Schur 吸收是对训练 logit 重建的无标签压缩；它的 Brier 变化量很小，naive drop 在该指标上也有改善。"
          "这不构成已编程新行为、修复 Hepta Neuron 六模块或优化生产交易价值的证据。", "",
          "## 同一二次目标的直接解与 Adam1000", "",
          "两法共享每 seed 的 M/G 与冻结残差 R。下表在实际存储参数差除以 eta 后重算 J(D)，"
          "不把 eta 缩放混入目标对比。J 是训练 logit 残差代理目标，J 更小不保证历史 test 损失更小。", "",
          "| Seed | 目标 | Direct J | Adam1000 J | Adam − Direct |", "|---|---|---:|---:|---:|"]
for pair in same_j:
    lines.append(f"| {pair['seed']} | {pair['objective']} | {pair['direct']['j_actual_stored_direction_direct']:.15g} | "
                 f"{pair['adam1000']['j_actual_stored_direction_direct']:.15g} | {pair['adam_minus_direct_j_actual']:+.9g} |")
lines += ["", "实际 F32 logit 差与 HΔW 的偏差已分别记录。平滑界检查是数值证据，"
          "不是跨任意设备／任意实现的浮点形式证明。", "", "## 成本", "",
          "下表为每 seed 平均 CPU 秒；construction 与 fitting 分列。same-J Adam 的 1000 步属于权重空间构造成本，"
          "continuation fitting 是对原 CE／Brier 的真实反向训练。表内不包含另列的共享和 baseline 成本。", "",
          "| 臂 | Construction | Fitting | Fit scoring | Diagnostics | Store | Selection | Test 全部记账 |",
          "|---|---:|---:|---:|---:|---:|---:|---:|"]
for row in rows:
    values = [scope_cpu(row, name) for name in ("construction", "fitting", "scoring", "diagnostics", "store", "selection")]
    lines.append("| " + row["arm"] + " | " + " | ".join(f"{value:.6f}" for value in values) +
                 f" | {row['evaluation_accounted_cpu_total']['mean']:.6f} |")
lines += ["", "共享 Schur 几何选择与两个候选构造合并计一次，未复制成两次独立成本；"
          "因此 naive／Schur 的独占 construction 为零不表示其构造免费。", "",
          "| 共享类别 | 每 seed CPU 秒 | 每 seed wall 秒 |", "|---|---:|---:|"]
for scope, values in aggregate["costs"]["shared_by_scope"].items():
    lines.append(f"| {scope} | {values['cpu_seconds']['mean']:.6f} | {values['wall_seconds']['mean']:.6f} |")
baseline_cpu = statistics.mean(sum(scope["cpu_seconds"] for scope in ledger.values()) for ledger in baseline_costs)
lines += ["", f"Baseline 独立记账每 seed 平均 CPU {baseline_cpu:.6f} 秒，包含其构造、训练、评分和存储。", "",
          f"整次 fit：wall {fit_receipt['whole_call_wall_seconds']:.9f} 秒，CPU {fit_receipt['whole_call_total_cpu_seconds']:.9f} 秒，"
          f"child peak RSS {fit_receipt['child_peak_rss_bytes']} B；整次 evaluate：wall {eval_receipt['whole_call_wall_seconds']:.9f} 秒，"
          f"CPU {eval_receipt['whole_call_total_cpu_seconds']:.9f} 秒，child peak RSS {eval_receipt['child_peak_rss_bytes']} B。", "",
          "外层 whole-call 包含内部分类成本，不可重复相加。Agent 推理、此前研究和资格检查不包含在 fit/evaluate 两次调用总量；"
          "Agent 成本与能量未测量。没有 GPU 时间或能耗优势主张。"]
lines += ["", "## 与旧 observed projection 对照", "",
          "旧文件是原成功运行已观察输出的转录投影，不是原 checkpoint、原 logits 或完整日志。"
          "这里只对照均值，不进行不存在的逐行旧新配对。新代码明确记录随机控制和 continuation 的 RNG 实现差异；"
          "同-J Adam 也没有旧源码逐字恢复证明，不能将全部差异归因于单一随机因素。", "",
          "| 臂 | 旧 Brier 均值 | 新 Brier 均值 | 新 − 旧 |", "|---|---:|---:|---:|"]
for comparison in comparisons:
    value = comparison["brier"]
    lines.append(f"| {comparison['arm']} | {value['old_observed_mean']:.12f} | {value['new_replay_mean']:.12f} | {value['new_minus_old']:+.12g} |")
lines += ["", "| 固定选择指标 | 旧 observed 均值 | 新 replay 均值 | 新 − 旧 |", "|---|---:|---:|---:|"]
for name, value in selected_comparison.items():
    lines.append(f"| {name} | {value['old_observed_mean']:.12f} | {value['new_replay_mean']:.12f} | {value['new_minus_old']:+.12g} |")
lines += ["", "旧选择为 full_ce／head_ce／full_brier；新选择为 head_ce／head_ce／full_brier。"
          "No-op、解析 ridge、先验及 Schur 对照的汇总数值在浮点求均值差异内重现；"
          "这不能替代缺失旧 logits 的逐字比较。新随机对照的表现与旧投影不同，必须一并保留。"
          "旧运行包含失败及不同实现路径，不由两次总耗时差推导方法加速比。", "",
          "## 独立复核与文件", "",
          f"独立脚本不 import study，实现实际 Torch F.linear/tanh 前向，核验 {verification['manifest_entries_checked']} 个冻结条目、"
          f"{verification['manifest_bytes_checked']} B；45 个模型共 {verification['actual_forward_input_rows']} 行／"
          f"{verification['actual_forward_batches']} batch 的 F32 logits 逐字一致。"
          f"{verification['float_comparisons']} 项浮点指标比较最大差 {verification['max_absolute_metric_difference']:.12g}，"
          "三个 seed 的选择一致；没有训练或候选改动。", "",
          f"独立复核 CPU {verification['cpu_seconds']:.9f} 秒，wall {verification['wall_seconds']:.9f} 秒，"
          f"peak RSS {verification['peak_rss_bytes']} B。这是追加验证开销，独立于上述 fit/evaluate。", "",
          "- [AGGREGATE.json](AGGREGATE.json)：15 臂均值、三 seed 原值、分项成本、同-J 六组对照及来源哈希。",
          "- [ALL_45_ARMS.csv](ALL_45_ARMS.csv)：每 seed 每臂质量、配对计数与独占成本。",
          "- [ARMS_MEAN.csv](ARMS_MEAN.csv)：15 臂质量与成本均值。",
          "- [OLD_PROJECTION_COMPARISON.json](OLD_PROJECTION_COMPARISON.json)：显式映射旧新字段后的均值差。", "",
          "关键身份：", "",
          f"- Source SHA256：`{aggregate['inputs']['source_sha256']}`",
          f"- Protocol SHA256：`{aggregate['inputs']['protocol_sha256']}`",
          f"- Pretest FROZEN SHA256：`{aggregate['inputs']['frozen_sha256']}`",
          f"- Evaluation complete SHA256：`{aggregate['inputs']['evaluation_complete_sha256']}`", ""]
(OUT / "REPORT_ZH.md").write_text("\n".join(lines), encoding="utf-8")
write(OUT / "ANALYSIS_COST.json", {"cpu_seconds": time.process_time() - START_CPU,
      "wall_seconds": time.perf_counter() - START_WALL, "peak_rss_bytes": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024,
      "model_forwards": 0, "training_steps": 0, "source_sha256": digest(Path(__file__)),
      "scope": "saved-output aggregation only; excludes imports and final receipt serialization"})
write(OUT / "MANIFEST.json", {"source_sha256": digest(Path(__file__)),
      "files": [{"path": path.name, "bytes": path.stat().st_size, "sha256": digest(path)}
                for path in sorted(OUT.iterdir()) if path.is_file() and path.name != "MANIFEST.json"]})
print(json.dumps({"status": "AGGREGATED_SAVED_OUTPUTS_ONLY", "output": str(OUT),
                  "selected": {k: v["mean"] for k, v in selected["metrics"].items()},
                  "wrong_to_correct": wrong_right, "correct_to_wrong": right_wrong,
                  "manifest_sha256": digest(OUT / "MANIFEST.json")}), flush=True)
