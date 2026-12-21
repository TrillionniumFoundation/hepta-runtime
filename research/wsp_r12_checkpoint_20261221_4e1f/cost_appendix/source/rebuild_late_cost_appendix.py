"""Rebuild one fixed five-receipt accounting appendix; no scientific execution.

Reads only the six pinned JSON inputs included in the private evidence package.
Never changes the old ledger. Existing output bytes may only be verified equal.
"""
import argparse
import hashlib
import json
from decimal import Decimal, localcontext, ROUND_HALF_EVEN
from pathlib import Path


OLD = ("old_ledger_PUBLIC_20261221.json", 33941,
       "1b144b83817adffb12a148d4799d0b06694970fed5a365de42c4093619d72fe8")
FIXED = (
    ("late_aligned128", "HCSN aligned128 固定全因子事件", "01_aligned128_OWNER_RESULT.private.json", 103802,
     "f4a61b49bd3ada5883f8d8c6f3c6d22da432fc3979e1736ad2fc79d5f5605989",
     "wsp4e1f-hcsn-aligned128-factorial-20261221-v2", "combined_CPU_seconds",
     "owner_CPU_seconds", "reaped_children_CPU_seconds", "timing_scope", "wall_seconds"),
    ("late_factorial_interaction", "HCSN 已保存全因子交互分析", "02_factorial_interaction_OWNER_RESULT.private.json", 11010,
     "2982faca412cd4de48fd1f8d0bbdee032f5c728fb7173d13fb9db7f8a9816d8e",
     "wsp-hcsn-aligned128-exact-interactions-20261221-r1", "combined_CPU_seconds",
     "owner_process_CPU_seconds", "reaped_child_CPU_seconds", "cost_scope", "wall_seconds"),
    ("late_fixed_branch_exact", "固定149支持迁移与相反行精确诊断", "03_fixed_branch_exact_OWNER_RESULT.private.json", 1220,
     "72669b7f3cc51509106d787645182d1ad81409bd10e0de9251c6667a79147193",
     "wsp4e1f-sb-fixed-branch-exact-20261221-r1", "additive_CPU_seconds",
     "owner_self_CPU_seconds", "reaped_child_CPU_seconds", None, "owner_wall_seconds"),
    ("late_residual_box", "固定43行残差与原盒精确诊断", "04_residual_box_OWNER_RESULT.private.json", 1241,
     "0e32f18df9329ba14d9ba30b8a8b35bfd32e25c88e4fece10a37be70f5609d24",
     "wsp4e1f-sb-fixed-residual-box-20261221-r1", "additive_CPU_seconds",
     "owner_self_CPU_seconds", "reaped_child_CPU_seconds", None, "owner_wall_seconds"),
    ("late_head_box", "固定读出四组合完整盒优势诊断", "05_head_box_OWNER_RESULT.private.json", 11681,
     "4bcffec55fa5fa1a00bf104d9f6fa87bc23c0808553ce3da2b9a23c462f0e792",
     "wsp-hcsn-head-box-dominance-20261221-r1", "combined_CPU_seconds",
     "owner_process_CPU_seconds", "reaped_child_CPU_seconds", "cost_scope", "wall_seconds"),
)


def need(condition, message):
    if not condition:
        raise ValueError(message)


def read_pinned(root, name, byte_count, digest):
    raw = (root / "inputs" / name).read_bytes()
    need(len(raw) == byte_count, "byte count: " + name)
    need(hashlib.sha256(raw).hexdigest() == digest, "SHA256: " + name)
    return json.loads(raw, parse_float=Decimal)


def literal(value):
    need(type(value) in (Decimal, int), "expected original numeric JSON literal")
    return str(value)


def display9(value):
    return format(value.quantize(Decimal("0.000000001"), rounding=ROUND_HALF_EVEN), ".9f")


def write_or_verify(path, raw):
    if path.exists():
        need(path.read_bytes() == raw, "append-only output differs: " + str(path))
        return
    with path.open("xb") as handle:
        handle.write(raw)


def build(root):
    old = read_pinned(root, *OLD)
    finite = old["finite_measured_subtotals"]
    base_literal = finite["selected_HCSN_plus_NDU_measured_CPU_seconds_exact_literal_sum"]
    need(base_literal == "192.475646645999993306", "fixed old subtotal literal")
    need(finite["selected_HCSN_plus_NDU_measured_CPU_seconds_9dp"] == "192.475646646", "old display")
    old_receipt_hashes = {item["sha256"] for item in old["original_receipt_SHA_index"]}
    old_event_ids = {item["id"] for item in old["events"]}
    rows, values = [], []
    for ident, title, filename, size, sha, key, field, owner, child, scope, wall in FIXED:
        receipt = read_pinned(root, filename, size, sha)
        need(receipt["event_key"] == key, "fixed event key")
        need(ident not in old_event_ids and sha not in old_receipt_hashes, "old-ledger overlap")
        if "status" in receipt:
            need(receipt["status"] == "COMPLETE", "owner incomplete")
        else:
            need(receipt["passed"] is True and receipt["child_reaped"] is True
                 and receipt["returncode"] == 0, "owner not passed/reaped")
        value = receipt[field]
        need(type(value) is Decimal and value >= 0, "invalid measured CPU")
        values.append(value)
        if scope is None:
            need(receipt["cost_sample_after_final_log_and_identity_hashes"] is True, "cost sample stage")
            need(receipt["final_receipt_serialization_fsync_print_excluded_from_cost"] is True, "cost exclusions")
            scope_value = ("Owner main entry self CPU plus fully reaped child; sampled after final logs and identity hashes. "
                           "Owner pre-main imports and final receipt serialization/fsync/print are excluded. "
                           "Nested worker CPU is already inside the child term; not an aggregate cgroup/host claim.")
        else:
            scope_value = receipt[scope]
        rows.append({
            "id": ident, "title_zh": title, "event_key_original": key,
            "protocol_sha256": receipt["protocol_sha256"],
            "terminal": "COMPLETE" if "status" in receipt else "OWNER_PASSED_CHILD_REAPED_EXIT0",
            "original_receipt": {"archive_member": "inputs/" + filename, "bytes": size, "sha256": sha},
            "CPU": {"selected_original_field": field, "selected_original_decimal_literal": literal(value),
                    "seconds_display_9dp": display9(value), "scope_original_or_explicit_from_owner_contract": scope_value,
                    "owner_component_field": owner, "owner_component_literal": literal(receipt[owner]),
                    "reaped_component_field": child, "reaped_component_literal": literal(receipt[child]),
                    "components_descriptive_only_not_added_again": True,
                    "overlapping_cgroup_literal_not_added": literal(receipt["whole_cgroup_CPU_seconds_through_manifest"])
                        if "whole_cgroup_CPU_seconds_through_manifest" in receipt else None},
            "wall_seconds_descriptive_only": literal(receipt[wall]), "wall_is_not_additive": True,
        })
    with localcontext() as ctx:
        ctx.prec = 100
        delta = sum(values, Decimal(0))
        combined = Decimal(base_literal) + delta
        need(display9(delta) == "42.104316736", "fixed five-event sum")
        need(display9(combined) == "234.579963382", "finite cumulative sum")
        subtotals = {
            "original_finite_CPU_literal_sum": base_literal,
            "original_finite_CPU_seconds_9dp": "192.475646646",
            "late_five_CPU_literal_sum": str(delta), "late_five_CPU_seconds_9dp": display9(delta),
            "selected_base_plus_late_five_CPU_literal_sum": str(combined),
            "selected_base_plus_late_five_CPU_seconds_9dp": display9(combined),
            "late_event_count": 5,
            "base_measured_event_count": finite["included_event_count"],
            "selected_measured_event_count": finite["included_event_count"] + 5,
            "aggregate_wall_seconds": None,
        }
    projection = {
        "schema": "wsp.scientific-event-ledger.late-five-appendix.public.v1",
        "date": "2026-12-21", "title_zh": "既有有限账本之后五项完成事件的独立成本补充",
        "append_only": True, "old_ledger_bytes_unchanged": True,
        "not_a_whole_task_compute_total": True,
        "base_ledger": {"name": "WSP_Scientific_Event_Ledger_PUBLIC_20261221.json", "bytes": OLD[1],
                        "sha256": OLD[2], "archive_member": "inputs/" + OLD[0],
                        "original_coverage_as_of_utc": old["coverage_as_of_utc"]},
        "fixed_scope": "Exactly the five original owner receipts listed here; no later histogram event or cloud attempt.",
        "events": rows, "finite_measured_subtotals": subtotals,
        "accounting_rules": [
            "One selected combined/additive owner-plus-reaped-child CPU field per event.",
            "Original JSON numeric literals and full receipt bytes are preserved; Decimal addition is bookkeeping only.",
            "Nine-place displays are rounded nearest-even; exact decimal literal sums do not improve original OS sample precision.",
            "No nested worker CPU, overlapping cgroup CPU, outer wall or cumulative series is added again.",
            "The old receipt hash index and listed event IDs are disjoint from the five appended entries; this is not a universal cost audit.",
        ],
        "reported_overlapping_series_not_added": {
            "NDU_nine_event_scientific_CPU_seconds_9dp": "272.331472520",
            "included_in_addition": False,
            "reason": "A separate overlapping cumulative series; it includes already represented NDU events and is not an independent cost term.",
        },
        "unknown_costs": {"Qwen_CPU_seconds": None, "Qwen_tokens": None,
                          "Agent_total_cost": None, "Agent_total_tokens": None,
                          "whole_task_CPU_seconds": None, "appendix_bookkeeping_CPU_seconds": None},
        "not_included": ["later saved-prediction histogram", "later cloud attempts", "historical training",
                         "unmeasured launcher/serialization tails", "unmeasured Agent/network and model-service costs"],
        "original_event_identity_note": "The factorial-interaction receipt retains its original event key ending r1 although its collection directory was r2; no identity is renamed.",
        "new_scientific_execution": {"model": 0, "Actor": 0, "DP": 0, "LP": 0, "native": 0, "RNG": 0},
    }
    markdown = [
        "# 五项后续完成事件：独立成本补充", "", "日期：2026-12-21。此文件追加有限成本信息，不覆盖或改写旧账本。", "",
        "旧账本为33941 B，SHA256 `" + OLD[2] + "`；旧有限已知合计保持 **192.475646646 CPU秒**。", "",
        "## 固定五项原回执", "", "| 事件 | CPU秒（9位小数） | 只取一个原字段 |", "| --- | ---: | --- |",
    ]
    for row in rows:
        markdown.append("| " + row["title_zh"] + " | " + row["CPU"]["seconds_display_9dp"] + " | " + row["CPU"]["selected_original_field"] + " |")
    markdown.extend([
        "", "新增五项为 **42.104316736 CPU秒**；与旧有限合计相加为 **234.579963382 CPU秒**。这是所列20项有CPU记录事件的有限合计，不是整个研究或Agent总成本。", "",
        "## 计费口径", "",
        "每项只加一次owner自身与已回收child的combined/additive字段。JSON保存原数值文字、完整回执SHA及组件；组件仅用于解释，不再次求和。aligned128另有cgroup采样，它与owner树重叠，所以不加。worker、外层wall也不相加。", "",
        "aligned128采样从owner入口至最终身份和输出manifest，排除最后owner JSON及外层launcher。两个HCSN分析事件包含owner启动与已回收child，排除最后有界owner写出和外层launcher。两个NDU精确事件从owner main开始，包含最后日志和身份hash，排除owner导入前缀与最终回执序列化/fsync/print；不是整个主机或cgroup资源证明。", "",
        "九位显示由原JSON十进制文字以Decimal求和后舍入，原值完整保留；这不提高操作系统采样精度。精确文字新增和为 `" + subtotals["late_five_CPU_literal_sum"] + "`，累计和为 `" + subtotals["selected_base_plus_late_five_CPU_literal_sum"] + "`。", "",
        "NDU九事件272.331472520秒是另一条重叠累计，**不再相加**。Qwen CPU/token、Agent总成本/token、全任务CPU及聚合wall继续为null，未知不是0。此补充固定五项，不包含稍后预测直方图或新的云端尝试。", "",
        "## 原件和重建", "",
        "完整私包保留旧账本和五份owner回执原字节；公开投影只含必要身份、成本与范围。`source/rebuild_late_cost_appendix.py`仅用标准库核验六份输入SHA、读取JSON和合计成本。解包后在该目录运行 `python3 -I -B source/rebuild_late_cost_appendix.py --root .`；已有输出只允许逐字相同，不覆盖不同字节。此脚本不导入研究程序，不运行模型、Actor、DP、LP或native。", "",
        "factorial interaction的原回执event key以r1结尾，虽然收集目录名为r2；这里保留原身份，不擅自改名。", "",
    ])
    return projection, "\n".join(markdown)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    root = args.root.resolve()
    projection, markdown = build(root)
    output = root / "public"
    output.mkdir(exist_ok=True)
    files = {
        "WSP_Scientific_Event_Ledger_LateFive_Appendix_PUBLIC_20261221_R1.json":
            (json.dumps(projection, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode(),
        "WSP_Scientific_Event_Ledger_LateFive_Appendix_20261221_R1_ZH.md": markdown.encode(),
    }
    pins = []
    for name, raw in files.items():
        write_or_verify(output / name, raw)
        pins.append({"name": name, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
    print(json.dumps({"status": "ACCOUNTING_ONLY_COMPLETE", "fixed_owner_receipts": 5,
                      "new_scientific_executions": 0, "outputs": pins}, ensure_ascii=False))


if __name__ == "__main__":
    main()
