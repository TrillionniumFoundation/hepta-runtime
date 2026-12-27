#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare two retained scalar v5 trials. No Worker, native loader or SSH."""
import argparse
from collections import Counter
from hashlib import sha1, sha256
import json
import os
from pathlib import Path
import re
import struct
import sys
from types import ModuleType

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import hia_agent_plan as plan
from sync_hia_catalog import synchronize
from hia_current_module_core_ci import snapshot

PAIR = plan.selected_pair(ROOT, False, capacity_v97_m3=True)
MCP = "runtime_stdio_mcp"
LOCAL = "temporary_local_domain"
CHECKED = {"hia_describe", "hia_read", "hia_artifact", "hia_context", "hia_candidate",
           "hia_inspect", "hia_verify", "hia_emit"}
TRANSPORT = "05d5e8c0569040ad87a802a25bf81cc96ff97e03"
CLIENT = "6750423a8ace1de2c41d5cef44f54f56cd8efebe"


class Refused(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Refused(message)


def digest(data):
    return sha256(data).hexdigest()


def wire(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def parse(data):
    obj = json.loads(data, object_pairs_hook=plan._unique_object, parse_constant=plan._invalid_constant)
    require(type(obj) is dict, "JSON object required")
    wire(obj)
    return obj


def same(actual, expected, label):
    require(wire(actual) == wire(expected), label)


def load_client(root):
    # Load only the two exact Git blobs from the trusted Hepta tree. These
    # modules implement Session and ToolClient. No recorded path is imported.
    package = "_hia_feedback_pinned"
    sys.modules[package] = ModuleType(package)
    sys.modules[package].__path__ = []
    original = sys.path[:]
    try:
        for name, pin in (("hia_agent_native_transport", TRANSPORT),
                          ("hia_agent_native_qualification", CLIENT)):
            path = root / "tools" / (name + ".py")
            raw = snapshot(path, 128 << 10)[0]
            header = b"blob %d\0" % len(raw)
            require(sha1(header + raw).hexdigest() == pin, "wrong Hepta client blob")
            mod = ModuleType(package + "." + name)
            mod.__file__, mod.__package__ = str(path), package
            sys.modules[mod.__name__] = mod
            exec(compile(raw, str(path), "exec"), vars(mod))
        return mod
    finally:
        sys.path[:] = original


def source_record(record):
    selected = synchronize(runtime_root=ROOT)
    require(selected["catalog_sha256"] == PAIR["catalog_sha256"], "catalog drift")
    # Compare declarations in the receipt. Do not run a new installation probe.
    required = dict(selected, schema="hepta.runtime.source-pair-check.v1", status="SOURCE_PAIR_CHECKED",
                    cross_repository_checked=True, hepta_source_sha=PAIR["hepta_source_sha"],
                    source_revision_checked=True, source_bytes_checked=True, default_worker_observed=True,
                    default_worker_installation=PAIR["default_worker_installation"],
                    native_or_mcp_qualified=False, production_activated=False)
    same(record, required, "source receipt mismatch")


def text_section(obj):
    """Read one ELF64 little-endian x86-64 relocatable .text section as data."""
    require(len(obj) >= 64 and obj[:7] == b"\x7fELF\x02\x01\x01"
            and struct.unpack_from("<HHI", obj, 16) == (1, 62, 1), "wrong object type")
    pos, = struct.unpack_from("<Q", obj, 40)
    width, count, index = struct.unpack_from("<HHH", obj, 58)
    require(width == 64 and pos >= 64 and 0 < index < count <= 4096
            and pos + count * width <= len(obj), "section table bounds")
    sections = [struct.unpack_from("<IIQQQQ", obj, pos + i * width) for i in range(count)]
    _, kind, _, _, off, size = sections[index]
    require(kind == 3 and off + size <= len(obj), "string table bounds")
    names, found = obj[off:off+size], []
    for name, kind, flags, _, off, size in sections:
        end = names.find(b"\0", name)
        require(end >= name, "section name bounds")
        if names[name:end] == b".text":
            require(kind == 1 and flags & 4 and size and off + size <= len(obj), "invalid text section")
            found.append(obj[off:off+size])
    require(len(found) == 1, "expected one text section")
    return found[0]


class Journal:
    def __init__(self, raw, mode, evaluation):
        require(raw.endswith(b"\n") and 2 <= raw.count(b"\n") <= 2049, "journal length")
        entries = [parse(line) for line in raw.splitlines()]
        self.listed = None
        if mode == MCP:
            observed = entries.pop(0)
            require(set(observed) == {"phase", "tools"} and observed["phase"] == "tools/list",
                    "missing actual tools/list record")
            same(observed["tools"], plan.verify_native(observed["tools"]), "non-HIA catalog entries")
            self.listed = digest(wire(observed["tools"]))
        else:
            require(mode == LOCAL, "unknown transport")
        require(len(entries) % 2 == 0, "missing terminal response")
        self.calls, self.uploads, self.counts = [], [], Counter()
        for n in range(0, len(entries), 2):
            intent, done = entries[n:n+2]
            call = {"tool": intent["tool"], "arguments": intent["arguments"]}
            bound = dict(call, sequence=1+n//2)
            same(intent, dict(bound, phase="intent"), "intent binding")
            response = done["response"]
            same(done, dict(bound, phase="response", elapsed_ns=done["elapsed_ns"], response=response),
                 "response binding")
            require(re.fullmatch("[0-9]{1,20}", done["elapsed_ns"]), "journal timing encoding")
            # Ordinary direct Worker uses tool + arguments as its domain binding.
            require(response["status"] == "completed" and response["request_id"] == "r-" + digest(wire(call)),
                    "incomplete or crossed domain reply")
            self.counts[call["tool"]] += 1
            if call["tool"] == "hia_artifact":
                src, result = call["arguments"]["source"], response["result"]
                require(src["kind"] == "utf8", "only inline uploads")
                data = src["text"].encode("utf-8")
                require(result["artifact"]["sha256"] == digest(data) and result["byte_length"] == str(len(data))
                        and result["execution_authority_granted"] is False
                        and result["content_admitted_as_program"] is False, "input identity")
                self.uploads.append(src["text"])
            self.calls.append((call, response))
        require(set(self.counts) == CHECKED | ({"hia_evaluate"} if evaluation else set())
                and self.counts["hia_emit"] == 2 and self.counts["hia_verify"] == 4
                and len(self.uploads) == 5, "wrong comparison operations")
        self.position = 0

    def replay(self, tool, arguments):
        require(self.position < len(self.calls), "missing request")
        call, response = self.calls[self.position]
        same(call, {"tool": tool, "arguments": arguments}, "different request or campaign key")
        self.position += 1
        return response


def inspect_build(read, comparison, role, core, evaluation):
    item = comparison[role]
    build = item["build"]
    receipt = parse(read[wire(build["build_receipt"])])
    native = receipt["native_build"]
    obj = read[wire(receipt["object_artifact"])]
    code = text_section(obj)
    choice = comparison["plan"] if role == "planned" else None
    bound = {"core_sha256": core, "machine_plan_sha256": digest(wire(choice)) if choice else None,
             "object_sha256": digest(obj), "machine_text_sha256": digest(code),
             "machine_text_bytes": len(code), "function_frames": item["frame_bytes"],
             "target": "x86_64-unknown-linux-gnu", "kind": "shared" if evaluation else "object",
             "implicit_profitability_optimizer_used": False, "foreign_buffer_exports": [],
             "artifact_sha256": build["native_artifact"]["sha256"], "artifact_bytes": item["artifact_bytes"]}
    same({k: native[k] for k in bound}, bound, "native build binding")
    require(native["object_artifact"] == receipt["object_artifact"] and receipt["foreign_buffer_exports"] == []
            and native["status"] == "native_emitted_not_executed" and native["ok"] is True
            and item["object_bytes"] == len(obj) and item["object_sha256"] == digest(obj)
            and all(type(v) is int and v >= 0 for v in item["frame_bytes"].values()), "build identity")
    return {"profile": native["profile"], "implementation_sha256": native["implementation_sha256"],
            "machine_plan_sha256": bound["machine_plan_sha256"], "object_sha256": digest(obj),
            "object_bytes": len(obj), "machine_text_bytes": len(code), "machine_text_sha256": digest(code),
            "frames": item["frame_bytes"]}


def preview_fields(info, source, core, proposed):
    if info is None:
        return None
    data = info["result"]
    checked = {key: value for key, value in proposed.items() if key != "implementation_sha256"}
    checked.update(source_sha256=digest(source.encode()), core_sha256=core,
                   target="x86_64-unknown-linux-gnu", borrowed_exports=[], caller_owns_allocation_validity=False,
                   canonical_object_bytes_equal=True, backend_refinement_proved=False, all_machine_bytes_mapped=False)
    same({key: data[key] for key in checked}, checked, "preview differs from retained object")
    limits = data["limits"]
    require(info["worker_object_bytes_equal"] is True and re.fullmatch("[0-9a-f]{64}", info["preview_sha256"])
            and re.fullmatch("[0-9a-f]{64}", data["sidecar_sha256"])
            and type(limits["text"]) is int and type(limits["frame"]) is int
            and proposed["machine_text_bytes"] <= limits["text"]
            and max(proposed["frames"].values()) <= limits["frame"], "preview budget or identity")
    return {"sidecar_sha256": data["sidecar_sha256"], "preview_sha256": info["preview_sha256"],
            "original_sidecar_rechecked_here": False}


def measurement(read, comparison, workload):
    evaluation = comparison["evaluation"]
    record = parse(read[wire(evaluation["measurements"])])
    result = comparison["measurement"]
    require(result["metric"] in ("artifact_bytes", "latency_ns")
            and record["universal_equivalence_or_native_refinement_proved"] is False
            and comparison["cost_summary"]["external_costs_complete"] is False
            and comparison["cost_summary"]["full_search_cost_complete"] is False,
            "unsupported measurement scope")
    before, after = int(result["baseline_value"]), int(result["candidate_value"])
    expected = "improved" if after < before else "regressed" if after > before else "unchanged"
    require(result["outcome"] == expected and min(before, after) > 0, "measurement outcome")
    if result["metric"] == "latency_ns":
        for side in ("baseline", "candidate"):
            run = record["native_runs"][side]
            require(run["traps"] == [] and run["normal"]["status"] == "returned"
                    and run["normal"]["report"]["total_native_ns"] == run["total_native_ns"]
                    and run["normal"]["report"]["completed_cases"] == len(workload["cases"]),
                    "incomplete timed sample")
    return {"comparison": "separate_shared_canonical_then_after", **result,
            "receipt_sha256": evaluation["evaluation_receipt"]["sha256"],
            "measurement_sha256": evaluation["measurements"]["sha256"],
            "ledger_sha256": evaluation["full_cost_ledger"]["sha256"]}


def review(root, client, report_raw, calls_raw, *, evaluation=False):
    saved = parse(report_raw)
    source_record(saved["source_check"])
    mode, campaign = saved["mode"], saved["campaign_id"]
    journal = Journal(calls_raw, mode, evaluation)
    _, cases, _, source, choice = journal.uploads
    workload, requested = parse(cases), parse(choice)
    require(workload["schema"] == "hepta.hia.agent.workload.v1", "scalar workload required")
    metric = saved["objective"]["metric"]
    require(metric == "artifact_bytes" or (evaluation and metric == "latency_ns"), "metric mismatch")
    prefix = client.campaign_binding(campaign)["request_prefix"]
    read = {}

    class Retained(client.Session):
        def read(self, artifact, **kwargs):
            # Session handles exact ref, per-page bounds, cursors and final digest.
            data = super().read(artifact, **kwargs)
            require(read.setdefault(wire(artifact), data) == data, "changed artifact")
            return data

        def read_json(self, artifact):
            return parse(self.read(artifact))

    tools = client.ToolClient(journal.replay, catalog_path=ROOT / "src/mcp/hia_tool_catalog.json")
    session = Retained(tools, prefix=prefix)
    # Even a previously recorded evaluation only consumes the journal callback.
    # No live transport, emitter, runner or store is connected.
    result = plan.run(session, saved["source_check"], source, workload, requested, example=False,
                      evaluate=evaluation, metric=metric, m3_root=root)
    require(journal.position == len(journal.calls), "trailing tool calls")
    result.update(schema="hepta.runtime.agent-plan-comparison.v1", mode=mode,
                  source_check=saved["source_check"], campaign_id=campaign)
    if "plan_text" in saved:
        require(type(saved["plan_text"]) is dict and not evaluation, "text comparison must be object-only")
    preview = saved.pop("plan_text", None)
    same(saved, result, "report differs from journal replay")
    core = result["core"]["program_sha256"]
    comparison = result["comparison"]
    canonical, proposed = [inspect_build(read, comparison, label, core, evaluation)
                           for label in ("canonical", "planned")]
    require(canonical["implementation_sha256"] == proposed["implementation_sha256"]
            and canonical["profile"] == proposed["profile"]
            and set(canonical["frames"]) == set(proposed["frames"]), "mixed build implementation")
    pins = {"hepta": PAIR["hepta_source_sha"], "worker": PAIR["default_worker_installation"],
            "source_sha256": digest(source.encode()), "core_sha256": core,
            "workload_sha256": digest(wire(workload)), "cases": len(workload["cases"]),
            "target_profile": session.profiles["target"], "backend_profile": session.backend,
            "plan_profile": session.profiles["plan"], "canonical": canonical}
    trial = {"campaign": campaign, "context": result["context"], "mode": mode,
             "calls_sha256": digest(calls_raw), "report_sha256": digest(report_raw),
             "tools_list_sha256": journal.listed, "tools_called": dict(journal.counts),
             "registered_hia_tools": PAIR["tool_count"] if journal.listed else None,
             "target_observation": result["target"], "planned": proposed,
             "text_review": preview_fields(preview, source, core, proposed),
             "plan_receipt_sha256": comparison["plan_receipt"]["sha256"],
             "evaluation": measurement(read, comparison, workload) if evaluation else None}
    return pins, trial, requested


def delta(old, new):
    return {"object_bytes": new["object_bytes"] - old["object_bytes"],
            "machine_text_bytes": new["machine_text_bytes"] - old["machine_text_bytes"],
            "frame_bytes_by_function": {k: new["frames"][k] - v for k, v in old["frames"].items()}}


def compare(before, after, *, echo=None, evaluated=None):
    common, first, old = before
    _, second, new = after
    rows = {"before": first, "after": second}
    same(common, after[0], "different source, workload, target, Worker or canonical object")
    require(first["evaluation"] is second["evaluation"] is None, "object trials required")
    edits = sorted(k for k in new if wire(old[k]) != wire(new[k]))
    require(edits, "two distinct plans required")
    for role, capture in (("runtime_echo", echo), ("existing_evaluation", evaluated)):
        if capture is None:
            continue
        pins, row, chosen = capture
        same(common, pins, "different control at " + role)
        same(chosen, new, "different selected plan at " + role)
        same(second["planned"], row["planned"], "different planned object at " + role)
        if role == "runtime_echo":
            require(row["mode"] == MCP and row["tools_list_sha256"] and row["evaluation"] is None,
                    "runtime echo requires a recorded MCP object comparison")
            same(row["text_review"], second["text_review"], "different preview or reviewed sidecar")
        else:
            require(row["evaluation"] is not None, "missing existing measurement")
        rows[role] = row
    require(len({r["campaign"] for r in rows.values()}) == len(rows)
            and len({r["context"]["id"] for r in rows.values()}) == len(rows),
            "reused campaign or context")
    change = delta(first["planned"], second["planned"])
    actions = []
    if change["machine_text_bytes"] > 0:
        actions.append("Review changed encodings, order and alignment against the .text budget.")
    if any(x > 0 for x in change["frame_bytes_by_function"].values()):
        actions.append("Inspect live ranges in the functions whose local frame grew.")
    if change["object_bytes"] != change["machine_text_bytes"]:
        actions.append("Distinguish object layout and metadata from instruction bytes.")
    # Suggest at most one location to investigate. Never generate a replacement.
    for function in sorted(old["value_registers"].keys() | new["value_registers"].keys()):
        a, b = old["value_registers"].get(function, {}), new["value_registers"].get(function, {})
        for name in sorted(a.keys() | b.keys()):
            if a.get(name, "stack") != b.get(name, "stack") and second["text_review"]:
                actions.append({"tool": "hia_v5_choices", "function": function, "value": name,
                                "reuse_source_sha256": common["source_sha256"],
                                "reuse_sidecar_sha256": second["text_review"]["sidecar_sha256"]})
                break
        else:
            continue
        break
    return {"schema": "hepta.hia.agent-feedback.v1", "controls": common, "trials": rows,
            "changed_plan_fields": edits, "after_minus_before": change,
            "before_minus_canonical": delta(common["canonical"], first["planned"]),
            "after_minus_canonical": delta(common["canonical"], second["planned"]),
            "review_actions": actions, "selected": None, "executed_by_review": False,
            "transport_origin_authenticated": False, "external_costs_complete": False,
            "before_vs_after_latency": None, "net_optimization_benefit_proved": False}


def audit(event, args):
    if event == "open" and args[2] & (os.O_CREAT | os.O_APPEND | os.O_TRUNC | os.O_WRONLY | os.O_RDWR):
        raise PermissionError("read-only review")
    if event.startswith(("socket.", "ctypes.dlopen", "subprocess.", "os.exec", "os.posix_spawn")) or event in {
            "os.fork", "os.system", "os.rename", "os.unlink", "os.remove", "os.mkdir", "os.chmod"}:
        raise PermissionError("no external effects")


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--hepta-root", type=Path, required=True)
    p.add_argument("--before", type=Path, required=True)
    p.add_argument("--after", type=Path, required=True)
    p.add_argument("--runtime-echo", type=Path, help="existing MCP comparison of the after plan")
    p.add_argument("--existing-evaluation", type=Path, help="existing separate shared trial of the after plan")
    args = p.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode, "use -I -B")
    import jsonschema  # Load trusted schema dependencies before restricting local effects.
    sys.addaudithook(audit)
    root = args.hepta_root.resolve(strict=True)
    client = load_client(root)

    def capture(directory, evaluation=False):
        if directory is None:
            return None
        require(directory.is_dir() and not directory.is_symlink(), "ordinary trial directory required")
        return review(root, client, snapshot(directory / "report.json")[0],
                      snapshot(directory / "calls.jsonl", 32 << 20)[0], evaluation=evaluation)

    result = compare(capture(args.before), capture(args.after), echo=capture(args.runtime_echo),
                     evaluated=capture(args.existing_evaluation, True))
    sys.stdout.buffer.write(wire(result) + b"\n")


if __name__ == "__main__":
    try:
        main()
    except Refused as exc:
        print("Feedback refused (" + str(exc) + "). No comparison issued.", file=sys.stderr)
        raise SystemExit(1)
    except Exception as exc:
        # Do not echo supplied source, object contents or filesystem paths.
        print("Feedback refused (" + type(exc).__name__ + "). No comparison issued.", file=sys.stderr)
        raise SystemExit(1)
