"""Read preserved original bytes; never execute a product or artifact member."""
from __future__ import annotations

import hashlib
import json
import re
import struct
from pathlib import Path

ROOT = Path(__file__).parent


def pin(raw: bytes) -> dict:
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def signed(value: int) -> int:
    return value - (1 << 64) if value >= 1 << 63 else value


def owner(path: Path) -> dict:
    raw = path.read_bytes()
    assert raw[:8] == b"HIACOR01"
    h = struct.unpack_from("<32Q", raw)
    assert len(raw) == 256 + h[18] * 48 + h[16] * 40
    assert h[16] <= 16384 and h[18] <= 4096
    assert h[6:8] == (180, 3000000000)
    assert h[5] == h[4] + h[6] * 1000000000
    assert h[20] == h[19] + h[7]
    assert h[25:32] == (4096, 16384, 65536, 1, 0, 0, 0)
    child_keys = ("pid", "starttime_ticks", "pgrp", "session", "parent_pid", "flags")
    event_keys = ("kind", "monotonic_ns", "pid", "a", "b")
    children = [dict(zip(child_keys, struct.unpack_from("<6Q", raw, 256 + i * 48)))
                for i in range(h[18])]
    events = [dict(zip(event_keys, struct.unpack_from("<5Q", raw, 256 + h[18] * 48 + i * 40)))
              for i in range(h[16])]
    terminal = {}
    for event in events:
        if event["kind"] == 5:
            key = (event["pid"], event["a"])
            assert key not in terminal
            terminal[key] = signed(event["b"])
    assert all((c["pid"], c["starttime_ticks"]) in terminal for c in children)
    assert h[12] == h[13] == h[22] == 1
    assert h[14] == h[15] == h[17] == h[21] == h[24] == 0
    assert 0 <= h[23] - h[19] <= h[7]
    return {"raw": pin(raw), "raw_u64_header": list(h), "owner_pid": h[2],
            "leader_pid": h[8], "status": h[1], "leader_exit_code": signed(h[9]),
            "timed_out": bool(h[10]), "native_body_ns": h[19] - h[4],
            "native_budget_seconds": h[6], "cleanup_ns": h[23] - h[19],
            "cleanup_budget_ns": h[7], "captured_children": children,
            "events": events, "all_captured_children_have_identity_bound_terminal_events": True,
            "final_scan_empty": True, "wait_echild": True, "reaped": True,
            "remaining_children": h[24]}


def main() -> None:
    capsule_raw = (ROOT / "r8-common-push-cold/complete-capsule.json").read_bytes()
    data = json.loads(capsule_raw)
    original = data["report"]["original"]
    assert original["artifact"] == 15790650762
    entries = {e["name"]: e for e in data["inventory"]}
    assert len(entries) == 2237 and sum(e["bytes"] for e in entries.values()) == 1356623093
    selected = ROOT / "r8-common-push-cold/selected"
    for e in data["selected"]:
        assert pin((selected / e["name"]).read_bytes()) == {k: e[k] for k in ("bytes", "sha256")}
    current = owner(selected / "hia-common-cold/process-owner.receipt")
    toolchain = owner(selected / "hia-common-toolchain/process-owner.receipt")
    assert current["status"] == 2 and current["timed_out"] and current["leader_exit_code"] == 124
    assert toolchain["status"] == 0 and not toolchain["timed_out"] and toolchain["leader_exit_code"] == 0
    observation_raw = (selected / "hia-common-stage/cold-execution/observation.json").read_bytes()
    observation = json.loads(observation_raw)
    stages_raw = (selected / "hia-common-stage/stage-outcomes.json").read_bytes()
    stages = json.loads(stages_raw)
    successful_raw = (ROOT / "reference/verified-original-cold.json").read_bytes()
    successful = json.loads(successful_raw)
    source_prefix = "hia-common-cold/source/"
    source = {n[len(source_prefix):]: e["sha256"] for n, e in entries.items() if n.startswith(source_prefix)}
    assert len(source) == 1897 and source == successful["source_manifest"]
    assert len(successful["phases"]) == 60
    phases = []
    for phase in successful["phases"]:
        path = "examples/hia_bootstrap/cold_plans/" + phase["id"] + ".hiacases"
        assert source[path] == phase["plan_sha256"]
        prefix = "hia-common-cold/qualification/" + phase["id"]
        phases.append({"id": phase["id"], "plan_sha256": phase["plan_sha256"],
                       "journal_member": entries.get(prefix + "/evidence.hiaqj"),
                       "archive_member": entries.get(prefix + ".hiaqar"),
                       "journal_decoded_by_this_review": False,
                       "phase_completion_claimed": False})
    trace_raw = (selected / "hia-common-stage/cold-execution/execution.trace").read_bytes()
    trace = trace_raw.decode("utf-8")
    lines = trace.splitlines()
    successful_exec_pids = set()
    successful_execveat_pids = set()
    pending_execveat = set()
    for line in lines:
        match = re.match(r"^(\d+)\s+(.*)$", line)
        if not match:
            continue
        pid, body = int(match.group(1)), match.group(2)
        if body.startswith("execve(") and body.endswith(" = 0"):
            successful_exec_pids.add(pid)
        if body.startswith("execveat("):
            if body.endswith(" = 0"):
                successful_execveat_pids.add(pid)
            elif body.endswith("<unfinished ...>"):
                pending_execveat.add(pid)
        if body.startswith("<... execveat resumed>"):
            assert pid in pending_execveat
            pending_execveat.remove(pid)
            if body.endswith(" = 0"):
                successful_execveat_pids.add(pid)
    assert not pending_execveat
    assert current["leader_pid"] in successful_execveat_pids
    report = {
        "schema": "hepta.r8.original-common-cold-failure.root-analysis.v1",
        "source_commit": "f407afdc6c19bc08ad8d87441ebac761e1fffa55",
        "distribution_commit": "fc526f913dc38bbeca037711df48863363449f92",
        "runtime_commit": "6f91f697f1025281f428267b1a871d46bc71fdec",
        "original_run": 47237816883, "original_job": 144721305832,
        "original_artifact": original, "complete_capsule": pin(capsule_raw),
        "original_member_count": len(entries), "original_decoded_bytes": sum(e["bytes"] for e in entries.values()),
        "cold_owner": current, "toolchain_owner": toolchain,
        "outer_observation": {"raw": pin(observation_raw), "value": observation},
        "original_stage_outcomes": stages["original_stage_outcomes"], "original_stages_raw": pin(stages_raw),
        "comparison": {"successful_original_run": 47227855402,
                       "successful_original_report_blob": "11351787226094d74f80f5fbbebeb318931d4b66",
                       "successful_original_report": pin(successful_raw),
                       "native_source_paths_and_sha256_all_equal": True, "source_count": len(source),
                       "qualification_plan_count": len(phases), "all_plan_sha256_equal": True,
                       "successful_native_body_ns": successful["nested_wall_elapsed_ns"],
                       "original_native_budget_seconds_unchanged": 180},
        "phases": phases,
        "journals_present": sum(p["journal_member"] is not None for p in phases),
        "archives_present": sum(p["archive_member"] is not None for p in phases),
        "trace": {"raw": pin(trace_raw), "lines": len(lines),
                  "successful_execve_pids": len(successful_exec_pids),
                  "successful_execveat_pids": len(successful_execveat_pids),
                  "complete_raw_retained_in_capsule": True},
        "classification": "original_native_180_second_deadline_expired_cleanup_completed",
        "journal_node_counts_claimed": False, "cpu_or_contention_cause_proven": False,
        "native_program_executed_for_review": False, "whole_candidate_qualified": False,
        "scope": "This is the push run only. A separate PR run result must be read independently."
    }
    output = ROOT / "original-cold-root-analysis.json"
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"output": str(output), "raw": pin(output.read_bytes()),
                      "cold_native_ns": current["native_body_ns"], "cold_cleanup_ns": current["cleanup_ns"],
                      "children_terminal": len(current["captured_children"]),
                      "journals_present": report["journals_present"], "archives_present": report["archives_present"],
                      "source_count_equal": len(source), "plan_hashes_equal": len(phases), "trace": report["trace"]}))


if __name__ == "__main__":
    main()
