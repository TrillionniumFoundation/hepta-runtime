#!/usr/bin/env python3
"""Render one source-bound HIA status page without promoting partial evidence.

The input is an observation ledger, not an execution authority. A passing row
requires the exact frozen identity, original budget and every named gate. The
renderer never runs a worker, edits a retained outcome or activates an image.
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import json
import math
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


SCHEMA = "hepta.hia.current-status.v1"
HASH = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
REQUIREMENTS = (
    ("P0", "Source, compiler, checker, catalog and installed image", ("source_bindings",)),
    ("P0", "Original ELF fixture, cold and manifest gates", ("elf_fixture", "native_cold", "runtime_prepare", "runtime_collect", "manifest")),
    ("P0", "Combined payload and state", ("payload_state", "combined_interfaces", "combined_cold", "combined_install")),
    ("P0", "Default Worker, state, recovery and public routes", ("clean_build_install", "public_tool_calls", "cancel_restart", "installed_source_rebuild")),
    ("P0", "Small trusted checker and final loaded image", ("checker_soundness", "isa_elf_abi_loaded_bytes")),
    ("P0", "Development observability", ("process_inventory", "pty_metadata", "dispatch_read")),
    ("P1", "Practical verifier coverage", ("verify_loops", "verify_calls", "verify_multi_memory", "verify_allocation", "verify_ffi", "verify_concurrency")),
    ("P1", "Explicit Agent machine optimization", ("plan_semantics", "plan_task_performance")),
    ("P1", "NDU incremental value", ("ndu_matched_controls", "ndu_complete_costs", "ndu_independent_benefit")),
    ("P1", "Native core footprint", ("matched_cold_hot_incremental", "matched_rss_disk_install_cache")),
)
REQUIRED = frozenset(gate for _, _, gates in REQUIREMENTS for gate in gates)
# These original owners are already identified in the retained workflow/source.
# A ledger must not silently rename a relaxed timeout as the original budget.
ORIGINAL_SECONDS = {"native_cold": 180, "runtime_prepare": 900,
                    "runtime_collect": 900, "process_inventory": 30}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        require(key not in value, f"duplicate JSON key: {key}")
        value[key] = item
    return value


def load(path: Path) -> dict[str, Any]:
    require(path.stat().st_size <= 4 * 1024 * 1024, "status input exceeds 4 MiB")
    value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object,
                       parse_constant=lambda text: (_ for _ in ()).throw(ValueError(text)))
    require(type(value) is dict, "status input must be an object")
    return value


def validate(data: dict[str, Any]) -> tuple[dict[str, Any], str]:
    require(data.get("schema") == SCHEMA, "unsupported status schema")
    require(isinstance(data.get("observed_at"), str) and data["observed_at"].endswith("Z"),
            "an explicit UTC observation time is required")
    dt.datetime.fromisoformat(data["observed_at"].replace("Z", "+00:00"))
    frozen = data.get("frozen")
    require(type(frozen) is dict, "frozen identity is missing")
    require(set(frozen) == {"repositories", "artifacts"}, "frozen identity fields differ")
    repos = frozen["repositories"]
    require(type(repos) is dict and set(repos) == {"Hepta", "hepta-runtime"},
            "both repository candidates are required")
    for name, sha in repos.items():
        require(isinstance(sha, str) and COMMIT.fullmatch(sha) is not None,
                f"invalid candidate commit for {name}")
    artifacts = frozen["artifacts"]
    require(type(artifacts) is dict and set(artifacts) == {
        "compiler", "checker", "catalog", "runtime_image", "worker_sources"},
        "all five artifact roles must be explicit, using null for unknown")
    for name, sha in artifacts.items():
        require(sha is None or isinstance(sha, str) and HASH.fullmatch(sha) is not None,
                f"invalid digest for {name}")
    gates = data.get("gates")
    require(type(gates) is list, "gates must be an array")
    by_id: dict[str, Any] = {}
    for gate in gates:
        require(type(gate) is dict, "gate must be an object")
        name = gate.get("id")
        require(name in REQUIRED and name not in by_id, f"unknown or duplicate gate: {name}")
        require(gate.get("conclusion") in {"success", "failure", "cancelled", "skipped",
                                          "in_progress", "unknown", "not_run"},
                f"invalid conclusion for {name}")
        for key in ("original_budget_seconds", "effective_budget_seconds", "elapsed_seconds"):
            number = gate.get(key)
            require(number is None or type(number) in (int, float) and math.isfinite(number)
                    and number >= 0, f"invalid {key} for {name}")
        by_id[name] = gate
    return by_id, digest(frozen)


def assess_gate(gate: dict[str, Any] | None, frozen_sha: str, identity_complete: bool) -> list[str]:
    if gate is None:
        return ["not observed"]
    problems = []
    if gate["conclusion"] != "success":
        problems.append(gate["conclusion"])
    if gate.get("frozen_sha256") != frozen_sha:
        problems.append("different or unbound candidate")
    if not identity_complete:
        problems.append("frozen artifact identity incomplete")
    if gate.get("complete") is not True:
        problems.append("full gate incomplete")
    if gate.get("evidence_sha256") is None or not HASH.fullmatch(str(gate["evidence_sha256"])):
        problems.append("original evidence digest missing")
    if not gate.get("evidence"):
        problems.append("original evidence reference missing")
    original, effective, elapsed = (gate.get(key) for key in
                                   ("original_budget_seconds", "effective_budget_seconds", "elapsed_seconds"))
    if gate["id"] in ORIGINAL_SECONDS and original != ORIGINAL_SECONDS[gate["id"]]:
        problems.append("original budget identity differs")
    if original is not None:
        if effective != original:
            problems.append("original budget changed")
        if elapsed is None or elapsed > original:
            problems.append("original elapsed budget not met")
    elif gate.get("budget_kind") != "not_time_bounded":
        problems.append("original budget unspecified")
    return problems


def assess(data: dict[str, Any]) -> dict[str, Any]:
    gates, frozen_sha = validate(data)
    identity_complete = all(value is not None for value in data["frozen"]["artifacts"].values())
    results = {name: assess_gate(gates.get(name), frozen_sha, identity_complete) for name in sorted(REQUIRED)}
    if data.get("github_tracks"):
        snapshots = data.get("github_snapshot", {})
        for track in data["github_tracks"]:
            repo = track["repository"]
            snapshot = snapshots.get(repo, {})
            if snapshot.get("complete") is not True:
                results["source_bindings"].append(f"{repo}: live source observation incomplete")
            elif snapshot.get("candidate_head") != data["frozen"]["repositories"][repo]:
                results["source_bindings"].append(f"{repo}: live candidate differs from frozen commit")
    rows = []
    for priority, name, needed in REQUIREMENTS:
        blocked = {key: results[key] for key in needed if results[key]}
        rows.append({"priority": priority, "name": name, "status": "OPEN" if blocked else "CLOSED",
                     "required_gates": list(needed), "blockers": blocked})
    return {"schema": SCHEMA, "observed_at": data["observed_at"], "input_sha256": digest(data),
            "frozen_sha256": frozen_sha, "identity_complete": identity_complete,
            "all_blockers_closed": all(row["status"] == "CLOSED" for row in rows),
            "requirements": rows, "gates": results,
            "meaning": "Evidence-ledger consistency only; no proof, deployment or execution authority is granted."}


def cell(value: Any) -> str:
    return str(value).replace("|", "&#124;").replace("\n", " ").replace("\r", " ")


def render(data: dict[str, Any], result: dict[str, Any]) -> str:
    lines = ["# HIA current native status", "", f"Observation: {cell(data['observed_at'])}", "",
             f"Frozen identity: `{result['frozen_sha256']}`", "",
             "Generated by `scripts/hia_current_status.py` from the observation ledger. "
             "Gate results belong to their recorded candidate and original budget. "
             "A source hash identifies bytes; semantic correctness still requires the named checks.", "",
             "## Frozen candidates", "", "| Repository | Candidate |", "| --- | --- |"]
    for name, sha in data["frozen"]["repositories"].items():
        lines.append(f"| {cell(name)} | `{sha}` |")
    lines += ["", "| Artifact role | SHA-256 |", "| --- | --- |"]
    for name, sha in data["frozen"]["artifacts"].items():
        lines.append(f"| {cell(name)} | {('`' + sha + '`') if sha else 'UNKNOWN'} |")
    lines += ["", "## Retained version observations", "",
              "These rows are the retained host/source snapshot. A GitHub refresh does not "
              "re-observe installed images, Worker state or host worktrees.", "",
              "| Object | Observation |", "| --- | --- |"]
    for observation in data.get("observations", []):
        lines.append(f"| {cell(observation['object'])} | {cell(observation['detail'])} |")
    if data.get("github_snapshot"):
        lines += ["", "## Live repository and CI observations", "",
                  "These API observations do not replace original gate artifacts. "
                  "A green job alone cannot close an integrated gate.", "",
                  "| Repository | Main | Candidate head | Observation |",
                  "| --- | --- | --- | --- |"]
        for name, snapshot in data["github_snapshot"].items():
            lines.append(f"| {cell(name)} | {cell(snapshot.get('main_head', 'UNKNOWN'))} | "
                         f"{cell(snapshot.get('candidate_head', 'UNKNOWN'))} | "
                         f"{cell(snapshot.get('error') or ('complete' if snapshot.get('complete') else 'incomplete'))} |")
        lines += ["", "| Run | Source | Job | Result |", "| --- | --- | --- | --- |"]
        for name, snapshot in data["github_snapshot"].items():
            for run in snapshot.get("runs", []):
                link = f"https://github.com/TrillionniumFoundation/{name}/actions/runs/{run['id']}"
                if not run.get("jobs"):
                    lines.append(f"| [{run['id']}]({link}) | {cell(run.get('head_sha', 'UNKNOWN'))} | "
                                 f"UNKNOWN | {cell(run.get('error', run.get('status', 'unknown')))} |")
                for job in run.get("jobs", []):
                    skipped = [step["name"] + "=" + step["conclusion"] for step in (job.get("steps") or [])
                               if step.get("conclusion") in {"skipped", "failure", "cancelled"}]
                    detail = job.get("conclusion") or job.get("status") or "unknown"
                    if skipped:
                        detail += "; step outcomes: " + ", ".join(skipped)
                    lines.append(f"| [{run['id']}]({link}) | {cell(run.get('head_sha', 'UNKNOWN'))} | "
                                 f"{cell(job['name'])} | {cell(detail)} |")
    lines += ["", "## Required closure", "", "| Priority | Work | State | Remaining gates |",
              "| --- | --- | --- | --- |"]
    for row in result["requirements"]:
        remaining = "; ".join(f"{key}: {', '.join(why)}" for key, why in row["blockers"].items())
        lines.append(f"| {row['priority']} | {row['name']} | **{row['status']}** | {cell(remaining) or 'all named gates passed'} |")
    lines += ["", "## Retained observations", "", "| Gate | Recorded outcome | Evidence |",
              "| --- | --- | --- |"]
    for gate in data["gates"]:
        lines.append(f"| {cell(gate['id'])} | {cell(gate['conclusion'])}; {cell(gate.get('detail', ''))} | {cell(gate.get('evidence', 'not supplied'))} |")
    lines += ["", "This page does not start or stop jobs, promote an image, change a gate, "
              "or replace a theorem. Missing, skipped, stale and differently budgeted evidence remains open.", ""]
    return "\n".join(lines)


def github_json(path: str) -> dict[str, Any]:
    """Bounded, read-only GitHub API request; never expose a credential in errors."""
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "hepta-current-status",
               "X-GitHub-Api-Version": "2022-11-28"}
    if token := os.environ.get("GH_TOKEN"):
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request("https://api.github.com" + path, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            raw = response.read(8 * 1024 * 1024 + 1)
        require(len(raw) <= 8 * 1024 * 1024, "GitHub response exceeds 8 MiB")
        value = json.loads(raw, object_pairs_hook=unique_object)
        require(type(value) is dict, "GitHub response is not an object")
        return value
    except urllib.error.HTTPError as error:
        raise ValueError(f"GitHub HTTP {error.code}") from None
    except (urllib.error.URLError, TimeoutError):
        raise ValueError("GitHub observation unavailable") from None


def refresh_github(data: dict[str, Any], fetch=github_json) -> dict[str, Any]:
    """Refresh refs and all listed jobs without turning CI status into gate proof."""
    result = copy.deepcopy(data)
    tracks = result.get("github_tracks", [])
    require(type(tracks) is list and 0 < len(tracks) <= 2, "one or two repository tracks are required")
    snapshots = {}
    for track in tracks:
        repo = track.get("repository")
        require(repo in {"Hepta", "hepta-runtime"} and repo not in snapshots,
                "unknown or duplicate tracked repository")
        has_pr, has_ref = "candidate_pr" in track, "candidate_ref" in track
        require(has_pr != has_ref, "exactly one candidate PR or branch ref is required")
        number, reference, run_ids = track.get("candidate_pr"), track.get("candidate_ref"), track.get("run_ids")
        if has_pr:
            require(type(number) is int and number > 0, "candidate PR number is invalid")
        else:
            require(isinstance(reference, str) and reference.startswith("refs/heads/")
                    and not reference.endswith(("/", "."))
                    and ".." not in reference and "@{" not in reference
                    and not any(ord(c) < 33 or ord(c) == 127 or c in "~^:?*[\\" for c in reference)
                    and all(part and not part.startswith(".") and not part.endswith(".lock")
                            for part in reference.split("/")), "candidate branch ref is invalid")
        require(type(run_ids) is list and len(run_ids) <= 4 and len(set(run_ids)) == len(run_ids)
                and all(type(item) is int and item > 0 for item in run_ids), "run IDs are invalid")
        base = f"/repos/TrillionniumFoundation/{repo}"
        selector = {"candidate_pr": number} if has_pr else {"candidate_ref": reference}
        snapshot = {"complete": False, **selector, "runs": []}
        snapshots[repo] = snapshot
        try:
            main = fetch(base + "/commits/main")
            if has_ref:
                candidate = fetch(base + "/git/ref/" + urllib.parse.quote(reference[len("refs/"):], safe="/"))
                require(type(candidate) is dict and candidate.get("ref") == reference,
                        "GitHub returned a different branch ref")
                target = candidate.get("object")
                require(type(target) is dict and target.get("type") == "commit",
                        "GitHub branch ref does not identify a commit")
                for sha in (main["sha"], target.get("sha")):
                    require(isinstance(sha, str) and COMMIT.fullmatch(sha), "GitHub returned an invalid commit")
                snapshot.update(main_head=main["sha"], main_tree=main["commit"]["tree"]["sha"],
                                candidate_head=target["sha"])
            else:
                pr = fetch(base + f"/pulls/{number}")
                for sha in (main["sha"], pr["head"]["sha"]):
                    require(isinstance(sha, str) and COMMIT.fullmatch(sha), "GitHub returned an invalid commit")
                snapshot.update(main_head=main["sha"], main_tree=main["commit"]["tree"]["sha"],
                                candidate_head=pr["head"]["sha"], candidate_base=pr["base"]["sha"])
            for run_id in run_ids:
                run = fetch(base + f"/actions/runs/{run_id}")
                require(run["id"] == run_id, "GitHub returned a different run")
                item = {key: run.get(key) for key in
                        ("id", "head_sha", "event", "status", "conclusion", "run_attempt", "updated_at")}
                item["jobs"] = []
                snapshot["runs"].append(item)
                total = None
                for page in range(1, 11):
                    jobs = fetch(base + f"/actions/runs/{run_id}/jobs?filter=latest&per_page=100&page={page}")
                    require(type(jobs.get("total_count")) is int and 0 <= jobs["total_count"] <= 1000,
                            "GitHub job count exceeds bounded observation")
                    require(type(jobs.get("jobs")) is list, "GitHub jobs are missing")
                    if total is None:
                        total = jobs["total_count"]
                    require(total == jobs["total_count"], "GitHub job inventory changed during observation")
                    item["jobs"].extend({key: job.get(key) for key in
                                         ("id", "name", "status", "conclusion", "started_at", "completed_at", "steps")}
                                        for job in jobs["jobs"])
                    if len(item["jobs"]) >= total:
                        break
                    require(bool(jobs["jobs"]), "GitHub job inventory is truncated")
                require(len(item["jobs"]) == total, "GitHub job inventory is incomplete")
                require(len({job["id"] for job in item["jobs"]}) == total, "GitHub job inventory repeats a job")
                item["observation_sha256"] = digest(item)
            snapshot["complete"] = True
        except (ValueError, KeyError, TypeError) as error:
            snapshot["error"] = str(error)
    result["github_snapshot"] = snapshots
    result["observed_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--markdown", type=Path, required=True)
    parser.add_argument("--json", type=Path, required=True)
    parser.add_argument("--require-closed", action="store_true")
    parser.add_argument("--refresh-github", action="store_true")
    parser.add_argument("--observed-ledger", type=Path,
                        help="retain the complete refreshed input including CI job observations")
    args = parser.parse_args()
    targets = [args.markdown.resolve(), args.json.resolve()]
    if args.observed_ledger:
        targets.append(args.observed_ledger.resolve())
    require(len(set(targets + [args.input.resolve()])) == len(targets) + 1,
            "input and output paths must be distinct")
    require(not args.refresh_github or args.observed_ledger is not None,
            "a refreshed observation must retain --observed-ledger")
    data = load(args.input)
    if args.refresh_github:
        data = refresh_github(data)
    result = assess(data)
    args.markdown.parent.mkdir(parents=True, exist_ok=True)
    args.json.parent.mkdir(parents=True, exist_ok=True)
    args.markdown.write_text(render(data, result), encoding="utf-8")
    args.json.write_text(json.dumps(result, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8")
    if args.observed_ledger:
        args.observed_ledger.parent.mkdir(parents=True, exist_ok=True)
        args.observed_ledger.write_text(json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8")
    print(json.dumps({"all_blockers_closed": result["all_blockers_closed"],
                      "frozen_sha256": result["frozen_sha256"],
                      "input_sha256": result["input_sha256"]}))
    return 1 if args.require_closed and not result["all_blockers_closed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
