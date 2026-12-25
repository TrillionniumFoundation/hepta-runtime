#!/usr/bin/env python3
"""Capture new original discovery bytes and test unchanged frozen REA mapping.

No historical observation is altered. No raw upstream reference is re-pinned.
The selected source snapshot contains exactly the files read by the unchanged
mapping validator, from fixed commit b3803bdc. The new observation describes
only this generic task execution environment, not the historical seven aliases.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tarfile
import time
import uuid

COMMIT = "b3803bdc092258d40752a53c3edcd9d8bc028fe4"
COMPAT = "docs/rea-native/compatibility/"
NEW = "docs/qualification/rea-original-discovery-20261225/"
ENVIRONMENT = NEW + "ENVIRONMENT.json"
LEDGER = NEW + "LEDGER.json"
PR_FILES = (
    ".github/workflows/public-documentary-evidence.yml",
    "docs/PUBLIC_EVIDENCE_CONSUMPTION.md",
    "docs/PUBLIC_EVIDENCE_PROVENANCE_20261224.json",
    "scripts/public_evidence_state.py",
    "scripts/rea_compatibility_ledger.py",
    "scripts/test_public_evidence_state.py",
)
COMMAND_COMPONENTS = {
    "selected-native-engine": ["ghidra", "analyzeHeadless"],
    "binwalk-unblob": ["binwalk", "unblob"], "jadx-jdk": ["jadx", "java"],
    "tshark-capinfos": ["tshark", "capinfos"], "frida": ["frida", "frida-ls-devices"],
    "apktool-java": ["apktool", "java"], "jeb": ["jeb", "jeb_linux.sh"],
    "chromium-cdp": ["google-chrome", "chromium", "chromium-browser"],
    "gnu-binutils": ["objdump", "readelf"], "tshark": ["tshark"],
    "sigrok-cli": ["sigrok-cli"], "wabt": ["wasm2wat", "wasm-validate"],
    "gdb-pwndbg": ["gdb"], "lldb": ["lldb"], "cutter-bridge": ["Cutter", "cutter"],
    "rizin": ["rizin"], "gdb-mi3": ["gdb"],
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def dump(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def load_module(path):
    spec = importlib.util.spec_from_file_location("rea_frozen_ledger", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fixed_file(repo, name):
    return subprocess.check_output(["git", "-C", str(repo), "show", COMMIT + ":" + name])


def completed(command, *, cwd, destination, label, timeout=60):
    started_at = datetime.now(timezone.utc).isoformat()
    started = time.monotonic_ns()
    result = subprocess.run(command, cwd=cwd, capture_output=True, timeout=timeout, check=False)
    stdout_path, stderr_path = destination / (label + ".stdout"), destination / (label + ".stderr")
    for path, raw in ((stdout_path, result.stdout), (stderr_path, result.stderr)):
        with path.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        path.chmod(0o400)
    receipt = {"argv": command, "cwd": str(cwd), "started_at": started_at,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "elapsed_ns": time.monotonic_ns() - started, "exit_code": result.returncode,
        "stdout": {"path": stdout_path.name, "bytes": len(result.stdout), "sha256": sha(result.stdout)},
        "stderr": {"path": stderr_path.name, "bytes": len(result.stderr), "sha256": sha(result.stderr)},
        "output_complete": True, "output_durable": True}
    dump(destination / (label + ".process.json"), receipt)
    return result, receipt


def check_public_observation(observation):
    # Preconditions describe this task environment; they never transform stdout.
    assert str(Path.home()) == "/home/agent", "unexpected home; retain privately and choose a generic runner"
    assert observation["schema"] == "hepta.rea.dependency-observation.v1"
    assert observation["qualification"] == "DISCOVERY_ONLY"
    assert observation["adb_existing_server"] == {"status": "not_requested"}
    permitted = ("/usr/", "/bin/", "/sbin/", "/opt/codex/", "/home/agent/")
    for name, value in observation["commands_on_process_path"].items():
        assert value is None or value.startswith(permitted), "non-generic command location: " + name
    roots = {"/opt", "/Applications", "/usr/local/bin", "/opt/homebrew/bin",
             "/home/agent/.local/bin", "/home/agent/tools", "/home/agent/work"}
    assert {item["root"] for item in observation["bounded_directories"]} == roots
    for item in observation["bounded_directories"]:
        assert not item["candidates"], "directory candidate names need a separate disclosure review"
    return {"unchanged_original_stdout": True, "generic_runner_home": True,
        "generic_system_command_locations": True, "directory_candidate_names_emitted": False,
        "device_query_requested": False, "post_capture_redaction_applied": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    repo, out = args.repo.resolve(), args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    source = out / "source"
    source.mkdir()
    matched = []
    for name in PR_FILES:
        raw = fixed_file(repo, name)
        assert raw == (repo / name).read_bytes(), name
        matched.append({"path": name, "bytes": len(raw), "sha256": sha(raw), "matches_published_commit": True})
    dump(out / "pr730-six-file-byte-comparison.json", {"commit": COMMIT, "files": matched})
    original = load_module(repo / "scripts/rea_compatibility_ledger.py")
    inputs = original.read_json(repo / original.INPUTS_PATH)
    mapping = original.read_json(repo / original.MAP_PATH)
    old_env = original.read_json(repo / original.ENVIRONMENT_PATH)
    old_ledger = original.read_json(repo / original.LEDGER_PATH)
    runtime = original.runtime_inventory(repo, mapping)
    selected = {row["path"] for row in runtime["source_files"]} | set(PR_FILES) | {
        original.INPUTS_PATH, original.MAP_PATH, original.LEDGER_PATH, original.ENVIRONMENT_PATH,
        inputs["published_pin_path"], "scripts/rea_dependency_probe.py",
        "scripts/rea_operation_evidence.py", "scripts/rea_operation_qualification.py",
        "tests/rea_compatibility_ledger_tests.py", ".github/workflows/ci.yml",
        ".github/workflows/repository-hygiene.yml", ".github/workflows/rea-reference.yml",
    }
    index = COMPAT + "REA_6_8_0_QUALIFICATIONS.json"
    assert not (repo / index).exists(), "a qualification index requires a complete retained-receipt snapshot"
    archive = subprocess.check_output(["git", "-C", str(repo), "archive", "--format=tar", COMMIT, *sorted(selected)])
    rows = []
    with tarfile.open(fileobj=io.BytesIO(archive)) as bundle:
        for member in bundle.getmembers():
            if member.isdir():
                continue
            assert member.isfile() and member.name in selected
            assert ".." not in PurePosixPath(member.name).parts
            raw = bundle.extractfile(member).read()
            assert raw == (repo / member.name).read_bytes(), member.name
            target = source / member.name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            rows.append({"path": member.name, "bytes": len(raw), "sha256": sha(raw)})
    assert {row["path"] for row in rows} == selected
    dump(out / "selected-source.json", {"commit": COMMIT, "scope": "complete unchanged mapping-validator read set",
        "qualification_index_present": False, "bytes": sum(row["bytes"] for row in rows), "files": rows})
    fresh = source / NEW
    fresh.mkdir(parents=True)
    before = {row["path"]: sha((source / row["path"]).read_bytes()) for row in rows}
    probe = source / old_env["probe"]["path"]
    assert sha(probe.read_bytes()) == old_env["probe"]["sha256"]
    run, receipt = completed([sys.executable, "-B", str(probe)], cwd=source,
                             destination=fresh, label="original-probe", timeout=30)
    assert run.returncode == 0 and not run.stderr
    observation = json.loads(run.stdout)
    assert (json.dumps(observation, sort_keys=True) + "\n").encode() == run.stdout
    privacy = check_public_observation(observation)
    dump(fresh / "PUBLICATION_CHECK.json", privacy)
    host = "isolated-public-linux-executor"
    components = {}
    for name in old_env["components"]:
        commands = COMMAND_COMPONENTS.get(name, [])
        present = [command for command in commands if observation["commands_on_process_path"][command] is not None]
        components[name] = {"status": ("CURRENT_DISCOVERY_HINTS" if present else
            "NOT_FOUND_IN_CURRENT_PROBED_SCOPE" if commands else "NOT_PROBED"),
            "observed_hosts": [host] if commands else [], "commands_considered": commands,
            "commands_found": present, "qualification": "NOT_ESTABLISHED", "hard_missing_dependency": False,
            "observation": "Only the new isolated executor PATH observation; no historical provider result is imported",
            "next_step": "Select and qualify the exact provider/platform before claiming operation parity"}
    environment = {"schema": "hepta.rea.compatibility-environment.v1",
        "scope": "New original discovery on one generic task executor; not a refresh of the historical seven host aliases",
        "probe": old_env["probe"], "source_commit": COMMIT,
        "observations": [{"host": host, "job_id": "local-original-" + uuid.uuid4().hex,
            "exit_code": receipt["exit_code"], "output_complete": True, "output_durable": True,
            "stdout_sha256": receipt["stdout"]["sha256"], "stdout_path": NEW + "original-probe.stdout",
            "process_receipt": NEW + "original-probe.process.json", "observation": observation}],
        "components": components,
        "historical_documentary_environment": {"path": original.ENVIRONMENT_PATH,
            "sha256": sha((source / original.ENVIRONMENT_PATH).read_bytes()),
            "execution_qualification_imported": False},
        "publication": privacy}
    dump(source / ENVIRONMENT, environment)
    frozen = load_module(source / "scripts/rea_compatibility_ledger.py")
    snapshots = frozen.snapshot_rows(old_ledger["tools"])
    assert frozen.digest_json(snapshots) == inputs["catalog_snapshot_sha256"]
    result = frozen.assemble_ledger(source, frozen.published_pin(source, inputs), inputs, mapping, environment, snapshots)
    assert result["summary"]["published_tools"] == 229
    assert result["summary"]["qualified_tools"] == 0 and result["summary"]["open_tools"] == 229
    assert frozen.snapshot_rows(result["tools"]) == snapshots
    for old, new in zip(old_ledger["tools"], result["tools"], strict=True):
        for field in ("upstream_tool", "native_implementation", "native_routes", "native_scope", "remaining_behavior", "required_behavior_gates", "qualification"):
            assert old[field] == new[field], (old["upstream_tool"], field)
    dump(source / LEDGER, result)
    base = [sys.executable, "-B", str(source / "scripts/rea_compatibility_ledger.py"), "check-mapping",
            "--root", str(source), "--environment", ENVIRONMENT, "--ledger", LEDGER]
    normal, normal_receipt = completed(base, cwd=source, destination=fresh, label="mapping-original-validator")
    assert normal.returncode == 0, normal.stderr.decode()
    strict, strict_receipt = completed(base + ["--require-parity"], cwd=source, destination=fresh, label="strict-original-validator")
    assert strict.returncode == 3, strict.stderr.decode()
    tests, tests_receipt = completed([sys.executable, "-B", str(source / "tests/rea_compatibility_ledger_tests.py"), "-v"],
        cwd=source, destination=fresh, label="original-ledger-tests")
    assert tests.returncode == 0, tests.stderr.decode()
    after = {name: sha((source / name).read_bytes()) for name in before}
    assert before == after
    summary = {"schema": "hepta.rea.new-original-discovery-feasibility.v1", "status": "PASS",
        "source_commit": COMMIT, "selected_source_files": len(rows), "selected_source_bytes": sum(row["bytes"] for row in rows),
        "selected_source_unchanged": True, "historical_environment_unchanged": True,
        "historical_ledger_unchanged": True, "raw_upstream_pins_unchanged": True,
        "original_probe_sha256": old_env["probe"]["sha256"], "new_original_stdout_sha256": sha(run.stdout),
        "post_capture_redaction_applied": False, "mapping_exit": normal.returncode, "strict_parity_exit": strict.returncode,
        "ledger_tests_exit": tests.returncode, "summary": result["summary"], "new_environment": ENVIRONMENT,
        "new_ledger": LEDGER, "raw_reference_authenticity": "NOT_REVERIFIED",
        "new_scope": environment["scope"], "main_or_workflow_modified": False,
        "script_sha256": sha(Path(__file__).read_bytes())}
    dump(out / "FEASIBILITY.json", summary)
    print(json.dumps(summary, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
