"""Prepare exact conditional MCP transport source; no analyzer or MCP execution."""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time

BASE = "cdd5f18c9f9e9f5d0d4f54aa7380bf0e2cd4f1c7"
MANIFEST = "qualification/ndu_conditional_mcp_20261129/INITIAL_SOURCE_MANIFEST_V1.json"
LEDGER_SCRIPT = "scripts/rea_compatibility_ledger.py"
LEDGER_SCRIPT_SHA = "3e6ccb06e7a41f39e7a5ce1d27adff62e37fc3302ee585f514de350d7113478a"
LEDGER = "docs/rea-native/compatibility/REA_6_8_0_LEDGER.json"
MAP = "docs/rea-native/compatibility/REA_6_8_0_CAPABILITY_MAP.json"
MAP_SHA = "407821fd445cd1520036e10c7bc785969276cb54b54d65d44b89ccb9d91641da"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def save(root, relative, raw):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    return {"path": relative, "bytes": len(raw), "sha256": sha(raw)}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    root = Path.cwd().resolve()
    output = args.output.resolve()
    assert not output.exists()
    assert not output.is_relative_to(root)
    output.mkdir(mode=0o700, parents=True)
    started = time.monotonic()
    files = []
    steps = []
    report = {"schema": "hepta.ndu.conditional-mcp-source-preparation.v1", "status": "RUNNING",
              "base_commit": BASE, "model_forwards": 0, "training": 0,
              "native_compiler_executions": 0, "old_python_tests_rerun": 0,
              "cargo_builds": 0, "raw_reference_authenticity": "NOT_REVERIFIED",
              "full_ci_qualification": False}
    def run(name, argv, timeout=120):
        before = time.monotonic()
        with (output / (name + ".stdout")).open("xb") as out, (output / (name + ".stderr")).open("xb") as err:
            child = subprocess.run(argv, cwd=root, stdout=out, stderr=err,
                                   check=False, timeout=timeout)
        step = {"name": name, "argv": argv, "returncode": child.returncode,
                "seconds": time.monotonic() - before}
        for suffix in (".stdout", ".stderr"):
            raw = (output / (name + suffix)).read_bytes()
            files.append({"path": name + suffix, "bytes": len(raw), "sha256": sha(raw)})
        steps.append(step)
        assert child.returncode == 0, "preparation command failed: " + name
        return (output / (name + ".stdout")).read_bytes()
    try:
        head = run("source-head", ["git", "rev-parse", "HEAD"], 15).decode().strip()
        assert head == os.environ["EXPECTED_HEAD_SHA"]
        assert run("source-parent", ["git", "rev-parse", "HEAD^"], 15).decode().strip() == BASE
        report["source_head"] = head
        report["source_tree"] = run("source-tree", ["git", "rev-parse", "HEAD^{tree}"], 15).decode().strip()
        assert run("initial-status", ["git", "status", "--porcelain"], 15).strip() == b""
        manifest = json.loads((root / MANIFEST).read_bytes())
        assert manifest["base_commit"] == BASE
        paths = [row["path"] for row in manifest["files"]]
        assert len(paths) == len(set(paths)) == 5
        assert (root / "Cargo.toml").is_file() and (root / "Cargo.lock").is_file()
        for name in ("Cargo.toml", "Cargo.lock", MAP, LEDGER, LEDGER_SCRIPT):
            raw = (root / name).read_bytes()
            files.append(save(output, "initial/" + name, raw))
        assert sha((root / MAP).read_bytes()) == MAP_SHA
        assert sha((root / LEDGER_SCRIPT).read_bytes()) == LEDGER_SCRIPT_SHA
        for row in manifest["files"]:
            raw = (root / row["path"]).read_bytes()
            assert len(raw) == row["bytes"] and sha(raw) == row["sha256"]
            files.append(save(output, "initial/" + row["path"], raw))
        for row in manifest["frozen_core_sources"]:
            raw = (root / row["path"]).read_bytes()
            assert len(raw) == row["bytes"] and sha(raw) == row["sha256"]
            files.append(save(output, "frozen_core/" + row["path"], raw))
        run("rustfmt-version", ["rustfmt", "+1.95.0", "--version"], 15)
        run("rustc-version", ["rustc", "+1.95.0", "-Vv"], 15)
        run("cargo-version", ["cargo", "+1.95.0", "-V"], 15)
        run("rustfmt", ["cargo", "+1.95.0", "fmt", "--all"])
        run("rustfmt-check", ["cargo", "+1.95.0", "fmt", "--all", "--", "--check"])
        spec = importlib.util.spec_from_file_location("ndu_source_ledger", root / LEDGER_SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        inputs = module.read_json(root / module.INPUTS_PATH)
        mapping = module.read_json(root / module.MAP_PATH)
        environment = module.read_json(root / module.ENVIRONMENT_PATH)
        old = module.read_json(root / module.LEDGER_PATH)
        snapshots = module.snapshot_rows(old["tools"])
        assert module.digest_json(snapshots) == inputs["catalog_snapshot_sha256"]
        projected = module.assemble_ledger(
            root, module.published_pin(root, inputs), inputs, mapping, environment, snapshots)
        assert old["summary"] == projected["summary"]
        assert old["tools"] == projected["tools"]
        assert old["summary"]["published_tools"] == 229
        assert old["summary"]["qualified_tools"] == 0
        old_other, new_other = copy.deepcopy(old), copy.deepcopy(projected)
        old_runtime, new_runtime = old_other.pop("runtime"), new_other.pop("runtime")
        assert old_other == new_other
        old_files = old_runtime.pop("source_files")
        new_files = new_runtime.pop("source_files")
        old_runtime.pop("source_manifest_sha256")
        new_runtime.pop("source_manifest_sha256")
        assert old_runtime == new_runtime
        assert [row["path"] for row in old_files] == [row["path"] for row in new_files]
        delta = [{"before": a, "after": b} for a, b in zip(old_files, new_files) if a != b]
        assert {row["before"]["path"] for row in delta} == {
            "src/mcp/mod.rs", "src/mcp/server.rs", "src/mcp/server_tests.rs"}
        module.write_json(root / module.LEDGER_PATH, projected)
        run("normal-check-mapping", [sys.executable, "-B", LEDGER_SCRIPT, "check-mapping"])
        for name in ("Cargo.toml", "Cargo.lock", MAP, LEDGER_SCRIPT):
            assert (root / name).read_bytes() == (output / "initial" / name).read_bytes()
        for row in manifest["frozen_core_sources"]:
            raw = (root / row["path"]).read_bytes()
            assert len(raw) == row["bytes"] and sha(raw) == row["sha256"]
        changed = run("changed-files", ["git", "diff", "--name-only"], 15).decode().splitlines()
        assert set(changed) <= set(paths + [LEDGER])
        diff = run("complete-diff", ["git", "diff", "--binary", "--no-ext-diff"], 30)
        assert diff
        prepared = []
        for path in paths + [LEDGER]:
            raw = (root / path).read_bytes()
            entry = save(output, "prepared/" + path, raw)
            files.append(entry)
            prepared.append({"repository_path": path, **entry})
        report.update(status="PASS_SOURCE_PREPARATION_ONLY", source_projection_delta=delta,
                      prior_qualification_preserved=True, new_mcp_execution_qualification=False,
                      formatted_and_projected_sources=prepared, changed_paths=changed,
                      scientific_function_invocations=0, original_mathematical_core_unchanged=True,
                      old_32_case_parity_repeated=False)
    except BaseException as exc:
        report.update(status="FAILED_SOURCE_PREPARATION", error_type=type(exc).__name__,
                      error=str(exc))
        raise
    finally:
        report.update(seconds=time.monotonic() - started, steps=steps, files=files)
        raw = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
        save(output, "PREPARATION_RESULT_V1.json", raw)
        print(json.dumps({"status": report["status"], "files": len(files),
                          "result_sha256": sha(raw), "model_forwards": 0}), flush=True)

if __name__ == "__main__":
    main()
