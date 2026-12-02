#!/usr/bin/env python3
"""Source-only synthetic qualification. Full Runtime CI and actual MCP remain separate."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import time

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
ARTIFACT = HERE / "ci_artifact"
PREFIX = "qualification/avtext_projection_head_20261129"
SOURCE_PATHS = [
    "src/mcp/weight_artifact_avtext_head.rs",
    "src/mcp/weight_artifact_avtext_head_model.rs",
    "src/mcp/weight_artifact_avtext_head_store.rs",
    "src/mcp/weight_artifact_avtext_head_journal.rs",
    "src/mcp/weight_artifact_avtext_head_execution.rs",
    "src/mcp/weight_artifact_avtext_head_kernel.rs",
    "src/mcp/weight_artifact_avtext_head_profile.rs",
    "src/mcp/weight_artifact_avtext_head_metrics.rs",
    "src/mcp/weight_artifact_avtext_head_kernel_tests.rs",
    "src/mcp/weight_artifact_avtext_head_tests.rs",
    "src/mcp/rea_model_session_avtext_head.rs",
    "src/mcp/rea_model_session_weight.rs",
    "src/mcp/weight_artifact_cohort.rs",
    "src/mcp/weight_norm.rs",
    "src/mcp/server.rs",
    "src/mcp/server_tests.rs",
    "Cargo.toml", "Cargo.lock", "rustfmt.toml",
    PREFIX + "/Cargo.toml", PREFIX + "/Cargo.lock",
    PREFIX + "/ci_build.py", PREFIX + "/README.md",
    ".github/workflows/avtext-head-qualification.yml",
]
BASE_SOURCES = ["src/lib.rs", "src/digest.rs", "src/evaluator.rs", "src/profile.rs",
                "src/math/mod.rs", "src/math/erff.rs", "src/math/expf.rs",
                "src/math/expm1f.rs", "src/math/log1pf.rs", "src/math/tanhf.rs",
                "Cargo.toml"]

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def record(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n")

def run_step(name, argv, steps, timeout=600):
    started = time.monotonic()
    out, err = ARTIFACT / (name + ".stdout.txt"), ARTIFACT / (name + ".stderr.txt")
    with out.open("wb") as stdout, err.open("wb") as stderr:
        child = subprocess.run(argv, cwd=ROOT, stdin=subprocess.DEVNULL,
                               stdout=stdout, stderr=stderr, timeout=timeout, check=False)
    row = {"name": name, "argv": argv, "exit_code": child.returncode,
           "wall_seconds": time.monotonic() - started,
           "stdout_sha256": sha(out.read_bytes()), "stderr_sha256": sha(err.read_bytes())}
    steps.append(row)
    if child.returncode:
        print(out.read_text(errors="replace"), end="")
        print(err.read_text(errors="replace"), end="", file=sys.stderr)
        raise RuntimeError(name + " failed with exit " + str(child.returncode))
    return out.read_text(errors="strict")

def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--expected-commit", required=True)
    args = parser.parse_args()
    ARTIFACT.mkdir(exist_ok=False)
    started, steps = time.monotonic(), []
    result = {"schema": "hepta.avtext-head.source-control-result.v1", "passed": False,
              "steps": steps, "private_packet_read": False, "private_model_forwards": 0,
              "compiled_scope": "Pure fixed kernel library and 13 synthetic controls only; not Runtime lifecycle or actual MCP.",
              "full_runtime_ci_still_required": True, "actual_model_qualification_still_required": True}
    try:
        commit = run_step("source-commit", ["git", "rev-parse", "HEAD"], steps).strip()
        if commit != args.expected_commit:
            raise RuntimeError("exact source commit differs")
        result["source_commit"] = commit
        result["source_tree"] = run_step("source-tree", ["git", "rev-parse", "HEAD^{tree}"], steps).strip()
        run_step("rustc-version", ["rustc", "-Vv"], steps)
        run_step("cargo-version", ["cargo", "-V"], steps)
        paths = SOURCE_PATHS + ["qualification/avtext_lookup_text_20261128/" + path for path in BASE_SOURCES]
        result["sources"] = []
        for path in paths:
            raw = (ROOT / path).read_bytes()
            result["sources"].append({"path": path, "bytes": len(raw), "sha256": sha(raw)})
        run_step("format", ["cargo", "fmt", "--all", "--", "--check"], steps)
        manifest = str(HERE / "Cargo.toml")
        run_step("check", ["cargo", "check", "--locked", "--manifest-path", manifest, "--all-targets"], steps)
        run_step("clippy", ["cargo", "clippy", "--locked", "--manifest-path", manifest,
                           "--all-targets", "--", "-D", "warnings"], steps)
        output = run_step("tests", ["cargo", "test", "--locked", "--manifest-path", manifest,
                                   "--lib", "--", "--test-threads=1"], steps)
        if "13 passed; 0 failed;" not in output:
            raise RuntimeError("exact 13 synthetic control count differs")
        result["synthetic_kernel_controls"] = 13
        result["passed"] = True
        result["status"] = "PASS_SOURCE_SYNTHETIC_KERNEL_ONLY"
    except BaseException as error:
        result["error"] = type(error).__name__ + ": " + str(error)
        result["status"] = "FAILED_SOURCE_CONTROL_PRESERVED"
        if steps and steps[-1]["name"] == "format" and steps[-1]["exit_code"] != 0:
            # Preserve the failed exact source first. A formatter proposal is
            # new uncompiled source, never a success for the original commit.
            try:
                run_step("format-proposal", ["cargo", "fmt", "--all"], steps)
                proposals = []
                for pin in result.get("sources", []):
                    if pin["path"].endswith(".rs"):
                        raw = (ROOT / pin["path"]).read_bytes()
                        if sha(raw) != pin["sha256"]:
                            target = ARTIFACT / "format_proposals" / pin["path"]
                            target.parent.mkdir(parents=True, exist_ok=True)
                            target.write_bytes(raw)
                            proposals.append({"path": pin["path"], "original_sha256": pin["sha256"],
                                              "formatted_sha256": sha(raw), "formatted_bytes": len(raw)})
                result["uncompiled_format_proposals"] = proposals
                result["compiled_or_tested_after_format_proposal"] = False
            except BaseException as format_error:
                result["format_proposal_error"] = type(format_error).__name__ + ": " + str(format_error)
    result["wall_seconds_before_artifact"] = time.monotonic() - started
    record(ARTIFACT / "BUILD_RESULT.json", result)
    files = []
    for path in sorted(ARTIFACT.rglob("*")):
        if path.is_file():
            raw = path.read_bytes()
            files.append({"path": str(path.relative_to(ARTIFACT)), "bytes": len(raw), "sha256": sha(raw)})
    record(ARTIFACT / "ARTIFACT_MANIFEST.json", {"schema": "hepta.avtext-head.source-control-artifact.v1",
           "source_commit": result.get("source_commit"), "files": files,
           "actual_private_packet_or_output_included": False})
    with tarfile.open(HERE / "avtext-head-source-controls.tar.gz", "w:gz") as archive:
        for path in sorted(ARTIFACT.iterdir()):
            if path.is_file():
                archive.add(path, arcname=str(path.relative_to(ARTIFACT)), recursive=False)
    print(json.dumps({"status": result["status"], "source_commit": result.get("source_commit"),
                      "private_model_forwards": 0}), flush=True)
    return 0 if result["passed"] else 1

if __name__ == "__main__":
    raise SystemExit(main())
