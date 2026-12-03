#!/usr/bin/env python3
"""Apply this experimental patch only to the complete frozen upstream tree."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

HERE = Path(__file__).resolve().parent
EXPECTED = {"codex-rs/Cargo.lock","codex-rs/codex-api/BUILD.bazel","codex-rs/codex-api/Cargo.toml","codex-rs/codex-api/src/auth.rs","codex-rs/codex-api/src/endpoint/mod.rs","codex-rs/codex-api/src/endpoint/realtime_websocket/methods.rs","codex-rs/codex-api/src/endpoint/responses_websocket.rs","codex-rs/codex-api/src/endpoint/session.rs","codex-rs/codex-api/src/files.rs","codex-rs/codex-api/src/lib.rs","codex-rs/codex-api/src/maintenance_bound.rs","codex-rs/codex-api/src/maintenance_bound_tests.rs","codex-rs/codex-api/src/maintenance_cli.rs","codex-rs/codex-api/src/maintenance_cli_custody.rs","codex-rs/codex-api/src/maintenance_cli_tests.rs","codex-rs/codex-api/src/maintenance_http.rs","codex-rs/codex-api/src/maintenance_http_tests.rs","codex-rs/codex-api/src/maintenance_journal.rs","codex-rs/codex-api/src/maintenance_journal_tests.rs","codex-rs/codex-api/src/maintenance_scope.rs","codex-rs/codex-api/src/maintenance_scope_tests.rs","codex-rs/codex-api/src/maintenance_tool_catalog_test.json","codex-rs/codex-api/src/maintenance_transport.rs","codex-rs/codex-api/src/maintenance_transport_tests.rs","codex-rs/core/src/image_preparation_tests.rs","codex-rs/core/src/tools/handlers/mcp.rs","codex-rs/core/src/tools/maintenance_tool_catalog_test.json","codex-rs/core/src/tools/runtimes/shell/unix_escalation.rs","codex-rs/core/src/tools/spec_plan.rs","codex-rs/core/src/tools/spec_plan_maintenance.rs","codex-rs/core/src/tools/spec_plan_maintenance_tests.rs","codex-rs/core/tests/common/lib.rs","codex-rs/core/tests/common/test_codex.rs","codex-rs/core/tests/suite/apply_patch_cli.rs","codex-rs/core/tests/suite/compact_remote_parity.rs","codex-rs/core/tests/suite/skill_approval.rs","codex-rs/exec/Cargo.toml","codex-rs/exec/src/maintenance_main.rs","codex-rs/exec/tests/suite/add_dir.rs","codex-rs/exec/tests/suite/agents_md.rs","codex-rs/exec/tests/suite/apply_patch.rs","codex-rs/exec/tests/suite/approval_policy.rs","codex-rs/exec/tests/suite/auth_env.rs","codex-rs/exec/tests/suite/ephemeral.rs","codex-rs/exec/tests/suite/hooks.rs","codex-rs/exec/tests/suite/http_only_fixture.rs","codex-rs/exec/tests/suite/mcp_required_exit.rs","codex-rs/exec/tests/suite/mod.rs","codex-rs/exec/tests/suite/originator.rs","codex-rs/exec/tests/suite/output_schema.rs","codex-rs/exec/tests/suite/prompt_stdin.rs","codex-rs/exec/tests/suite/resume.rs","codex-rs/exec/tests/suite/server_error_exit.rs","codex-rs/linux-sandbox/src/bwrap.rs","codex-rs/model-provider/src/auth.rs","codex-rs/model-provider/src/maintenance_auth_provider.rs","codex-rs/model-provider/src/maintenance_auth_provider_tests.rs","codex-rs/tools/src/json_schema.rs","codex-rs/tools/src/json_schema_exact.rs","codex-rs/tools/src/json_schema_exact_tests.rs","codex-rs/tools/src/lib.rs"}

def require(value, reason):
    if not value:
        raise ValueError(reason)

def git(root, *args):
    result = subprocess.run(["git", *args], cwd=root, capture_output=True, check=True)
    return result.stdout

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--source", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--verify-applied", action="store_true")
    args = p.parse_args()
    source = args.source.resolve(strict=True)
    output = args.output.resolve()
    require(not output.is_relative_to(source), "evidence must be outside the immutable source tree")
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    manifest = json.loads((HERE / "manifest.json").read_bytes())
    report = {"schema": "hepta.runtime.codex-bound-patch-application.v1",
              "model_requests": 0, "provider_admitted": False, "status": "HOLD",
              "verification_only": args.verify_applied}
    try:
        require(set(item["path"] for item in manifest["files"]) == EXPECTED, "patch scope changed")
        tree = git(source, "rev-parse", "HEAD^{tree}").decode().strip()
        require(tree == manifest["upstream_tree"], "upstream source tree differs")
        rows = []
        for item in git(source, "ls-tree", "-r", "-z", "HEAD").split(bytes([0])):
            if not item:
                continue
            meta, name = item.split(b"\t", 1)
            mode, kind, blob = meta.decode().split()
            path = name.decode("utf-8")
            require(kind == "blob" and mode in ("100644", "100755", "120000"),
                    "unregistered upstream member kind")
            rows.append((path, mode, blob))
        require(len(rows) == manifest["upstream_file_count"], "incomplete upstream tree")
        original_paths = {path for path, _mode, _blob in rows}
        expected_files = {item["path"]: item for item in manifest["files"]}
        observed = set()
        if args.verify_applied:
            # Formatter-created ignored virtualenv/cache files are not Rust
            # source inputs. Every indexed upstream member and every allowed
            # untracked patch member is still checked byte-for-byte below.
            untracked = {item.decode("utf-8") for item in
                         git(source, "ls-files", "--others", "--exclude-standard", "-z").split(bytes([0]))
                         if item}
            require(untracked == EXPECTED - original_paths,
                    "unregistered untracked source after formatter")
            rows.extend((path, "100644", None) for path in sorted(EXPECTED - original_paths))
        else:
            for directory, dirs, names in os.walk(source, followlinks=False):
                parent = Path(directory)
                if parent == source:
                    dirs[:] = [name for name in dirs if name != ".git"]
                    names = [name for name in names if name != ".git"]
                for name in list(dirs):
                    if (parent / name).is_symlink():
                        names.append(name); dirs.remove(name)
                observed.update(str((parent / name).relative_to(source)) for name in names)
            require(observed == {path for path, _mode, _blob in rows}, "source has missing or extra files")
        for path, mode, expected in rows:
            member = source / path
            state = member.lstat()
            if mode == "120000":
                require(stat.S_ISLNK(state.st_mode), "source symlink mode changed")
                require(member.resolve(strict=True).is_relative_to(source), "source symlink escaped")
                raw = os.readlink(member).encode()
            else:
                require(stat.S_ISREG(state.st_mode) and state.st_nlink == 1,
                        "source member is not one ordinary file")
                require(bool(state.st_mode & 0o111) == (mode == "100755"), "source executable mode changed")
                raw = member.read_bytes()
            actual = hashlib.sha1(b"blob " + str(len(raw)).encode() + bytes([0]) + raw).hexdigest()
            if args.verify_applied and path in expected_files:
                item = expected_files[path]
                require(len(raw) == item["bytes"] and sha(raw) == item["sha256"],
                        "formatted patch member differs: " + path)
            else:
                require(actual == expected, "source blob differs: " + path)
        patch = HERE / "stage1.patch"
        if not args.verify_applied:
            git(source, "apply", "--check", "--whitespace=error-all", str(patch))
            git(source, "apply", "--whitespace=error-all", str(patch))
        for item in manifest["files"]:
            raw = (source / item["path"]).read_bytes()
            require(len(raw) == item["bytes"] and sha(raw) == item["sha256"], "applied source differs")
        report.update(status="APPLIED_VERIFIED" if args.verify_applied else "APPLIED",
                      upstream_commit_observed=git(source, "rev-parse", "HEAD").decode().strip(),
                      upstream_tree=tree, verified_upstream_files=len(original_paths), verified_registered_files=len(rows),
                      patch_sha256=sha(patch.read_bytes()), files=manifest["files"])
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        (output / "report.json").write_text(json.dumps(report, sort_keys=True) + "\n")
        print(json.dumps(report, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()
