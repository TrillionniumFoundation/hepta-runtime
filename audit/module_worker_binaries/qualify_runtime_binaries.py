#!/usr/bin/env python3
"""Bind a format-only successor build to its separate, retained provider tests."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import traceback
import zipfile

ORIGINAL_HEAD = "f1e75edf968b47349fa8f4fcc9af8bfd36296421"
ORIGINAL_TREE = "cc05e51d0f3be04a066dfb26aa0fd168d19cc05c"
RUNTIME_HEAD = "1b600495b38a349059420a9af8f4cfa07b7135fd"
RUNTIME_TREE = "548a7b3e94a30ce1babd1055c311a0b53a6e4b5a"
ORIGINAL_RUN = 50107570171
ORIGINAL_ARTIFACT = 17148918732
ORIGINAL_ZIP_BYTES = 79201
ORIGINAL_ZIP_SHA256 = "efadf77320d661c3f8f99f92f835840dfd1f5b6e6bc0f3f31347b067debf4bbb"
PROVIDER = "src/mcp/hia_provider.rs"
TESTS = "src/mcp/hia_module_producer_tests.rs"
NAMES = (PROVIDER, TESTS, "Cargo.toml", "Cargo.lock",
         "src/mcp/hia_tool_catalog.json", ".github/workflows/hia-module-development.yml")
CONTROL_NAMES = (
    "module_profile_absence_preserves_default_serialization_and_argv",
    "module_profile_binds_fixed_argv_and_original_mutation_key",
    "module_profile_rejects_unknown_missing_and_mixed_authority",
    "module_profile_cannot_be_selected_by_public_tool_arguments",
    "module_terminal_report_must_bind_the_selected_profile",
)
BUILD_COMMAND = ["cargo", "+1.95.0", "build", "--locked", "--bin",
                 "hepta-runtime", "--bin", "hepta-runtime-jobctl"]
BUILD_ENV = {"CARGO_INCREMENTAL": "0", "CARGO_BUILD_JOBS": "1",
             "CARGO_PROFILE_DEV_DEBUG": "0"}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read(path: Path, maximum: int) -> bytes:
    def custody(info: os.stat_result) -> tuple:
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    info = path.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_size <= maximum, str(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        assert custody(os.fstat(stream.fileno())) == custody(info), str(path)
        data = stream.read(maximum + 1)
        assert custody(os.fstat(stream.fileno())) == custody(info), str(path)
    assert len(data) == info.st_size and custody(path.lstat()) == custody(info), str(path)
    return data


def write_json(path: Path, value: object) -> None:
    with path.open("x", encoding="utf-8") as out:
        out.write(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n")


def git(root: Path, *args: str) -> bytes:
    return subprocess.check_output(["git", "-C", str(root), *args])


def source_snapshot(root: Path) -> dict:
    assert git(root, "rev-parse", "HEAD").decode().strip() == RUNTIME_HEAD
    assert git(root, "rev-parse", "HEAD^{tree}").decode().strip() == RUNTIME_TREE
    assert not git(root, "status", "--porcelain"), "runtime checkout changed"
    assert git(root, "rev-parse", "HEAD^").decode().strip() == ORIGINAL_HEAD
    assert git(root, "rev-parse", ORIGINAL_HEAD + "^{tree}").decode().strip() == ORIGINAL_TREE
    changed = git(root, "diff", "--name-only", ORIGINAL_HEAD, RUNTIME_HEAD).decode().splitlines()
    assert sorted(changed) == sorted((PROVIDER, TESTS)), changed
    return {
        "head": RUNTIME_HEAD, "tree": RUNTIME_TREE, "parent": ORIGINAL_HEAD,
        "source_sha256": {name: sha(read(root / name, 8 * 1024 * 1024)) for name in NAMES},
        "tracked_inventory_sha256": sha(git(root, "ls-files", "-s")),
        "only_changed_paths": changed,
    }


def formatter_output(original: dict[str, str], log: str) -> dict[str, str]:
    """Apply only the exact hunks emitted by the original Rust 1.95 rustfmt."""
    chunks = re.split(
        r"^Diff in /home/runner/work/hepta-runtime/hepta-runtime/([^:]+):(\d+):\n",
        log, flags=re.M)
    assert chunks[0] == "" and (len(chunks) - 1) % 3 == 0
    result = dict(original)
    seen = set()
    for offset in range(1, len(chunks), 3):
        name, _number, hunk = chunks[offset:offset + 3]
        assert name in (PROVIDER, TESTS)
        before, after = [], []
        for line in hunk.splitlines(keepends=True):
            assert line[0] in " +-", "unrecognized formatter hunk"
            if line[0] in " -":
                before.append(line[1:])
            if line[0] in " +":
                after.append(line[1:])
        a, b = "".join(before), "".join(after)
        assert result[name].count(a) == 1, name
        result[name] = result[name].replace(a, b, 1)
        seen.add(name)
    assert seen == {PROVIDER, TESTS}
    old, new = "\t\t\t\t})\n\t\t{", "\t\t\t\t}) {"
    assert original[PROVIDER].count(old) == 1
    assert result[PROVIDER] == original[PROVIDER].replace(old, new, 1)
    return result


def admit_original(root: Path, out: Path) -> dict:
    run = json.loads(read(out / "original-run-api.json", 1024 * 1024))
    artifact = json.loads(read(out / "original-artifact-api.json", 1024 * 1024))
    assert type(run["id"]) is int and run["id"] == ORIGINAL_RUN
    assert run["head_sha"] == ORIGINAL_HEAD and run["run_attempt"] == 1
    assert run["status"] == "completed" and run["conclusion"] == "cancelled"
    assert run["event"] == "push"
    assert type(artifact["id"]) is int and artifact["id"] == ORIGINAL_ARTIFACT
    assert artifact["workflow_run"]["id"] == ORIGINAL_RUN
    assert artifact["workflow_run"]["head_sha"] == ORIGINAL_HEAD
    assert artifact["size_in_bytes"] == ORIGINAL_ZIP_BYTES and artifact["expired"] is False
    assert artifact["digest"] == "sha256:" + ORIGINAL_ZIP_SHA256
    packet = read(out / "original-provider-controls.zip", ORIGINAL_ZIP_BYTES)
    assert len(packet) == ORIGINAL_ZIP_BYTES and sha(packet) == ORIGINAL_ZIP_SHA256
    with zipfile.ZipFile(out / "original-provider-controls.zip") as z:
        infos = z.infolist()
        assert len(infos) == 11 and len({info.filename for info in infos}) == 11
        assert sum(info.file_size for info in infos) < 2 * 1024 * 1024
        assert z.testzip() is None
        report_raw = z.read("report.json")
        report = json.loads(report_raw)
        assert report["schema"] == "hepta.audit.module-provider-controls.v1"
        assert report["status"] == "HOLD" and report["binaries"] == {}
        assert report["source_unchanged"] is True
        assert report["actual_mcp_ssh_observed"] is False
        assert report["full_runtime_qualification"] is False
        assert report["outcomes"] == {
            "FORMAT_OUTCOME": "failure", "ALL_FEATURES_OUTCOME": "success",
            "NO_DEFAULT_OUTCOME": "success", "BINARIES_OUTCOME": "cancelled"}
        source = report["source"]
        assert source["head"] == ORIGINAL_HEAD and source["tree"] == ORIGINAL_TREE
        assert set(source["source_sha256"]) == set(NAMES)
        for name in NAMES:
            original = git(root, "show", ORIGINAL_HEAD + ":" + name)
            assert sha(original) == source["source_sha256"][name], name
            if name != ".github/workflows/hia-module-development.yml":
                assert z.read("source/" + name) == original, name
        summaries = {}
        for filename, skipped in (("all-features.log", 2701),
                                  ("no-default-features.log", 2686)):
            raw = z.read(filename)
            text = raw.decode("utf-8")
            match = re.findall(r"Summary \[\s*([0-9.]+)s\] 114 tests run: 114 passed, (\d+) skipped", text)
            assert len(match) == 1 and int(match[0][1]) == skipped
            assert set(report["new_named_controls"][filename]) == set(CONTROL_NAMES)
            for name in CONTROL_NAMES:
                assert report["new_named_controls"][filename][name] is True
                assert any("PASS" in line and name in line for line in text.splitlines())
            summaries[filename] = {
                "passed": 114, "skipped": skipped, "test_seconds": float(match[0][0]),
                "sha256": sha(raw), "new_named_controls": list(CONTROL_NAMES)}
        old = {name: z.read("source/" + name).decode() for name in (PROVIDER, TESTS)}
        fmt = z.read("format.log")
        expected = formatter_output(old, fmt.decode())
        for name in expected:
            assert read(root / name, 1024 * 1024).decode() == expected[name], name
        return {
            "head": ORIGINAL_HEAD, "tree": ORIGINAL_TREE, "run_id": ORIGINAL_RUN,
            "artifact_id": ORIGINAL_ARTIFACT, "artifact_bytes": len(packet),
            "artifact_sha256": sha(packet), "report_sha256": sha(report_raw),
            "format_log_sha256": sha(fmt), "status": "HOLD",
            "outcomes": report["outcomes"], "selected_tests": summaries,
            "original_tests_rerun": False,
            "provider_change_is_exact_one_whitespace_join": True,
            "test_changes_equal_original_formatter_output": True,
            "tests_also_add_formatter_trailing_commas": True,
            "all_other_tracked_blobs_unchanged": True,
            "successor_is_not_original_test_source": True,
        }


def preflight(root: Path, out: Path) -> None:
    source = source_snapshot(root)
    original = admit_original(root, out)
    for name in NAMES:
        dest = out / "source" / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as stream:
            stream.write(read(root / name, 8 * 1024 * 1024))
    report = {
        "schema": "hepta.audit.module-binary-build-preflight.v1",
        "status": "SOURCE_ADMITTED", "source": source,
        "original_provider_controls": original,
        "orchestrator_head": os.environ["GITHUB_SHA"],
        "build_command": BUILD_COMMAND, "build_environment": BUILD_ENV,
        "full_runtime_qualification": False, "actual_mcp_ssh_observed": False}
    write_json(out / "preflight.json", report)
    print(json.dumps(report, sort_keys=True))


def finalize(root: Path, out: Path) -> None:
    before = json.loads(read(out / "preflight.json", 128 * 1024))
    after = source_snapshot(root)
    assert before["source"] == after
    assert all(os.environ[name] == value for name, value in BUILD_ENV.items())
    outcomes = {name: os.environ[name] for name in (
        "ORIGINAL_FETCH_OUTCOME", "ADMISSION_OUTCOME", "TOOLCHAIN_OUTCOME",
        "FORMAT_OUTCOME", "BINARIES_OUTCOME")}
    binaries = {}
    if outcomes["BINARIES_OUTCOME"] == "success":
        with tarfile.open(out / "runtime-debug-binaries.tar", "x", format=tarfile.USTAR_FORMAT) as archive:
            for name in ("hepta-runtime", "hepta-runtime-jobctl"):
                path = root / "target" / "debug" / name
                data = read(path, 1024 * 1024 * 1024)
                assert data[:6] == b"\x7fELF\x02\x01" and data[18:20] == b"\x3e\x00"
                assert path.stat().st_mode & stat.S_IXUSR
                binaries[name] = {"bytes": len(data), "sha256": sha(data), "archive_mode": 448}
                import io
                info = tarfile.TarInfo(name)
                info.size, info.mode, info.mtime = len(data), 0o700, 0
                archive.addfile(info, io.BytesIO(data))
    passed = all(value == "success" for value in outcomes.values()) and len(binaries) == 2
    report = {
        "schema": "hepta.audit.module-binary-build.v1",
        "status": "BINARY_BUILD_PASS" if passed else "HOLD",
        "source": after, "source_unchanged": True,
        "orchestrator_head": before["orchestrator_head"],
        "original_provider_controls": before["original_provider_controls"],
        "outcomes": outcomes, "binaries": binaries,
        "build_command": BUILD_COMMAND, "build_environment": BUILD_ENV,
        "original_tests_rerun": False, "new_source_provider_tests_executed": False,
        "full_runtime_qualification": False, "actual_mcp_ssh_observed": False,
        "copied_binaries_restore_original_process_or_inode_custody": False}
    write_json(out / "report.json", report)
    print(json.dumps(report, sort_keys=True))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("preflight", "finalize"))
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        (preflight if args.action == "preflight" else finalize)(
            args.runtime.resolve(strict=True), args.output.resolve(strict=True))
    except Exception as error:
        failure = args.output / (args.action + "-failure.json")
        if not failure.exists():
            write_json(failure, {"status": "HOLD", "action": args.action,
                                "exception": type(error).__name__, "message": str(error),
                                "traceback": traceback.format_exc()})
        raise


if __name__ == "__main__":
    main()
