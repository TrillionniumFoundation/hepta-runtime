#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Create and format the already reviewed isolated compilation closure only."""
import datetime
import difflib
import gzip
import hashlib
import json
import os
from pathlib import Path
import resource
import stat
import subprocess
import sys
import time

ROOT = Path("/home/qian-qi/.local/state/hepta-research/wsp2a7-native-reachability-consumer-20261218-v1")
OLD = Path("/home/qian-qi/.local/state/hepta-research/wsp2a7-native-mcp-hia-route-20261217-v1")
TOOLCHAIN = Path("/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin")
BASE_MANIFEST_SHA = "acbbb2068dc792140671f9e4f38ee49bf00fb4664250051b18099221495421ca"
COMMIT = "c31aac2a88d816ad5d7039446c9b73bc4e1808f5"
OLD_BINARY_SHA = "8d5c471ab81d0336337e0ade23628a1b90f4dc5721a6b3d45210ba27ce149ae2"
sha = lambda b: hashlib.sha256(b).hexdigest()
canon = lambda v: (json.dumps(v, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()

def put(path, value, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    raw = value if isinstance(value, bytes) else canon(value)
    with path.open("xb") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())
    path.chmod(mode)

def read(path, digest=None, size=None):
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
    data = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    assert tuple(getattr(before, k) for k in fields) == tuple(getattr(after, k) for k in fields)
    assert digest is None or sha(data) == digest, str(path)
    assert size is None or len(data) == size, str(path)
    return data

def main():
    os.umask(0o077)
    bundle_raw = sys.stdin.buffer.read(1024 * 1024 + 1)
    assert len(bundle_raw) <= 1024 * 1024
    bundle = json.loads(bundle_raw)
    assert bundle["schema"] == "hepta.weight.reach-consumer.prepare-bundle.v1"
    assert bundle["review_commit"] == COMMIT
    this_source = sys.orig_argv[2].encode()
    assert sha(this_source) == bundle["preparation_source_sha256"]
    assert sha(canon(bundle["git_closure"])) == bundle["git_closure_sha256"]
    source_bytes = {
        path: row["content"].encode()
        for path, row in bundle["overlay"].items()
    }
    assert len(source_bytes) == 7
    for path, data in source_bytes.items():
        row = bundle["overlay"][path]
        assert sha(data) == row["sha256"] and len(data) == row["bytes"]
    original = read(OLD / "SOURCE_MANIFEST_FROZEN.json", BASE_MANIFEST_SHA)
    base = json.loads(original)
    assert len(base["all_source_files"]) == 660
    read(OLD / "build-v2/installed-mcp", OLD_BINARY_SHA)
    ROOT.mkdir(mode=0o700, exist_ok=False)
    put(ROOT / "PREPARATION_SOURCE.py", this_source)
    put(ROOT / "PREPARE_BUNDLE.json", bundle_raw)
    put(ROOT / "GIT_SOURCE_CLOSURE.json", canon(bundle["git_closure"]))
    put(ROOT / "BASE_SOURCE_MANIFEST.original.json", original)
    result = {"passed": False, "review_commit": COMMIT, "compile_calls": 0,
              "native_calls": 0, "model_calls": 0}
    started = time.monotonic()
    try:
        runtime = ROOT / "runtime"
        runtime.mkdir(mode=0o700)
        copied = {}
        for row in base["all_source_files"]:
            path = row["path"]
            assert not Path(path).is_absolute() and ".." not in Path(path).parts
            raw = read(OLD / "runtime" / path, row["sha256"], row["bytes"])
            data = source_bytes.get(path, raw)
            put(runtime / path, data)
            copied[path] = data
        for path, data in source_bytes.items():
            if path not in copied:
                put(runtime / path, data)
                copied[path] = data
        expected = {row["path"]: row for row in bundle["git_closure"]["files"]}
        assert set(expected) == set(copied) - {"INPUT_MANIFEST.json"}
        for path, row in expected.items():
            raw = copied[path]
            git_sha = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            assert len(raw) == row["bytes"] and git_sha == row["git_blob_sha"], path
        put(ROOT / "PRE_FORMAT_SOURCE_MANIFEST.json",
            {"files": [{"path": p, "bytes": len(b), "sha256": sha(b)}
                       for p, b in sorted(copied.items())],
             "review_commit": COMMIT, "git_source_files_verified": len(expected)})
        memory = {line.split(":")[0]: int(line.split()[1])
                  for line in Path("/proc/meminfo").read_text().splitlines()
                  if len(line.split()) >= 2}
        cpus = sorted(os.sched_getaffinity(0))
        preflight = {"available_memory_kib": memory["MemAvailable"],
                     "free_bytes": os.statvfs(ROOT).f_bavail * os.statvfs(ROOT).f_frsize,
                     "available_affinity": cpus,
                     "observed_utc": datetime.datetime.now(datetime.timezone.utc).isoformat()}
        preflight["admitted"] = bool(cpus) and preflight["available_memory_kib"] >= 4 * 1024 * 1024 and preflight["free_bytes"] >= 1 << 30
        put(ROOT / "FORMAT_PREFLIGHT.json", preflight)
        assert preflight["admitted"], preflight
        os.sched_setaffinity(0, {cpus[-1]})
        resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
        resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
        env = os.environ.copy()
        for key in tuple(env):
            if key.startswith("CARGO_") or key.startswith("RUST"):
                env.pop(key)
        env.update(PATH=str(TOOLCHAIN) + ":/usr/bin:/bin",
                   RUSTC=str(TOOLCHAIN / "rustc"), CARGO_NET_OFFLINE="true",
                   CARGO_TERM_COLOR="never", PYTHONDONTWRITEBYTECODE="1")
        version = subprocess.run([str(TOOLCHAIN / "rustfmt"), "--version"],
                                 env=env, capture_output=True, timeout=10)
        put(ROOT / "RUSTFMT_VERSION.stdout", version.stdout)
        put(ROOT / "RUSTFMT_VERSION.stderr", version.stderr)
        assert version.returncode == 0
        rustc = subprocess.run([str(TOOLCHAIN / "rustc"), "--version", "--verbose"],
                               env=env, capture_output=True, timeout=10)
        put(ROOT / "RUSTC_VERSION.stdout", rustc.stdout)
        put(ROOT / "RUSTC_VERSION.stderr", rustc.stderr)
        assert rustc.returncode == 0 and b"release: 1.95.0" in rustc.stdout
        steps = []
        for label, args in [("format", []), ("format-check", ["--", "--check"])]:
            command = [str(TOOLCHAIN / "cargo"), "fmt", "--all"] + args
            with (ROOT / (label + ".stdout")).open("xb") as out, (ROOT / (label + ".stderr")).open("xb") as err:
                child = subprocess.run(command, cwd=runtime, env=env,
                                       stdout=out, stderr=err, timeout=90)
            steps.append({"label": label, "command": command, "exit_code": child.returncode})
            assert child.returncode == 0, label
        after = {path: read(runtime / path) for path in copied}
        changed = sorted(path for path in after if copied[path] != after[path])
        assert set(changed) <= set(source_bytes), changed
        archive = {path: after[path].decode() for path in sorted(source_bytes)}
        put(ROOT / "FORMATTED_SOURCES.json.gz", gzip.compress(canon(archive), mtime=0))
        diff = "".join("".join(difflib.unified_diff(
            copied[path].decode().splitlines(keepends=True),
            after[path].decode().splitlines(keepends=True),
            fromfile="a/" + path, tofile="b/" + path))
            for path in changed)
        put(ROOT / "FORMATTED_DIFF.patch", diff.encode())
        manifest = {"schema": "hepta.weight.reach-consumer.formatted-source.v1",
                    "base_review_commit": COMMIT, "scope": bundle["git_closure"]["scope"],
                    "all_source_files": [{"path": p, "bytes": len(b), "sha256": sha(b)}
                                         for p, b in sorted(after.items())],
                    "format_changed_paths": changed, "compile_calls": 0, "native_calls": 0}
        put(ROOT / "FORMATTED_SOURCE_MANIFEST.json", manifest)
        read(OLD / "build-v2/installed-mcp", OLD_BINARY_SHA)
        result.update(passed=True, steps=steps, git_source_files_verified=len(expected),
                      all_packaged_files=len(after), changed_paths=changed,
                      formatted_source_manifest_sha256=sha(canon(manifest)),
                      formatted_bundle_sha256=sha((ROOT / "FORMATTED_SOURCES.json.gz").read_bytes()),
                      formatted_bundle_bytes=(ROOT / "FORMATTED_SOURCES.json.gz").stat().st_size,
                      old_installed_binary_unchanged=True)
    except BaseException as error:
        import traceback
        result.update(error=repr(error), traceback=traceback.format_exc())
    result["wall_seconds"] = time.monotonic() - started
    put(ROOT / "FORMAT_RESULT.json", result)
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0 if result["passed"] else 3

if __name__ == "__main__":
    raise SystemExit(main())

