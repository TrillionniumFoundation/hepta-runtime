# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""New combined-profile five-graph study; immutable P_ALL process core reused."""
import argparse
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import resource
import stat
import sys
import time

PROCESS_SHA = "1d7f22368b547c8bdf573502e53c019b8f64453de64394904d87de87dbfd9e1a"
ACTUAL = "ORIGINAL_FIVE_GEN0_V2"
PUBLIC = "PUBLIC_OWNER_ONLY_NO_NUMERICS"
SOURCES = {"owner.py", "entry.py", "artifacts.py", "run_study.py", "inputs.py", "compare.py",
           "vendor/owned_process.py", "vendor/numeric.py", "native_once.py", "vendor/state_compare.py",
           "src/main.rs", "Cargo.toml"}
LIMITS = dict(whole_cpu_seconds=60, whole_wall_seconds=120, child_cpu_soft=60,
              child_cpu_hard=65, science_wall_seconds=100, cleanup_wall_seconds=5,
              child_body_wall_seconds=85, archive_bytes=33 << 20)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, expected=None, cap=32 << 20):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= cap:
            raise ValueError("bounded complete regular admission")
        raw = stream.read(cap + 1)
        after = os.fstat(stream.fileno())
    key = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if len(raw) != before.st_size or key(before) != key(after):
        raise ValueError("source changed during admission")
    if expected is not None and dict(bytes=len(raw), sha256=sha(raw)) != expected:
        raise ValueError("whole source pin")
    return raw


def load(path, name, expected):
    read(path, expected, 131072)
    if name in sys.modules:
        raise ValueError("foreign module preload")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    if Path(module.__file__).resolve() != Path(path).resolve():
        raise ValueError("authenticated module origin")
    return module


def wall_upper():
    fields = Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()
    ticks = os.sysconf("SC_CLK_TCK")
    value = time.clock_gettime(time.CLOCK_BOOTTIME) - int(fields[19]) / ticks + 1 / ticks
    if not math.isfinite(value) or value < 0:
        raise ValueError("kernel process start wall")
    return value


def admit(request_path, request_sha, owner_sha):
    here = Path(__file__).resolve().parent
    owner_raw = read(here / "OWNER_PROTOCOL.json", cap=65536)
    if sha(owner_raw) != owner_sha:
        raise ValueError("owner protocol pin")
    owner = json.loads(owner_raw)
    scope = owner["scope"]
    status = "SEALED_FOR_ONE_COMBINED_V2_FIVE_GRAPH_DIAGNOSTIC" if scope == ACTUAL else "PUBLIC_CONTROL_ONLY"
    if scope not in (ACTUAL, PUBLIC) or owner["status"] != status or owner["limits"] != LIMITS:
        raise ValueError("sealed fixed scope and limits")
    expected_names = SOURCES | ({"public_worker.py"} if scope == PUBLIC else set())
    if set(owner["source_files"]) != expected_names:
        raise ValueError("complete executable source closure")
    for name, expected in owner["source_files"].items():
        read(here / name, expected, 131072)
    if owner["source_files"]["vendor/owned_process.py"]["sha256"] != PROCESS_SHA:
        raise ValueError("fixed new P_ALL group supervisor")
    request_raw = read(request_path, cap=65536)
    if sha(request_raw) != request_sha:
        raise ValueError("immutable request pin")
    request = json.loads(request_raw)
    if set(request) != {"schema", "source_root", "owned_root", "original_root", "fma_archive",
                        "terminal_archive", "terminal_owner_final", "terminal_external_wait",
                        "build", "build_source_root", "native", "profile", "numeric_reader"} or request["schema"] != "hepta.combined-v2.owned-request.v1":
        raise ValueError("fixed request fields")
    if Path(request["source_root"]).resolve() != here:
        raise ValueError("source root identity")
    output = Path(request["owned_root"])
    if not output.is_absolute() or any(p.is_symlink() for p in (output, *output.parents)):
        raise ValueError("absolute non-symlinked owned root")
    study_raw = read(here / "STUDY_PROTOCOL.json", owner["study_protocol"], 65536)
    study = json.loads(study_raw)
    if study["scope"] != scope or study["status"] != status or study["source_files"] != owner["source_files"]:
        raise ValueError("study closure and scope")
    program = "run_study.py" if scope == ACTUAL else "public_worker.py"
    if study["program"] != program:
        raise ValueError("fixed program API")
    if scope == ACTUAL:
        for name in ("native", "profile", "numeric_reader", "build"):
            item = request[name]
            if set(item) != {"path", "bytes", "sha256"}:
                raise ValueError("fixed byte input " + name)
            expected = {k:item[k] for k in ("bytes", "sha256")}
            if expected != study["pins"][name]:
                raise ValueError("sealed " + name + " identity")
            read(item["path"], expected)
        if not os.access(request["native"]["path"], os.X_OK):
            raise ValueError("retained native ELF must be executable")
        profile = json.loads(read(request["profile"]["path"], cap=65536))
        if Path("/proc/sys/kernel/random/boot_id").read_text().strip() != profile["boot_id"]:
            raise ValueError("current numeric boot identity")
        if sha(read(Path(sys.executable).resolve())) != profile["numeric_capsule"]["python_executable_sha256"]:
            raise ValueError("actual interpreter ELF")
        build = json.loads(read(request["build"]["path"], study["pins"]["build"], 65536))
        if build["native"] != study["pins"]["native"] or build["description"] != study["binary_binding"]:
            raise ValueError("same built ELF/source description")
        if not 1 <= len(build["source_files"]) <= 64 or build["source_files"] != study["compiled_sources"]:
            raise ValueError("fixed complete compiled source inventory")
        compiled = Path(request["build_source_root"])
        if not compiled.is_absolute() or any(p.is_symlink() for p in (compiled, *compiled.parents)):
            raise ValueError("compiled source root")
        for name, expected in build["source_files"].items():
            relative = Path(name)
            if relative.is_absolute() or ".." in relative.parts or any((compiled / Path(*relative.parts[:i+1])).is_symlink() for i in range(len(relative.parts))):
                raise ValueError("compiled source relative path")
            read(compiled / relative, expected, 1 << 20)
    elif any(request[name] is not None for name in ("native", "profile", "numeric_reader", "original_root", "fma_archive",
             "terminal_archive", "terminal_owner_final", "terminal_external_wait", "build", "build_source_root")):
        raise ValueError("public control must have no original inputs or numeric executable")
    return here, owner, study, request, owner_raw, study_raw, request_raw


def diagnostic(result, study):
    if type(result) is not dict or result.get("study_protocol_sha256") != study:
        return False
    if result.get("scope") == PUBLIC:
        return result.get("complete_diagnostic") is True and result.get("numerical_calls") == 0
    w = result.get("work", {})
    return (result.get("scope") == ACTUAL and result.get("complete_diagnostic") is True
            and result.get("cleanup_certain") is True and result.get("native_child_launch_attempts") == 1
            and result.get("source_and_numeric_gates") is True and len(result.get("comparisons", [])) == 5
            and w.get("reference_cases_authenticated") == 5
            and w.get("native_graph_calls_returned") == 5
            and w.get("native_hidden_forwards") == 2157
            and w.get("native_head_forwards") == 2157
            and w.get("hidden_words_compared") == 105693
            and w.get("raw4_words_compared") == 8628
            and w.get("six_words_compared") == 12942)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("request"); parser.add_argument("request_sha256"); parser.add_argument("owner_protocol_sha256")
    args = parser.parse_args()
    here, owner, study, request, owner_raw, study_raw, request_raw = admit(args.request, args.request_sha256, args.owner_protocol_sha256)
    inherited = resource.getrlimit(resource.RLIMIT_CPU)
    if inherited[1] != resource.RLIM_INFINITY and inherited[1] < 485:
        raise ValueError("supervisor requires inherited CPU hard >=485 before entry lowers60/65")
    if wall_upper() >= 5:
        raise TimeoutError("initial reserve exhausted")
    archive = load(here / "artifacts.py", "_combined_v2_owner_archive", owner["source_files"]["artifacts.py"])
    supervisor = load(here / "vendor/owned_process.py", "_combined_v2_owned_process", owner["source_files"]["vendor/owned_process.py"])
    root = Path(request["owned_root"])
    if owner["scope"] == ACTUAL and os.statvfs(root.parent).f_bavail * os.statvfs(root.parent).f_frsize < 96 << 20:
        raise ValueError("fixed96MiB pre-launch reserve")
    root.mkdir(mode=0o700, exist_ok=False); archive.sync_dir(root.parent)
    identity = (root.stat().st_dev, root.stat().st_ino)
    for name, raw in (("REQUEST.json", request_raw), ("OWNER_PROTOCOL.json", owner_raw), ("STUDY_PROTOCOL.json", study_raw)):
        archive.put(root / name, raw)
    study_sha = sha(study_raw)
    archive.put(root / "CLAIM_BEFORE_FORK.json", archive.encoded(dict(request_sha256=args.request_sha256,
        owner_protocol_sha256=args.owner_protocol_sha256, study_protocol_sha256=study_sha,
        scope=owner["scope"], no_automatic_retry=True, owned_identity=identity)))
    process = result = summary = check = whole = None
    error = None
    def observe_cost():
        own = resource.getrusage(resource.RUSAGE_SELF)
        child = None if process is None else process.get("scientific_cpu_seconds")
        total = None if child is None else own.ru_utime + own.ru_stime + child
        wall = wall_upper()
        return dict(cpu_seconds=total, wall_seconds_upper=wall,
            owner_cpu_cumulative=own.ru_utime + own.ru_stime,
            scope="Cumulative owner CPU plus complete wait4 group CPU, including all input/reference authentication, five actual native graph generations, comparisons and the native child already waited by science; no double-counting inner wait4. No Python H/head/DP.")
    def budget():
        cost = observe_cost()
        total, wall = cost["cpu_seconds"], cost["wall_seconds_upper"]
        if total is None or total > 60 or wall > 120:
            raise TimeoutError("whole owner60CPU/120wall")
        return cost
    try:
        run_wall = 100 if owner["scope"] == ACTUAL else study["public_run_wall_seconds"]
        if not 0 < run_wall <= 100:
            raise ValueError("control may only lower wall")
        _, process = supervisor.supervise([sys.executable, "-B", str(here / "entry.py"),
            args.request, args.request_sha256, args.owner_protocol_sha256], root / "process",
            dict(request_sha256=args.request_sha256, study_protocol_sha256=study_sha, scope=owner["scope"]),
            environment=dict(os.environ), run_wall=run_wall, cleanup_wall=5)
        if not archive.closed(process):
            raise RuntimeError("unknown group: no result or prefix traversal")
        if (root.stat().st_dev, root.stat().st_ino) != identity:
            raise ValueError("owned root changed")
        summary, check = archive.package(root, process, study_sha, budget)
        # Missing RESULT is expected after a timed-out scientific child, not zero work.
        if "attempt/RESULT.json" in summary["members"]:
            result = json.loads(archive.read(root / "attempt/RESULT.json", 2 << 20))
        whole = budget()
    except BaseException as exc:
        error = dict(type=type(exc).__name__, message_sha256=sha(str(exc).encode()))
    normal = (archive.closed(process) and process.get("terminal") == "SUCCEEDED"
              and process.get("child_exit_code") == 0 and check is not None and whole is not None
              and error is None and diagnostic(result, study_sha))
    parity = bool(normal and owner["scope"] == ACTUAL and result.get("all_word_parity") is True)
    final = dict(schema="hepta.combined-v2.owned-final.v1", scope=owner["scope"],
        request_sha256=args.request_sha256, owner_protocol_sha256=args.owner_protocol_sha256,
        study_protocol_sha256=study_sha, original_process_result=process,
        result=None if summary is None else summary["members"].get("attempt/RESULT.json"),
        archive_crosscheck=check, archive=None if summary is None else summary["archive"],
        whole_cost=whole, observed_cost_prefix=observe_cost(), error=error, complete_diagnostic_qualified=normal,
        public_owner_qualified=normal and owner["scope"] == PUBLIC,
        new_combined_v2_five_graph_parity_qualified=parity, historical_strict_five_graph_passes=0,
        old_242_dispatch="UNKNOWN_UNCHANGED", old_kaggle437_dispatch="UNKNOWN_UNCHANGED",
        quality=False, promotion=False, no_automatic_retry=True,
        qualification_requires="Final exit0 plus immutable complete archive and this new source/profile; receipt Boolean alone is insufficient. Final receipt/print are included in the post-write exit budget gate.")
    archive.put(root / "OWNER_FINAL.json", archive.encoded(final))
    print(json.dumps(dict(complete_diagnostic_qualified=normal, new_combined_v2_five_graph_parity_qualified=parity)), flush=True)
    if normal:
        budget()
    return 0 if normal else 1


if __name__ == "__main__":
    raise SystemExit(main())
