# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One cumulative owned release build, three new controls and feature-off check."""
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import stat
import subprocess
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent
STUDY = HERE.parent
ROOT = STUDY.parents[1]
TEST_PREFIX = "mcp::weight_artifact::cohort::renewal_q147::publication_barrier::tests::"
TESTS = [TEST_PREFIX + name for name in (
    "barrier_arm_rejects_scope_and_source_changes",
    "barrier_marker_success_and_io_error_both_hold_without_return",
    "barrier_disarmed_does_not_open_files_or_require_runtime")]


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def pin(path):
    path = Path(path)
    if path.is_symlink():
        raise ValueError("regular complete source/artifact required")
    with path.open("rb") as stream:
        a = os.fstat(stream.fileno())
        if not stat.S_ISREG(a.st_mode) or not 0 <= a.st_size <= 512 << 20:
            raise ValueError("complete file cap")
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        b = os.fstat(stream.fileno())
    identity = lambda x: (x.st_dev, x.st_ino, x.st_size, x.st_mtime_ns, x.st_ctime_ns)
    if identity(a) != identity(b):
        raise ValueError("file changed during whole authentication")
    return dict(bytes=a.st_size, sha256=digest)


def save(path, value):
    raw = encode(value)
    if len(raw) > 2 << 20:
        raise ValueError("bounded qualification metadata")
    with path.open("xb") as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())


def main(output):
    started = time.monotonic()
    output = Path(output)
    output.mkdir(mode=0o700, exist_ok=False)
    plan = json.loads((STUDY / "CONTROL_PLAN.json").read_bytes())
    record = dict(schema="hepta.research.publication-barrier.build-controls.v1", complete=False,
        commands=[], control_results=[], public_controls_attempted=0, public_controls_completed=0,
        release_build_attempts=0, test_build_attempts=0, feature_off_checks_attempted=0,
        original_inputs_opened=0, runtime_service_invocations=0, model_calls=0, solver_calls=0,
        DP_calls=0, private_publication_calls=0, old_controls_repeated=0,
        no_automatic_retry=True, source_commit=os.environ["EXPECTED_SOURCE"])
    sequence = 0

    def observe():
        a, b = (resource.getrusage(k) for k in (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN))
        return dict(worker_self_cpu_seconds=a.ru_utime + a.ru_stime,
            worker_waited_children_cpu_seconds=b.ru_utime + b.ru_stime,
            worker_wall_seconds=time.monotonic() - started)

    def checkpoint():
        nonlocal sequence
        sequence += 1
        record["observed_inclusive_prefix"] = observe()
        save(output / ("PREFIX_%03d.json" % sequence), record)

    def budget():
        cost = observe()
        if (cost["worker_self_cpu_seconds"] + cost["worker_waited_children_cpu_seconds"] >= 2200
                or cost["worker_wall_seconds"] >= 2950):
            raise TimeoutError("cumulative build/control budget exhausted; no later command")
        return 2950 - cost["worker_wall_seconds"]

    def command(name, argv, cap, binary=False):
        timeout = min(cap, budget())
        row = dict(name=name, argv=argv, status="BEFORE_LAUNCH", timeout_seconds=timeout,
            same_owned_process_group=True, new_session=False)
        record["commands"].append(row)
        checkpoint()
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        at = time.monotonic()
        try:
            with (output / (name + ".stdout")).open("xb") as stdout, (output / (name + ".stderr")).open("xb") as stderr:
                child = subprocess.Popen(argv, cwd=ROOT, env=os.environ.copy(), stdin=subprocess.DEVNULL,
                    stdout=stdout, stderr=stderr, start_new_session=False)
                row.update(pid=child.pid, pgid=os.getpgid(child.pid), status="STARTED")
                checkpoint()
                # Timeout ends the worker. Only the outer original P_ALL cleanup
                # owns termination of this entire group, including Cargo children.
                row["returncode"] = child.wait(timeout=timeout)
                row["direct_child_reaped"] = True
                row["status"] = "RETURNED"
        finally:
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            row["waited_child_cpu_seconds"] = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
            row["wall_seconds"] = time.monotonic() - at
            for suffix in ("stdout", "stderr"):
                path = output / (name + "." + suffix)
                # Do not read a possible live writer's file on timeout/unknown.
                if row.get("direct_child_reaped") and path.exists():
                    row[suffix] = pin(path)
                    if not (binary and suffix == "stdout"):
                        print(path.read_text(errors="replace"), end="", flush=True)
            checkpoint()
        budget()
        if row.get("returncode") != 0:
            raise RuntimeError("required command failed: " + name)
        return output / (name + ".stdout")

    def authenticate_sources():
        found = {}
        for name, expected in plan["source_files"].items():
            relative = Path(name)
            if relative.is_absolute() or any(part in (".", "..") for part in relative.parts):
                raise ValueError("relative frozen source path")
            observed = pin(ROOT / relative)
            if observed != expected:
                raise ValueError("frozen source changed: " + name)
            found[name] = observed
        return found

    def retained_elf(messages, name, kind, test, relative, destination):
        rows = [json.loads(line) for line in messages.read_text().splitlines() if line.strip()]
        finished = [r for r in rows if r.get("reason") == "build-finished"]
        choices = [r for r in rows if r.get("reason") == "compiler-artifact"
            and r.get("target", {}).get("name") == name and r.get("target", {}).get("kind") == [kind]
            and bool(r.get("profile", {}).get("test")) is test and r.get("executable")]
        if len(finished) != 1 or finished[0].get("success") is not True or len(choices) != 1:
            raise ValueError("unique complete compiler artifact required")
        path = Path(choices[0]["executable"])
        if path.is_symlink() or not path.is_absolute() or not path.is_relative_to(ROOT / relative):
            raise ValueError("actual compiler artifact outside frozen target")
        if kind == "bin" and path != ROOT / "target/release/hepta-runtime":
            raise ValueError("root release path")
        with path.open("rb") as stream:
            if stream.read(4) != b"\x7fELF" or not os.access(path, os.X_OK):
                raise ValueError("complete executable ELF required")
        expected = pin(path)
        target = output / destination
        with path.open("rb") as src, target.open("xb") as out:
            shutil.copyfileobj(src, out, 1 << 20)
            out.flush()
            os.fsync(out.fileno())
        target.chmod(0o500)
        if pin(target) != expected or pin(path) != expected:
            raise ValueError("whole ELF copied bytes differ")
        return target, dict(pin=expected, compiler_artifact=choices[0], retained_name=destination)

    try:
        if plan["status"] != "FROZEN_FOR_ONE_OFFICIAL_BUILD_AND_THREE_CONTROLS":
            raise ValueError("DRAFT refuses all builds/controls")
        if any(os.environ.get(k) for k in ("HEPTA_RESEARCH_FIXED_B_PUBLICATION_BARRIER_SHA256",
                "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
                "CARGO_TARGET_DIR", "CARGO_BUILD_TARGET")):
            raise ValueError("unfrozen compiler or barrier environment")
        if os.environ.get("CARGO_BUILD_JOBS") != "1" or os.environ.get("CARGO_INCREMENTAL") != "0":
            raise ValueError("fixed serial compiler configuration")
        record["control_plan"] = pin(STUDY / "CONTROL_PLAN.json")
        record["sources_before"] = authenticate_sources()
        if command("source", ["git", "rev-parse", "HEAD"], 10).read_text().strip() != record["source_commit"]:
            raise ValueError("exact official checkout identity")
        record["source_tree"] = command("tree", ["git", "rev-parse", "HEAD^{tree}"], 10).read_text().strip()
        if command("clean_before", ["git", "status", "--porcelain", "--untracked-files=no"], 10).read_bytes():
            raise ValueError("tracked checkout changed")
        source_archive = command("source_archive", ["git", "archive", "--format=tar.gz", "--prefix=source/", "HEAD"], 180, binary=True)
        if source_archive.stat().st_size > 128 << 20:
            raise ValueError("complete source archive cap")
        record["source_archive"] = pin(source_archive)
        command("toolchain", ["rustup", "toolchain", "install", "1.95.0", "--profile", "minimal", "--component", "rustfmt"], 240)
        rustc = command("rustc", ["rustc", "+1.95.0", "--version", "--verbose"], 15).read_text()
        cargo = command("cargo", ["cargo", "+1.95.0", "--version"], 15).read_text()
        if not rustc.startswith("rustc 1.95.0 ") or not cargo.startswith("cargo 1.95.0 "):
            raise ValueError("exact compiler release")
        record["compiler"] = dict(rustc=rustc, cargo=cargo)
        command("fmt", ["cargo", "+1.95.0", "fmt", "--all", "--", "--check"], 120)
        record["release_build_attempts"] = 1
        checkpoint()
        built = command("release", plan["release_argv"], 1800)
        _, record["research_root_elf"] = retained_elf(built, "hepta-runtime", "bin", False,
            "target/release", "research-runtime.elf")
        record["test_build_attempts"] = 1
        checkpoint()
        built = command("test_build", plan["test_build_argv"], 1800)
        executable, record["public_test_elf"] = retained_elf(built, "hepta_runtime", "lib", True,
            "target/debug", "public-controls.elf")
        listing = command("list_tests", [str(executable), "--list", "--format", "terse"], 30).read_text().splitlines()
        if any(listing.count(name + ": test") != 1 for name in TESTS) or plan["exact_tests"] != TESTS:
            raise ValueError("three exact test names in actual ELF required")
        for index, name in enumerate(TESTS):
            if pin(executable) != record["public_test_elf"]["pin"]:
                raise ValueError("test ELF changed")
            record["public_controls_attempted"] += 1
            checkpoint()
            path = command("control_%d" % index, [str(executable), name, "--exact", "--nocapture", "--test-threads=1"], 60)
            text = path.read_text() + (output / ("control_%d.stderr" % index)).read_text()
            summaries = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", text)
            if summaries != [("1", "0", "0")] or name not in text:
                raise ValueError("one actual exact control pass required")
            record["control_results"].append(dict(name=name, passed=1, failed=0, ignored=0))
            record["public_controls_completed"] += 1
            checkpoint()
        record["feature_off_checks_attempted"] = 1
        checkpoint()
        off = command("feature_off", plan["feature_off_argv"], 1200)
        messages = [json.loads(line) for line in off.read_text().splitlines() if line.strip()]
        root = [r for r in messages if r.get("reason") == "compiler-artifact"
            and r.get("target", {}).get("name") == "hepta_runtime" and r.get("target", {}).get("kind") == ["lib"]]
        if len(root) != 1 or "research-fixed-b-publication-barrier" in root[0]["features"]:
            raise ValueError("default production feature check must exclude observer")
        if not any(r.get("reason") == "build-finished" and r.get("success") is True for r in messages):
            raise ValueError("feature-off build did not finish")
        record["feature_off_artifact"] = root[0]
        record["sources_after"] = authenticate_sources()
        if record["sources_before"] != record["sources_after"]:
            raise ValueError("source changed during compilation")
        if command("clean_after", ["git", "status", "--porcelain", "--untracked-files=no"], 10).read_bytes():
            raise ValueError("tracked source changed during compilation")
        budget()
        record["complete"] = True
    except BaseException as error:
        record["error"] = dict(type=type(error).__name__, message=str(error))
        (output / "failure.traceback").write_text(traceback.format_exc())
    finally:
        record["observed_inclusive_prefix"] = observe()
        record["scope"] = "Build and three public source/future controls only; no Runtime service, private inputs or interrupted transaction."
        record["cost_scope"] = "Inclusive worker plus waited commands; outer P_ALL owner adds cleanup, retention and its own CPU. No nested sums."
        save(output / "RESULT.json", record)
    return 0 if record["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
