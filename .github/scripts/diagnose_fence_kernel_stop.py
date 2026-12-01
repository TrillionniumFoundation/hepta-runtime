#!/usr/bin/env python3
"""Diagnose one frozen fixture's wait ordering; never qualifies a product.

Both modes execute the exact retained Rust ELF and unchanged original assertion
body. The second mode delivers two real, owned kernel wait results in the legal
child-stop-before-clone order; it neither fabricates a status nor resumes that
child before the original observer accepts it. All raw observations are kept.
"""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import traceback
import types

BINARY_SHA = "886b535cd106dd7ad446b5393633ecb6b590c52bbb138d8d41a902aeb4696841"
PINS = {
    "fence_kernel_supervisor.py": "150d8be7a1c91918113a73a6656df475dfe39d4940eeefa454e7f55af792a5cd",
    "fence_worker_supervisor.py": "5808ad46ddc3f99c24fc361e42febbda3badf9598ab32bbfd1ccaee087d8785b",
    "effect_fence_test_support.py": "8a19fbb0296be65c4d5c551de4131599ea4a7230751cf58e2a9c6184625d5814",
    "fence_async_support.py": "1fcf1c881834ca8f3fcf1e69b615e94f865c2dd886785a028f3ca97e7afd3aea",
    "effect_fence_async_serial_adapter.py": "39052dc82c80b641eebd17ea29dc1ef6302fefe505b81969c753892cbf8877cd",
    "test_fence_kernel.py": "f5074d555d7054d252ce25d4a1634ab4d0d97469a005c844504103ea536b0ae4",
}
OWNER_SHA = "f0c98246960118e36c2946dd050ccb49351512df0f1cba17d2de8fdc190af2cb"


def pin(path):
    raw = path.read_bytes()
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def write(path, value):
    with path.open("x") as output:
        output.write(json.dumps(value, sort_keys=True, indent=2) + "\n")


def load_exact(path, expected, name):
    raw = path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == expected
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(raw, str(path), "exec"), module.__dict__)
    assert pin(path)["sha256"] == expected
    return module


def sources(args):
    root = args.source.resolve(strict=True)
    folder = root / "tests/hia_native"
    result = {name: pin(folder / name) for name in PINS}
    assert all(result[name]["sha256"] == expected for name, expected in PINS.items())
    assert pin(args.binary)["sha256"] == BINARY_SHA and args.binary.stat().st_size == 1230720
    return root, folder, result


def supervisor(args, original_argv):
    _, folder, admitted = sources(args)
    worker = load_exact(folder / "fence_worker_supervisor.py", PINS["fence_worker_supervisor.py"], "fence_worker_supervisor")
    original = load_exact(folder / "fence_kernel_supervisor.py", PINS["fence_kernel_supervisor.py"], "frozen_fence_kernel_supervisor")
    observation = {"schema": "hepta.runtime.original-kernel-stop-diagnostic.v1",
                   "mode": args.mode, "source": admitted, "binary": pin(args.binary),
                   "waits": [], "exceptions": [], "delayed_clone": None,
                   "qualification": False, "original_source_modified": False}
    real_wait, real_fork = os.waitpid, os.fork
    parent, held, failed, transformed = None, None, False, False

    def event(kind, **values):
        assert len(observation["waits"]) < 8192, "diagnostic wait log bound exceeded"
        observation["waits"].append({"kind": kind, "at_ns": time.monotonic_ns(), **values})

    def own_fork():
        nonlocal parent
        value = real_fork()
        if value > 0:
            assert parent is None
            parent = value
            observation["owned_parent"] = value
        return value

    def observed_wait(wanted, flags):
        nonlocal held, transformed
        if held is not None and not failed:
            result, held = held, None
            event("deliver_held_real_clone", wanted=wanted, flags=flags, pid=result[0], status=result[1])
            return result
        result = real_wait(wanted, flags)
        tid, status = result
        event("actual_wait", wanted=wanted, flags=flags, pid=tid, status=status)
        if (args.mode == "child-stop-first" and not failed and not transformed
                and os.WIFSTOPPED(status) and status >> 16 == 3):
            assert tid == parent and os.WSTOPSIG(status) == signal.SIGTRAP
            child = ctypes.c_ulonglong()
            worker.ptrace(worker.GETEVENTMSG, tid, 0, ctypes.byref(child))
            identity = worker.owned_task_identity(parent, child.value)
            initial = real_wait(child.value, worker.WALL)
            event("actual_initial_wait", wanted=child.value, flags=worker.WALL,
                  pid=initial[0], status=initial[1], identity=list(identity))
            assert initial[0] == child.value and os.WIFSTOPPED(initial[1])
            assert os.WSTOPSIG(initial[1]) == signal.SIGSTOP and initial[1] >> 16 == 0
            assert worker.owned_task_identity(parent, child.value) == identity
            held, transformed = result, True
            observation["delayed_clone"] = {"parent": tid, "status": status,
                                            "child": child.value, "identity": list(identity)}
            event("deliver_real_child_stop_first", pid=initial[0], status=initial[1])
            return initial
        event("deliver_actual_wait", pid=tid, status=status)
        return result

    def trace(frame, kind, value):
        nonlocal failed
        if frame.f_code.co_filename != original.__file__ or frame.f_code.co_name != "main":
            return None
        if kind == "exception":
            failed = True
            assert len(observation["exceptions"]) < 8
            local = frame.f_locals
            selected = {}
            for name in ("pid", "tid", "status", "sig", "event", "fault_count", "partial_done", "op", "value", "item"):
                candidate = local.get(name)
                if candidate is None or isinstance(candidate, (str, int, bool, tuple, dict)):
                    selected[name] = candidate
            selected["live"] = sorted(local.get("live", []))
            observation["exceptions"].append({"line": frame.f_lineno,
                "type": value[0].__name__, "message": str(value[1])[:2000], "locals": selected})
        return trace

    proxy = types.SimpleNamespace(**{name: getattr(os, name) for name in dir(os)})
    proxy.waitpid, proxy.fork = observed_wait, own_fork
    original.os = proxy
    sys.argv = [original.__file__, *original_argv]
    error = None
    try:
        sys.settrace(trace)
        original.main()
    except BaseException as caught:
        error = caught
        traceback.print_exc()
    finally:
        sys.settrace(None)
        observation["returncode"] = 0 if error is None else 1
        observation["transformed_real_wait_order"] = transformed
        observation["held_clone_at_failure"] = list(held) if held is not None else None
        observation["source_after"] = sources(args)[2]
        assert observation["source_after"] == admitted
        write(args.output / "supervisor-observation.json", observation)
    return observation["returncode"]


def case_process(args):
    _, folder, admitted = sources(args)
    os.environ["HIA_FENCE_REFERENCE_BINARY"] = str(args.binary)
    os.environ["HIA_FENCE_REFERENCE_SHA256"] = BINARY_SHA
    os.environ["HIA_FENCE_KERNEL_CORPUS_DIR"] = str(args.output)
    os.environ["HIA_FENCE_KERNEL_BACKEND"] = "original"
    for name in ("effect_fence_test_support", "fence_async_support", "effect_fence_async_serial_adapter",
                 "fence_worker_supervisor", "fence_kernel_supervisor", "test_fence_kernel"):
        module = load_exact(folder / (name + ".py"), PINS[name + ".py"], name)
    original, sessions = module, []

    class CapturedStderr:
        """Preserve exactly the bytes the original reader consumes, transparently."""
        def __init__(self, stream):
            self.stream = stream
            self.capture = (args.output / "supervisor.stderr").open("xb")
            self.complete = False

        @property
        def closed(self):
            return self.stream.closed

        def read(self, size=-1):
            raw = self.stream.read(size)
            self.capture.write(raw)
            self.capture.flush()
            if size < 0 or raw == b"":
                self.complete = True
            return raw

        def close(self):
            try:
                self.stream.close()
            finally:
                self.capture.close()

        def __getattr__(self, name):
            return getattr(self.stream, name)

    def start(session, case, state, env):
        session.executable, session.identity, session.backend = original.executable()
        session.case, session.pending = case, None
        session.report_path = args.output / (case + ".json")
        assert not session.report_path.exists()
        command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--action", "supervisor",
                   "--source", str(args.source), "--binary", str(args.binary), "--output", str(args.output),
                   "--mode", args.mode, "--", "--binary", str(session.executable), "--sha256", session.identity,
                   "--case", case, "--fixture", str(Path(state).parent),
                   "--report", str(session.report_path), "--state-root", str(state)]
        session.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                           stderr=subprocess.PIPE, env=env)
        session.process.stderr = CapturedStderr(session.process.stderr)
        sessions.append(session)

    original.start = start
    failure = None
    try:
        original.KernelTests("test_02_original_syscall_retry_and_drop_rules").exercise("owner_close_eio", 0, 0)
    except BaseException as caught:
        failure = {"type": type(caught).__name__, "message": str(caught)[:4000],
                   "traceback": traceback.format_exc()}
    finally:
        assert len(sessions) == 1
        session = sessions[0]
        if not session.process.stdin.closed:
            session.process.stdin.close()
        code = session.process.wait(timeout=5)
        if not session.process.stderr.closed:
            session.process.stderr.read()
            session.process.stderr.close()
        if not session.process.stdout.closed:
            session.process.stdout.close()
        assert session.process.stderr.complete, "original stderr was closed before complete capture"
        report = json.loads((args.output / "owner_close_eio.json").read_bytes())
        observation = json.loads((args.output / "supervisor-observation.json").read_bytes())
        assert observation["returncode"] == code
        assert observation["source"] == observation["source_after"] == admitted == sources(args)[2]
        write(args.output / "case-diagnostic.json", {"mode": args.mode, "source": admitted,
            "source_after": sources(args)[2], "binary": pin(args.binary), "exercise_exception": failure,
            "original_supervisor_returncode": code, "original_report": report,
            "observation": pin(args.output / "supervisor-observation.json"),
            "stderr": pin(args.output / "supervisor.stderr"), "stderr_capture_complete": True,
            "qualification": False})
    return 0


def collect(args):
    root, _, admitted = sources(args)
    args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    owner_module = load_exact(root / ".github/scripts/hia_native_prepare.py", OWNER_SHA, "fence_diagnostic_owner")
    owner = owner_module.Owner()
    deadline, cases, error = time.monotonic() + 180, [], None
    receipt = {"schema": "hepta.runtime.fence-kernel-bounded-diagnostic.v1", "qualification": False,
               "original_failure_reclassified_as_pass": False, "source": admitted,
               "binary": pin(args.binary), "script": pin(Path(__file__).resolve()),
               "qualification_process_limit_seconds": 180, "cleanup_limit_seconds": 3,
               "cases": cases}
    try:
        for mode in ("observe", "child-stop-first"):
            output = args.output / mode
            output.mkdir(mode=0o700)
            command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--action", "case",
                       "--source", str(args.source), "--binary", str(args.binary), "--output", str(output), "--mode", mode]
            child = owner.launch(mode, command, args.output)
            while child.returncode is None:
                owner.tick()
                if owner.interrupted:
                    raise InterruptedError("diagnostic cancelled")
                if time.monotonic() >= deadline:
                    raise TimeoutError("original 180 second process budget reached")
                time.sleep(0.002)
            owner.tick()
            assert child.returncode == 0 and owner.observed_echild
            case = json.loads((output / "case-diagnostic.json").read_bytes())
            cases.append({"mode": mode, "pid": child.pid, "returncode": child.returncode,
                          "report": case, "receipt": pin(output / "case-diagnostic.json")})
        assert sources(args)[2] == admitted
    except BaseException as caught:
        error = {"type": type(caught).__name__, "message": str(caught), "traceback": traceback.format_exc()}
    finally:
        receipt["quiescent_before_cleanup"] = owner.observed_echild
        try:
            receipt["cleanup"] = owner.cleanup()
        except BaseException as caught:
            receipt["cleanup"] = {"complete": False, "error": repr(caught)}
        receipt["events"] = owner.events
        receipt["interrupted"] = owner.interrupted
        owner.close()
        receipt["error"] = error
        complete = (error is None and receipt["cleanup"].get("complete") is True
                    and receipt["quiescent_before_cleanup"] and receipt["interrupted"] is None)
        receipt["status"] = "DIAGNOSTIC_COMPLETE_NOT_QUALIFICATION" if complete else "DIAGNOSTIC_HOLD"
        write(args.output / "DIAGNOSTIC.json", receipt)
        print(json.dumps({"status": receipt["status"], "cases": len(cases), "error": error}))
    return 0 if complete else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--action", choices=("collect", "case", "supervisor"), default="collect")
    parser.add_argument("--mode", choices=("observe", "child-stop-first"), default="observe")
    original = []
    argv = sys.argv[1:]
    if "--" in argv:
        cut = argv.index("--")
        argv, original = argv[:cut], argv[cut + 1:]
    args = parser.parse_args(argv)
    args.source, args.binary, args.output = args.source.resolve(), args.binary.resolve(), args.output.absolute()
    if args.action == "supervisor":
        assert original
        return supervisor(args, original)
    assert not original
    return case_process(args) if args.action == "case" else collect(args)


if __name__ == "__main__":
    raise SystemExit(main())
