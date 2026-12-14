#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise the builder's owned process groups with real exit, signal and timeout."""
import argparse
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time


def process_state(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[0]
    except FileNotFoundError:
        return None


def run_case(module, root, name, *, event=None, signum=None, exit_code=0, timeout=3):
    work = root / name
    work.mkdir()
    descendant_path = work / "descendant.pid"
    waiting = event in ("running-signal", "timeout")
    script = "\n".join((
        "import os,time", "from pathlib import Path", "pid=os.fork()",
        "if pid == 0:", "    time.sleep(30)", "    os._exit(0)",
        f"Path({str(descendant_path)!r}).write_text(str(pid))",
        "time.sleep(30)" if waiting else f"os._exit({exit_code})",
    ))
    cancellation = module.Cancellation()
    originals = {"Popen": subprocess.Popen, "waitid": os.waitid, "killpg": os.killpg,
                 "identity": module.command_identity, "wait_exit": module.wait_command_exit}
    children, signals = [], []
    sent = False
    identity_reads = 0
    previous = {number: signal.signal(number, cancellation.request)
                for number in (signal.SIGINT, signal.SIGTERM)}

    class ObservedPopen(originals["Popen"]):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            children.append(self)
            if event == "spawn-signal":
                os.kill(os.getpid(), signum)

        def wait(self, timeout=None):
            nonlocal sent
            result = super().wait(timeout=timeout)
            if event == "reap-signal" and not sent:
                sent = True
                os.kill(os.getpid(), signum)
            return result

    def observe_waitid(*args):
        nonlocal sent
        result = originals["waitid"](*args)
        if result is not None and event == "exited-signal" and not sent:
            sent = True
            os.kill(os.getpid(), signum)
        return result

    def observe_identity(child):
        nonlocal identity_reads
        result = originals["identity"](child)
        identity_reads += 1
        if event == "identity-mismatch" and identity_reads == 2:
            result = dict(result, start_ticks=result["start_ticks"] + 1)
        return result

    def observe_killpg(group, number):
        signals.append({"group": group, "signal": number})
        return originals["killpg"](group, number)

    def observe_wait_exit(child, budget):
        if event == "running-signal":
            until = time.monotonic() + 2
            while not descendant_path.exists() and time.monotonic() < until:
                time.sleep(0.005)
            assert descendant_path.exists(), "probe child did not start"
            os.kill(os.getpid(), signum)
        if event == "unexpected-reap":
            originals["Popen"].wait(child, timeout=budget)
            return
        return originals["wait_exit"](child, budget)

    outcome = {}
    try:
        module.subprocess.Popen = ObservedPopen
        module.os.waitid = observe_waitid
        module.os.killpg = observe_killpg
        module.command_identity = observe_identity
        module.wait_command_exit = observe_wait_exit
        failure = None
        try:
            module.command(work, "tool", [sys.executable, "-I", "-S", "-B", "-c", script],
                           timeout, cancellation)
        except BaseException as error:
            failure = error
        receipt = json.loads((work / "tool.json").read_text())
        descendant = int(descendant_path.read_text()) if descendant_path.exists() else None
        observed_state = process_state(descendant) if descendant is not None else None
        if event in ("identity-mismatch", "unexpected-reap"):
            assert isinstance(failure, ValueError), repr(failure)
            assert not signals, signals
            assert "retirement_error" in receipt
        else:
            assert receipt["returncode"] == (-signal.SIGKILL if waiting or event == "spawn-signal" else exit_code)
            assert len(signals) == 1 and signals[0]["group"] == children[0].pid
            assert children[0].returncode is not None
            # A child may be a zombie waiting for this probe's subreaper; it
            # must have stopped. The probe reaps it before leaving the case.
            until = time.monotonic() + 2
            while descendant is not None and observed_state not in (None, "Z") and time.monotonic() < until:
                time.sleep(0.005)
                observed_state = process_state(descendant)
            assert observed_state in (None, "Z"), observed_state
            assert receipt["cancel_signal"] == signum
            assert receipt["timed_out"] == (event == "timeout")
            if signum is not None:
                assert isinstance(failure, module.BuildCancelled), repr(failure)
            elif event == "timeout":
                assert isinstance(failure, subprocess.TimeoutExpired), repr(failure)
            elif exit_code:
                assert isinstance(failure, subprocess.CalledProcessError), repr(failure)
            else:
                assert failure is None, repr(failure)
        outcome = {"case": name, "passed": True, "failure_type": type(failure).__name__ if failure else None,
                   "receipt": receipt, "group_signals": signals,
                   "descendant_state_before_probe_reap": observed_state}
    finally:
        module.subprocess.Popen = originals["Popen"]
        module.os.waitid = originals["waitid"]
        module.os.killpg = originals["killpg"]
        module.command_identity = originals["identity"]
        module.wait_command_exit = originals["wait_exit"]
        for number, handler in previous.items():
            signal.signal(number, handler)
        # Only this probe's new session is eligible for cleanup. If its leader
        # was deliberately reaped, the recorded live descendant still reserves
        # and identifies that original process group before the probe signals it.
        descendant = int(descendant_path.read_text()) if descendant_path.exists() else None
        for child in children:
            if child.returncode is None or (descendant is not None and process_state(descendant)
                                           and os.getpgid(descendant) == child.pid):
                try:
                    originals["killpg"](child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            originals["Popen"].wait(child, timeout=5)
        if descendant is not None:
            try:
                os.waitpid(descendant, 0)
            except ChildProcessError:
                pass
            assert process_state(descendant) is None, "probe descendant was not retired"
        outcome["probe_cleanup_complete"] = True
    return outcome


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--builder", type=Path,
                        default=Path(__file__).resolve().parents[2] / "scripts/hia_native_ssh_proxy_build.py")
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location("ssh_builder_under_test", args.builder)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "cannot own probe's orphaned descendants")
    with tempfile.TemporaryDirectory(prefix="ssh-builder-ownership-") as directory:
        root = Path(directory)
        cases = [
            ("successful-leader-with-descendant", {}),
            ("failed-leader-with-descendant", {"exit_code": 7}),
            ("signal-after-leader-exit", {"event": "exited-signal", "signum": signal.SIGTERM}),
            ("signal-after-reap", {"event": "reap-signal", "signum": signal.SIGTERM}),
            ("running-term", {"event": "running-signal", "signum": signal.SIGTERM}),
            ("running-int", {"event": "running-signal", "signum": signal.SIGINT}),
            ("spawn-registration-signal", {"event": "spawn-signal", "signum": signal.SIGTERM}),
            ("timeout-keeps-its-classification", {"event": "timeout", "timeout": 0.15}),
            ("birth-identity-mismatch-never-signals", {"event": "identity-mismatch"}),
            ("unexpected-reap-never-signals", {"event": "unexpected-reap"}),
        ]
        results = [run_case(module, root, name, **options) for name, options in cases]
    report = {"schema": "hia.ssh-builder.owned-process-qualification.v1", "passed": True,
              "scope": "builder process ownership; no native compiler or product execution",
              "cases": results}
    if args.evidence:
        args.evidence.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
