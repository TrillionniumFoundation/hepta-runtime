"""Overlap independent shell checks without sharing reports between workers.

One background lane overlaps the unchanged original Rust build and the long
outcome corpus with the coordinator's native work. Each worker owns its entire
subprocess, original deadline, streams and private receipt. Only the coordinator
appends to the complete report. The workflow's outer process owner handles
cancellation of the complete descendant tree, including new child sessions.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import sys


def progress(event, name, phase, **fields):
    print("HIA_SHELL_CHECK " + json.dumps(
        {"event": event, "name": name, "phase": phase, **fields},
        sort_keys=True, ensure_ascii=True, allow_nan=False), file=sys.stderr, flush=True)


class ShellChecks:
    def __init__(self, output, report, record_check, save_report, env):
        self.output = Path(output)
        self.report = report
        self.record_check = record_check
        self.save_report = save_report
        self.env = dict(env)
        self.pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="hia-shell-independent")
        self.pending = {}
        self.collected = set()
        self.names = set()
        report["independent_check_receipts"] = {}
        report["maximum_check_processes"] = 2

    def execute(self, name, command, timeout, report, path):
        phase = report["phase"]
        progress("start", name, phase, timeout_seconds=timeout)
        try:
            return self.record_check(self.output, report, name=name, command=command,
                                     timeout=timeout, env=self.env, report_path=path)
        finally:
            checks = [row for row in report["checks"] if row["name"] == name]
            detail = ({key: checks[0][key] for key in
                       ("exit_code", "timed_out", "elapsed_seconds", "stdout_bytes", "stderr_bytes")}
                      if len(checks) == 1 else {"execution_receipt_complete": False})
            progress("finish", name, phase, **detail)

    def run(self, name, command, timeout=180):
        if name in self.names:
            raise ValueError("shell check was registered twice: " + name)
        self.names.add(name)
        return self.execute(name, list(command), timeout, self.report, self.output / "result.json")

    def submit(self, name, command, *, timeout=180, phase):
        if name in self.names:
            raise ValueError("shell check was registered twice: " + name)
        self.names.add(name)
        private = {"phase": phase, "checks": []}
        path = self.output / (name + ".execution.json")
        command = list(command)
        future = self.pool.submit(self.execute, name, command, timeout, private, path)
        self.pending[name] = (future, private, path, command, timeout, phase)

    def collect(self, name):
        if name not in self.pending or name in self.collected:
            raise ValueError("shell independent check is missing or already collected: " + name)
        future, private, path, command, timeout, phase = self.pending[name]
        error, completed = None, None
        try:
            completed = future.result()
        except BaseException as exc:
            error = exc
        raw = path.read_bytes()
        if (len(private["checks"]) != 1 or json.loads(raw) != private
                or any(row["name"] == name for row in self.report["checks"])):
            raise ValueError("independent shell execution receipt is incomplete: " + name)
        row = private["checks"][0]
        if (row["name"] != name or row["phase"] != phase or row["command"] != command
                or row["timeout_seconds"] != timeout):
            raise ValueError("independent shell command or deadline changed: " + name)
        self.report["checks"].append(row)
        self.report["independent_check_receipts"][path.name] = hashlib.sha256(raw).hexdigest()
        self.collected.add(name)
        self.save_report(self.output / "result.json", self.report)
        if error is not None:
            raise error
        return completed

    def close(self):
        # Drain every submitted check even when the coordinator has failed.
        # A future cancellation would not terminate its already-running process.
        errors = []
        try:
            for name in self.pending:
                if name not in self.collected:
                    try:
                        self.collect(name)
                    except BaseException as exc:
                        errors.append(type(exc).__name__ + ": " + str(exc))
        finally:
            self.pool.shutdown(wait=True)
        if errors:
            raise RuntimeError("independent shell checks did not all complete: " + "; ".join(errors))
