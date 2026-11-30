# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One original release ELF, public empty state, no model or remote invocation."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time

from controller_sequence import ControllerSequence, clean_shutdown

ELF_SHA = "0c2e0a4f43d76ae8c2e161c3d6dac9309ed30ef9b0a92be0f9a78100a3878378"
HELPER_SHA = "7c7e504f2227846d6434ba1306454455aea1c3178799def379e5c37f1f54735d"


def write(path, raw):
    with path.open("xb") as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())


def run(runtime, helper_path, out):
    started, cpu = time.monotonic(), time.process_time()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    os.umask(0o077)
    out.mkdir(mode=0o700)
    report = dict(schema="hepta.native-bias.controller-sequence-controls.v1",
                  runtime_sha256=ELF_SHA, helper_sha256=HELPER_SHA,
                  complete=False, model_calls=0, native_graph_calls=0,
                  native_plan_calls=0, native_parameter_edit_calls=0,
                  original_checkpoint_reads=0, production_eligible=False,
                  gates={}, shutdowns=[], new_controller_processes=0)
    sequence = ControllerSequence()
    collision = None
    try:
        raw = runtime.read_bytes()
        if len(raw) != 28166280 or hashlib.sha256(raw).hexdigest() != ELF_SHA:
            raise ValueError("original qualified release ELF")
        helper_raw = helper_path.read_bytes()
        if hashlib.sha256(helper_raw).hexdigest() != HELPER_SHA:
            raise ValueError("original qualified helper")
        spec = importlib.util.spec_from_file_location("qualified_mcp", helper_path)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        for name in ("workspace", "state", "first", "second"):
            (out / name).mkdir(mode=0o700)
        config = dict(state_dir=str(out / "state"),
                      controller_workspace_roots=[str(out / "workspace")],
                      hosts={"denied": dict(ssh_target="never-connect-public-sequence",
                          remote_state_dir=str(out / "no-remote"), allow_execute=False,
                          allow_write=False, allow_pty=False, allow_job_network=False)})
        write(out / "runtime.json", (json.dumps(config) + "\n").encode())
        init = dict(jsonrpc="2.0", id=1, method="initialize", params=dict(
            protocolVersion="2026-07-28", capabilities={},
            clientInfo=dict(name="hepta-public-controller-sequence", version="1")))

        def start(name):
            report["new_controller_processes"] += 1
            current = helper.Mcp(runtime, out / "runtime.json", out / name)
            sequence.append(current)
            current.send(init)
            reply = current.response(1, timeout=15)
            if not isinstance(reply, dict) or "serverInfo" not in reply:
                raise ValueError("actual initialization result")
            current.send(dict(jsonrpc="2.0", method="notifications/initialized", params={}))
            return current

        first = start("first")
        report["new_controller_processes"] += 1
        collision = subprocess.Popen([str(runtime), "mcp", "--runtime-config",
                                      str(out / "runtime.json")], cwd="/", env={},
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE)
        try:
            stdout, stderr = collision.communicate((json.dumps(init) + "\n").encode(), timeout=15)
        except subprocess.TimeoutExpired as error:
            collision.kill()
            stdout, stderr = collision.communicate(timeout=5)
            write(out / "collision.stdout", stdout)
            write(out / "collision.stderr", stderr)
            raise RuntimeError("public lock refusal exceeded deadline") from error
        write(out / "collision.stdout", stdout)
        write(out / "collision.stderr", stderr)
        report["collision"] = dict(exit_code=collision.returncode,
            stdout_bytes=len(stdout), stderr_sha256=hashlib.sha256(stderr).hexdigest(),
            waited=True)
        report["gates"]["concurrent_same_state_refuses_without_initialization"] = (
            collision.returncode != 0 and stdout == b""
            and b"already owned or cannot be locked" in stderr and first.alive())
        before_restart = sequence.close_before_next(first)
        report["gates"]["first_reaped_before_second_controller"] = clean_shutdown(before_restart)
        report["gates"]["repeated_close_reuses_original_receipt"] = sequence.close(first) is before_restart
        second = start("second")
        report["gates"]["same_state_sequential_initialization_succeeds"] = second.alive()
        sequence.close_before_next(second)

        class Uncertain:
            def __init__(self):
                self.calls = 0

            def close(self):
                self.calls += 1
                raise OSError("manufactured close acknowledgement failure")

        uncertain = Uncertain()
        no_restart = ControllerSequence()
        no_restart.append(uncertain)
        refused = False
        try:
            no_restart.close_before_next(uncertain)
        except RuntimeError:
            refused = True
        records = no_restart.close_all()
        report["gates"]["uncertain_close_refuses_next_and_preserves_receipt"] = (
            refused and uncertain.calls == 1 and records[0]["owner_reaped"] is False)
    except BaseException as error:
        report["error"] = dict(type=type(error).__name__,
                               message_sha256=hashlib.sha256(str(error).encode()).hexdigest())
    finally:
        if collision is not None and collision.poll() is None:
            collision.kill()
            collision.communicate(timeout=5)
        report["shutdowns"] = sequence.close_all()
        report["gates"]["two_sequential_owners_cleanly_reaped"] = (
            len(report["shutdowns"]) == 2 and all(map(clean_shutdown, report["shutdowns"])))
        report["complete"] = ("error" not in report and all(report["gates"].values()))
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        report["complete_waited_child_cpu_seconds"] = (
            after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime)
        report["body_cpu_seconds"] = time.process_time() - cpu
        report["body_wall_seconds"] = time.monotonic() - started
        report["process_cpu_seconds"] = time.process_time()
        write(out / "RESULT.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())
    print(json.dumps(report, sort_keys=True))
    return 0 if report["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(),
                         Path(sys.argv[3]).resolve()))
