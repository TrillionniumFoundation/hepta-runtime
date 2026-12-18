#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One initialized MCP session, EOF-first close, and no tool/model calls."""
from pathlib import Path
import hashlib
import importlib.util
import json
import os
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "output-v1"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False, allow_nan=False) + "\n").encode()


def write(name, value):
    with (OUT / name).open("xb") as stream:
        stream.write(encoded(value))
        stream.flush()
        os.fsync(stream.fileno())


def file_pin(path, expected, size=None):
    if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
        raise RuntimeError("expected one regular file: " + str(path))
    data = path.read_bytes()
    if sha(data) != expected or (size is not None and len(data) != size):
        raise RuntimeError("file identity mismatch: " + str(path))
    return data


def observed_file(path):
    info = path.stat()
    return {"path": str(path), "sha256": sha(path.read_bytes()),
            "bytes": info.st_size, "device": info.st_dev, "inode": info.st_ino,
            "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns}


def main():
    # Create-only prevents a second session from overwriting first-attempt evidence.
    OUT.mkdir(mode=0o700)
    started = time.monotonic()
    event_stream = (OUT / "EVENTS.jsonl").open("xb")
    client = None
    module = None
    pinned = None
    identity = None
    binary_before = None
    protocol = None
    protocol_sha = None
    result = {"passed": False, "status": "FAIL",
              "new_tool_calls": 0, "new_actor_calls": 0,
              "new_quality_samples": 0, "new_statistical_slots": 0,
              "hia_compile_calls": 0, "hia_native_calls": 0,
              "model_admission": False, "production_installed": False}
    errors = []

    def event(phase, **fields):
        record = {"phase": phase, "elapsed_seconds": time.monotonic() - started}
        record.update(fields)
        event_stream.write(encoded(record))
        event_stream.flush()
        os.fsync(event_stream.fileno())

    def error(phase, exception):
        errors.append({"phase": phase, "error": repr(exception),
                       "traceback": traceback.format_exc()})
        event("failure", error_phase=phase, error=repr(exception))

    def snapshot():
        process = getattr(client, "p", None)
        reader = getattr(client, "reader", None)
        if process is None:
            return {"process_created": False}
        code = process.poll()
        return {
            "process_created": True, "pid": process.pid,
            "returncode": code, "alive": code is None,
            "process_group": os.getpgid(process.pid) if code is None else None,
            "stdin_closed": process.stdin.closed,
            "stdout_closed": process.stdout.closed,
            "reader_ident": reader.ident if reader is not None else None,
            "reader_alive": reader.is_alive() if reader is not None else None,
            "stderr_log_closed": client.log.closed,
        }

    try:
        event("preflight_started", pid=os.getpid(), parent_pid=os.getppid(),
              process_group=os.getpgrp())
        if len(sys.argv) != 2 or len(sys.argv[1]) != 64:
            raise RuntimeError("supply exactly the reviewed protocol SHA256")
        protocol_sha = sys.argv[1]
        raw_protocol = (ROOT / "PROTOCOL_FOR_REVIEW.json").read_bytes()
        if sha(raw_protocol) != protocol_sha:
            raise RuntimeError("protocol identity mismatch")
        protocol = json.loads(raw_protocol)
        if str(ROOT) != protocol["execution_root"]:
            raise RuntimeError("wrong isolated execution directory")
        for row in protocol["source_pins"]:
            file_pin(ROOT / row["path"], row["sha256"], row["bytes"])
        if Path(sys.executable).resolve() != Path(protocol["python_resolved"]):
            raise RuntimeError("Python executable path mismatch")
        file_pin(Path(protocol["python_resolved"]), protocol["python_sha256"])

        # The already supplied GNU timeout is the supervisor. This code creates
        # no session/group and changes no signal disposition or process limit.
        parent_pid = os.getppid()
        timeout_path = Path(protocol["outer_timeout"]["executable"])
        timeout_exe = Path(os.readlink("/proc/" + str(parent_pid) + "/exe"))
        parent_argv = (Path("/proc") / str(parent_pid) / "cmdline").read_bytes()
        parent_argv = [os.fsdecode(value) for value in parent_argv.split(b"\0") if value]
        expected_argv = [timeout_path.as_posix()] + [
            protocol_sha if arg == "{PROTOCOL_SHA256}" else arg
            for arg in protocol["outer_timeout"]["args"]
        ]
        if timeout_exe.resolve() != timeout_path.resolve() or parent_argv != expected_argv:
            raise RuntimeError("probe must run under the exact frozen timeout command")
        if os.getpgid(parent_pid) != parent_pid or os.getpgrp() != parent_pid:
            raise RuntimeError("probe is not in the isolated timeout process group")
        profile = {
            "python": observed_file(Path(protocol["python_resolved"])),
            "python_version": sys.version,
            "timeout": observed_file(timeout_path.resolve()),
            "timeout_identity_pre_pinned": False,
            "timeout_pid": parent_pid, "timeout_argv": parent_argv,
            "probe_pid": os.getpid(), "process_group": os.getpgrp(),
            "platform": sys.platform,
        }
        write("ACTUAL_PROFILE.json", profile)

        source_binary = Path(protocol["runtime_binary"]["path"])
        data = file_pin(source_binary, protocol["runtime_binary"]["sha256"],
                        protocol["runtime_binary"]["bytes"])
        if data[:4] != b"\x7fELF":
            raise RuntimeError("runtime is not the pinned ELF")
        del data
        config = json.loads((ROOT / "CONFIG_ISOLATED.json").read_bytes())
        if config["state_dir"] != str(OUT / "state"):
            raise RuntimeError("configuration state directory is not isolated")
        if config["controller_workspace_roots"] != [str(ROOT)]:
            raise RuntimeError("configuration workspace root mismatch")
        if config["hosts"]["fixture"]["allow_execute"] or config["hosts"]["fixture"]["allow_write"]:
            raise RuntimeError("fixture host permissions unexpectedly enabled")
        if "weight_cohort_hia" in config:
            raise RuntimeError("this zero-tool probe must not load an HIA route")

        spec = importlib.util.spec_from_file_location("eof_frozen_client", ROOT / "mcp_fixture_client.py")
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load verified client")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        pinned, identity, binary_before = module.pin_binary(source_binary, OUT)
        if identity != protocol["runtime_binary"]["sha256"]:
            raise RuntimeError("isolated executable copy identity mismatch")
        write("EXECUTED_BINARY.json", {
            "source_path": str(source_binary), "executed_path": str(pinned),
            "sha256": identity, "bytes": binary_before.st_size,
            "device": binary_before.st_dev, "inode": binary_before.st_ino,
            "mtime_ns": binary_before.st_mtime_ns, "ctime_ns": binary_before.st_ctime_ns,
        })

        class ObservedMcp(module.Mcp):
            def request(self, method, params):
                if method != "initialize" or self.sequence != 0:
                    raise RuntimeError("only one initialize request is permitted")
                begin = time.monotonic()
                event("initialize_request_started", request_id=self.sequence + 1,
                      method=method, decoded_params=params)
                response = super().request(method, params)
                self.initialize_completed = True
                self.initialize_response = response
                write("INITIALIZE_DECODED.json", {
                    "capture": "decoded initialize result only; not raw stdout bytes",
                    "request_id": self.sequence,
                    "response_id_checked_by_original_client": True,
                    "decoded_result": response,
                    "elapsed_seconds": time.monotonic() - begin,
                })
                event("initialize_response_decoded", request_id=self.sequence)
                return response

            def send(self, value):
                expected_method = ["initialize", "notifications/initialized"]
                if len(self.sent_methods) >= 2 or value.get("method") != expected_method[len(self.sent_methods)]:
                    raise RuntimeError("unexpected outgoing RPC in zero-tool probe")
                event("send_started", decoded_message=value)
                super().send(value)
                self.sent_methods.append(value["method"])
                event("send_completed", method=value["method"])

            def close(self):
                if self.close_attempts != 0:
                    raise RuntimeError("second close attempt is forbidden")
                self.close_attempts += 1
                begin = time.monotonic()
                event("close_started", snapshot=snapshot())
                try:
                    answer = super().close()
                except BaseException as exc:
                    event("close_failed", error=repr(exc), snapshot=snapshot(),
                          close_elapsed_seconds=time.monotonic() - begin)
                    raise
                self.close_result = answer
                self.close_elapsed = time.monotonic() - begin
                write("CLOSE_RESULT.json", {
                    "close_elapsed_seconds": self.close_elapsed,
                    "result": answer, "after": snapshot(),
                })
                event("close_returned", result=answer,
                      close_elapsed_seconds=self.close_elapsed)
                return answer

        # Retain the object even if initialize raises, so partial child identity
        # and the original constructor's single close attempt remain observable.
        client = ObservedMcp.__new__(ObservedMcp)
        client.sent_methods = []
        client.close_attempts = 0
        client.initialize_completed = False
        client.initialize_response = None
        client.close_result = None
        client.close_elapsed = None
        event("session_creation_started")
        client.__init__(pinned, ROOT / "CONFIG_ISOLATED.json", OUT / "MCP.stderr")
        event("session_initialized", snapshot=snapshot())

        before = snapshot()
        write("BEFORE_CLOSE.json", before)
        if not client.initialize_completed or client.sequence != 1:
            raise RuntimeError("initialize did not complete exactly once")
        if client.sent_methods != ["initialize", "notifications/initialized"]:
            raise RuntimeError("unexpected RPC inventory")
        if not before["alive"] or before["stdin_closed"] or not before["reader_alive"]:
            raise RuntimeError("service and reader must still be live before EOF")
        if before["process_group"] != os.getpgrp():
            raise RuntimeError("runtime left the isolated timeout process group")
        answer = client.close()
        required = {
            "stdin_closed": True, "process_returncode": 0,
            "reader_joined": True, "graceful_exit": True,
            "signal_fallback_used": False,
        }
        if answer != required or client.p.poll() != 0 or client.reader.is_alive():
            raise RuntimeError("EOF-first normal-exit criteria not satisfied")
        module.verify_binary(pinned, identity, binary_before)
        file_pin(source_binary, protocol["runtime_binary"]["sha256"],
                 protocol["runtime_binary"]["bytes"])
        result.update(passed=True, status="PASS_PROVISIONAL_CONTROLLER_REQUIRED",
                      initialized_sessions=1, initialize_requests=1,
                      initialized_notifications=1, close_attempts=client.close_attempts,
                      close_result=answer, close_elapsed_seconds=client.close_elapsed,
                      observed_running_before_eof=True,
                      executed_binary_sha256=identity, executed_pid=client.p.pid,
                      captured_stdout="decoded initialize result only; raw stdout was not captured")
    except BaseException as exc:
        error("probe", exc)
    finally:
        if client is not None and getattr(client, "p", None) is not None and client.close_attempts == 0:
            try:
                client.close()
            except BaseException as exc:
                error("close_after_prior_failure", exc)
        if errors:
            result.update(passed=False, status="FAIL", errors=errors)
        result["protocol_sha256"] = protocol_sha
        result["wall_seconds_before_finalization"] = time.monotonic() - started
        result["final_snapshot"] = snapshot()
        result["controller_acceptance_required"] = (
            "Authoritative complete outer job exit 0 AND this result passed. "
            "Any deadline, signal termination, missing result, or nonzero exit is FAIL."
        )
        write("RESULT.json", result)
        event("result_persisted", passed=result["passed"])
        print(json.dumps(result, sort_keys=True, allow_nan=False), flush=True)
        process = getattr(client, "p", None)
        if process is not None and process.poll() is None:
            # If this process exits now, timeout would stop supervising its live
            # child. Keep the already-failed probe owned until child exit or the
            # standard outer group deadline. No new signal handling is installed.
            event("failed_child_still_alive_waiting_under_outer_timeout", pid=process.pid)
            process.wait()
            event("failed_child_later_exited", returncode=process.returncode)
        event_stream.close()
    return 0 if result["passed"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
