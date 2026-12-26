#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Owned private native MCP transport, with no public listener or retry path."""
import importlib.util
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import time

path = Path(__file__).resolve().with_name("mac_runtime_namespace_v4_native.py")
spec = importlib.util.spec_from_file_location("namespace_v4_stdio_adapter", path)
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
N = A.N


class NativeChild:
    """One original subprocess; failed or unknown RPCs are never sent again."""
    def __init__(self, endpoint, *, binary, configuration, evidence, role, deadline):
        N.require(role in ("production", "recovery"), "explicit private native role required")
        N.require(type(deadline) in (int, float) and deadline > time.monotonic(), "live session deadline required")
        self.endpoint = N._endpoint(endpoint)
        self.binary, self.configuration = N.U.P.absolute(binary), N.U.P.absolute(configuration)
        self.evidence, self.role, self.deadline = N.U.P.absolute(evidence), role, deadline
        self.process, self.selector, self.streams = None, None, {}
        self.sequence, self.buffer, self.eof = 0, bytearray(), set()
        self.totals = {"stdin":0,"stdout":0,"stderr":0}
        self.stored = {"stdin":0,"stdout":0,"stderr":0}
        self.discarded = {"stdin":0,"stdout":0,"stderr":0}
        self.closed, self.receipt = False, {"role":role, "cleanup_errors":[], "capture_accounting_complete":True}
        self.pins = {}
        self._pins(initial=True)
        config, _ = N.U.P.snapshot(self.configuration, 1024 * 1024, private=True)
        config = N.U.P.decode(config)
        host = config.get("hosts", {}).get(endpoint["host"], {})
        N.require(config.get("state_dir") == endpoint["controller_state"]["path"]
                  and host.get("ssh_target") == endpoint["ssh_target"]
                  and host.get("remote_state_dir", "").rstrip("/") + "/jobs" == endpoint["remote_job_root"],
                  "private native configuration does not select the original endpoint")
        with N.U.parent(self.evidence) as (fd, name):
            os.mkdir(name, 0o700, dir_fd=fd)
            os.fsync(fd)
        try:
            self.selector = selectors.DefaultSelector()
            for name in ("stdin", "stdout", "stderr"):
                with N.U.parent(self.evidence / (name + ".bin")) as (fd, leaf):
                    descriptor = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
                self.streams[name] = os.fdopen(descriptor, "wb", buffering=0)
            argv = [str(self.binary), "mcp", "--runtime-config", str(self.configuration),
                    "--operator-namespace-role-v4", role, "--path", str(self.evidence)]
            self.receipt.update(argv=argv, endpoint=self.endpoint, started_monotonic_ns=time.monotonic_ns())
            self.process = subprocess.Popen(argv, cwd=self.evidence,
                env={"PATH":"/usr/bin:/bin", "HOME":str(Path.home()), "LANG":"C.UTF-8", "RUST_LOG":"error"},
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True, close_fds=True, bufsize=0)
            self.receipt["pid"] = self.process.pid
            self.receipt["process_group"] = os.getpgid(self.process.pid)
            for name, stream in (("stdout",self.process.stdout),("stderr",self.process.stderr)):
                os.set_blocking(stream.fileno(), False)
                self.selector.register(stream, selectors.EVENT_READ, name)
            os.set_blocking(self.process.stdin.fileno(), False)
            self._pins()
            initialized = self.rpc("initialize", {"protocolVersion":"2025-11-25", "capabilities":{},
                                    "clientInfo":{"name":"hepta-namespace-v4-private", "version":"4"}})
            N.require(type(initialized) is dict and initialized.get("protocolVersion") == "2025-11-25"
                      and type(initialized.get("capabilities")) is dict
                      and type(initialized.get("serverInfo")) is dict,
                      "original MCP initialization contract differs")
            self._send({"jsonrpc":"2.0", "method":"notifications/initialized"}, min(self.deadline,time.monotonic()+10))
        except BaseException as error:
            try:
                self.close()
            except BaseException as cleanup_error:
                if not isinstance(error, Exception):
                    raise error from cleanup_error
                raise
            raise

    def _pins(self, initial=False):
        N._endpoint(self.endpoint)
        for label, path, expected in (("binary",self.binary,self.endpoint["binary_sha256"]),
                                       ("configuration",self.configuration,self.endpoint["config_sha256"])):
            _, identity = N.U.guard(path)
            N.require(identity["sha256"] == expected, "private native image or configuration changed")
            if initial:
                self.pins[label] = identity
            else:
                N.require(identity == self.pins[label], "private native file identity changed")

    def _record(self, name, raw):
        self.totals[name] += len(raw)
        previous = self.stored[name]
        available = max(0, 32 * 1024 * 1024 - previous)
        selected = memoryview(raw)[:available]
        offset, original_error = 0, None
        try:
            while offset < len(selected):
                count = self.streams[name].write(selected[offset:])
                N.require(type(count) is int and 0 < count <= len(selected) - offset,
                          "invalid or incomplete original stream capture write")
                offset += count
        except BaseException as error:
            original_error = error
            self.receipt["capture_incomplete"] = True
            self.receipt.setdefault("capture_errors", []).append({"stream":name,
                "error":type(error).__name__ + ": " + str(error)})
            raise
        finally:
            try:
                # FileIO can fail after storing a prefix. Count actual retained
                # bytes, including that prefix, rather than trusting its return.
                actual = os.fstat(self.streams[name].fileno()).st_size
                N.require(previous <= actual <= previous + len(selected),
                          "original capture file length changed outside its write")
                self.stored[name] = actual
                self.discarded[name] += len(raw) - (actual - previous)
                if self.discarded[name]:
                    self.receipt["capture_incomplete"] = True
                if original_error is None:
                    N.require(actual - previous == offset, "original capture write count differs from stored bytes")
            except BaseException as accounting_error:
                self.receipt["capture_incomplete"] = True
                self.receipt["capture_accounting_complete"] = False
                self.receipt.setdefault("capture_errors", []).append({"stream":name,
                    "error":type(accounting_error).__name__ + ": " + str(accounting_error)})
                if original_error is None:
                    raise

    def _pump(self, deadline, parsing=True):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("private original MCP deadline expired")
        for key, _ in self.selector.select(min(remaining, 0.1)):
            try:
                raw = os.read(key.fileobj.fileno(), 65536)
            except BlockingIOError:
                continue
            if raw:
                self._record(key.data, raw)
                if key.data == "stdout" and parsing:
                    self.buffer.extend(raw)
                    N.require(len(self.buffer) <= N.MAX_MCP_RESPONSE_FRAME + 65536, "bounded native MCP frame exceeded")
            else:
                self.eof.add(key.data)
                self.selector.unregister(key.fileobj)

    def _send(self, value, deadline):
        raw = N.encode(value)
        N.require(len(raw) <= 2 * N.MAX_REQUEST, "bounded original MCP request required")
        offset = 0
        while offset < len(raw):
            if time.monotonic() >= deadline:
                raise TimeoutError("original MCP write deadline expired")
            try:
                count = os.write(self.process.stdin.fileno(), raw[offset:])
            except BlockingIOError:
                self._pump(deadline)
                continue
            N.require(count > 0, "original MCP input closed")
            self._record("stdin", raw[offset:offset+count])
            offset += count

    def rpc(self, method, params, *, deadline=None):
        N.require(not self.closed, "original MCP child is closed")
        if deadline is None:
            deadline = min(self.deadline, time.monotonic() + 30)
        else:
            N.require(type(deadline) in (int, float)
                      and deadline <= min(self.deadline, time.monotonic() + 30),
                      "original MCP call deadline cannot be extended")
        self.sequence += 1
        expected = self.sequence
        self._send({"jsonrpc":"2.0", "id":expected, "method":method, "params":params}, deadline)
        while True:
            while b"\n" in self.buffer:
                line, _, rest = self.buffer.partition(b"\n")
                self.buffer = bytearray(rest)
                N.require(len(line) + 1 <= N.MAX_MCP_RESPONSE_FRAME, "bounded native MCP frame exceeded")
                value = N.U.P.decode(line)
                N.require(type(value) is dict and value.get("jsonrpc") == "2.0", "invalid original MCP frame")
                if "id" not in value:
                    N.require("result" not in value and "error" not in value
                              and type(value.get("method")) is str and value["method"].startswith("notifications/"),
                              "unexpected native MCP message")
                    continue
                N.require(type(value.get("id")) is int and value["id"] == expected and "method" not in value,
                          "cross-request native MCP response or non-integer identifier")
                N.require(("result" in value) != ("error" in value), "native response must contain exactly one result or error")
                if "error" in value:
                    raise RuntimeError("original native MCP request was refused: " + json.dumps(value["error"]))
                N.require("result" in value and not self.receipt.get("capture_incomplete",False),
                          "native response or complete capture unavailable")
                if time.monotonic() >= deadline:
                    raise TimeoutError("original MCP response deadline expired")
                return value["result"]
            N.require(len(self.buffer) < N.MAX_MCP_RESPONSE_FRAME, "bounded native MCP frame exceeded")
            N.require("stdout" not in self.eof, "original native MCP closed before its response")
            self._pump(deadline)

    def call_tool(self, endpoint, method, arguments):
        deadline = min(self.deadline, time.monotonic() + 30)
        N.require(endpoint == self.endpoint, "a child cannot be reused for another original route")
        allowed = {"process_observe_original_v4", "process_status", "process_read", "process_wait"}
        if self.role == "production":
            allowed.add("process_start")
        N.require(method in allowed, "private native transport has a closed tool set")
        try:
            self._pins()
            result = self.rpc("tools/call", {"name":method, "arguments":arguments}, deadline=deadline)
            self._pins()
            N.require(type(result) is dict and result.get("isError") is not True,
                      "original native tool refused the request")
            blocks = result.get("content")
            N.require(type(blocks) is list and len(blocks) == 1 and type(blocks[0]) is dict
                      and blocks[0].get("type") == "text" and type(blocks[0].get("text")) is str,
                      "one original native JSON text result required")
            raw = blocks[0]["text"].encode()
            if method in N.RECOVERY_METHODS:
                N.require(len(raw) <= N.MAX_MANAGEMENT_RESPONSE, "bounded native management response required")
            elif method == "process_start":
                N.require(len(raw) <= N.MAX_COMPACT_RECEIPT, "bounded native binding receipt required")
            else:
                N.require(len(raw) <= N.MAX_NATIVE_OBSERVATION, "bounded native observation required")
            if time.monotonic() >= deadline:
                raise TimeoutError("original MCP call deadline expired")
            return raw
        except BaseException as error:
            # A late reply cannot be consumed as the next operation. Closing this
            # child preserves durable jobs and requires original-route recovery.
            try:
                self.close()
            except BaseException as cleanup_error:
                if not isinstance(error, Exception):
                    raise error from cleanup_error
                raise
            raise

    def _signal_original(self, escalation):
        if self.process.poll() is not None:
            return
        try:
            if os.getpgid(self.process.pid) == self.process.pid:
                os.killpg(self.process.pid, escalation)
            else:
                self.receipt["cleanup_errors"].append("original child left its owned process group")
                self.process.send_signal(escalation)
            self.receipt["termination_assisted"] = True
        except ProcessLookupError:
            pass
        except Exception as error:
            self.receipt["cleanup_errors"].append(type(error).__name__ + ": " + str(error))
            try:
                self.process.send_signal(escalation)
            except ProcessLookupError:
                pass
            except Exception as fallback_error:
                self.receipt["cleanup_errors"].append(type(fallback_error).__name__ + ": " + str(fallback_error))

    def close(self, deadline=None):
        if self.closed:
            return
        self.closed = True
        errors = self.receipt["cleanup_errors"]
        cleanup_deadline = time.monotonic() + 26 if deadline is None else deadline
        try:
            if self.process is not None:
                try:
                    if self.process.stdin is not None and not self.process.stdin.closed:
                        self.process.stdin.close()
                except Exception as error:
                    errors.append(type(error).__name__ + ": " + str(error))
                for seconds, escalation in ((10,None),(10,signal.SIGTERM),(5,signal.SIGKILL)):
                    if escalation is not None:
                        self._signal_original(escalation)
                    end = min(cleanup_deadline, time.monotonic() + seconds)
                    while time.monotonic() < end and (self.process.poll() is None or self.eof != {"stdout","stderr"}):
                        try:
                            self._pump(end, parsing=False)
                        except Exception as error:
                            errors.append(type(error).__name__ + ": " + str(error))
                            break
                    if self.process.poll() is not None and self.eof == {"stdout","stderr"}:
                        break
                try:
                    self.receipt["returncode"] = self.process.wait(timeout=1)
                    self.receipt["wait_confirmed"] = True
                except Exception as error:
                    errors.append(type(error).__name__ + ": " + str(error))
        finally:
            if self.process is not None and not self.receipt.get("wait_confirmed",False):
                self._signal_original(signal.SIGKILL)
                try:
                    self.receipt["returncode"] = self.process.wait(timeout=1)
                    self.receipt["wait_confirmed"] = True
                except Exception as error:
                    errors.append(type(error).__name__ + ": " + str(error))
            self.receipt.update(eof=sorted(self.eof), stream_bytes=self.totals, stored_bytes=self.stored,
                discarded_bytes=self.discarded,
                ended_monotonic_ns=time.monotonic_ns(), new_effects_cancelled=False)
            for stream in self.streams.values():
                try:
                    os.fsync(stream.fileno()); stream.close()
                except Exception as error:
                    errors.append(type(error).__name__ + ": " + str(error))
            if self.process is not None:
                for stream in (self.process.stdout,self.process.stderr):
                    if stream is not None and not stream.closed:
                        stream.close()
            if self.selector is not None:
                self.selector.close()
            self.receipt["clean_natural_eof"] = (self.receipt.get("wait_confirmed") is True
                and self.receipt.get("returncode") == 0 and self.eof == {"stdout","stderr"}
                and not errors and not self.receipt.get("termination_assisted",False)
                and not self.receipt.get("capture_incomplete",False))
            if self.evidence.is_dir():
                N.U.publish(self.evidence, "OWNER_RECEIPT.json", N.encode(self.receipt))
