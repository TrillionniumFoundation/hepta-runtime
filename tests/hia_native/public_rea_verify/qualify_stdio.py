#!/usr/bin/env python3
"""Exercise the actual public REA route over the product's newline JSON-RPC.

The immutable original public Rust corpus supplies all expected business bytes.
Only this harness owns test files, the child process and OS scheduling controls.
It does not call private descriptors or change product code, clocks or budgets.
"""
from __future__ import annotations

import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time
import traceback

PINS = {
    "cases": "85890a7cec16871f0da1a37bb93b2b03f94686ee22363e0adcc47860983139a2",
    "public_oracle": "2cd337881752fcbc6d9cb1087597510429ff21e98562b8ff21899032c9012882",
    "requests": "fca61b619581a2b01e5816bcd83bca673809dda52fbb20911119002457016590",
    "sdk_expected": "02565e178ed2deffac2612385c35c05e72c91cd3fc2fae36fece816a3ee28c59",
}
METHOD = "rea_verify_evidence"
SCHEDULING_ORACLE_PIN = "ef8d986cc33dd692cfa0ee99b3302e2bd35ae3a1e305f3ab6f2b1b967657f8a4"
SCHEDULING_INPUT_PIN = "c9984fd43fe0bc6371835aa490647f8da1c6a7f37e05829d9488107951015324"
FORMAT_PINS = {
    "record1583.jsonl": "908f3f3132ab2dc216c7d740902b200cb963f8382da62346ad22a86553f0662e",
    "sdk58.jsonl": "586596d8fda5bd001a00e5726a1a2a88d15697261b10f3f395632395f3653cbf",
    "whitespace2.jsonl": "a551ed4d9f0af30e3a20c1ef6c27678ef53ead46aa1d3c941b92e8613733feca",
    "report.json": "8d5ca7a34d0d5607cf7c45f9cb72513da924f563f0bf9de88f04b47c19c100fc",
}


def identity(path):
    path = Path(path)
    data = path.read_bytes()
    return {"path": str(path.resolve()), "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(), "mode": oct(path.stat().st_mode & 0o777)}


def json_bytes(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def write_json(path, value):
    Path(path).write_bytes(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8") + b"\n")


def admit(path, kind):
    result = identity(path)
    if result["sha256"] != PINS[kind]:
        raise AssertionError(("immutable input mismatch", kind, result, PINS[kind]))
    return [json.loads(line) for line in Path(path).read_bytes().splitlines()], result


def ensure_bytes(path, data):
    path = Path(path)
    if path.exists():
        if not path.is_file() or path.is_symlink() or path.read_bytes() != data:
            raise AssertionError(("existing test fixture differs", str(path)))
    else:
        path.write_bytes(data)
    return identity(path)


def snapshot(pid):
    base = Path("/proc") / str(pid)
    tids = sorted(int(p.name) for p in (base / "task").iterdir())
    fds = {}
    for entry in (base / "fd").iterdir():
        try:
            fds[entry.name] = os.readlink(entry)
        except FileNotFoundError:
            return None  # Concurrent close; do not call this an idle observation.
    return {"tids": tids, "fds": dict(sorted(fds.items(), key=lambda item: int(item[0])))}


class PublicProcess:
    def __init__(self, executable, output, roots, *, cwd=None):
        self.output = Path(output)
        self.output.mkdir(parents=True, exist_ok=False)
        for name in ("state", "tmp"):
            (self.output / name).mkdir()
        host = {"ssh_target": "uncontacted-workdir-reference", "remote_state_dir": "/unused-state",
                "allowed_read_path_prefixes": ["/read"], "protected_path_prefixes": ["/read/protected"]}
        config = {"state_dir": str(self.output / "state"), "hosts": {"configured": host},
                  "controller_workspace_roots": list(roots)}
        self.config_path = self.output / "runtime-config.json"
        write_json(self.config_path, config)
        self.stdin_log = (self.output / "stdin.bin").open("wb")
        self.stdout_log = (self.output / "stdout.bin").open("wb")
        self.stderr_log = (self.output / "stderr.bin").open("wb")
        self.resource_log = (self.output / "resources.jsonl").open("wb")
        env = dict(os.environ)
        env["HEPTA_RUNTIME_STATE_DIR"] = str(self.output / "state")
        env["TMPDIR"] = str(self.output / "tmp")
        self.started = time.monotonic()
        self.proc = subprocess.Popen(
            [str(Path(executable).resolve()), "--runtime-config", str(self.config_path)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.stderr_log,
            cwd=str(cwd or self.output), env=env, bufsize=0)
        os.set_blocking(self.proc.stdin.fileno(), False)
        os.set_blocking(self.proc.stdout.fileno(), False)
        self.buffer = bytearray()
        self.responses = {}
        self.seen_ids = set()
        self.notifications = []
        self.eof = False
        self.input_closed = False
        self.last_resource = None
        self.max_threads = 0
        self.max_fds = 0
        self.traced = set()
        self.events = []
        self.baseline = None
        self.observation_required = False

    def note(self, kind, **details):
        item = {"elapsed_seconds": time.monotonic() - self.started, "kind": kind, **details}
        self.events.append(item)
        return item

    def sample(self):
        if self.proc.poll() is not None:
            return None
        try:
            value = snapshot(self.proc.pid)
        except FileNotFoundError:
            return None
        except PermissionError:
            # Linux may deny proc access briefly while exec/exit changes the
            # mm credentials. After initialization, observation is mandatory.
            if self.observation_required and self.proc.poll() is None:
                try:
                    self.proc.wait(timeout=0.1)
                except subprocess.TimeoutExpired:
                    raise
                self.note("proc_access_raced_verified_exit", code=self.proc.returncode)
            else:
                self.note("proc_access_during_exec_or_verified_exit", code=self.proc.poll())
            return None
        if value is not None:
            self.max_threads = max(self.max_threads, len(value["tids"]))
            self.max_fds = max(self.max_fds, len(value["fds"]))
            if value != self.last_resource:
                self.resource_log.write(json_bytes({"elapsed_seconds": time.monotonic() - self.started,
                                                    **value}) + b"\n")
                self.resource_log.flush()
                self.last_resource = value
        return value

    def drain(self):
        self.sample()
        if self.eof:
            return
        while True:
            try:
                block = os.read(self.proc.stdout.fileno(), 65536)
            except BlockingIOError:
                break
            if not block:
                self.eof = True
                self.note("stdout_eof")
                break
            self.stdout_log.write(block)
            self.stdout_log.flush()
            self.buffer.extend(block)
            while b"\n" in self.buffer:
                line, _, rest = self.buffer.partition(b"\n")
                self.buffer = bytearray(rest)
                if not line:
                    raise AssertionError("empty public output line")
                value = json.loads(line)
                if not isinstance(value, dict) or value.get("jsonrpc") != "2.0":
                    raise AssertionError(("bad public JSON-RPC", line.hex()))
                if "id" not in value:
                    self.notifications.append(value)
                    continue
                key = value["id"]
                if not isinstance(key, (int, str)) or isinstance(key, bool):
                    raise AssertionError(("invalid response id", key))
                if key in self.seen_ids:
                    raise AssertionError(("duplicate response", key))
                if ("result" in value) == ("error" in value):
                    raise AssertionError(("result/error envelope", value))
                self.seen_ids.add(key)
                self.responses[key] = value

    def pause(self, deadline):
        self.drain()
        if time.monotonic() >= deadline:
            raise TimeoutError({"pid": self.proc.pid, "exit": self.proc.poll(),
                                "pending": list(self.responses), "eof": self.eof,
                                "resources": self.last_resource})
        if self.proc.poll() is not None and not self.responses:
            self.drain()
            raise AssertionError(("public process exited", self.proc.returncode,
                                  (self.output / "stderr.bin").read_bytes().hex()))
        if not self.eof:
            select.select([self.proc.stdout], [], [], min(0.005, max(0, deadline-time.monotonic())))
        else:
            time.sleep(0.001)
        self.sample()

    def send(self, raw):
        if self.input_closed or not raw.endswith(b"\n"):
            raise AssertionError("invalid public send")
        deadline = time.monotonic() + 60
        position = 0
        while position < len(raw):
            self.drain()
            try:
                written = os.write(self.proc.stdin.fileno(), raw[position:])
            except BlockingIOError:
                written = 0
            if written:
                self.stdin_log.write(raw[position:position+written])
                self.stdin_log.flush()
                position += written
            else:
                if time.monotonic() > deadline:
                    raise TimeoutError("public stdin blocked")
                select.select([self.proc.stdout], [self.proc.stdin], [], 0.005)
            self.sample()

    def call(self, request_id, arguments_raw):
        # The original typed-parameter bytes are embedded without reserializing.
        wire = (b'{"jsonrpc":"2.0","id":' + json_bytes(request_id) +
                b',"method":"tools/call","params":{"name":"' + METHOD.encode("ascii") +
                b'","arguments":' + arguments_raw + b'}}\n')
        self.send(wire)

    def receive(self, request_id, seconds=60):
        deadline = time.monotonic() + seconds
        while True:
            self.drain()
            if request_id in self.responses:
                return self.responses.pop(request_id)
            self.pause(deadline)

    def handshake(self):
        self.send(json_bytes({"jsonrpc": "2.0", "id": "initialize", "method": "initialize",
                              "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                                         "clientInfo": {"name": "hia-rea-public-qualification",
                                                        "version": "1"}}}) + b"\n")
        response = self.receive("initialize")
        if "error" in response or not isinstance(response.get("result"), dict):
            raise AssertionError(("initialize refused", response))
        if response["result"].get("protocolVersion") != "2025-03-26":
            raise AssertionError(("original protocol negotiation differs", response))
        self.send(json_bytes({"jsonrpc": "2.0", "method": "notifications/initialized"}) + b"\n")
        self.note("initialized", response=response)
        self.observation_required = True
        self.sample()
        return response

    def idle(self, expected=None, seconds=5):
        deadline = time.monotonic() + seconds
        stable = None
        since = 0.0
        while time.monotonic() < deadline:
            self.drain()
            value = self.sample()
            if value is not None and (expected is None or value == expected):
                if value != stable:
                    stable = value
                    since = time.monotonic()
                elif time.monotonic() - since >= 0.025:
                    return value
            else:
                stable = None
            self.pause(deadline)
        raise AssertionError(("resources did not settle", expected, self.last_resource))

    def close_input(self):
        if not self.input_closed:
            self.proc.stdin.close()
            self.input_closed = True
            self.note("stdin_eof")

    def finish(self, seconds=30):
        self.close_input()
        deadline = time.monotonic() + seconds
        while self.proc.poll() is None:
            self.drain()
            if time.monotonic() >= deadline:
                raise TimeoutError("public process failed to retire after EOF")
            if not self.eof:
                select.select([self.proc.stdout], [], [], 0.005)
            else:
                time.sleep(0.001)
        self.drain()
        if self.proc.returncode != 0 or self.buffer:
            raise AssertionError(("public process terminal failure", self.proc.returncode,
                                  bytes(self.buffer).hex(),
                                  (self.output / "stderr.bin").read_bytes().hex()))
        if self.traced:
            raise AssertionError(("test still owns traced threads", self.traced))
        if Path("/proc") .joinpath(str(self.proc.pid)).exists():
            raise AssertionError("reaped process still has a proc directory")
        return self.note("exited", code=self.proc.returncode, max_threads=self.max_threads,
                         max_fds=self.max_fds)

    def finalize_logs(self):
        for stream in (self.stdin_log, self.stdout_log, self.stderr_log, self.resource_log):
            stream.flush()
            stream.close()
        write_json(self.output / "events.json", self.events)
        result = {"pid": self.proc.pid, "exit_code": self.proc.poll(),
                  "elapsed_seconds": time.monotonic()-self.started,
                  "max_threads": self.max_threads, "max_fds": self.max_fds,
                  "notifications": self.notifications,
                  "unconsumed_response_ids": list(self.responses),
                  "streams": {name: identity(self.output / name)
                              for name in ("stdin.bin", "stdout.bin", "stderr.bin",
                                           "resources.jsonl", "events.json",
                                           "runtime-config.json")}}
        write_json(self.output / "process.json", result)
        return result

    def emergency_cleanup(self):
        for tid in list(self.traced):
            try:
                detach(self, tid)
            except Exception:
                pass
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=10)
        self.note("failed_run_cleanup", signal="SIGKILL" if self.proc.returncode == -9 else None)


def business(response, expected_status, expected_hex):
    if "error" in response:
        raise AssertionError(("unexpected RPC error", response))
    result = response["result"]
    if not isinstance(result, dict):
        raise AssertionError(("result not object", result))
    content = result.get("content")
    if not isinstance(content, list) or len(content) != 1 or not isinstance(content[0], dict):
        raise AssertionError(("expected one original text content", result))
    if content[0].get("type") != "text" or not isinstance(content[0].get("text"), str):
        raise AssertionError(("expected text content", result))
    actual = content[0]["text"].encode("utf-8")
    if result.get("isError", False) is not bool(expected_status):
        raise AssertionError(("business status differs", expected_status, result))
    if actual.hex() != expected_hex:
        raise AssertionError(("business bytes differ", expected_hex, actual.hex(), response))
    return {"status": int(bool(expected_status)), "text_bytes": len(actual),
            "text_sha256": hashlib.sha256(actual).hexdigest()}


def formatted(response, expected):
    if expected["negotiated_protocol"] != "2025-03-26":
        raise AssertionError("original wire oracle negotiated a different protocol")
    wire = json.loads(bytes.fromhex(expected["wire_hex"]))
    if wire.get("jsonrpc") != "2.0" or wire.get(expected["kind"]) != expected["value"]:
        raise AssertionError("actual original SDK transport wire differs from its recorded value")
    if expected["kind"] not in ("result", "error"):
        raise AssertionError("invalid original formatter result kind")
    if json.loads(bytes.fromhex(expected["json_hex"])) != expected["value"]:
        raise AssertionError("original formatter JSON/value differ")
    envelope = {"jsonrpc": "2.0", "id": response["id"], expected["kind"]: expected["value"]}
    if response != envelope:
        raise AssertionError(("complete original public result/error differs", expected, response))
    return {"complete_result_or_error_equal_original": True,
            "original_formatted_sha256": hashlib.sha256(bytes.fromhex(expected["json_hex"])).hexdigest()}


def sdk(response, expected):
    if "result" in response or response.get("error") != expected["error_data"]:
        raise AssertionError(("original SDK ErrorData differs", expected, response))
    return {"error": response["error"]}


# Linux headers: PTRACE_SEIZE=0x4206, PTRACE_INTERRUPT=0x4207,
# PTRACE_DETACH=17. __WALL waits on the actual traced CLONE_THREAD child.
# These are test-only scheduling controls, never a product execution mechanism.
LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.ptrace.argtypes = [ctypes.c_uint, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
LIBC.ptrace.restype = ctypes.c_long
WALL = 0x40000000


def ptrace(request, tid, addr=0, data=0):
    ctypes.set_errno(0)
    result = LIBC.ptrace(request, tid, ctypes.c_void_p(addr), ctypes.c_void_p(data))
    if result == -1:
        value = ctypes.get_errno()
        raise OSError(value, os.strerror(value), "ptrace(%s,%s)" % (hex(request), tid))
    return result


def freeze_new_thread(process, baseline, seconds=10):
    """Stop only a newly created worker using real kernel ptrace, not SIGSTOP."""
    deadline = time.monotonic() + seconds
    initial = set(baseline["tids"])
    while time.monotonic() < deadline:
        process.drain()
        current = process.sample()
        if current is not None:
            candidates = sorted(set(current["tids"])-initial-process.traced, reverse=True)
            for tid in candidates:
                try:
                    ptrace(0x4206, tid)
                except OSError as error:
                    if error.errno == errno.ESRCH:
                        continue
                    raise  # A prohibited scheduling check is a failure, never a skip.
                process.traced.add(tid)
                try:
                    ptrace(0x4207, tid)
                except OSError:
                    detach(process, tid)
                    raise
                while time.monotonic() < deadline:
                    waited, status = os.waitpid(tid, os.WNOHANG | WALL)
                    if waited:
                        if not os.WIFSTOPPED(status):
                            raise AssertionError(("traced thread not stopped", tid, status))
                        process.note("worker_ptrace_stopped", tid=tid, wait_status=status,
                                     proc_status=Path("/proc", str(process.proc.pid), "task",
                                                      str(tid), "status").read_text())
                        return tid
                    process.pause(deadline)
        process.pause(deadline)
    raise AssertionError("no actual REA thread could be stopped")


def detach(process, tid):
    if tid not in process.traced:
        raise AssertionError(("unowned traced thread", tid))
    ptrace(17, tid)
    process.traced.remove(tid)
    process.note("worker_ptrace_detached", tid=tid)


def load_inputs(args, output):
    cases, cases_id = admit(args.original_cases, "cases")
    oracle, oracle_id = admit(args.original_public_oracle, "public_oracle")
    requests, requests_id = admit(args.original_requests, "requests")
    typed_expected, typed_expected_id = admit(args.sdk_public_expected, "sdk_expected")
    records = [row for row in oracle if row["kind"] == "record"]
    params = [row for row in requests if row["kind"] == "params"]
    raw_records = [row for row in requests if row["kind"] == "record"]
    if [len(rows) for rows in (cases, records, raw_records, params, typed_expected)] != [1583, 1583, 1583, 58, 58]:
        raise AssertionError("original input count differs")
    format_ids = []
    format_rows = {}
    for name, digest in FORMAT_PINS.items():
        path = args.format_oracles / name
        ident = identity(path)
        if ident["sha256"] != digest:
            raise AssertionError(("immutable original formatter differs", name, ident))
        format_ids.append(ident)
        if name.endswith(".jsonl"):
            format_rows[name] = [json.loads(line) for line in path.read_bytes().splitlines()]
        else:
            format_report = json.loads(path.read_bytes())
            if (format_report.get("passed") is not True or
                    format_report.get("qa_uses_actual_rmcp_service") is not True or
                    format_report.get("original_result_conversion") is not True or
                    format_report.get("original_initialize_and_negotiated_response_compatibility_executed") is not True):
                raise AssertionError("original SDK service/transport/negotiated formatter was not actually executed")
    args.formatted_records = {}
    args.formatted_params = {}
    for actual, expected_rows, target in ((format_rows["record1583.jsonl"], records, args.formatted_records),
                                          (format_rows["sdk58.jsonl"], typed_expected, args.formatted_params)):
        if len(actual) != len(expected_rows):
            raise AssertionError("original formatter count differs")
        for row, expected in zip(actual, expected_rows):
            key = row["ordinal"]
            if (key, row["label"]) != (expected["ordinal"], expected["label"]) or key in target:
                raise AssertionError("original formatter row identity differs")
            target[key] = row
    padding_format = format_rows["whitespace2.jsonl"]
    if len(padding_format) != 2 or padding_format[1]["label"] != "8388608":
        raise AssertionError("original full padding formatter input differs")
    if padding_format[1]["value"] != args.formatted_records[0]["value"]:
        raise AssertionError("original full padding formatter result differs")
    fixture_root = output / "casefiles"
    fixture_root.mkdir(parents=True, exist_ok=True)
    fixtures = []
    for case, expected, request in zip(cases, records, raw_records):
        if (case["ordinal"], case["label"]) != (expected["ordinal"], expected["label"]) or (
                case["ordinal"], case["label"]) != (request["ordinal"], request["label"]):
            raise AssertionError("original record identity differs")
        data = case["record_json"].encode("utf-8")
        if data != bytes.fromhex(request["payload_hex"]):
            raise AssertionError("original request record bytes differ")
        digest = hashlib.sha256(data).hexdigest()
        if digest != expected["input_sha256"] or len(data) != expected["input_bytes"]:
            raise AssertionError("oracle did not execute these record bytes")
        fixtures.append({**ensure_bytes(fixture_root / (str(case["ordinal"])+".json"), data),
                         "ordinal": case["ordinal"], "label": case["label"]})
    for raw, expected in zip(params, typed_expected):
        data = bytes.fromhex(raw["payload_hex"])
        if (raw["ordinal"], raw["label"]) != (expected["ordinal"], expected["label"]):
            raise AssertionError("original typed identity differs")
        if hashlib.sha256(data).hexdigest() != expected["input_sha256"]:
            raise AssertionError("SDK oracle did not execute these parameter bytes")
        if not isinstance(json.loads(data), dict):
            raise AssertionError("typed corpus is outside original argument Map")
    write_json(output / "inputs.json", {"immutable_inputs": [cases_id, oracle_id, requests_id, typed_expected_id],
                                        "original_public_formatter": format_ids,
                                        "fixtures": fixtures})
    return cases, records, params, typed_expected, fixture_root


def run_corpus(args, output, records, params, typed_expected, fixture_root):
    process = PublicProcess(args.elf, output / "corpus-process", [str(fixture_root)])
    events = []
    try:
        process.handshake()
        first = records[0]
        process.call("warmup", json_bytes({"path": str(fixture_root / (str(first["ordinal"])+".json"))}))
        response = process.receive("warmup")
        business(response, first["result"]["status"], first["result"]["text_hex"])
        formatted(response, args.formatted_records[first["ordinal"]])
        baseline = process.idle()
        process.baseline = baseline
        process.note("resource_baseline", **baseline)
        count = 1 if args.phase == "smoke" else len(records)
        for ordinal, expected in enumerate(records[:count]):
            request_id = "record-%s" % expected["ordinal"]
            process.call(request_id, json_bytes({"path": str(fixture_root / (str(expected["ordinal"])+".json"))}))
            response = process.receive(request_id)
            comparison = business(response, expected["result"]["status"], expected["result"]["text_hex"])
            comparison.update(formatted(response, args.formatted_records[expected["ordinal"]]))
            process.idle(baseline)
            events.append({"kind": "record", "ordinal": expected["ordinal"],
                           "label": expected["label"], **comparison,
                           "resources_equal_baseline": True})
            if ordinal % 100 == 0:
                print(json.dumps({"phase": "records", "done": ordinal+1, "total": count}), flush=True)
        if args.phase != "smoke":
            for raw, expected in zip(params, typed_expected):
                request_id = "params-%s" % raw["ordinal"]
                process.call(request_id, bytes.fromhex(raw["payload_hex"]))
                response = process.receive(request_id)
                if expected["stage"] == "sdk":
                    comparison = sdk(response, expected)
                elif expected["stage"] == "business":
                    comparison = business(response, expected["status"], expected["text_hex"])
                else:
                    raise AssertionError(("unknown original SDK expected stage", expected))
                comparison.update(formatted(response, args.formatted_params[raw["ordinal"]]))
                process.idle(baseline)
                events.append({"kind": "params", "ordinal": raw["ordinal"],
                               "label": raw["label"], "original_stage": expected["stage"],
                               **comparison, "resources_equal_baseline": True})
        if process.responses:
            raise AssertionError(("unexpected public responses", process.responses))
        process.finish()
        write_json(output / "corpus-events.json", events)
        return {"record_count": count, "typed_count": 0 if args.phase == "smoke" else 58,
                "business_bytes_equal_original": True, "resources_equal_baseline": True,
                "process": process.finalize_logs(),
                "events": identity(output / "corpus-events.json")}
    except BaseException:
        process.emergency_cleanup()
        write_json(output / "corpus-failed-events.json", events)
        process.finalize_logs()
        raise


def run_ownership(args, output, cases, records, fixture_root):
    # Padding changes no JSON value. Its exact bytes and its independent Rust
    # oracle receipt are retained separately from the unchanged 1583 corpus.
    seed = cases[0]["record_json"].encode("utf-8")
    original = records[0]["result"]
    if original["status"] != 0:
        raise AssertionError("the pinned scheduling seed must be a public success")
    padding_oracle_identity = identity(args.scheduling_oracle)
    if padding_oracle_identity["sha256"] != SCHEDULING_ORACLE_PIN:
        raise AssertionError("original public padding oracle identity differs")
    padding_oracle = json.loads(args.scheduling_oracle.read_bytes())
    if (padding_oracle.get("passed") is not True or
            padding_oracle.get("original_four_source_modules_unchanged") is not True or
            padding_oracle.get("original_public_verify_evidence_executed") is not True or
            padding_oracle["record0_sha256"] != hashlib.sha256(seed).hexdigest()):
        raise AssertionError("original public padding oracle provenance differs")
    padding_row = [row for row in padding_oracle["rows"] if row["bytes"] == 8*1024*1024]
    if len(padding_row) != 1 or padding_row[0]["result"] != original or padding_row[0]["sha256"] != SCHEDULING_INPUT_PIN:
        raise AssertionError("the padding oracle must equal the complete original seed result")
    padded = seed + b" " * (8*1024*1024-len(seed))
    if hashlib.sha256(padded).hexdigest() != SCHEDULING_INPUT_PIN:
        raise AssertionError("actual scheduling input bytes differ")
    slow_path = fixture_root / "scheduling-8mib.json"
    ensure_bytes(slow_path, padded)
    process = PublicProcess(args.elf, output / "ownership-process", [str(fixture_root)])
    try:
        process.handshake()
        process.call("ownership-warm", json_bytes({"path": str(fixture_root / "0.json")}))
        response = process.receive("ownership-warm")
        business(response, original["status"], original["text_hex"])
        formatted(response, args.formatted_records[0])
        baseline = process.idle()
        process.note("resource_baseline", **baseline)
        # Each pending request keeps a distinct kernel thread and private image
        # loan. Stopping the actual worker makes overlap deterministic.
        tids = []
        for ordinal in range(16):
            process.call("parallel-%s" % ordinal, json_bytes({"path": str(slow_path)}))
            tids.append(freeze_new_thread(process, baseline))
        actual = process.sample()
        if actual is None or len(set(actual["tids"])-set(baseline["tids"])) != 16:
            raise AssertionError(("16 simultaneous actual worker threads required", actual, baseline))
        process.note("sixteen_simultaneous_workers", tids=tids, resources=actual)
        for tid in tids:
            detach(process, tid)
        for ordinal in range(16):
            response = process.receive("parallel-%s" % ordinal, seconds=120)
            business(response, original["status"], original["text_hex"])
            formatted(response, args.formatted_records[0])
        process.idle(baseline)
        process.note("parallel_resources_restored")

        # SDK context cancellation does not destroy this original handler.
        process.call("context-cancel", json_bytes({"path": str(slow_path)}))
        tid = freeze_new_thread(process, baseline)
        process.send(json_bytes({"jsonrpc": "2.0", "method": "notifications/cancelled",
                                 "params": {"requestId": "context-cancel", "reason": "original token semantics"}})+b"\n")
        process.send(json_bytes({"jsonrpc": "2.0", "id": "while-cancelled", "method": "ping"})+b"\n")
        ping = process.receive("while-cancelled")
        if "error" in ping:
            raise AssertionError(("main loop did not service while worker stopped", ping))
        if "context-cancel" in process.responses:
            raise AssertionError("context cancellation fabricated a completed body")
        retained = process.sample()
        if retained is None or tid not in retained["tids"]:
            raise AssertionError("ordinary notification dropped the actual retained worker")
        process.note("notification_retains_actual_worker", tid=tid, resources=retained)
        detach(process, tid)
        process.idle(baseline, seconds=120)
        # Original retained health/registry58 qualification uses this exact
        # boundary: work completes, the cancelled response is discarded, and
        # a subsequent ping still progresses. Notification is not future drop.
        process.send(json_bytes({"jsonrpc": "2.0", "id": "after-cancelled", "method": "ping"})+b"\n")
        after = process.receive("after-cancelled")
        if after != {"jsonrpc": "2.0", "id": "after-cancelled", "result": {}}:
            raise AssertionError(("caller failed to progress after cancelled work", after))
        if "context-cancel" in process.responses:
            raise AssertionError("original cancelled-handler response was not discarded")
        process.note("context_cancel_retains_work_discards_response", cancelled_response_discarded=True)

        # EOF invokes the original drain budget while the actual owned body is
        # still running. The production main loop closes stdout, asks the body
        # to cancel, and must retain mappings until CHILD_CLEARTID completion.
        process.call("eof-owned", json_bytes({"path": str(slow_path)}))
        tid = freeze_new_thread(process, baseline)
        process.close_input()
        deadline = time.monotonic()+15
        while not process.eof:
            process.drain()
            if process.eof:
                break
            process.pause(deadline)
        if process.proc.poll() is not None:
            raise AssertionError("process retired before its stopped owned worker joined")
        if "eof-owned" in process.responses:
            raise AssertionError("stopped body received a fabricated result")
        live = process.sample()
        if live is None or tid not in live["tids"]:
            raise AssertionError("owned worker vanished before resumption")
        process.note("transport_closed_before_actual_owned_join", tid=tid, resources=live)
        detach(process, tid)
        process.finish(seconds=30)
        if "eof-owned" in process.responses:
            raise AssertionError("dropped future published a result after stdout close")
        return {"concurrent_requests": 16, "actual_threads_observed": 16,
                "notification_cancellation_preserves_original_handler": True,
                "cancelled_response_discarded": True,
                "eof_transport_closed_while_owned_thread_retained": True,
                "actual_join_before_natural_exit": True,
                "baseline": baseline, "padding_fixture": identity(slow_path),
                "original_public_padding_oracle": padding_oracle_identity,
                "process": process.finalize_logs()}
    except BaseException:
        process.emergency_cleanup()
        process.finalize_logs()
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, required=True)
    parser.add_argument("--original-cases", type=Path, required=True)
    parser.add_argument("--original-public-oracle", type=Path, required=True)
    parser.add_argument("--original-requests", type=Path, required=True)
    parser.add_argument("--sdk-public-expected", type=Path, required=True)
    parser.add_argument("--scheduling-oracle", type=Path, required=True)
    parser.add_argument("--format-oracles", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--phase", choices=("smoke", "corpus", "all"), default="all")
    args = parser.parse_args(argv)
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=True)
    report = {"schema": "hepta.runtime.rea-verify-public-stdio-qualification.v1",
              "phase": args.phase, "status": "RUNNING", "public_elf": identity(args.elf),
              "test_source": identity(__file__), "python": sys.version,
              "private_descriptor_calls": 0, "emulated_product_results": 0,
              "original_corpus_rewritten": False, "qualified_protocol": "2025-03-26",
              "entire_sdk_qualified": False, "all_136_routes_qualified": False}
    started = time.monotonic()
    try:
        cases, records, params, typed_expected, fixture_root = load_inputs(args, args.output)
        report["corpus"] = run_corpus(args, args.output, records, params, typed_expected, fixture_root)
        if args.phase == "all":
            report["ownership"] = run_ownership(args, args.output, cases, records, fixture_root)
        report["status"] = "PASS"
        report["complete_public_gate"] = args.phase == "all"
    except BaseException as error:
        report["status"] = "FAIL"
        report["complete_public_gate"] = False
        report["failure"] = {"type": type(error).__name__, "message": str(error),
                             "traceback": traceback.format_exc()}
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic()-started
        write_json(args.output / "report.json", report)
        print(json.dumps({"status": report["status"], "phase": args.phase,
                          "complete_public_gate": report.get("complete_public_gate", False),
                          "output": str(args.output)}, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
