#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify a private native macOS installation and its finite public HTTP recovery.

This independent observer uses the existing public request_start/status/result
protocol. It does not install a service, configure SSH, or claim HIA/manager
execution. It never retries an effect after an uncertain response.
"""
import argparse
import base64
import hashlib
import json
import os
import pathlib
import re
import secrets
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.request

PROTOCOL = "2026-07-28"
ID_META = "io.hepta.runtime/request-v8"
ACK_META = "io.hepta.runtime/retention-v8"
MAX_WIRE = 2 * 1024 * 1024
HOST = "mac-readonly-observed"
CORE_COMMIT = "b0a7ad3ff2c01f1f68e4b03461c470bca355343b"
CORE_TREE = "faeef7be357e82266abcccf92058d463ad46eb5e"
FALSE_BOUNDARIES = (
    "system_service_installed", "ssh_authentication_qualified",
    "remote_process_execution_qualified", "linux_manager_qualified",
    "arm_hia_native_read_qualified", "whole_worker_qualified",
    "cross_boot_recovery_qualified", "full_runtime_release_qualified",
    "authenticated_chatgpt_caller_isolation", "automatic_effect_retry",
)

def require(condition, message):
    if not condition:
        raise ValueError(message)

def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def absolute(path):
    p = pathlib.Path(path)
    require(p.is_absolute() and ".." not in p.parts, "absolute non-traversing path required")
    require(p.resolve(strict=False) == p, "symlinked path parent refused")
    return p

def identity(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_uid, st.st_gid,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)

def capture(path, cap=128 * 1024 * 1024, one_link=True):
    path = absolute(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode), "regular file required")
    require(not one_link or before.st_nlink == 1, "single-link file required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        held = os.fstat(fd)
        require(identity(before) == identity(held), "file changed before capture")
        require(held.st_size <= cap, "capture byte bound")
        chunks, remaining = [], held.st_size
        while remaining:
            part = os.read(fd, min(remaining, 1024 * 1024))
            require(bool(part), "short captured file")
            chunks.append(part)
            remaining -= len(part)
        require(os.read(fd, 1) == b"", "captured file grew")
        raw = b"".join(chunks)
        require(identity(held) == identity(os.fstat(fd)) == identity(path.lstat()),
                "captured file changed")
        return raw, {"bytes": len(raw), "sha256": sha(raw),
                     "identity": list(identity(held)), "mode": stat.S_IMODE(held.st_mode)}
    finally:
        os.close(fd)

def write_new(path, raw, mode=0o600):
    path = absolute(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb", closefd=False) as out:
            out.write(raw)
            out.flush()
            os.fsync(fd)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)
    return capture(path)

def git_tree(rows):
    root = {}
    for name, row in rows.items():
        require(isinstance(name, str) and name and "\0" not in name, "source path")
        bits = name.split("/")
        require(all(bit not in ("", ".", "..") for bit in bits), "source traversal")
        node = root
        for bit in bits[:-1]:
            node = node.setdefault(bit, {})
            require(isinstance(node, dict), "source prefix collision")
        require(bits[-1] not in node, "duplicate source leaf")
        require(row["mode"] in ("100644", "100755", "120000"), "source Git mode")
        require(re.fullmatch("[0-9a-f]{40}", row["blob"]) is not None, "source Git blob")
        node[bits[-1]] = (row["mode"], row["blob"])
    def tree(node):
        entries = []
        for name, value in node.items():
            if isinstance(value, dict):
                mode, blob, key = "40000", tree(value), name.encode() + b"/"
            else:
                mode, blob = value
                key = name.encode()
            entries.append((key, mode.encode() + b" " + name.encode() + b"\0" + bytes.fromhex(blob)))
        payload = b"".join(value for _, value in sorted(entries))
        return hashlib.sha1(b"tree " + str(len(payload)).encode() + b"\0" + payload).hexdigest()
    return tree(root)

def source_snapshot(root, rows_path, rows_sha256, expected_tree):
    root, rows_path = absolute(root), absolute(rows_path)
    manifest_raw, manifest_pin = capture(rows_path, 16 * 1024 * 1024)
    require(manifest_pin["sha256"] == rows_sha256, "source manifest pin")
    rows = json.loads(manifest_raw)
    require(type(rows) is dict and bool(rows), "source manifest mapping")
    require(git_tree(rows) == expected_tree, "complete source Git tree")
    result = {}
    for name, row in sorted(rows.items()):
        path = root / name
        require(type(row["bytes"]) is int and row["bytes"] >= 0, "source extent")
        if row["mode"] == "120000":
            before = path.lstat()
            require(stat.S_ISLNK(before.st_mode), "source link mode")
            raw = os.fsencode(os.readlink(path))
            require(identity(before) == identity(path.lstat()), "source link changed")
            captured_identity = list(identity(before))
        else:
            raw, current = capture(path)
            require(bool(current["mode"] & 0o111) == (row["mode"] == "100755"),
                    "source executable bit")
            captured_identity = current["identity"]
        require(len(raw) == row["bytes"] and sha(raw) == row["sha256"], "source bytes changed: " + name)
        require(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == row["blob"],
                "source blob changed: " + name)
        result[name] = {**row, "identity": captured_identity}
    require(capture(rows_path, 16 * 1024 * 1024)[1] == manifest_pin, "source manifest changed")
    return {"tree": expected_tree, "files": len(result), "bytes": sum(v["bytes"] for v in result.values()),
            "rows": result, "manifest": manifest_pin}

def macho_arm64(raw):
    require(len(raw) >= 32, "short Mach-O")
    magic, cpu, subtype, kind, ncmds, sizeofcmds, flags, reserved = struct.unpack_from("<8I", raw)
    require(magic == 0xfeedfacf and cpu == 0x0100000c and kind == 2, "native arm64 Mach-O executable required")
    require(ncmds > 0 and sizeofcmds <= len(raw) - 32 and reserved == 0, "Mach-O command extent")
    pos = 32
    for _ in range(ncmds):
        require(pos + 8 <= 32 + sizeofcmds, "Mach-O command truncated")
        _, size = struct.unpack_from("<2I", raw, pos)
        require(size >= 8 and size % 8 == 0 and pos + size <= 32 + sizeofcmds, "Mach-O command size")
        pos += size
    require(pos == 32 + sizeofcmds, "Mach-O command count")
    return {"format": "mach-o-64", "cpu_type": cpu, "cpu_subtype": subtype,
            "file_type": kind, "commands": ncmds, "flags": flags, "bytes": len(raw), "sha256": sha(raw)}

def result_text(raw):
    require(isinstance(raw, dict), "native tool result object")
    texts = [item["text"] for item in raw.get("content", []) if item.get("type") == "text"]
    require(len(texts) == 1, "one native result text")
    return json.loads(texts[0])

def request_identity(raw):
    value = raw["_meta"][ID_META]
    require(set(value) == {"request_id", "automatic_retry", "delivery_proven"}, "request identity shape")
    require(re.fullmatch("[0-9a-f]{64}", value["request_id"]) is not None, "request id")
    require(value["automatic_retry"] is False and value["delivery_proven"] is False,
            "request identity limits")
    return value["request_id"]

def decode_reply(raw, serial):
    require(len(raw) <= MAX_WIRE, "MCP response byte bound")
    text = raw.decode()
    events = [json.loads(line[5:].strip()) for line in text.splitlines()
              if line.startswith("data:") and line[5:].strip()]
    reply = events[-1] if events else json.loads(text)
    require(reply.get("id") == serial, "MCP response request identity")
    if "error" in reply:
        raise RuntimeError(reply["error"])
    return reply["result"]

def read_response(response, partial, deadline):
    """Keep every observed byte even if the original transport fails later."""
    while True:
        remaining = deadline - time.monotonic()
        require(remaining > 0, "absolute MCP response deadline")
        stream = getattr(response, "fp", None)
        raw = getattr(stream, "raw", None)
        sock = getattr(raw, "_sock", None)
        if sock is not None:
            sock.settimeout(remaining)
        part = response.read1(min(65536, MAX_WIRE + 1 - len(partial)))
        if not part:
            return bytes(partial)
        partial.extend(part)
        require(len(partial) <= MAX_WIRE, "MCP response byte bound")

class Client:
    def __init__(self, url, token, evidence, name):
        self.url, self.token, self.evidence, self.name = url, token, evidence, name
        self.session, self.serial, self.protocol = None, 0, PROTOCOL
        value = self.rpc("initialize", {"protocolVersion": PROTOCOL, "capabilities": {},
                                     "clientInfo": {"name": "hepta-macos-private-install", "version": "1"}})
        self.protocol = value["protocolVersion"]
        require(self.protocol in {PROTOCOL, "2025-06-18", "2025-11-25"}, "MCP protocol")
        self.rpc("notifications/initialized", {}, notify=True)

    def rpc(self, method, params, notify=False):
        self.serial += 1
        params = json.loads(json.dumps(params))
        if not notify and method != "initialize" and self.protocol == PROTOCOL:
            params.setdefault("_meta", {}).update({
                "io.modelcontextprotocol/protocolVersion": PROTOCOL,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {"name": "hepta-macos-private-install", "version": "1"},
            })
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notify:
            message["id"] = self.serial
        raw_request = canonical(message)
        stem = self.name + "-" + str(self.serial).zfill(4)
        write_new(self.evidence / (stem + ".request.json"), raw_request)
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                   "X-Hepta-Runtime-Token": self.token, "MCP-Protocol-Version": self.protocol}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        response_raw, response_info, primary = b"", {}, None
        partial_response = bytearray()
        response_deadline = time.monotonic() + 25
        try:
            with urllib.request.urlopen(urllib.request.Request(self.url, data=raw_request, headers=headers),
                                        timeout=25) as response:
                self.session = response.headers.get("Mcp-Session-Id", self.session)
                response_raw = read_response(response, partial_response, response_deadline)
                response_info = {"status": response.status, "content_type": response.headers.get("Content-Type"),
                                 "bytes": len(response_raw), "sha256": sha(response_raw)}
            require(len(response_raw) <= MAX_WIRE, "MCP response byte bound")
        except BaseException as error:
            primary = error
            response_raw = bytes(partial_response)
            if isinstance(error, urllib.error.HTTPError):
                try:
                    response_raw = read_response(error, partial_response, response_deadline)
                except BaseException as read_error:
                    error.add_note("partial HTTP error response: " + repr(read_error))
                    response_raw = bytes(partial_response)
                response_info = {"status": error.code, "bytes": len(response_raw), "sha256": sha(response_raw)}
            raise
        finally:
            errors = []
            for path, raw in [(self.evidence / (stem + ".response.bin"), response_raw),
                              (self.evidence / (stem + ".transport.json"), canonical(response_info))]:
                try:
                    write_new(path, raw)
                except BaseException as error:
                    errors.append(error)
            if errors:
                if primary is not None:
                    for error in errors:
                        primary.add_note("MCP evidence: " + repr(error))
                else:
                    raise errors[0]
        return None if notify else decode_reply(response_raw, self.serial)

    def raw_call(self, name, arguments):
        return self.rpc("tools/call", {"name": name, "arguments": arguments})

    def call(self, name, arguments):
        raw = self.raw_call(name, arguments)
        require(raw.get("isError") is not True, "native public tool refused: " + name)
        return result_text(raw)

def denied(client, name, arguments):
    try:
        raw = client.raw_call(name, arguments)
    except RuntimeError as error:
        require(isinstance(error.args[0], dict) and "code" in error.args[0], "unexpected exception")
        return {"boundary": "jsonrpc_error"}
    require(raw.get("isError") is True, "expected public refusal")
    return {"boundary": "tool_error", "response_sha256": sha(canonical(raw))}

class Controller:
    def __init__(self, binary, workspace, config, tokenfile, env, evidence):
        self.binary, self.workspace, self.config, self.tokenfile = binary, workspace, config, tokenfile
        self.env, self.evidence, self.children, self.child, self.records = env, evidence, [], None, []

    def start(self):
        require(self.child is None or self.child.poll() is not None, "old controller still active")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        index = len(self.children)
        out = self.evidence / ("controller-" + str(index) + ".stdout")
        err = self.evidence / ("controller-" + str(index) + ".stderr")
        argv = [str(self.binary), "mcp", "--path", str(self.workspace), "--bind", "127.0.0.1:" + str(port),
                "--runtime-config", str(self.config), "--auth-token-file", str(self.tokenfile)]
        with out.open("xb") as stdout, err.open("xb") as stderr:
            self.child = subprocess.Popen(argv, env=self.env, stdin=subprocess.DEVNULL,
                                          stdout=stdout, stderr=stderr)
        self.children.append(self.child)
        row = {"pid": self.child.pid, "argv": argv, "stdout": str(out), "stderr": str(err),
               "started_monotonic_ns": time.monotonic_ns()}
        self.records.append(row)
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            require(self.child.poll() is None, "controller exited before listener")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.2):
                    break
            except OSError:
                time.sleep(.025)
        else:
            raise TimeoutError("private controller listener deadline")
        require(self.child.poll() is None, "controller exited at listener")
        return Client("http://127.0.0.1:" + str(port) + "/mcp",
                      self.tokenfile.read_text().strip(), self.evidence, "epoch-" + str(index))

    def stop(self):
        if self.child is None:
            return
        if self.child.poll() is None:
            self.child.terminate()
            try:
                self.child.wait(timeout=6)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.child.wait(timeout=5)
        require(self.child.poll() is not None, "original Popen child not reaped")
        row = self.records[len(self.children) - 1]
        row.update(returncode=self.child.returncode, stopped_monotonic_ns=time.monotonic_ns(),
                   original_popen_reaped=True)
        for stream in ("stdout", "stderr"):
            row[stream + "_pin"] = capture(row[stream], 16 * 1024 * 1024)[1]

    def cleanup(self):
        self.stop()
        require(all(child.poll() is not None for child in self.children), "owned controller remains")

def remote_execution_denied(client):
    arguments = {"host": HOST, "executable": "/usr/bin/true", "args": [],
                 "timeout_seconds": 3, "idempotency_key": "mac-public-execution-policy-refusal-v1"}
    raw = client.raw_call("process_start", arguments)
    expected = "process execution is disabled for host `" + HOST + "`"
    require(type(raw) is dict and raw.get("isError") is True,
            "expected execution policy tool refusal")
    content = raw.get("content")
    require(type(content) is list and len(content) == 1
            and type(content[0]) is dict and content[0].get("type") == "text"
            and content[0].get("text") == expected,
            "execution policy refusal must follow complete request validation")
    return {"boundary": "tool_error", "reason": "execution_policy_disabled",
            "fully_specified_request": True, "request_sha256": sha(canonical(arguments)),
            "response_sha256": sha(canonical(raw))}


def started(client, operation, key):
    raw = client.raw_call("request_start", {"operation": operation, "idempotency_key": key})
    require(raw.get("isError") is not True, "request admission refused")
    value = result_text(raw)
    require(value["request_id"] != request_identity(raw), "outer request cannot be inner dispatch")
    require(re.fullmatch("[0-9a-f]{64}", value["request_id"]) is not None, "inner request identity")
    for field in ("automatic_retry", "delivery_proven", "execution_resume_after_restart",
                  "authenticated_chatgpt_caller_isolation"):
        require(value[field] is False, "request start boundary " + field)
    require(value["idempotency_binding_retained"] is True and value["admission_is_not_dispatch_completion"] is True,
            "durable request admission boundary")
    require(value["ownership_scope"] == "authenticated_private_operator_credential", "request ownership")
    return value

def settled(client, state, request_id):
    path = state / "request-async-v9/.outcomes" / (request_id + ".json")
    deadline = time.monotonic() + 12
    while not path.exists() and time.monotonic() < deadline:
        time.sleep(.025)
    require(path.exists(), "original request completion not observed")
    deadline = time.monotonic() + 5
    while True:
        value = client.call("request_status", {"request_id": request_id})
        if not value["owned_future_active"]:
            break
        require(time.monotonic() < deadline, "original future completion deadline")
        time.sleep(.025)
    require(value["async_state"] == "completed" and value["dispatch_state"] == "completed" and
            value["result_state"] == "stored", "original completed result required")
    require(value["automatic_retry"] is False and value["execution_resume_after_restart"] is False and
            value["remote_termination_confirmed"] is False, "original status scope")
    return value

def reconstruct(client, state, request_id):
    raw, offset, total, digest, pages = bytearray(), 0, None, None, 0
    for _ in range(160):
        page = client.call("request_result", {"request_id": request_id, "offset": offset, "limit": 509})
        require(page["request_id"] == request_id and page["offset"] == offset, "result page identity")
        require(page["immutable_snapshot"] is True and page["automatic_retry"] is False and
                page["delivery_proven"] is False, "immutable result scope")
        require(type(page["total_bytes"]) is int and 0 <= page["total_bytes"] <= 65536, "result extent")
        if digest is None:
            total, digest = page["total_bytes"], page["result_sha256"]
        require(page["total_bytes"] == total and page["result_sha256"] == digest, "result snapshot drift")
        chunk = base64.b64decode(page["data_base64"], validate=True)
        require(len(chunk) <= 509 and page["next_offset"] == offset + len(chunk), "result page offset")
        raw.extend(chunk)
        offset = page["next_offset"]
        pages += 1
        if page["eof"]:
            require(offset == total, "result ended before full extent")
            break
        require(bool(chunk), "empty nonterminal result page")
    else:
        raise ValueError("result page bound exceeded")
    raw = bytes(raw)
    require(len(raw) == total and sha(raw) == digest, "complete result bytes")
    require(re.fullmatch("[0-9a-f]{64}", request_id) is not None, "retained result id")
    # Fresh 80ff admissions use the original anchored, 256-shard archive.
    # The production public reader still validates its held directory/owner bindings.
    record_path = state / "request-results-v2/archive" / request_id[:2] / (request_id + ".json")
    record = json.loads(capture(record_path, MAX_WIRE)[0])
    require(record["request_id"] == request_id and record["state"] == "stored" and
            type(record["payload_bytes"]) is int and record["payload_bytes"] == total and
            record["payload_sha256"] == digest and
            base64.b64decode(record["payload_base64"], validate=True) == raw, "original retained result bytes")
    original = json.loads(raw)
    require(original.get("resultType") == "complete" and original.get("isError") is not True and request_identity(original) == request_id,
            "original native result binding")
    require(ACK_META not in original["_meta"], "retention acknowledgement is not original result")
    return raw, {"request_id": request_id, "sha256": digest, "bytes": total, "pages": pages}

def bindings(state):
    result = {}
    for path in sorted((state / "request-async-v9").glob("*.json")):
        raw, pin = capture(path, MAX_WIRE)
        result[path.name] = {"sha256": pin["sha256"], "bytes": len(raw), "value": json.loads(raw)}
    return result

def validate_replay(original, replay):
    require(replay["reused"] is True and replay["request_id"] == original["request_id"], "replay started a new request")
    require(replay["this_call_dispatch_started"] is False and replay["original_request_replayed"] is False,
            "replay receipt cannot claim a dispatch or re-execution")

"""Admit the successful compile within one retained, failed CLI observer.

The original wrapper remains FAIL. Its exact jobctl argument refusal is an
expected authority boundary, and this reader admits only its completed Cargo
command and the actual immutable Mach-O for a separate public MCP exercise.
"""

BUILD_REPORT_PIN = (12347, "7e01fdd69311d6ab78bd0cba0afb621eb0cab842e7edb5bd92fce617d3c2e814")
BUILD_DRIVER_PIN = (11205, "d2aecba844786f95311a97fe2a3f4856d9b31931e0a9a37149641594fdb78b9d")
BUILD_GUARD = b"jobctl: control requires exact no-argument sudo capability\n"
BUILD_RUNTIME = "6f5b66fe63ad880f38fa66ff71e668d1c72bef9b"
BUILD_RUNTIME_TREE = "09d55b18b602f98695144233efe35b9dfcebd6ab"
BUILD_CORE = "b0a7ad3ff2c01f1f68e4b03461c470bca355343b"
BUILD_CORE_TREE = "faeef7be357e82266abcccf92058d463ad46eb5e"


def admit_build_metadata(build, args, image_pin):
    """Admit this new complete build and its explicit argument-refusal check."""
    pair = {
        "runtime": {"commit": BUILD_RUNTIME, "tree": BUILD_RUNTIME_TREE},
        "core": {"commit": BUILD_CORE, "tree": BUILD_CORE_TREE},
    }
    require(build["schema"] == "hepta.audit.runtime6f5b66-macos-product-build.v1", "exact new build schema")
    require(build["status"] == "PASS" and build["phase"] == "completed" and "error" not in build, "complete new build required")
    require(build["source_pair"] == pair, "exact build source pair")
    require((args.runtime_commit, args.runtime_tree, args.core_commit, args.core_tree) ==
            (BUILD_RUNTIME, BUILD_RUNTIME_TREE, BUILD_CORE, BUILD_CORE_TREE), "requested build source pair")
    require(build["platform"]["system"] == "Darwin" and build["platform"]["machine"] == "arm64", "native build platform")
    require(build["build_budget_seconds"] == 1800 and build["cargo_jobs"] == 2, "original build budget")
    require(build["mac_runtime_built"] is True and build["mac_cli_executed"] is True and
            build["jobctl_argument_refusal_checked"] is True, "actual build, Runtime CLI and exact jobctl refusal")
    for name in ("mac_mcp_qualified", "mac_installed_or_recovered", "whole_release_qualified",
                 "native_worker_release_qualified", "prior_qualification_inherited"):
        require(build[name] is False, "unqualified original boundary: " + name)
    require(build["runtime_source_unchanged"] is True and build["core_source_unchanged"] is True and
            build["toolchain_unchanged"] is True and build["evidence_errors"] == [] and
            build["direct_child_namespace_echild"] is True, "original source/tool preservation and cleanup")
    commands = build["commands"]
    require(type(commands) is list and len(commands) == 7, "exact original command count")
    labels = ["runtime-git-identity", "core-git-identity", "cargo-build", "hepta-runtime-help",
              "jobctl-argument-refusal", "runtime-git-identity-after", "core-git-identity-after"]
    require([row["label"] for row in commands] == labels, "exact original command order")
    require(all(row["cwd"] == args.runtime_source for row in commands), "original build working directory")
    for row, budget, expected in zip(commands, (15, 15, 1800, 20, 20, 15, 15), (0, 0, 0, 0, 1, 0, 0)):
        require(type(row["timeout_seconds"]) is int and row["timeout_seconds"] == budget and
                type(row["elapsed_seconds"]) in (int, float) and 0 <= row["elapsed_seconds"] <= budget,
                "original completed command budget")
        require(row["status"] == "COMPLETED" and type(row["returncode"]) is int and row["returncode"] == expected and
                type(row["expected_returncode"]) is int and row["expected_returncode"] == expected and
                "error" not in row, "original exact expected command result")
    for index, source in ((0, args.runtime_source), (1, args.core_source), (5, args.runtime_source), (6, args.core_source)):
        require(commands[index]["argv"] == ["/usr/bin/git", "--no-replace-objects", "-C", source,
                                             "rev-parse", "HEAD", "HEAD^{tree}"], "original before/after Git identity commands")
    require(commands[2]["argv"] == [build["toolchain_before"]["cargo"]["path"], "build", "--locked",
                                     "--release", "--bins", "--all-features"], "original locked Cargo command")
    require(set(build["binaries"]) == {"hepta-runtime", "hepta-runtime-jobctl"}, "exact selected product set")
    runtime = build["binaries"]["hepta-runtime"]
    require(runtime["path"] == args.binary and runtime["bytes"] == image_pin["bytes"] and
            runtime["sha256"] == image_pin["sha256"] and runtime["identity"] == image_pin["identity"], "original loaded image binding")
    require(commands[3]["argv"] == [runtime["path"], "--help"] and
            commands[4]["argv"] == [build["binaries"]["hepta-runtime-jobctl"]["path"], "--help"], "original CLI arguments")
    return pair


def admit_build_receipt(args, image_pin, before):
    raw, receipt_pin = capture(args.build_receipt, 16 * 1024 * 1024)
    require((len(raw), sha(raw)) == BUILD_REPORT_PIN and receipt_pin["sha256"] == args.build_receipt_sha256,
            "fixed new build report bytes")
    build = json.loads(raw)
    admit_build_metadata(build, args, image_pin)
    observed = {}

    def retained(row):
        data, current = capture(row["path"], 16 * 1024 * 1024)
        require(len(data) == row["bytes"] and current["sha256"] == row["sha256"], "original retained capture bytes")
        observed[row["path"]] = current
        return data

    require((len(retained(build["driver"])), build["driver"]["sha256"]) == BUILD_DRIVER_PIN, "original build driver bytes")
    for name in ("runtime", "core"):
        source_before = retained(build[name + "_source_before"])
        source_after = retained(build[name + "_source_after"])
        require(source_before == source_after, "original complete physical source changed")
        current = {path: row["identity"] for path, row in before[name.title()]["rows"].items()}
        require(json.loads(source_before) == current, "current source physical identity differs from built source")
    streams = [(retained(row["stdout"]), retained(row["stderr"])) for row in build["commands"]]
    require(streams[0] == ((BUILD_RUNTIME + "\n" + BUILD_RUNTIME_TREE + "\n").encode(), b""), "original runtime Git output")
    require(streams[1] == ((BUILD_CORE + "\n" + BUILD_CORE_TREE + "\n").encode(), b""), "original Core Git output")
    require(streams[2][0] == b"" and b"Finished `release` profile [optimized]" in streams[2][1], "original successful release output")
    require(streams[3][0] and streams[3][1] == b"", "original runtime CLI output")
    require(streams[4] == (b"", BUILD_GUARD), "original exact no-argument authority refusal")
    require(streams[5] == streams[0] and streams[6] == streams[1], "original after-build Git identities")
    require(capture(args.build_receipt, 16 * 1024 * 1024)[1] == receipt_pin, "original build receipt changed")
    for path, captured in observed.items():
        require(capture(path, 16 * 1024 * 1024)[1] == captured, "original build input changed during admission")
    return {"original_wrapper_status": "PASS", "original_wrapper_reclassified": False,
            "cargo_returncode": 0, "runtime_cli_returncode": 0, "jobctl_argument_refusal_returncode": 1,
            "receipt": receipt_pin, "original_capture_files": len(observed),
            "actual_build_admitted_for_separate_public_subset": True,
            "whole_runtime_release_qualified": False}


def run(args):
    require(sys.platform == "darwin" and os.uname().machine == "arm64", "native macOS arm64 host required")
    root, evidence = absolute(args.prefix), absolute(args.evidence)
    require(not root.exists() and not evidence.exists(), "new private installation/evidence paths required")
    evidence.mkdir(parents=True, mode=0o700)
    os.chmod(evidence, 0o700)
    report = {"schema": "hepta.macos.private-public-subset.v4", "status": "STARTED",
              "runtime_commit": args.runtime_commit, "runtime_tree": args.runtime_tree,
              "core_commit": args.core_commit, "core_tree": args.core_tree,
              "checks": [], "controllers": [], "qualified": False, **{k: False for k in FALSE_BOUNDARIES}}
    controller, primary, cleanup_errors, before, installed = None, None, [], {}, {}
    def record(name, value):
        report["checks"].append({"name": name, "passed": True, "detail": value})
    try:
        require(args.core_commit == CORE_COMMIT and args.core_tree == CORE_TREE, "frozen Core b0a7 pair")
        require(re.fullmatch("[0-9a-f]{40}", args.runtime_commit) is not None, "runtime commit")
        for name, path, rows, row_pin, tree in [
            ("Runtime", args.runtime_source, args.runtime_rows, args.runtime_rows_sha256, args.runtime_tree),
            ("Core", args.core_source, args.core_rows, args.core_rows_sha256, args.core_tree),
        ]:
            before[name] = source_snapshot(path, rows, row_pin, tree)
            write_new(evidence / (name + "_SOURCE_BEFORE.json"), canonical(before[name]))
        image, image_pin = capture(args.binary)
        require(image_pin["sha256"] == args.binary_sha256, "actual build binary pin")
        image_info = macho_arm64(image)
        build_scope = admit_build_receipt(args, image_pin, before)
        record("actual native build and full source admission", {"binary": image_info, "build_scope": build_scope})
        root.mkdir(parents=True, mode=0o700)
        os.chmod(root, 0o700)
        for name in ("bin", "etc", "workspace", "state"):
            (root / name).mkdir(mode=0o700)
        binary = root / "bin/hepta-runtime"
        write_new(binary, image, 0o500)
        fixture = root / "workspace/read.txt"
        write_new(fixture, b"MAC_NATIVE_PRIVATE_INSTALL_READ_OK\nunicode: \xce\xb1 \xe4\xb8\xad\xe6\x96\x87\n")
        outside = root / "outside-read-root.txt"
        write_new(outside, b"OUTSIDE_ROOT_MUST_NOT_APPEAR\n")
        tokenfile, config = root / "etc/http-token", root / "etc/runtime.json"
        write_new(tokenfile, secrets.token_hex(32).encode(), 0o600)
        cfg = {"state_dir": str(root / "state"), "controller_workspace_roots": [str(root / "workspace")],
               "hosts": {HOST: {"ssh_target": "localhost", "platform": "macos",
                                "remote_state_dir": str(root / "unused-remote-state"),
                                "execution_mode": "isolated", "allow_execute": False, "allow_pty": False,
                                "allow_write": False, "allow_job_network": False, "allow_detached_fallback": False,
                                "allowed_read_path_prefixes": [], "allowed_write_path_prefixes": []}}}
        write_new(config, canonical(cfg), 0o600)
        for name, path in (("binary", binary), ("config", config), ("credential", tokenfile),
                           ("read_fixture", fixture), ("outside_fixture", outside)):
            installed[name] = {"path": str(path), **capture(path)[1]}
        write_new(root / "INSTALLATION.json", canonical({"schema": "hepta.macos.private-installation.v1",
                    "runtime_commit": args.runtime_commit, "runtime_tree": args.runtime_tree,
                    "core_commit": args.core_commit, "core_tree": args.core_tree,
                    "files": installed, "system_service_installed": False}), 0o400)
        install_pin = capture(root / "INSTALLATION.json")[1]
        env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C", "LC_ALL": "C",
               "TZ": "UTC", "RUST_LOG": "warn"}
        controller = Controller(binary, root / "workspace", config, tokenfile, env, evidence)
        client = controller.start()
        catalog = client.rpc("tools/list", {})
        names = {tool["name"] for tool in catalog["tools"]}
        require({"effective_config", "host_list", "view", "request_start", "request_status", "request_result"} <= names,
                "public finite subset discovery")
        record("native public MCP discovery", {"tools": len(names), "catalog_sha256": sha(canonical(catalog)),
                                             "protocol": client.protocol})
        view = client.raw_call("view", {"path": str(fixture), "full": True})
        require(view.get("isError") is not True, "native local file read refused")
        text = "\n".join(item.get("text", "") for item in view["content"] if item.get("type") == "text")
        require("MAC_NATIVE_PRIVATE_INSTALL_READ_OK" in text and "unicode: \u03b1 \u4e2d\u6587" in text,
                "native local file read bytes")
        record("actual native local read", {"response_sha256": sha(canonical(view))})
        record("outside configured root refusal", denied(client, "view", {"path": str(outside), "full": True}))
        record("remote execution remains disabled", remote_execution_denied(client))
        original_requests = []
        for name in ("effective_config", "host_list"):
            operation, key = {"tool": name, "arguments": {}}, secrets.token_hex(32)
            admitted = started(client, operation, key)
            require(admitted["reused"] is False, "fresh request unexpectedly reused")
            status = settled(client, root / "state", admitted["request_id"])
            original, result_pin = reconstruct(client, root / "state", admitted["request_id"])
            original_requests.append((operation, key, admitted, original, result_pin))
            write_new(evidence / (name + ".original-result.json"), original)
            record("original " + name + " request retained", {"admission": admitted, "status": status, "result": result_pin})
        original_bindings = bindings(root / "state")
        require(len(original_bindings) == 2, "exact original async binding count")
        for operation, key, admitted, original, _ in original_requests:
            validate_replay(admitted, started(client, operation, key))
            require(reconstruct(client, root / "state", admitted["request_id"])[0] == original, "same-controller result drift")
        require(bindings(root / "state") == original_bindings, "same-controller replay mutated bindings")
        record("same-controller original id and full result replay", {"original_bindings": 2, "new_bindings": 0})
        record("same key with changed operation refused", denied(client, "request_start",
               {"operation": {"tool": "host_list", "arguments": {}},
                "idempotency_key": original_requests[0][1]}))
        require(bindings(root / "state") == original_bindings, "refusal created binding")
        controller.stop()
        for name, row in installed.items():
            require(capture(row["path"])[1] == {k: v for k, v in row.items() if k != "path"}, "installed input changed before restart: " + name)
        client = controller.start()
        for operation, key, admitted, original, _ in original_requests:
            validate_replay(admitted, started(client, operation, key))
            settled(client, root / "state", admitted["request_id"])
            require(reconstruct(client, root / "state", admitted["request_id"])[0] == original, "restart result drift")
        require(bindings(root / "state") == original_bindings, "restart created or changed request binding")
        record("same-prefix controller restart observes original requests", {"controller_epochs": 2,
               "original_bindings": 2, "new_bindings": 0, "original_bytes_replayed": True,
               "unfinished_execution_resumed": False})
        controller.stop()
        require(capture(root / "INSTALLATION.json")[1] == install_pin, "installation manifest changed")
        report["installation"] = {"prefix": str(root), "manifest": install_pin, "binary": image_info}
        report["status"] = "PASS"
        report["qualified"] = True
    except BaseException as error:
        primary = error
        report["status"] = "FAIL"
        report["qualified"] = False
        report["error"] = {"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()}
    finally:
        if controller is not None:
            try:
                controller.cleanup()
            except BaseException as error:
                cleanup_errors.append(error)
            report["controllers"] = controller.records
        for name, row in installed.items():
            try:
                require(capture(row["path"])[1] == {k: v for k, v in row.items() if k != "path"},
                        "installed input changed after: " + name)
            except BaseException as error:
                cleanup_errors.append(error)
        for name, path, rows, row_pin, tree in [
            ("Runtime", args.runtime_source, args.runtime_rows, args.runtime_rows_sha256, args.runtime_tree),
            ("Core", args.core_source, args.core_rows, args.core_rows_sha256, args.core_tree),
        ]:
            if name in before:
                try:
                    after = source_snapshot(path, rows, row_pin, tree)
                    write_new(evidence / (name + "_SOURCE_AFTER.json"), canonical(after))
                    require(after == before[name], "complete source changed during public qualification")
                except BaseException as error:
                    cleanup_errors.append(error)
        report["cleanup_errors"] = [repr(error) for error in cleanup_errors]
        if cleanup_errors:
            report["status"], report["qualified"] = "FAIL", False
        try:
            write_new(evidence / "REPORT.json", canonical(report) + b"\n")
        except BaseException as error:
            cleanup_errors.append(error)
        if primary is not None:
            for error in cleanup_errors:
                primary.add_note("qualification cleanup/evidence: " + repr(error))
            raise primary
        if cleanup_errors:
            raise cleanup_errors[0]
    print(json.dumps({"status": report["status"], "checks": len(report["checks"]),
                      "evidence": str(evidence), "prefix": str(root),
                      "whole_worker_qualified": False, "linux_manager_qualified": False}))
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-source", "runtime-rows", "runtime-rows-sha256", "runtime-commit", "runtime-tree",
                 "core-source", "core-rows", "core-rows-sha256", "core-commit", "core-tree",
                 "binary", "binary-sha256", "build-receipt", "build-receipt-sha256", "prefix", "evidence"):
        parser.add_argument("--" + name, required=True)
    run(parser.parse_args())

if __name__ == "__main__":
    main()
