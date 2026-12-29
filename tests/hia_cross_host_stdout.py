#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe a late, identical UNKNOWN reply without granting any business outcome."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import sys
import time


GATE = "847c0c75a22ba77a145201aa410cce37a023b22e29379aef271558f1fc3960a4"
ARM = "07607c6763a4aae97f5817a123e498df1d8ce1d6c7e020ab005c9721b87a33ed"
LIMIT = 4 << 20


def need(ok):
    if not ok:
        raise ValueError("unbound or unexpected controller stdout")


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False, ensure_ascii=False).encode()


def tracked(base):
    class Controller(base):
        # Keep the exact last *fully written* request, independently of RPC
        # replies. A deadline can expire between the write and the reply.
        written = None
        timed_out = False

        def rpc(self, method, params, *, deadline=None):
            self.timed_out = False
            try:
                return super().rpc(method, params, deadline=deadline)
            except TimeoutError:
                self.timed_out = True
                raise

        def _write_message(self, message, deadline):
            self.written = None
            raw = wire(message)
            super()._write_message(message, deadline)
            if "id" in message:
                self.written = raw

    return Controller


def unique(pairs):
    record = dict(pairs)
    need(len(record) == len(pairs))
    return record


def held_reply(current, tail):
    """Accept only another complete copy of the last bound UNKNOWN result."""
    need(current.timed_out and tail.endswith(b"\n") and tail.count(b"\n") == 1
         and current.written and current.protocol_records)
    previous = current.protocol_records[-1]
    old, response = previous["request"], previous["response"]
    need(type(old.get("id")) is int and old.get("method") == "tools/call" and old.get("jsonrpc") == "2.0")
    need(old["params"]["name"].startswith("hia_") and old["id"] + 1 == current.counter)
    need(current.written == wire(dict(old, id=current.counter)))
    need(set(response) == {"jsonrpc", "id", "result"} and response["jsonrpc"] == "2.0"
         and wire(response["id"]) == wire(old["id"]))
    result = response["result"]
    need(result.get("isError") is True)
    envelope = result["structuredContent"]
    operation = envelope["operation"]
    need(current._pending_operation_identity(envelope) is not None and operation.get("report_artifact") is None
         and envelope["status"] == "unknown" and envelope["error"]["code"] == "HIA_OPERATION_UNKNOWN"
         and envelope["error"]["phase"] == "runtime_observation"
         and envelope["error"]["retry_action"] == "observe_original")
    content, = result["content"]
    need(content["type"] == "text" and wire(json.loads(content["text"], object_pairs_hook=unique)) == wire(envelope))
    late = json.loads(tail.decode("utf-8"), object_pairs_hook=unique)
    need(wire(late) == wire(dict(response, id=current.counter)))
    return {"request": json.loads(current.written), "response": late,
            "bytes": len(tail), "sha256": sha256(tail).hexdigest(),
            "observed_after_deadline": True, "grants_completion": False}


def finish(current, record, *, incomplete, seconds=10):
    """Drain and reap under one original close deadline, even for a full pipe."""
    deadline = time.monotonic() + seconds
    current.process.stdin.close()
    data = bytearray(current.pending_bytes)
    fd = current.process.stdout.fileno()
    record["stdout_eof"] = False
    record["normal_exit"] = False
    try:
        while True:
            need(len(data) <= LIMIT)
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                raise TimeoutError("controller stdout deadline")
            chunk = os.read(fd, min(65536, LIMIT + 1 - len(data)))
            if not chunk:
                record["stdout_eof"] = True
                break
            data.extend(chunk)
    finally:
        record["unconsumed_bytes"] = len(data.strip())
        if data:
            record["tail_sha256"] = sha256(data).hexdigest()
    record["exit_code"] = current.process.wait(timeout=max(0, deadline - time.monotonic()))
    need(record["exit_code"] == 0 and time.monotonic() <= deadline)
    if data.strip():
        need(incomplete)
        record["late_unknown"] = held_reply(current, bytes(data))
        record["unconsumed_bytes"] = 0
    current.pending_bytes = b""
    record["normal_exit"] = True


def modify(body):
    start = body.index("            current.process.stdin.close()")
    end = body.index("        finally:", start)
    body = (body[:start] + '            finish(current, record, incomplete=report["status"] == "INCOMPLETE")\n'
            + body[end:])
    old = "            return MCPStdio(["
    need(body.count(old) == 1)
    return body.replace(old, "            return tracked(MCPStdio)([")


def driver(arm=False):
    path = Path(__file__).resolve().with_name("hia_cross_host_lifecycle.py")
    raw = path.read_bytes()
    need(sha256(raw).hexdigest() == GATE)
    if not arm:
        return compile(modify(raw.decode()), str(path), "exec")
    # The ARM observer also verifies the frozen lifecycle before applying
    # its own scene. Apply the close hook to that observer's final body.
    source = path.with_name("hia_arm64_host_pair.py")
    raw = source.read_bytes()
    need(sha256(raw).hexdigest() == ARM)
    original = '    exec(compile(body, str(path), "exec"), namespace)'
    need(raw.decode().count(original) == 1)
    new = ('    namespace.update(tracked=tracked, finish=finish)\n'
           '    exec(compile(modify(body), str(path), "exec"), namespace)')
    return compile(raw.decode().replace(original, new), str(source), "exec")


if __name__ == "__main__":
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize)
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument("--mode")
    mode = parser.parse_known_args()[0].mode
    exec(driver(mode == "arm64"), dict(__name__="__main__", __file__=__file__,
                                      tracked=tracked, finish=finish, modify=modify))
