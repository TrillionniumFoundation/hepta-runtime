# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded private HTTP receipts and sequential ownership; credentials never enter receipts."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import stat
import time
import urllib.error
import urllib.request


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, expected=None, cap=131072):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 <= before.st_size <= cap:
            raise ValueError("bounded regular complete input")
        raw = stream.read(cap + 1)
        after = os.fstat(stream.fileno())
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if len(raw) != before.st_size or identity(before) != identity(after):
        raise ValueError("complete input changed")
    if expected is not None and sha(raw) != expected:
        raise ValueError("complete input SHA differs")
    return raw


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"


def put(path, raw):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def save(path, value):
    raw = encoded(value)
    if len(raw) > 65536:
        raise ValueError("bounded private JSON receipt")
    put(path, raw)
    return dict(bytes=len(raw), sha256=sha(raw))


def load(path, name, expected):
    read(path, expected)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if Path(module.__file__).resolve() != Path(path).resolve():
        raise ValueError("authenticated module origin differs")
    return module


def owner_sha(token):
    verified = sha(b"hepta-runtime/private-operator-credential/v1\0" + token.encode())
    return sha(b"hepta.rea.model-session.v1\0owner\0" + verified.encode())


class Controllers:
    """Only one actual controller may hold this new private state at a time."""
    def __init__(self, helper, binary, root, policy, report):
        self.helper, self.binary, self.root, self.policy = helper, binary, Path(root), policy
        self.report, self.current = report, None
        report["controllers"] = []
        report["cleanup_certain"] = True

    def start(self, label, token):
        if self.current is not None or not self.report["cleanup_certain"]:
            raise ValueError("prior controller has not been actually reaped")
        row = dict(label=label, pid=None, reaped=False, exit_code=None)
        self.report["controllers"].append(row)
        save(self.root / ("START_" + label + ".json"), dict(label=label, admission="PRIOR_CONTROLLER_REAPED"))
        try:
            self.current = self.helper.Server(str(self.binary), self.root, self.policy, token)
            row["pid"] = self.current.process.pid
            return self.current
        except BaseException:
            # The unchanged helper attempts cleanup on startup failure; no returned process
            # identity is not proof of reaping, so no later owner is admitted here.
            self.report["cleanup_certain"] = False
            raise

    def stop(self):
        if self.current is None:
            return
        row = self.report["controllers"][-1]
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        wall = time.monotonic()
        try:
            self.current.stop()  # Existing real kill + wait; no lock or owner bypass.
            row.update(exit_code=self.current.process.returncode,
                reaped=self.current.process.returncode is not None)
            if row["reaped"] is not True:
                raise ValueError("actual controller reaping unknown")
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            row["waited_child_cpu_seconds"] = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
            row["shutdown_wall_seconds"] = time.monotonic() - wall
            save(self.root / ("STOP_" + row["label"] + ".json"), row)
            self.current = None
        except BaseException:
            self.report["cleanup_certain"] = False
            raise


class Transport:
    """Same real middleware transport, with durable request prefix and explicit phase deadline."""
    def __init__(self, root, work, deadline):
        self.root, self.work, self.deadline, self.sequence = Path(root), work, deadline, 0
        self.root.mkdir(mode=0o700)

    def call(self, client, name, arguments, *, denied=False, recovery=False):
        timeout = self.deadline(recovery)
        self.sequence += 1
        client.i += 1
        payload = dict(jsonrpc="2.0", id=client.i, method="tools/call",
            params=dict(name=name, arguments=arguments))
        prefix = self.root / (f"{self.sequence:03d}")
        save(str(prefix) + ".request.json", payload)
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
            "X-Hepta-Runtime-Token": client.token, "MCP-Protocol-Version": client.protocol,
            "Mcp-Method": "tools/call", "Mcp-Name": name, "Mcp-Session-Id": client.session}
        self.work["http_tool_submissions_attempted"] = self.work.get("http_tool_submissions_attempted", 0) + 1
        request = urllib.request.Request(client.url, data=encoded(payload), headers=headers)
        response_path = str(prefix) + ".response"
        descriptor = os.open(response_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as output:
                try:
                    with urllib.request.urlopen(request, timeout=timeout) as response:
                        client.session = response.headers.get("Mcp-Session-Id", client.session)
                        size = 0
                        while size <= 131072:
                            try:
                                chunk = response.read(min(16384, 131073 - size))
                            except BaseException as error:
                                partial = getattr(error, "partial", None)
                                if isinstance(partial, bytes):
                                    output.write(partial[:131073 - size])
                                raise
                            if not chunk:
                                break
                            output.write(chunk)
                            output.flush()
                            os.fsync(output.fileno())
                            size += len(chunk)
                finally:
                    output.flush()
                    os.fsync(output.fileno())
        except urllib.error.HTTPError as error:
            put(str(prefix) + ".http-error", error.read(4096))
            raise RuntimeError("HTTP middleware refused " + str(error.code)) from error
        raw = read(response_path, cap=131073)
        self.work["http_tool_responses_observed"] = self.work.get("http_tool_responses_observed", 0) + 1
        if len(raw) > 131072:
            raise ValueError("bounded whole HTTP response")
        text = raw.decode()
        records = [json.loads(line[5:].strip()) for line in text.splitlines()
            if line.startswith("data:") and line[5:].strip()]
        envelope = records[-1] if records else json.loads(text)
        if envelope.get("id") != client.i or "error" in envelope:
            raise ValueError("exact successful JSON-RPC response identity required")
        result = envelope["result"]
        content = result.get("content", [])
        if len(content) != 1 or content[0].get("type") != "text":
            raise ValueError("one bounded typed tool response required")
        body = content[0]["text"]
        if len(body.encode()) > 65536:
            raise ValueError("bounded tool receipt")
        if denied:
            if result.get("isError") is not True:
                raise ValueError("authenticated negative request was accepted")
            return body
        if result.get("isError"):
            raise RuntimeError("tool refused; message SHA " + sha(body.encode()))
        return json.loads(body)


def unauthenticated(port, token=None):
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if token is not None:
        headers["X-Hepta-Runtime-Token"] = token
    body = encoded(dict(jsonrpc="2.0", id=1, method="initialize", params=dict(
        protocolVersion="2026-07-28", capabilities={}, clientInfo=dict(name="q147-http-negative", version="1"))))
    request = urllib.request.Request(f"http://127.0.0.1:{port}/mcp", data=body, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            response.read(4096)
            return response.status
    except urllib.error.HTTPError as error:
        error.read(4096)
        return error.code
