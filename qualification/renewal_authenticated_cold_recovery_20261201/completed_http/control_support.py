# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded receipts and sequential owned HTTP servers; no production authority override."""
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import socket
import stat
import subprocess
import time
import urllib.error
import urllib.request

FOREIGN_SESSION_SCOPE_ERROR = "model session does not match its owner, current policy, schema or identity"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"


def put(path, raw):
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return dict(bytes=len(raw), sha256=digest(raw))


def save(path, value):
    return put(path, encoded(value))


def read(path, expected=None, cap=32 << 20):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0 <= before.st_size <= cap:
            raise ValueError("bounded regular complete file required")
        raw = stream.read(cap + 1)
        after = os.fstat(fd)
    stamp = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if len(raw) != before.st_size or stamp(before) != stamp(after):
        raise ValueError("complete file changed")
    if expected and (len(raw) != expected["bytes"] or digest(raw) != expected["sha256"]):
        raise ValueError("complete file pin differs")
    return raw


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def server_limits():
    # The three small fixture servers stay in the qualified worker's group.
    # This is a smaller inherited per-process bound, not a new session/owner.
    resource.setrlimit(resource.RLIMIT_CPU, (10, 12))


def checked_request(request, here, protocol_sha):
    require(set(request) == {"schema", "source_root", "runtime", "output", "protocol_sha256"},
            "exact public-control request keys")
    require(request["schema"] == "hepta-public-completed-http-cold-request-v1"
            and request["protocol_sha256"] == protocol_sha, "request protocol identity")
    here = Path(here).resolve(strict=True)
    require(request["source_root"] == str(here), "actual source root")
    runtime, output = Path(request["runtime"]), Path(request["output"])
    require(runtime.is_absolute() and runtime == runtime.resolve(strict=True), "regular absolute runtime path")
    require(output.is_absolute() and output.parent == here.parent
            and output.name == "actual_completed_http_once_v1", "fixed new sibling output identity")
    return output


class Budget:
    def __init__(self, cpu=45, wall=150):
        self.origin = time.monotonic()
        self.cpu, self.wall = cpu, wall

    def observe(self):
        own, children = (resource.getrusage(k) for k in (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN))
        return dict(self_cpu_seconds=own.ru_utime + own.ru_stime,
                    waited_children_cpu_seconds=children.ru_utime + children.ru_stime,
                    wall_seconds=time.monotonic() - self.origin)

    def check(self):
        cost = self.observe()
        if cost["self_cpu_seconds"] + cost["waited_children_cpu_seconds"] >= self.cpu or cost["wall_seconds"] >= self.wall:
            raise TimeoutError("whole control budget exhausted; no new server or request")
        return max(0.01, min(25.0, self.wall - cost["wall_seconds"]))


class Client:
    def __init__(self, port, token, directory, budget, work):
        self.url = f"http://127.0.0.1:{port}/mcp"
        self.token, self.session, self.i = token, None, 0
        self.protocol, self.root = "2026-07-28", Path(directory)
        self.budget, self.work = budget, work
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                raise urllib.error.HTTPError(req.full_url, code, "redirect forbidden", headers, fp)
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        self.root.mkdir(mode=0o700)
        first = self.rpc("initialize", dict(protocolVersion=self.protocol, capabilities={},
            clientInfo=dict(name="public-completed-cold-reconcile", version="1")))
        self.protocol = first["protocolVersion"]
        self.rpc("notifications/initialized", {}, notify=True)

    def rpc(self, method, params, notify=False):
        timeout = self.budget.check()
        self.i += 1
        body = dict(jsonrpc="2.0", method=method, params=params)
        if not notify:
            body["id"] = self.i
        stem = self.root / f"{self.i:03d}"
        save(str(stem) + ".request.json", body)
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                   "X-Hepta-Runtime-Token": self.token, "MCP-Protocol-Version": self.protocol,
                   "Mcp-Method": method}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        if method == "tools/call":
            headers["Mcp-Name"] = params["name"]
        request = urllib.request.Request(self.url, data=encoded(body), headers=headers)
        self.work["rpc_submissions_attempted"] += 1
        response_path = str(stem) + ".response"
        fd = os.open(response_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        count, response_info, failure = 0, None, None
        with os.fdopen(fd, "wb") as output:
            try:
                try:
                    response = self.opener.open(request, timeout=timeout)
                except urllib.error.HTTPError as error:
                    response = error
                with response:
                    self.session = response.headers.get("Mcp-Session-Id", self.session)
                    response_info = dict(status=response.status,
                        content_type=response.headers.get("Content-Type"),
                        protocol=self.protocol, session_present=self.session is not None)
                    while count <= 131072:
                        try:
                            chunk = response.read(min(16384, 131073 - count))
                        except BaseException as error:
                            partial = getattr(error, "partial", None)
                            if isinstance(partial, bytes):
                                output.write(partial[:131073 - count])
                            raise
                        if not chunk:
                            break
                        output.write(chunk)
                        output.flush()
                        os.fsync(output.fileno())
                        count += len(chunk)
            except BaseException as error:
                failure = dict(type=type(error).__name__, message_sha256=digest(str(error).encode()))
                raise
            finally:
                output.flush()
                os.fsync(output.fileno())
                save(str(stem) + ".receipt.json", dict(response=response_info, failure=failure,
                    prefix_bytes=os.fstat(output.fileno()).st_size))
        raw = read(response_path, cap=131073)
        self.work["rpc_responses_completed"] += 1
        require(len(raw) <= 131072 and response_info["status"] < 300, "whole HTTP response refused")
        if notify:
            return None
        records = [json.loads(line[5:].strip()) for line in raw.decode().splitlines()
                   if line.startswith("data:") and line[5:].strip()]
        envelope = records[-1] if records else json.loads(raw)
        require(envelope.get("id") == self.i and "error" not in envelope, "JSON-RPC identity/error")
        return envelope["result"]

    def call(self, name, arguments, denied=False):
        self.work["tool_calls_attempted"] += 1
        result = self.rpc("tools/call", dict(name=name, arguments=arguments))
        text = "\n".join(v["text"] for v in result.get("content", []) if v.get("type") == "text")
        require(len(text.encode()) <= 65536, "bounded tool result")
        if denied:
            require(result.get("isError") is True, "foreign credential was accepted")
            require(text.count(FOREIGN_SESSION_SCOPE_ERROR) == 1,
                    "foreign refusal was not the pinned native session scope boundary")
            self.work["denials_observed"] += 1
            return dict(is_error=True, native_session_scope_refusal=True,
                        message_sha256=digest(text.encode()),
                        expected_source_phrase_sha256=digest(FOREIGN_SESSION_SCOPE_ERROR.encode()))
        require(not result.get("isError"), "tool refusal; full raw receipt retained")
        self.work["tool_calls_completed"] += 1
        return json.loads(text)


class Servers:
    def __init__(self, root, binary, policy, fence, owner_api, budget, report):
        self.root, self.binary, self.policy, self.fence = map(Path, (root, binary, policy, fence))
        self.owner_api, self.budget, self.report = owner_api, budget, report
        self.current, self.fd, self.logs, self.row = None, None, [], None
        self.clean = True
        policy_bytes = read(self.policy, cap=65536)
        self.policy_pin = dict(bytes=len(policy_bytes), sha256=digest(policy_bytes))
        self.root.mkdir(mode=0o700)

    def start(self, label, token_path, token, work):
        self.budget.check()
        require(self.current is None and self.clean and self.owner_api.no_children(), "prior owned server not fully reaped")
        require(label in ("A_initial", "B_foreign", "A_cold") and len(self.report["servers"]) < 3,
                "fixed at-most-three server launches; no retry")
        read(self.policy, self.policy_pin, cap=65536)
        require(read(token_path, cap=64) == token.encode(), "exact private credential file")
        directory = self.root / label
        directory.mkdir(mode=0o700)
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        argv = [str(self.binary), "mcp", "--runtime-config", str(self.policy),
                "--bind", f"127.0.0.1:{port}", "--auth-token-file", str(token_path)]
        save(directory / "START_INTENT.json", dict(argv=argv, original_writer_absent=True,
            stage="before Popen", no_automatic_retry=True))
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "RUST_LOG": "error",
               "HEPTA_EFFECT_OWNER_FENCE_DIR": str(self.fence), "HEPTA_EFFECT_OWNER_SELF": "v4",
               "HEPTA_EFFECT_OWNER_FENCE_REQUIRED": "1", "TOKIO_WORKER_THREADS": "1"}
        self.logs = [(directory / n).open("xb") for n in ("STDOUT.log", "STDERR.log")]
        self.row = dict(label=label, pid=None, reaped=False, cleanup_certain=False,
                        phase="launch_attempted", stop_attempted=False, cpu_limits_seconds=[10, 12],
                        policy_pin=self.policy_pin)
        self.report["servers"].append(self.row)
        self.clean = False
        try:
            self.current = subprocess.Popen(argv, cwd=self.root, env=env, stdin=subprocess.DEVNULL,
                stdout=self.logs[0], stderr=self.logs[1], start_new_session=False, preexec_fn=server_limits)
        except BaseException:
            for stream in self.logs:
                stream.close()
            self.logs = []
            # Popen failure does not grant permission to start another instance.
            raise
        self.fd = os.pidfd_open(self.current.pid)
        self.row["pid"] = self.current.pid
        save(directory / "STARTED.json", self.row)
        until = min(time.monotonic() + 15, self.budget.origin + self.budget.wall)
        while True:
            if os.waitid(os.P_PIDFD, self.fd, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                raise RuntimeError("owned server exited before initialization")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                if time.monotonic() >= until:
                    raise TimeoutError("server startup admission deadline")
                time.sleep(0.02)
        self.row["phase"] = "initialize_once"
        return Client(port, token, directory / "HTTP", self.budget, work)

    def stop(self):
        if self.current is None:
            return
        directory = self.root / self.row["label"]
        proc = self.current
        require(self.row["stop_attempted"] is False, "prior stop UNKNOWN; outer owner must clean")
        self.row["stop_attempted"] = True
        require(self.fd is not None, "owned pidfd unavailable; outer owner must clean")
        pending = os.waitid(os.P_PIDFD, self.fd, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if pending is None:
            signal.pidfd_send_signal(self.fd, signal.SIGTERM)
            self.row["signal_sent"] = "SIGTERM_after_completed_or_failed_request"
        until = time.monotonic() + 12
        while os.waitid(os.P_PIDFD, self.fd, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
            if time.monotonic() >= until:
                save(directory / "STOP_UNKNOWN.json", self.row)
                raise TimeoutError("server stop unknown; no successor; outer group cleanup required")
            time.sleep(0.02)
        pid, status, usage = os.wait4(proc.pid, 0)
        require(pid == proc.pid, "wrong owned PID reaped")
        proc.returncode = os.waitstatus_to_exitcode(status)
        self.row.update(reaped=True, returncode=proc.returncode,
                        waited_cpu_seconds=usage.ru_utime + usage.ru_stime)
        os.close(self.fd)
        self.fd = None
        for stream in self.logs:
            stream.close()
        self.logs = []
        self.row["adopted_children"] = []
        while not self.owner_api.no_children():
            child = os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if child is not None:
                child_pid, child_status, child_usage = os.wait4(child.si_pid, 0)
                self.row["adopted_children"].append(dict(pid=child_pid,
                    returncode=os.waitstatus_to_exitcode(child_status),
                    waited_cpu_seconds=child_usage.ru_utime + child_usage.ru_stime))
            elif time.monotonic() >= until:
                save(directory / "STOP_UNKNOWN.json", self.row)
                raise TimeoutError("live owned descendant; successor forbidden")
            else:
                time.sleep(0.02)
        self.row["cleanup_certain"] = self.clean = True
        self.row["phase"] = "reaped_and_ECHILD"
        save(directory / "STOPPED.json", self.row)
        self.current = None


def retained_inventory(state):
    result, total = {}, 0
    for name in ("rea-model-sessions-v1", "weight-artifacts-v1", "weight-guard-journal-v1"):
        root = Path(state) / name
        info = root.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid(), "original retained store missing or aliased")
        for path in sorted(root.rglob("*")):
            info = path.lstat()
            require(not stat.S_ISLNK(info.st_mode), "retained symlink forbidden")
            if path.is_file():
                require(info.st_nlink == 1 and info.st_uid == os.geteuid(), "private retained file identity")
                raw = read(path, cap=1 << 20)
                total += len(raw)
                require(len(result) < 256 and total <= 8 << 20, "retained inventory cap")
                result[str(path.relative_to(state))] = dict(bytes=len(raw), sha256=digest(raw), mode=stat.S_IMODE(info.st_mode))
    return result
