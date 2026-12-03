"""One bounded CLI actor on an explicitly selected SSH host.

The service and installed checker remain on their original machine. A single
conservative monotonic deadline covers both SSH connections, setup, model work
and the two owned cleanup windows. A retained run intent forbids model replay.
"""
from __future__ import annotations

import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import select
import shlex
import signal
import socket
import stat
import subprocess
import sys
import time
import types

SELECTION = "hepta.runtime.remote-cli-actor.v1"
PACKET = "hepta.runtime.remote-cli-actor-packet.v1"
FRAME = "hepta.runtime.remote-cli-actor-frame.v1"
PREPARED = "hepta.runtime.remote-cli-actor-prepared.v1"
RESULT = "hepta.runtime.remote-cli-actor-result.v1"
TOTAL_SECONDS = 1800
CLEANUP_SECONDS = 8
MAX_PACKET = 16 << 20
LIMITS = {"stdout_limit_bytes": 32 << 20, "stderr_limit_bytes": 4 << 20,
          "max_jsonl_line_bytes": 4 << 20}
SSH_OPTIONS = ["-T", "-oBatchMode=yes", "-oConnectionAttempts=1", "-oConnectTimeout=10",
    "-oStrictHostKeyChecking=yes", "-oForwardAgent=no", "-oClearAllForwardings=yes",
    "-oControlMaster=no", "-oControlPath=none", "-oServerAliveInterval=5", "-oServerAliveCountMax=1"]


def require(value, message):
    if not value:
        raise ValueError(message)


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode()


def strict_json(raw):
    def fields(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, "duplicate actor JSON field")
            value[key] = item
        return value
    def constant(_value):
        raise ValueError("nonfinite actor JSON value")
    return json.loads(raw, object_pairs_hook=fields, parse_constant=constant)


def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def ordinary(path, maximum=MAX_PACKET):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "actor input must have an ordinary absolute path")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and before.st_size <= maximum, "actor input must be a bounded single-link regular file")
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(len(raw) == before.st_size
            and all(getattr(before, name) == getattr(after, name) for name in fields),
            "actor input changed during capture")
    return raw, {**pin(raw), "mode": stat.S_IMODE(before.st_mode)}


def image(path, maximum=512 << 20):
    path = Path(path).resolve(strict=True)
    raw, identity = ordinary(path, maximum)
    require(raw.startswith(b"\x7fELF") and os.access(path, os.X_OK),
            "actor executable must be the actual native ELF")
    return {"path": str(path), **identity}


def write_once(path, value):
    raw = encoded(value) + b"\n"
    with Path(path).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return pin(raw)


def source_value(raw):
    return {**pin(raw), "base64": base64.b64encode(raw).decode("ascii")}


def decode_source(value):
    require(type(value) is dict and set(value) == {"bytes", "sha256", "base64"},
            "complete actor source identity required")
    raw = base64.b64decode(value["base64"], validate=True)
    require(pin(raw) == {key: value[key] for key in ("bytes", "sha256")} and len(raw) <= 4 << 20,
            "actor source bytes differ")
    return raw


def selection(value):
    fields = {"schema", "actor_host", "service_host", "checker_host", "actor_target",
              "service_target", "actor_python", "actor_base", "codex"}
    require(type(value) is dict and set(value) == fields and value["schema"] == SELECTION,
            "explicit complete remote actor selection required")
    for key in ("actor_host", "service_host", "checker_host", "actor_target", "service_target"):
        require(type(value[key]) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", value[key]),
                "actor placement and SSH aliases must be explicit ordinary names")
    require(value["actor_host"] != value["service_host"]
            and value["checker_host"] == value["service_host"],
            "remote actor and original service/checker placement differ")
    for key in ("actor_python", "actor_base"):
        require(type(value[key]) is str and Path(value[key]).is_absolute()
                and ".." not in Path(value[key]).parts and "\x00" not in value[key],
                "ordinary absolute actor locator required")
    cli = value["codex"]
    require(type(cli) is dict and set(cli) == {"path", "bytes", "sha256", "mode"}
            and Path(cli["path"]).is_absolute() and type(cli["bytes"]) is int
            and 0 < cli["bytes"] <= 512 << 20 and type(cli["mode"]) is int
            and cli["mode"] & 0o7000 == 0 and cli["mode"] & 0o111
            and re.fullmatch("[0-9a-f]{64}", cli["sha256"]),
            "frozen actual CLI image identity required")
    return value


def actor_root(value, run_id):
    selection(value)
    require(type(run_id) is str and re.fullmatch("fresh-agent-[0-9a-f]{64}", run_id),
            "actor run id must be the original fresh namespace")
    return Path(value["actor_base"]) / run_id


def ssh_argv(target, python, code, arguments):
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", target) is not None
            and Path(python).is_absolute(), "explicit bounded SSH entry required")
    ssh = Path("/usr/bin/ssh").resolve(strict=True)
    return [str(ssh), *SSH_OPTIONS, target,
            shlex.join([python, "-I", "-B", "-c", code, *map(str, arguments)])]


BOOTSTRAP = r"""
import base64,hashlib,json,sys,types
raw=sys.stdin.buffer.read(16777217)
if len(raw)>16777216 or hashlib.sha256(raw).hexdigest()!=sys.argv[1]:
    raise ValueError("remote actor packet identity changed")
packet=json.loads(raw)
code=base64.b64decode(packet["code"]["base64"],validate=True)
if hashlib.sha256(code).hexdigest()!=sys.argv[2] or len(code)!=packet["code"]["bytes"]:
    raise ValueError("remote actor helper identity changed")
module=types.ModuleType("captured_remote_cli_actor")
module.__file__="<captured remote CLI actor>"
exec(compile(code,module.__file__,"exec",dont_inherit=True),module.__dict__)
raise SystemExit(module.remote_main(packet,{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}))
""".strip()

PROXY_BOOTSTRAP = r"""
import hashlib,json,os,socket,sys
from pathlib import Path
expected=json.loads(sys.argv[5])
actual={"hostname":socket.gethostname(),"uid":os.geteuid(),"machine":os.uname().machine}
if actual!=expected:
    raise ValueError("remote service proxy host identity changed")
path=Path(sys.argv[1])
raw=path.read_bytes()
if hashlib.sha256(raw).hexdigest()!=sys.argv[2]:
    raise ValueError("remote service proxy source changed")
sys.argv=[str(path),"--stdio-proxy",sys.argv[3],sys.argv[4]]
scope={"__name__":"__main__","__file__":str(path)}
exec(compile(raw,str(path),"exec",dont_inherit=True),scope)
""".strip()


def packet(value, helper_raw, action, **fields):
    selection(value)
    return {"schema": PACKET, "selection": value, "action": action,
            "code": source_value(helper_raw), **fields}


def invocation(value, request):
    raw = encoded(request) + b"\n"
    require(len(raw) <= MAX_PACKET, "remote actor packet exceeded its fixed bound")
    command = ssh_argv(value["actor_target"], value["actor_python"], BOOTSTRAP,
                       [pin(raw)["sha256"], request["code"]["sha256"]])
    return command, raw


def captured_module(path, identity, name):
    raw, actual = ordinary(path, 4 << 20)
    require(pin(raw) == identity, "captured actor module changed")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def load_prepared(value, run_id, expected):
    root = actor_root(value, run_id)
    require(root.resolve(strict=True) == root and root.is_dir(), "original actor root changed")
    raw, identity = ordinary(root / "prepared.json")
    require(pin(raw) == expected and identity["mode"] == 0o600, "original actor preparation changed")
    prepared = strict_json(raw)
    require(prepared["schema"] == PREPARED and prepared["selection"] == value
            and prepared["run_id"] == run_id and prepared["root"] == str(root),
            "original actor placement or identity differs")
    return root, prepared


def remote_prepare(request):
    value = selection(request["selection"])
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
            "remote actor requires the selected non-root Linux x86-64 host")
    root = actor_root(value, request["run_id"])
    require(root.parent.resolve(strict=True) == root.parent and root.parent.is_dir()
            and not root.exists(), "remote actor root must be a new ordinary owned directory")
    source = request["sources"]
    require(set(source) == {"agent", "owner"}, "complete captured actor source pair required")
    agent_raw, owner_raw = decode_source(source["agent"]), decode_source(source["owner"])
    helper_raw = decode_source(request["code"])
    root.mkdir(mode=0o700)
    (root / "workspace").mkdir(mode=0o700)
    sources = {"helper": helper_raw, "agent": agent_raw, "owner": owner_raw}
    for name, raw in sources.items():
        with (root / (name + ".py")).open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    cli = image(value["codex"]["path"])
    require(cli == value["codex"], "remote CLI bytes or mode differ from the frozen image")
    version = subprocess.check_output([cli["path"], "--version"], timeout=15).decode().strip()
    require(version == "codex-cli 0.144.1", "remote CLI parser requires the actual 0.144.1 client")
    require(type(request["model"]) is str
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", request["model"]),
            "one explicit actor model selector required")
    proxy = request["proxy"]
    require(type(proxy) is dict and set(proxy) == {"python", "source", "source_pin", "descriptor", "descriptor_sha256", "service_identity"}
            and all(Path(proxy[key]).is_absolute() for key in ("python", "source", "descriptor"))
            and proxy["source_pin"] == pin(agent_raw)
            and re.fullmatch("[0-9a-f]{64}", proxy["descriptor_sha256"]),
            "original service proxy tuple required")
    prepared = {"schema": PREPARED, "selection": value, "run_id": request["run_id"], "root": str(root),
        "sources": {name: pin(raw) for name, raw in sources.items()}, "source_tuple": request["source_tuple"],
        "cli": cli, "version": version, "model": request["model"], "proxy": proxy,
        "python": image(sys.executable), "ssh": image("/usr/bin/ssh"),
        "host": {"logical": value["actor_host"], "hostname": socket.gethostname(),
                 "uid": os.geteuid(), "machine": os.uname().machine},
        "model_invoked": False, "credential_values_read_by_observer": False,
        "clock_monotonic_ns": time.monotonic_ns()}
    prepared_pin = write_once(root / "prepared.json", prepared)
    return {"schema": PREPARED, "prepared": prepared, "pin": prepared_pin}


def source_unchanged(root, prepared):
    for name, identity in prepared["sources"].items():
        raw, actual = ordinary(root / (name + ".py"), 4 << 20)
        require(pin(raw) == identity and actual["mode"] == 0o600, "remote actor captured source changed")
    for key in ("cli", "python", "ssh"):
        require(image(prepared[key]["path"]) == prepared[key], "remote actor executable changed: " + key)


def proxy_command(prepared):
    proxy = prepared["proxy"]
    return ssh_argv(prepared["selection"]["service_target"], proxy["python"], PROXY_BOOTSTRAP,
                    [proxy["source"], proxy["source_pin"]["sha256"],
                     proxy["descriptor"], proxy["descriptor_sha256"],
                     encoded(proxy["service_identity"]).decode()])


def write_frame(fd, value, deadline_ns):
    raw = encoded(value) + b"\n"
    require(len(raw) <= 4 << 20, "actor frame exceeded the original JSONL line bound")
    offset = 0
    while offset < len(raw):
        remaining = (deadline_ns - time.monotonic_ns()) / 1e9
        if remaining <= 0:
            raise TimeoutError("actor frame exceeded the original common deadline")
        _, ready, _ = select.select([], [fd], [], min(0.05, remaining))
        if ready:
            try:
                count = os.write(fd, raw[offset:])
            except BlockingIOError:
                continue
            if count <= 0:
                raise BrokenPipeError("actor frame stream closed")
            offset += count


def run_actor(request, request_pin, *, emit=None):
    value = selection(request["selection"])
    root, prepared = load_prepared(value, request["run_id"], request["prepared"])
    deadline = request["deadline_monotonic_ns"]
    require(type(deadline) is int
            and prepared["clock_monotonic_ns"] < deadline
            <= prepared["clock_monotonic_ns"] + TOTAL_SECONDS * 1_000_000_000,
            "actor deadline is not the original bounded common window")
    prompt = base64.b64decode(request["prompt_base64"], validate=True)
    require(pin(prompt) == request["prompt"] and len(prompt) <= 4 << 20,
            "actor prompt changed or exceeded the fixed bound")
    # This durable intent is never reused to launch a second model process.
    write_once(root / "run-intent.json", {"request": request_pin, "run_id": request["run_id"],
        "prepared": request["prepared"], "deadline_monotonic_ns": deadline,
        "started_monotonic_ns": time.monotonic_ns(), "model_replay_allowed": False})
    result = {"schema": RESULT, "status": "HOLD", "run_id": request["run_id"],
              "prepared": request["prepared"], "run_request": request_pin, "root": str(root),
              "deadline_monotonic_ns": deadline, "model_replay_allowed": False,
              "model_process": None, "remote_cleanup_confirmed": False,
              "event_source": None, "sources_unchanged": False,
              "placement": {key: value[key] for key in ("actor_host", "service_host", "checker_host")}}
    counter = 0
    disconnected = False
    stop_signal = None
    last_heartbeat = 0
    previous_handlers = {}
    if emit is None:
        os.set_blocking(sys.stdout.fileno(), False)
        emit = lambda frame: write_frame(sys.stdout.fileno(), frame, deadline)
    def frame(kind, **fields):
        nonlocal counter, disconnected
        require(not disconnected, "actor frame stream has disconnected")
        value = {"schema": FRAME, "run_id": request["run_id"], "sequence": counter,
                 "kind": kind, **fields}
        counter += 1
        try:
            emit(value)
        except (BrokenPipeError, ConnectionError):
            disconnected = True
            raise
    def interrupted(number, _frame):
        nonlocal stop_signal
        stop_signal = number
    def stop_requested():
        nonlocal last_heartbeat, disconnected
        now = time.monotonic_ns()
        if stop_signal is not None or disconnected or now >= deadline - CLEANUP_SECONDS * 1_000_000_000:
            return True
        if now - last_heartbeat >= 500_000_000:
            try:
                frame("heartbeat", monotonic_ns=now)
            except (BrokenPipeError, ConnectionError, TimeoutError):
                disconnected = True
                return True
            last_heartbeat = now
        return False
    try:
        source_unchanged(root, prepared)
        agent = captured_module(root / "agent.py", prepared["sources"]["agent"], "captured_actor_agent")
        owner = captured_module(root / "owner.py", prepared["sources"]["owner"], "captured_actor_owner")
        arguments = agent.cli_command(prepared["cli"]["path"], prepared["model"],
            prepared["proxy"]["source"], prepared["proxy"]["descriptor"],
            prepared["proxy"]["descriptor_sha256"], root / "workspace", root,
            proxy_command=proxy_command(prepared))
        remaining = (deadline - time.monotonic_ns()) / 1e9 - CLEANUP_SECONDS
        require(0 < remaining <= TOTAL_SECONDS - CLEANUP_SECONDS,
                "actor setup exhausted the original common deadline")
        observer = agent.AgentEvents()
        event_digest, event_bytes = sha256(), 0
        def event(line):
            nonlocal event_bytes
            observer.line(line)
            event_digest.update(line + b"\n")
            event_bytes += len(line) + 1
            frame("event", line_base64=base64.b64encode(line).decode("ascii"))
        for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            previous_handlers[number] = signal.signal(number, interrupted)
        frame("started", prepared=request["prepared"], deadline_monotonic_ns=deadline)
        result["model_window_seconds"] = remaining
        result["model_owner_invoked_monotonic_ns"] = time.monotonic_ns()
        result["model_stop_deadline_monotonic_ns"] = deadline - CLEANUP_SECONDS * 1_000_000_000
        result["model_process"] = owner.run_owned(arguments, root / "workspace", root / "cli-run",
            input_bytes=prompt, wall_seconds=remaining, on_line=event,
            stop_requested=stop_requested, transport_limits=LIMITS)
        result["model_owner_returned_monotonic_ns"] = time.monotonic_ns()
        result["cleanup"] = {"reserved_within_common_window_seconds": CLEANUP_SECONDS,
                            "completion_observed_monotonic_ns": result["model_owner_returned_monotonic_ns"],
                            "start_separately_instrumented": False}
        process = result["model_process"]
        result["remote_cleanup_confirmed"] = bool(process.get("cleanup_confirmed")
            and process.get("leader_reaped") and process.get("streams_complete"))
        result["disconnected"] = disconnected
        result["stop_signal"] = stop_signal
        require(process.get("status") == "exited" and process.get("returncode") == 0
                and result["remote_cleanup_confirmed"], "original remote CLI did not finish with confirmed owned cleanup")
        events = observer.complete()
        raw, _ = ordinary(root / "cli-run/stdout.raw", LIMITS["stdout_limit_bytes"])
        expected_events = {"bytes": event_bytes, "sha256": event_digest.hexdigest()}
        require(pin(raw) == expected_events, "remote CLI raw stream and forwarded event lines differ")
        result["event_source"] = expected_events
        result["agent_events"] = events
        result["files"] = {name: pin(ordinary(root / "cli-run" / name, 32 << 20)[0])
                           for name in ("stdout.raw", "stderr.raw", "stdin.raw", "PROCESS.json")}
        source_unchanged(root, prepared)
        result["sources_unchanged"] = True
        require(time.monotonic_ns() <= deadline, "remote model and cleanup exceeded the original common deadline")
        result["status"] = "PASS"
    except BaseException as exc:
        result["error"] = {"type": type(exc).__name__, "message": str(exc)}
    finally:
        for number, previous in previous_handlers.items():
            signal.signal(number, previous)
        result["finished_monotonic_ns"] = time.monotonic_ns()
        result["disconnected"] = disconnected
        result_pin = write_once(root / "result.json", result)
        try:
            frame("terminal", report=result, report_pin=result_pin)
        except (BrokenPipeError, ConnectionError, TimeoutError):
            pass
    return result


def inspect_actor(request):
    root, prepared = load_prepared(request["selection"], request["run_id"], request["prepared"])
    value = {"schema": RESULT, "run_id": request["run_id"], "prepared": request["prepared"],
             "model_replay_allowed": False, "remote_terminal_state": "unknown", "report": None}
    path = root / "result.json"
    if path.exists():
        raw, identity = ordinary(path)
        require(identity["mode"] == 0o600, "actor terminal receipt mode changed")
        result = strict_json(raw)
        require(result["schema"] == RESULT and result["run_id"] == request["run_id"]
                and result["prepared"] == request["prepared"], "actor terminal receipt belongs to another run")
        value.update(remote_terminal_state="recorded", report=result, report_pin=pin(raw))
    intent = root / "run-intent.json"
    if intent.exists():
        raw, _ = ordinary(intent)
        value["retained_intent"] = {"pin": pin(raw), "value": strict_json(raw)}
    return value


def remote_main(request, request_pin):
    os.umask(0o077)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "remote actor requires Python -I -B with assertions enabled")
    require(type(request) is dict and request.get("schema") == PACKET,
            "remote actor packet schema changed")
    decode_source(request["code"])
    if request["action"] == "prepare":
        result = remote_prepare(request)
        sys.stdout.buffer.write(encoded(result) + b"\n")
        sys.stdout.buffer.flush()
        return 0
    if request["action"] == "inspect":
        result = inspect_actor(request)
        sys.stdout.buffer.write(encoded(result) + b"\n")
        sys.stdout.buffer.flush()
        return 0
    require(request["action"] == "run", "unsupported remote actor action")
    result = run_actor(request, request_pin)
    return 0 if result["status"] == "PASS" else 1


class ActorFrames:
    """Admit only the retained actor's frames and original CLI event bytes."""
    def __init__(self, run_id, prepared_pin, observer, deadline_monotonic_ns):
        self.run_id, self.prepared_pin, self.observer = run_id, prepared_pin, observer
        self.deadline_monotonic_ns = deadline_monotonic_ns
        self.sequence = 0
        self.started = False
        self.terminal = None
        self.event_digest = sha256()
        self.event_bytes = 0

    def line(self, raw):
        value = strict_json(raw)
        common = {"schema", "run_id", "sequence", "kind"}
        require(type(value) is dict and value.get("schema") == FRAME
                and value.get("run_id") == self.run_id and type(value.get("sequence")) is int
                and value["sequence"] == self.sequence and self.terminal is None,
                "actor frame identity, sequence or terminal order differs")
        self.sequence += 1
        kind = value["kind"]
        if kind == "started":
            require(not self.started and set(value) == common | {"prepared", "deadline_monotonic_ns"}
                    and value["prepared"] == self.prepared_pin
                    and type(value["deadline_monotonic_ns"]) is int
                    and value["deadline_monotonic_ns"] == self.deadline_monotonic_ns,
                    "actor start frame differs")
            self.started = True
        elif kind == "heartbeat":
            require(self.started and set(value) == common | {"monotonic_ns"}
                    and type(value["monotonic_ns"]) is int, "actor heartbeat frame differs")
        elif kind == "event":
            require(self.started and set(value) == common | {"line_base64"}, "actor event frame differs")
            line = base64.b64decode(value["line_base64"], validate=True)
            require(line and b"\n" not in line and len(line) <= 4 << 20, "actor event must be one original JSONL line")
            self.observer.line(line)
            self.event_digest.update(line + b"\n")
            self.event_bytes += len(line) + 1
        elif kind == "terminal":
            require(set(value) == common | {"report", "report_pin"}
                    and pin(encoded(value["report"]) + b"\n") == value["report_pin"],
                    "actor terminal receipt bytes differ")
            result = value["report"]
            require(result.get("schema") == RESULT and result.get("run_id") == self.run_id
                    and result.get("prepared") == self.prepared_pin
                    and result.get("model_replay_allowed") is False, "actor terminal receipt identity differs")
            self.terminal = result
        else:
            raise ValueError("unknown actor frame kind")

    def complete(self):
        result = self.terminal
        require(self.started and result is not None and result.get("status") == "PASS"
                and result.get("remote_cleanup_confirmed") is True
                and result.get("sources_unchanged") is True
                and result.get("event_source") ==
                    {"bytes": self.event_bytes, "sha256": self.event_digest.hexdigest()},
                "remote actor did not retain a complete bound terminal event stream")
        require(result["agent_events"] == self.observer.complete(), "remote and controller event observations differ")
        return result



def conservative_remote_deadline(remote_probe_ns, controller_receipt_ns, controller_deadline_ns):
    require(all(type(value) is int and value > 0 for value in
                (remote_probe_ns, controller_receipt_ns, controller_deadline_ns)),
            "actor monotonic clock observations must be exact positive integers")
    remaining = controller_deadline_ns - controller_receipt_ns
    require(CLEANUP_SECONDS * 1_000_000_000 < remaining <= TOTAL_SECONDS * 1_000_000_000,
            "actor probe exhausted or extended the original common deadline")
    return remote_probe_ns + remaining - CLEANUP_SECONDS * 1_000_000_000


def controller_run(value, helper_raw, agent_raw, owner_raw, source_tuple, run_id,
                   proxy, model, prompt, output, run_owned, observer):
    """Use one common deadline and retain unknown outcomes under the original id."""
    value = selection(value)
    output = Path(output)
    output.mkdir(mode=0o700)
    started = time.monotonic_ns()
    deadline = started + TOTAL_SECONDS * 1_000_000_000
    report = {"schema": RESULT, "status": "HOLD", "run_id": run_id,
              "model_replay_allowed": False, "placement": {key: value[key] for key in
                  ("actor_host", "service_host", "checker_host")},
              "started_monotonic_ns": started, "deadline_monotonic_ns": deadline,
              "total_wall_seconds": TOTAL_SECONDS, "cleanup_reserved_seconds_each_owner": CLEANUP_SECONDS,
              "clock_policy": "remote probe time plus remaining controller monotonic window at receipt",
              "prepared": None, "remote_terminal_state": "unknown", "reconciliation": None,
              "controller_transport": None, "model_process": None}
    local_ssh = image("/usr/bin/ssh")
    def persist():
        # Private packet files carry exact code/prompt bytes; this public record has only their pins.
        path = output / "report.json"
        raw = encoded(report) + b"\n"
        with path.open("wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    def exchange(action, request, seconds, on_line=None):
        command, raw = invocation(value, request)
        require(image("/usr/bin/ssh") == local_ssh, "controller SSH executable changed")
        packet_path = output / (action + "-packet.json")
        request_pin = write_once(packet_path, request)
        require(request_pin == pin(raw), "actor request encoding changed")
        process = run_owned(command, output, output / (action + "-transport"),
            input_bytes=raw, wall_seconds=seconds, on_line=on_line, transport_limits=LIMITS)
        return process, raw
    persist()
    prepared = None
    try:
        request = packet(value, helper_raw, "prepare", run_id=run_id,
            sources={"agent": source_value(agent_raw), "owner": source_value(owner_raw)},
            source_tuple=source_tuple, proxy=proxy, model=model)
        remaining = (deadline - time.monotonic_ns()) / 1e9 - 2 * CLEANUP_SECONDS
        require(remaining > 0, "actor setup exhausted the original deadline")
        process, _ = exchange("prepare", request, min(30, remaining))
        report["preparation_transport"] = process
        require(process.get("status") == "exited" and process.get("returncode") == 0
                and all(process.get(key) is True for key in
                        ("cleanup_confirmed", "leader_reaped", "streams_complete")),
                "remote actor preparation outcome is not confirmed")
        prepared_raw, _ = ordinary(output / "prepare-transport/stdout.raw")
        value_prepared = strict_json(prepared_raw)
        prepared = value_prepared["prepared"]
        require(value_prepared["schema"] == PREPARED
                and pin(encoded(prepared) + b"\n") == value_prepared["pin"]
                and prepared["selection"] == value and prepared["run_id"] == run_id
                and prepared["source_tuple"] == source_tuple
                and prepared["proxy"] == proxy and prepared["model"] == model
                and prepared["cli"] == value["codex"] and prepared["version"] == "codex-cli 0.144.1"
                and prepared["sources"] == {"helper": pin(helper_raw), "agent": pin(agent_raw), "owner": pin(owner_raw)},
                "remote actor preparation does not bind the selected full tuple")
        received = time.monotonic_ns()
        # The probe occurred before receipt. Using receipt as its controller
        # counterpart conservatively deducts all response latency and setup.
        remote_deadline = conservative_remote_deadline(prepared["clock_monotonic_ns"], received, deadline)
        report.update(prepared={"value": prepared, "pin": value_prepared["pin"]},
                      probe_received_monotonic_ns=received,
                      setup_elapsed_ns=received - started,
                      remote_deadline_monotonic_ns=remote_deadline)
        persist()
        frames = ActorFrames(run_id, value_prepared["pin"], observer, remote_deadline)
        request = packet(value, helper_raw, "run", run_id=run_id, prepared=value_prepared["pin"],
            deadline_monotonic_ns=remote_deadline, prompt=pin(prompt),
            prompt_base64=base64.b64encode(prompt).decode("ascii"))
        remaining = (deadline - time.monotonic_ns()) / 1e9 - CLEANUP_SECONDS
        require(remaining > CLEANUP_SECONDS, "actor connection exhausted the original deadline")
        report["controller_transport_window_seconds"] = remaining
        report["run_dispatch_monotonic_ns"] = time.monotonic_ns()
        process, _ = exchange("run", request, remaining, on_line=frames.line)
        report["run_returned_monotonic_ns"] = time.monotonic_ns()
        report["controller_transport"] = process
        if frames.terminal is not None:
            report["remote_terminal_state"] = "recorded"
            report["remote"] = frames.terminal
            report["model_process"] = frames.terminal.get("model_process")
        persist()
        require(process.get("status") == "exited" and process.get("returncode") == 0
                and all(process.get(key) is True for key in
                        ("cleanup_confirmed", "leader_reaped", "streams_complete")),
                "actor SSH transport did not finish with complete owned cleanup")
        result = frames.complete()
        require(result["deadline_monotonic_ns"] == remote_deadline
                and result["finished_monotonic_ns"] <= remote_deadline,
                "remote actor reset or exceeded the common model deadline")
        require(time.monotonic_ns() <= deadline, "actor transport and cleanup exceeded original 1800 seconds")
        require(image("/usr/bin/ssh") == local_ssh, "controller SSH executable changed")
        report["status"] = "PASS"
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc)}
    finally:
        # Read only the same actor identity. Missing receipts mean unknown;
        # neither inspect nor this caller ever submits the model a second time.
        if prepared is not None and report["status"] != "PASS":
            try:
                remaining = (deadline - time.monotonic_ns()) / 1e9 - CLEANUP_SECONDS
                require(remaining > 0,
                        "same-actor inspection deferred after the original common window")
                request = packet(value, helper_raw, "inspect", run_id=run_id,
                                 prepared=report["prepared"]["pin"])
                report["reconciliation_window_seconds"] = min(15, remaining)
                process, _ = exchange("inspect", request, report["reconciliation_window_seconds"])
                report["reconciliation_transport"] = process
                require(process.get("status") == "exited" and process.get("returncode") == 0
                        and process.get("cleanup_confirmed") is True, "same-actor inspection unavailable")
                raw, _ = ordinary(output / "inspect-transport/stdout.raw")
                observed = strict_json(raw)
                require(observed["run_id"] == run_id and observed["prepared"] == report["prepared"]["pin"]
                        and observed["model_replay_allowed"] is False, "same-actor inspection identity changed")
                report["reconciliation"] = observed
                report["remote_terminal_state"] = observed["remote_terminal_state"]
            except BaseException as exc:
                report["reconciliation_error"] = {"type": type(exc).__name__, "message": str(exc)}
        report["finished_monotonic_ns"] = time.monotonic_ns()
        if report["status"] == "PASS" and report["finished_monotonic_ns"] > deadline:
            report["status"] = "HOLD"
            report["error"] = {"type": "TimeoutError", "message": "actor completion exceeded original 1800 seconds"}
        report["elapsed_ns"] = report["finished_monotonic_ns"] - started
        report["controller_cleanup"] = {
            "reserved_within_common_window_seconds": CLEANUP_SECONDS,
            "completion_observed_monotonic_ns": report.get("run_returned_monotonic_ns"),
            "start_separately_instrumented": False,
            "confirmed": bool(report.get("controller_transport") and
                              report["controller_transport"].get("cleanup_confirmed"))}
        report["controller_ssh"] = local_ssh
        persist()
    return report
