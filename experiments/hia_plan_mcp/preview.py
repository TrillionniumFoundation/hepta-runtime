"""Read-only development MCP server for explicit HIA v5 plans on Linux."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import time
from types import ModuleType

HERE = Path(__file__).resolve().parent
IDENTITY = "24d88246cac15b63ec93203cf8789742cd801f7dc12c335aba81becddbbd1a87"
REQUEST_LIMIT = 256*1024
VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")
MAX_ACTIVE, DEADLINE, RESULT_LIMIT = 2, 100, 512 * 1024
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "HOME": "/dev/null",
       "GIT_OPTIONAL_LOCKS": "0", "GIT_ALLOW_PROTOCOL": "", "GIT_NO_LAZY_FETCH": "1",
       "GIT_NO_REPLACE_OBJECTS": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_CONFIG_COUNT": "2", "GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "false",
       "GIT_CONFIG_KEY_1": "core.hooksPath", "GIT_CONFIG_VALUE_1": "/dev/null",
       "GIT_TERMINAL_PROMPT": "0"}


SCHEMA = "hepta.hia.machine-preview.v1"
HEAD = "0785eef9cebb818efdf88cfb31617acaeb839466"
TREE = "cf26f75b1d3b3946e9583a62af6a685a739868b2"
INVENTORY = "34eb1ee7f889a242effa1b5461b7be4f476e551b4ad2d4b217e2cfd778aa61af"
PREFIX = "hia_v5_"
DESCRIPTIONS = {
    "profile": "Discover v5 x86-64 Linux plan capabilities and a multi-function example.",
    "template": "Bind all functions, effects, blocks and placements to the exact inline HIA and canonical v1. Optional borrowed entry requires an extent.",
    "choices": "Check all single-location edits against whole-plan lifetime and register constraints. Does not check byte limits.",
    "check": "Emit and re-emit the complete ELF in memory. Return identities, frame sizes and optional source location, without running it.",
}


def digest(b):
    return sha256(b).hexdigest()


def wire(v):
    return json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False).encode()


class Refused(ValueError):
    def __init__(self,code,phase,**extra):
        self.record = dict(code=code,phase=phase,**extra)
        super().__init__(code)


def need(ok,code,phase="request",**extra):
    if not ok:
        raise Refused(code,phase,**extra)


def parse_request(raw):
    def unique(pairs):
        need(len(pairs) == len(dict(pairs)), "E_DUPLICATE")
        return dict(pairs)
    def invalid(_):
        raise Refused("E_NUMBER","request")
    need(type(raw) is bytes and len(raw) <= REQUEST_LIMIT, "E_REQUEST_SIZE")
    return json.loads(raw.decode("utf-8"),object_pairs_hook=unique,parse_constant=invalid)


def envelope(ok,**fields):
    return dict(schema=SCHEMA,ok=ok,hepta=HEAD,executed=False,published=False,
                deployment_authority=False,**fields)


def trusted_bytes(path, pin):
    if path != path.resolve(strict=True) or not path.is_file():
        raise ValueError("ordinary pinned source required")
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != pin:
        raise ValueError("source pin mismatch")
    return raw


def trusted_module(path, pin):
    # Compile only the captured, hash-checked Python dependencies, never request data.
    module = ModuleType(path.stem)
    module.__file__ = str(path)
    source = trusted_bytes(path, pin)
    exec(compile(source, str(path), "exec"), vars(module))
    return module


def refuse(code, phase="request"):
    return envelope(False, diagnostic={"code": code, "phase": phase})


def audit(event, args):
    if event == "open" and args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
        raise PermissionError("write denied")
    if event.startswith(("socket.", "ctypes.", "subprocess.")) or event in {
        "os.system", "os.exec", "os.posix_spawn", "os.fork", "os.spawn", "os.remove",
        "os.rename", "os.mkdir", "os.rmdir", "os.chmod", "os.link", "os.symlink", "os.truncate",
        "mmap.__new__"
    }:
        raise PermissionError("effect denied")


def obj(props, required=None):
    return {"type": "object", "properties": props,
            "required": list(props) if required is None else list(required), "additionalProperties": False}


def setup(root):
    global service
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and __debug__):
        raise ValueError("use -I -S -B")
    if any(k.startswith(("HEPTA_", "HIA_")) and v for k,v in os.environ.items()):
        raise ValueError("ambient selector")
    if not root.is_absolute() or root.resolve(strict=True) != root or root in HERE.parents or root == HERE:
        raise ValueError("external absolute checkout required")
    os.environ.clear()
    os.environ.update(ENV)
    sys.pycache_prefix = os.devnull
    helper = trusted_module(root / "tools/hia_core_source_identity.py", IDENTITY)

    def verify():
        info = helper._source_state()
        need((info["head"], info["tree"], info["status"]) == (HEAD, TREE, "")
                 and len(info["files"]) == 4611 and digest(wire(info["files"])) == INVENTORY,
                 "E_CHECKOUT", "checkout")

    verify()
    trusted_bytes(root / "tools/hia_plan_text.py", "88e825e0a706ed12232f659ce66e6f4a29ff1c4e4f615daea8721b4f858b790e")
    sys.path.insert(0, str(root))
    from tools import hia_plan_text as service
    return verify


def inputs(action):
    source = dict(type="string", minLength=1, maxLength=32768)
    sidecar = dict(type="string", minLength=1, maxLength=131072)
    name = dict(type="string", pattern=r"^[a-zA-Z_][a-zA-Z_0-9]{0,127}$")
    spec = {"profile": obj({}),
            "template": obj(dict(source=source, borrowed=obj(dict(function=name,
                extent=dict(type="string", pattern=r"^[1-9][0-9]{0,6}$")))), ["source"]),
            "choices": obj(dict(source=source, sidecar=sidecar, function=name, value=name)),
            "check": obj(dict(source=source, sidecar=sidecar,
                                core_path=dict(type="string", pattern=r"^/functions/[0-9]+/blocks/[0-9]+/ops/[0-9]+$", maxLength=128)),
                           ["source", "sidecar"])}
    return spec[action]


def answer(args):
    action = args.pop("action")
    need(action in DESCRIPTIONS and valid(args, inputs(action)), "E_ARGUMENTS")
    if action == "profile":
        demo = trusted_bytes(HERE / "branches.hepta", "f776a8b275852299362cbdd4dc99e120f228fbd86ff1cc7cc135d8a1108d8652")
        return dict(**service.profile(), max_inline_source_bytes=32768, max_inline_plan_bytes=131072,
                    frame_limit_bytes=REQUEST_LIMIT, entry_extent_encoding="decimal string",
                    next_call=dict(name=PREFIX + "template", arguments=dict(source=demo.decode())))
    src = args["source"].encode()
    need(len(src) <= 32768, "E_SOURCE_SIZE")
    if action == "template":
        b = args.get("borrowed")
        exports = ((b["function"],int(b["extent"])),) if b else ()
        data = service.template(src, borrowed=exports)
        need(len(data) <= 131072, "E_PLAN_SIZE")
        return dict(sidecar=data.decode("ascii"), sidecar_sha256=sha256(data).hexdigest())
    data = args["sidecar"].encode()
    need(len(data) <= 131072, "E_PLAN_SIZE")
    if action == "choices":
        return service.placements(src, data, args["function"], args["value"])
    raw, meta = service.build(src, data)
    mapping = meta["mapping"]
    result = {k: mapping[k] for k in (
        "source_sha256", "canonical_source_sha256", "core_sha256", "object_sha256",
        "machine_plan_sha256", "object_bytes", "machine_text_bytes", "machine_text_sha256",
        "node_count", "all_machine_bytes_mapped", "backend_refinement_proved", "target", "profile")}
    need(sha256(raw).hexdigest() == result["object_sha256"], "E_OBJECT")
    result.update({k:meta[k] for k in ("sidecar_sha256", "limits", "canonical_object_bytes_equal",
                                      "borrowed_exports", "caller_owns_allocation_validity")})
    result["frames"] = {k:v["planned_frame_bytes"] for k,v in meta["frames"].items()}
    if "core_path" in args:
        found = [r for r in mapping["nodes"] if r["path"] == args["core_path"]]
        need(len(found) == 1 and found[0]["status"] == "mapped", "E_UNMAPPED", "source-map")
        result["node"] = found[0]
    return result


def worker(root):
    raw = sys.stdin.buffer.read(262145)
    try:
        verify = setup(root)
        request = parse_request(raw)
        sys.stdout.buffer.write(b"!")
        sys.stdout.buffer.flush()
        scanning = [False]
        sys.addaudithook(lambda event, args: None if scanning[0] else audit(event, args))
        try:
            out = envelope(True, result=answer(request))
        except Refused as exc:
            out = envelope(False, diagnostic=exc.record)
        except service.Rejected as exc:
            out = envelope(False, diagnostic=dict(phase="plan", **exc.details))
        except service.MachinePlanRejected as exc:
            out = envelope(False, diagnostic=dict(code="E_HIA_MACHINE_PLAN", phase="placement",
                               message=str(exc), query="hia_v5_choices"))
        except ValueError as exc:
            out = envelope(False, diagnostic=dict(code=getattr(exc, "code", "E_PROGRAM"),
                               phase="program", line=getattr(exc, "line", None), message=str(exc)[:480]))
        except Exception:
            out = refuse("E_CHECK_FAILED", "validation")
        scanning[0] = True
        verify()
        if len(wire(out)) > RESULT_LIMIT:
            out = refuse("E_RESPONSE_SIZE","response")
        sys.stdout.buffer.write(wire(out))
        sys.stdout.buffer.flush()
        return 0
    except Exception:
        return 2


def outputs():
    constants = {"schema": {"const": SCHEMA}, "hepta": {"const": HEAD},
                 "executed": {"const": False}, "published": {"const": False},
                 "deployment_authority": {"const": False}}
    properties = {**constants, "ok": {"type": "boolean"}, "result": {"type": "object"},
                  "diagnostic": {"type": "object", "required": ["code", "phase"],
                                 "properties": {"code": {"type": "string"}, "phase": {"type": "string"}}}}
    return {**obj(properties, [*constants, "ok"]),
            "oneOf": [{"properties": {"ok": {"const": True}}, "required": ["result"], "not": {"required": ["diagnostic"]}},
                      {"properties": {"ok": {"const": False}}, "required": ["diagnostic"], "not": {"required": ["result"]}}]}


def catalog(modern):
    return [{"name": PREFIX + action, "description": description, "inputSchema": inputs(action),
             **({"outputSchema": outputs()} if modern else {}),
             "annotations": {"readOnlyHint": True, "destructiveHint": False,
                             "idempotentHint": True, "openWorldHint": False}}
            for action, description in DESCRIPTIONS.items()]


def valid(value, schema):
    if schema["type"] == "string":
        return (type(value) is str and schema.get("minLength", 0) <= len(value) <= schema.get("maxLength", 262144)
                and re.fullmatch(schema.get("pattern", r"[\s\S]*"), value) is not None)
    return (type(value) is dict and set(schema["required"]) <= value.keys()
            and ("properties" not in schema or all(key in schema["properties"] and
                  valid(part, schema["properties"][key]) for key, part in value.items())))


def identifier(v):
    return type(v) is int and abs(v) < 2**53 or type(v) is str and 0 < len(v) <= 128


class Job:
    def __init__(self, root, raw, token):
        self.pending, self.token = memoryview(raw), token
        self.received = bytearray()
        self.deadline = time.monotonic() + DEADLINE
        self.p = subprocess.Popen([sys.executable, "-I", "-S", "-B", str(HERE / "preview.py"),
                                   "--worker", "--checkout", str(root)], env=ENV,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  bufsize=0, start_new_session=True)

    def stop(self):
        # Each process has its own session. Reap this exact worker before returning.
        if self.p.returncode is None:
            try:
                os.killpg(self.p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.p.wait()
        self.p.stdin.close()
        self.p.stdout.close()

    def feed(self):
        try:
            self.pending = self.pending[os.write(self.p.stdin.fileno(), self.pending[:4096]):]
        except BrokenPipeError:
            self.pending = memoryview(b"")
        if not self.pending:
            self.p.stdin.close()


class Server:
    def __init__(self, root):
        self.root, self.phase, self.modern = root, "fresh", False
        self.active = {}
        self.frame = bytearray()
        self.dropping = False
        self.outbox = bytearray()

    def send(self, **data):
        self.outbox.extend(wire({"jsonrpc": "2.0", **data}) + b"\n")
        if len(self.outbox) > 8 * 1024 * 1024:
            raise BrokenPipeError("client backpressure")

    def error(self, ident, code, message):
        self.send(id=ident, error={"code": code, "message": message})

    def answer(self, ident, output):
        result = {"isError": not output["ok"], "content": [{"type": "text", "text": wire(output).decode()}]}
        if self.modern:
            result["structuredContent"] = output
        self.send(id=ident, result=result)

    def message(self, req):
        if type(req) is not dict or req.get("jsonrpc") != "2.0" or type(req.get("method")) is not str:
            return self.error(None, -32600, "Invalid request")
        method, params, ident = req["method"], req.get("params", {}), req.get("id")
        if "id" not in req:
            if type(params) is dict and set(req) <= {"jsonrpc", "method", "params"}:
                if method == "notifications/initialized" and self.phase == "initializing":
                    self.phase = "ready"
                if method == "notifications/cancelled" and identifier(params.get("requestId")):
                    job = self.active.pop(params["requestId"], None)
                    if job:
                        job.stop()
            return
        if not identifier(ident) or ident in self.active or set(req) - {"jsonrpc", "method", "params", "id"}:
            return self.error(None, -32600, "Invalid or duplicate request ID")
        if type(params) is not dict or type(params.get("_meta", {})) is not dict:
            return self.error(ident, -32602, "Invalid parameters")
        meta = params.pop("_meta", {})
        if method == "ping":
            if params:
                return self.error(ident, -32602, "Ping accepts no arguments")
            return self.send(id=ident, result={})
        if method == "initialize" and self.phase == "fresh":
            version = params.get("protocolVersion")
            client = params.get("clientInfo")
            if (type(version) is not str or type(client) is not dict
                    or not all(type(client.get(k)) is str for k in ("name", "version"))
                    or type(params.get("capabilities")) is not dict):
                return self.error(ident, -32602, "Invalid initialization")
            protocol = version if version in VERSIONS else VERSIONS[0]
            self.modern, self.phase = protocol != "2025-03-26", "initializing"
            return self.send(id=ident, result={"protocolVersion": protocol, "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "hia-v5-plan-review", "version": "1.0.0"},
                "instructions": "Start with hia_v5_profile. Inline HIA only. Two calls at once. No execution, writes or deployment."})
        if self.phase != "ready" or method == "initialize":
            return self.error(ident, -32600, "Expected initialize then notifications/initialized")
        if method == "tools/list":
            if params:
                return self.error(ident, -32602, "This catalog has no cursor")
            return self.send(id=ident, result={"tools": catalog(self.modern)})
        if method != "tools/call":
            return self.error(ident, -32601, "Unknown method")
        name, args = params.get("name"), params.get("arguments", {})
        if type(name) is not str or not name.startswith(PREFIX) or name[len(PREFIX):] not in DESCRIPTIONS:
            return self.error(ident, -32602, "Unknown tool")
        action = name[len(PREFIX):]
        token = meta.get("progressToken")
        if (set(params) - {"name", "arguments"} or token is not None and not identifier(token)
                or not valid(args, inputs(action))):
            return self.error(ident, -32602, "Arguments do not match inputSchema")
        if len(self.active) >= MAX_ACTIVE:
            return self.error(ident, -32001, "Two preview workers already active")
        raw = wire({"action": action, **args})
        if len(raw) > REQUEST_LIMIT:
            return self.answer(ident, refuse("E_REQUEST_SIZE"))
        try:
            self.active[ident] = Job(self.root, raw, token)
        except OSError:
            self.answer(ident, refuse("E_WORKER", "isolation"))

    def accept(self, data):
        chunks = data.split(b"\n")
        for i, part in enumerate(chunks):
            if not self.dropping and len(self.frame) + len(part) <= REQUEST_LIMIT:
                self.frame.extend(part)
            else:
                self.dropping = True
            if i == len(chunks) - 1:
                break
            if self.dropping:
                self.error(None, -32600, "Frame exceeds 256 KiB")
            else:
                try:
                    req = parse_request(bytes(self.frame))
                    # Reject non-finite exponent forms and lone Unicode surrogates.
                    json.dumps(req, ensure_ascii=False, allow_nan=False).encode()
                except (ValueError, TypeError, OverflowError, RecursionError):
                    self.error(None, -32700, "Invalid JSON or duplicate key")
                else:
                    self.message(req)
            self.frame.clear()
            self.dropping = False

    def receive(self, ident, job):
        piece = os.read(job.p.stdout.fileno(), 65536)
        if piece:
            if not job.received and piece.startswith(b"!") and job.token is not None:
                self.send(method="notifications/progress", params={"progressToken": job.token,
                    "progress": 1, "total": 2, "message": "Worker verified the checkout."})
            job.received.extend(piece)
            if len(job.received) <= RESULT_LIMIT + 1:
                return
        try:
            if piece or job.p.wait(timeout=2) or not job.received.startswith(b"!"):
                raise ValueError
            output = json.loads(job.received[1:])
            if (output.get("hepta") != HEAD or output.get("schema") != SCHEMA
                    or any(output.get(k) is not False for k in ("executed", "published", "deployment_authority"))):
                raise ValueError
        except (ValueError, TypeError, subprocess.SubprocessError):
            output = refuse("E_CHECKOUT_OR_WORKER", "isolation")
        job.stop()
        del self.active[ident]
        self.answer(ident, output)

    def run(self):
        incoming, outgoing = sys.stdin.fileno(), sys.stdout.fileno()
        reading = True
        try:
            while reading or self.active or self.outbox:
                readers = [incoming] if reading else []
                writers = [outgoing] if self.outbox else []
                for job in self.active.values():
                    readers.append(job.p.stdout.fileno())
                    if job.pending:
                        writers.append(job.p.stdin.fileno())
                deadline = min((x.deadline for x in self.active.values()), default=None)
                timeout = None if deadline is None else max(0, deadline-time.monotonic())
                rd, wr, _ = select.select(readers, writers, [], timeout)
                if outgoing in wr:
                    del self.outbox[:os.write(outgoing, self.outbox[:4096])]
                ready = list(self.active.items())
                # Process incoming cancellations before committing ready results.
                # A new call may reuse a closed pipe descriptor in the same turn.
                if incoming in rd:
                    data = os.read(incoming, 65536)
                    if data:
                        self.accept(data)
                    else:
                        reading = False
                for ident, job in ready:
                    if self.active.get(ident) is not job:
                        continue
                    if time.monotonic() >= job.deadline:
                        job.stop()
                        del self.active[ident]
                        self.answer(ident, refuse("E_DEADLINE", "isolation"))
                    elif job.p.stdout.fileno() in rd:
                        self.receive(ident, job)
                    elif job.pending and job.p.stdin.fileno() in wr:
                        job.feed()
        finally:
            for job in self.active.values():
                job.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--checkout", type=Path, required=True)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        return worker(args.checkout)
    try:
        setup(args.checkout)
    except Exception:
        print("Frozen checkout or isolated launcher rejected.", file=sys.stderr)
        return 2
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        Server(args.checkout).run()
    except (BrokenPipeError, KeyboardInterrupt):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
