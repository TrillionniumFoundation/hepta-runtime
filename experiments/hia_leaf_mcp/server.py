"""Linux read-only MCP for fixed HIA leaf-plan checks. No target execution.

Stdio framing, supervision and MCP lifecycles adapted from Runtime's
experiments/hia_plan_mcp/preview.py (source SHA-256 in dependencies.json).
"""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import builtins
import resource
import importlib.util
import select
import signal
import subprocess
import sys
import time
from types import ModuleType

HERE = Path(__file__).resolve().parent
REQUEST_LIMIT = 256 * 1024
VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")
MAX_ACTIVE, DEADLINE, RESULT_LIMIT = 2, 100, 512 * 1024
ENV = {
    "PATH": "/usr/bin:/bin",
    "LANG": "C",
    "LC_ALL": "C",
    "HOME": "/dev/null",
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_ALLOW_PROTOCOL": "",
    "GIT_NO_LAZY_FETCH": "1",
    "GIT_NO_REPLACE_OBJECTS": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_COUNT": "2",
    "GIT_CONFIG_KEY_0": "core.fsmonitor",
    "GIT_CONFIG_VALUE_0": "false",
    "GIT_CONFIG_KEY_1": "core.hooksPath",
    "GIT_CONFIG_VALUE_1": "/dev/null",
    "GIT_TERMINAL_PROMPT": "0",
}


LOCK_SHA = "71b70fa5bf2e918472b01154d92d64daaf3111cf3ec5c356ddb743385ef41552"
SCHEMA = "hepta.hia.leaf-review.v1"
HEAD = "0785eef9cebb818efdf88cfb31617acaeb839466"
PREFIX = "hia_leaf_"
DESCRIPTIONS = {
    "profile": "Discover the restricted x86-64 SysV leaf profile, a checked weighted example and a next call.",
    "describe": "Check inline HIA and canonical v1 and list the Core values, source locations and required plan header.",
    "check": "Verify the inline plan against Core, repeat ELF generation and prove the restricted register code. Return digests, never bytes.",
    "choices": "Try individual line substitutions, up to eight. Recheck the whole plan for each. The caller chooses, even if none qualify.",
    "apply": "Recheck a bound edit and return its checked replacement line and new receipt. The caller edits its own text.",
    "locate": "Recheck source, plan and receipt, then resolve an ELF file offset to a plan line and direct or supporting source locations.",
}


def digest(b):
    return sha256(b).hexdigest()


def wire(v):
    return json.dumps(
        v, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode()


class Refused(ValueError):
    def __init__(self, code, phase, **extra):
        self.record = dict(code=code, phase=phase, **extra)
        super().__init__(code)


def need(ok, code, phase="request", **extra):
    if not ok:
        raise Refused(code, phase, **extra)


def parse_request(raw):
    def unique(pairs):
        need(len(pairs) == len(dict(pairs)), "E_DUPLICATE")
        return dict(pairs)

    def invalid(_):
        raise Refused("E_NUMBER", "request")

    need(type(raw) is bytes and len(raw) <= REQUEST_LIMIT, "E_REQUEST_SIZE")
    return json.loads(
        raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid
    )


def envelope(ok, **fields):
    return dict(
        schema=SCHEMA,
        ok=ok,
        hepta=HEAD,
        executed=False,
        published=False,
        deployment_authority=False,
        **fields,
    )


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


def obj(props, required=None):
    return {
        "type": "object",
        "properties": props,
        "required": list(props) if required is None else list(required),
        "additionalProperties": False,
    }


BRIDGE_SHA = "01307c6eeb1c99d7dac94e0253a880b822a820aab606072eb1efa994034df1c6"
CROSS = None
EVIDENCE = None


WSP_SHA = "cc7a5f305b25830ec90a1bda59f7c67d9cef9783e203dc752b153910f7f4f258"


def enable_contracts(path, wsp=False):
    global CROSS, EVIDENCE
    CROSS = trusted_module(HERE / "contracts.py", BRIDGE_SHA)
    if wsp:
        CROSS = trusted_module(HERE / "wsp.py", WSP_SHA).extend(CROSS)
    EVIDENCE = CROSS.Evidence(path)
    DESCRIPTIONS.update(CROSS.NAMES)


def inputs(action):
    if CROSS and action in CROSS.NAMES:
        return CROSS.inputs(action, obj)

    def string(n, pattern=None):
        s = {"type": "string", "minLength": 1, "maxLength": n}
        if pattern is not None:
            s["pattern"] = pattern
        return s

    def integer(low, high):
        return {"type": "integer", "minimum": low, "maximum": high}

    h = string(64, "^[0-9a-f]{64}$")
    number = integer(0, 65536)
    unsat = string(5, "^unsat$")
    line = integer(1, 171)
    entry = {"source": string(32768)}
    inline = {**entry, "plan": string(16384)}
    edit = string(1024, r"^[ -~]+$")
    patch = obj(
        dict(
            line=line,
            old=string(16384, r"^[ -~]*$"),
            new=edit,
            before_plan_sha256=h,
            core_sha256=h,
            source_sha256=h,
        )
    )
    # An empty original line may itself be the requested syntax repair.
    patch["properties"]["old"]["minLength"] = 0
    proof = obj(
        dict(
            assertions=integer(1, 160),
            z3=unsat,
            cvc5=unsat,
            cvc5_commuted_bvadd_bvmul_nodes=number,
            cvc5_query_sha256=h,
            z3_query_sha256=h,
        )
    )
    receipt = obj(
        dict(
            core_sha256=h,
            source_sha256=h,
            canonical_sha256=h,
            plan_sha256=h,
            object_sha256=h,
            object_bytes=number,
            text_sha256=h,
            text_offset=number,
            text_bytes=number,
            alignment=number,
            proof=proof,
            origin_table_sha256=h,
            instructions_sha256=h,
        )
    )
    return {
        "profile": obj({}),
        "describe": obj(entry),
        "check": obj(inline),
        "choices": obj(
            {
                **inline,
                "line": line,
                "alternatives": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 8,
                    "uniqueItems": True,
                    "items": edit,
                },
            },
            ["source", "plan", "line"],
        ),
        "apply": obj({**inline, "patch": patch}),
        "locate": obj({**inline, "receipt": receipt, "object_offset": number}),
    }[action]


def valid(value, schema):
    kind = schema["type"]
    if kind == "string":
        return (
            type(value) is str
            and schema["minLength"] <= len(value) <= schema["maxLength"]
            and (
                not schema.get("pattern")
                or re.fullmatch(schema["pattern"], value) is not None
            )
        )
    if kind == "integer":
        return type(value) is int and schema["minimum"] <= value <= schema["maximum"]
    if kind == "array":
        return (
            type(value) is list
            and schema["minItems"] <= len(value) <= schema["maxItems"]
            and all(valid(v, schema["items"]) for v in value)
            and len({wire(item) for item in value}) == len(value)
        )
    return (
        kind == "object"
        and type(value) is dict
        and set(schema["required"]) <= value.keys()
        and all(
            key in schema["properties"] and valid(v, schema["properties"][key])
            for key, v in value.items()
        )
    )


def source_checker(roots):
    need(
        sys.flags.isolated
        and sys.flags.no_site
        and sys.dont_write_bytecode
        and __debug__,
        "E_LAUNCH",
    )
    need(
        sys.version_info[:2] == (3, 12)
        and sys.platform == "linux"
        and os.uname().machine == "x86_64",
        "E_PLATFORM",
    )
    need(not any(k.startswith(("HIA_", "HEPTA_")) for k in os.environ), "E_SELECTOR")
    os.environ.clear()
    os.environ.update(ENV)
    sys.pycache_prefix = os.devnull
    for p in roots:
        need(
            p.is_absolute()
            and p.resolve(strict=True) == p
            and p.is_dir()
            and p not in HERE.parents
            and p != HERE,
            "E_ROOT",
        )
    root, z, c = roots
    lock = json.loads(trusted_bytes(HERE / "dependencies.json", LOCK_SHA))
    source = lock["source"]
    need(source["head"] == HEAD, "E_HEAD")
    helper = trusted_module(
        root / "tools/hia_core_source_identity.py", source["helper"]
    )

    def verify():
        state = helper._source_state()
        need(
            state["head"] == HEAD
            and state["tree"] == source["tree"]
            and state["status"] == ""
            and len(state["files"]) == source["count"]
            and digest(wire(state["files"])) == source["inventory_sha256"],
            "E_CHECKOUT",
            "host",
        )
        for folder, prefixes, pins in (
            (HERE, ["hia_leaf_plan", "samples"], lock["leaf"]["fixed_files"]),
            (z, ["z3"], lock["z3"]["files"]),
            (c, ["cvc5", "cvc5.libs"], lock["cvc5"]["files"]),
        ):
            found = set()
            for prefix in prefixes:
                for member in (folder / prefix).rglob("*"):
                    rel = member.relative_to(folder)
                    if "__pycache__" in rel.parts:
                        continue
                    need(not member.is_symlink(), "E_SYMLINK", "host")
                    if not member.is_dir():
                        name = rel.as_posix()
                        need(name in pins, "E_UNPINNED", "host")
                        trusted_bytes(member, pins[name])
                        found.add(name)
            need(found == set(pins), "E_MISSING", "host")
        trusted_bytes(HERE / "dependencies.json", LOCK_SHA)

    verify()
    return lock, verify


def package(name, folder):
    # Load fixed packages without making the rest of either solver's directory importable.
    file = folder / name / "__init__.py"
    spec = importlib.util.spec_from_file_location(name, file)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def load(roots, lock):
    root, z, c = roots
    builtins.Z3_LIB_DIRS = [str(z / "z3/lib")]
    z3 = package("z3", z)
    cv = package("cvc5", c)
    need(
        z3.get_version_string() == lock["z3"]["version"]
        and cv.__version__ == lock["cvc5"]["version"],
        "E_SOLVER",
    )
    sys.path.append(str(root))
    api = EVIDENCE.x86_package() if EVIDENCE else package("hia_leaf_plan", HERE)
    demo = {
        "source": (HERE / "samples/weighted.hepta").read_text(),
        "plan": (HERE / "samples/weighted.plan").read_text(),
    }
    out = api.handle(dict(action="check", **demo))
    need(out["ok"] and out["receipt"] == lock["leaf"]["weighted"], "E_WARMUP")
    return api, demo, out["receipt"]


def summary(data):
    rows = data["instructions"]
    direct = sum(row["direct"] is not None for row in rows)
    return dict(
        receipt=data["receipt"],
        instructions=len(rows),
        direct=direct,
        consumer_only=len(rows) - direct,
        unanchored_core_paths=data["without_direct_anchor"],
    )


def answer(q, api, demo, receipt):
    action = q.pop("action")
    need(action in DESCRIPTIONS and valid(q, inputs(action)), "E_ARGUMENTS")
    if CROSS and action in CROSS.NAMES:
        ok, data = EVIDENCE.dispatch(action, q)
        return envelope(True, result=data) if ok else envelope(False, diagnostic=data)
    if action == "profile":
        data = api.handle({"action": "catalog"})
        need(data["ok"], "E_CATALOG")
        result = {
            k: data[k]
            for k in (
                "protocol",
                "target",
                "format",
                "source_headers",
                "program_schemas",
                "arguments",
                "registers",
                "profile",
                "core_operations",
                "alignments",
                "forms",
                "set_expansion",
                "constraints",
                "optimization",
                "selection",
            )
        }
        result.update(
            example_plan=demo["plan"],
            example_receipt=receipt,
            next_call=dict(
                name=PREFIX + "describe", arguments={"source": demo["source"]}
            ),
        )
        return envelope(True, result=result)

    data = api.handle({"action": action, **q})
    need(data.get("executed") is False, "E_BOUNDARY")
    if not data["ok"]:
        return envelope(False, diagnostic=data["diagnostic"])
    if action == "describe":
        result = {
            k: data[k]
            for k in (
                "source_sha256",
                "canonical_sha256",
                "core_sha256",
                "plan_prefix",
                "values",
                "return_origin",
            )
        }
    elif action in ("check", "apply"):
        result = summary(data)
        if action == "apply":
            patch = q["patch"]
            need(data["plan"].splitlines()[patch["line"] - 1] == patch["new"], "E_EDIT")
            result.update(checked_edit=patch)
    elif action == "choices":
        result = {k: data[k] for k in ("accepted", "rejected", "selected")}
    else:
        need(action == "locate", "E_ACTION")
        row = data["instruction"]
        # Positive allowlist. No .hex, disassembly operands or complete .text.
        result = {
            k: data[k]
            for k in (
                "byte_in_instruction",
                "direct_origin",
                "constant_origin",
                "argument_origins",
                "consumer_origins",
            )
        }
        result["instruction"] = {
            k: row[k]
            for k in (
                "op",
                "pc",
                "end",
                "object_start",
                "object_end",
                "plan_line",
                "role",
            )
        }
        result["object_sha256"] = q["receipt"]["object_sha256"]
    return envelope(True, result=result)


def audit(event, args):
    if event == "open" or event.startswith(
        ("socket.", "ctypes.", "subprocess.", "os.", "mmap.")
    ):
        raise PermissionError("effect denied")


def worker(roots):
    raw = sys.stdin.buffer.read(131073)
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
        resource.setrlimit(resource.RLIMIT_AS, (2**31, 2**31))
        resource.setrlimit(resource.RLIMIT_CPU, (45, 46))
        lock, verify = source_checker(roots)
        api, demo, receipt = load(roots, lock)
        request = parse_request(raw)
        need(type(request) is dict and len(raw) <= 131072, "E_REQUEST")
        cross_call = CROSS and request.get("action") in CROSS.NAMES
        if cross_call:
            EVIDENCE.boot(roots, api)
        sys.stdout.buffer.write(b"!")
        sys.stdout.buffer.flush()
        active = True
        sys.addaudithook(lambda event, args: audit(event, args) if active else None)
        try:
            out = answer(request, api, demo, receipt)
        except Refused as exc:
            out = envelope(False, diagnostic=exc.record)
        except Exception:
            out = refuse("E_CHECK_FAILED", "validation")
        active = False
        if cross_call:
            EVIDENCE.recheck()
        if EVIDENCE:
            EVIDENCE.verify()
        verify()
        if len(wire(out)) > RESULT_LIMIT:
            out = refuse("E_RESPONSE_SIZE", "response")
        sys.stdout.buffer.write(wire(out))
        sys.stdout.buffer.flush()
        return 0
    except Exception:
        return 2


def outputs():
    constants = {
        "schema": {"const": SCHEMA},
        "hepta": {"const": HEAD},
        "executed": {"const": False},
        "published": {"const": False},
        "deployment_authority": {"const": False},
    }
    properties = {
        **constants,
        "ok": {"type": "boolean"},
        "result": {"type": "object"},
        "diagnostic": {
            "type": "object",
            "required": ["code", "phase"],
            "properties": {"code": {"type": "string"}, "phase": {"type": "string"}},
        },
    }
    return {
        **obj(properties, [*constants, "ok"]),
        "oneOf": [
            {
                "properties": {"ok": {"const": True}},
                "required": ["result"],
                "not": {"required": ["diagnostic"]},
            },
            {
                "properties": {"ok": {"const": False}},
                "required": ["diagnostic"],
                "not": {"required": ["result"]},
            },
        ],
    }


def catalog(modern):
    return [
        {
            "name": PREFIX + action,
            "description": description,
            "inputSchema": inputs(action),
            **({"outputSchema": outputs()} if modern else {}),
            "annotations": {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        }
        for action, description in DESCRIPTIONS.items()
    ]


def identifier(v):
    return type(v) is int and abs(v) < 2**53 or type(v) is str and 0 < len(v) <= 128


class Job:
    def __init__(self, root, raw, token):
        self.pending, self.token = memoryview(raw), token
        self.received = bytearray()
        self.deadline = time.monotonic() + DEADLINE
        self.p = subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                str(HERE / "server.py"),
                "--worker",
                *root,
            ],
            env=ENV,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
            start_new_session=True,
        )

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
            self.pending = self.pending[
                os.write(self.p.stdin.fileno(), self.pending[:4096]) :
            ]
        except BrokenPipeError:
            self.pending = memoryview(b"")
        if not self.pending:
            self.p.stdin.close()


class Server:
    def __init__(self, root):
        self.root, self.phase, self.modern = root, "fresh", False
        self.active = {}
        self.ids = set()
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
        result = {
            "isError": not output["ok"],
            "content": [{"type": "text", "text": wire(output).decode()}],
        }
        if self.modern:
            result["structuredContent"] = output
        self.send(id=ident, result=result)

    def message(self, req):
        if (
            type(req) is not dict
            or req.get("jsonrpc") != "2.0"
            or type(req.get("method")) is not str
        ):
            return self.error(None, -32600, "Invalid request")
        method, params, ident = req["method"], req.get("params", {}), req.get("id")
        if "id" not in req:
            if type(params) is dict and set(req) <= {"jsonrpc", "method", "params"}:
                if (
                    method == "notifications/initialized"
                    and self.phase == "initializing"
                ):
                    self.phase = "ready"
                if method == "notifications/cancelled" and identifier(
                    params.get("requestId")
                ):
                    job = self.active.pop(params["requestId"], None)
                    if job:
                        job.stop()
            return
        if (
            not identifier(ident)
            or ident in self.ids
            or set(req) - {"jsonrpc", "method", "params", "id"}
        ):
            return self.error(None, -32600, "Invalid or duplicate request ID")
        if len(self.ids) >= 4096:
            return self.error(
                ident, -32002, "Request budget reached. Start a fresh session."
            )
        self.ids.add(ident)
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
            if (
                type(version) is not str
                or type(client) is not dict
                or not all(type(client.get(k)) is str for k in ("name", "version"))
                or type(params.get("capabilities")) is not dict
            ):
                return self.error(ident, -32602, "Invalid initialization")
            protocol = version if version in VERSIONS else VERSIONS[0]
            self.modern, self.phase = protocol != "2025-03-26", "initializing"
            return self.send(
                id=ident,
                result={
                    "protocolVersion": protocol,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "hia-leaf-plan-review", "version": "1.0.0"},
                    "instructions": "Start with hia_leaf_profile. Inline HIA only. Two calls at once. No execution, writes or deployment."
                    + (
                        " For shared x86-64 and AArch64 proofs use hia_leaf_contract_profile."
                        if CROSS
                        else ""
                    ),
                },
            )
        if self.phase != "ready" or method == "initialize":
            return self.error(
                ident, -32600, "Expected initialize then notifications/initialized"
            )
        if method == "tools/list":
            if params:
                return self.error(ident, -32602, "This catalog has no cursor")
            return self.send(id=ident, result={"tools": catalog(self.modern)})
        if method != "tools/call":
            return self.error(ident, -32601, "Unknown method")
        name, args = params.get("name"), params.get("arguments", {})
        if (
            type(name) is not str
            or not name.startswith(PREFIX)
            or name[len(PREFIX) :] not in DESCRIPTIONS
        ):
            return self.error(ident, -32602, "Unknown tool")
        action = name[len(PREFIX) :]
        token = meta.get("progressToken")
        if (
            set(params) - {"name", "arguments"}
            or token is not None
            and not identifier(token)
            or not valid(args, inputs(action))
        ):
            return self.error(ident, -32602, "Arguments do not match inputSchema")
        if len(self.active) >= MAX_ACTIVE:
            return self.error(ident, -32001, "Two preview workers already active")
        raw = wire({"action": action, **args})
        if len(raw) > 131072:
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
                self.send(
                    method="notifications/progress",
                    params={
                        "progressToken": job.token,
                        "progress": 1,
                        "total": 2,
                        "message": "Worker verified source, solver pins and weighted receipt.",
                    },
                )
            job.received.extend(piece)
            if len(job.received) <= RESULT_LIMIT + 1:
                return
        try:
            if piece or job.p.wait(timeout=2) or not job.received.startswith(b"!"):
                raise ValueError
            output = json.loads(job.received[1:])
            if (
                output.get("hepta") != HEAD
                or output.get("schema") != SCHEMA
                or any(
                    output.get(k) is not False
                    for k in ("executed", "published", "deployment_authority")
                )
            ):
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
                timeout = (
                    None if deadline is None else max(0, deadline - time.monotonic())
                )
                rd, wr, _ = select.select(readers, writers, [], timeout)
                if outgoing in wr:
                    del self.outbox[: os.write(outgoing, self.outbox[:4096])]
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
    parser.add_argument("checkout", type=Path)
    parser.add_argument("z3_root", type=Path)
    parser.add_argument("cvc5_root", type=Path)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--evidence",
        type=Path,
        help="Absolute root containing the three pinned evidence packages",
    )
    parser.add_argument(
        "--wsp",
        action="store_true",
        help="Enable WSP budget, edit and PC checks with the expanded pinned evidence set",
    )
    args = parser.parse_args()
    if args.wsp and not args.evidence:
        parser.error("--wsp needs --evidence")
    roots = (args.checkout, args.z3_root, args.cvc5_root)
    try:
        if args.evidence is not None:
            enable_contracts(args.evidence, args.wsp)
        if args.worker:
            return worker(roots)
        source_checker(roots)
    except Exception:
        print("Pinned dependencies or isolated launcher rejected.", file=sys.stderr)
        return 2
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        opts = ("--evidence", args.evidence) if EVIDENCE else ()
        if args.wsp:
            opts += ("--wsp",)
        Server((*roots, *opts)).run()
    except (BrokenPipeError, KeyboardInterrupt):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
