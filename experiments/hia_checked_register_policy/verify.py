# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Real local MCP replay and separate byte-level receipt comparisons. No generated code runs."""
import argparse
from base64 import b64decode
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys

SELF = Path(__file__).resolve()
sys.path.insert(0, str(SELF.parent))
from stage import STAGED, checked, digest

CHECK = STAGED["hia-reg-check"]
DESCRIBE = "hia_register_describe"
PLAN = "hia_register_plan"


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def run(exe, data):
    p = subprocess.run([exe], input=data, capture_output=True, timeout=15, check=True,
                       env={"PATH": "", "LC_ALL": "C"})
    require(not p.stderr and p.stdout, "unexpected tool response")
    return p.stdout


def receipt(home, header, arity, symbol, obj):
    out = run(home / "hia-reg-check", header + obj)
    magic, n, width, extent, text, count, bits, flags = struct.unpack("<8s7Q", out[:64])
    require((magic, n, width, extent) == (b"HIAOKR01", arity, len(symbol), len(obj)), "interface")
    require(out[64:] == obj, "object bytes changed")
    return dict(receipt_sha256=digest(out), header_sha256=digest(header), text_bytes=text,
                instructions=count, defined_mask=bits, condition_class=flags)


class Audit:
    def __init__(self, home, env):
        self.home, self.env = home, env
        self.origins = Counter()
        self.statuses = Counter()
        self.confirmed = 0
        self.stream = sha256()

    def check(self, job, result):
        from flow_core import Flow
        flow = Flow(job["source"])
        require(result["source_sha256"] == digest(job["source"].encode()), "wrong source")
        require(result["core_sha256"] == flow.verified.sha256, "wrong Core")
        require(result["installed"] is False and result["executed"] is False, "effect")
        header = f"HIAREG01 {flow.arity} {flow.symbol}\n".encode("ascii")
        base = run(self.env.hia, job["source"].encode())
        require(result["baseline"]["object_sha256"] == digest(base), "wrong baseline")
        require(result["baseline"]["core"]["different"] == "unsat", "baseline proof")
        total = 0
        selected = result["selected"]
        chosen = base if selected == "baseline" else None
        seal = None
        for row in result["candidates"]:
            name, status = row["name"], row["status"]
            text = row["plan"].encode()
            require(digest(text) == row["plan_sha256"], "plan bytes")
            self.statuses[status] += 1
            if status in {"wrong_interface", "invalid_plan"}:
                require("object_sha256" not in row and "native_check" not in row, "no ELF expected")
                continue
            require(text.startswith(header), "wrong interface")
            obj = run(self.env.reg, text)
            total += 1
            self.origins["external" if name.startswith("external") else "automatic"] += 1
            require(digest(obj) == row["object_sha256"], "candidate object")
            proof = receipt(self.home, header, flow.arity, flow.symbol, obj)
            require(row["native_check"] == proof, "receipt mismatch")
            require(all(row["cost"][k] == proof[k] for k in ("text_bytes", "instructions")),
                    "native and host decoders disagree")
            checks = [row[k]["different"] for k in ("core", "machine")]
            if status == "different":
                require("sat" in checks and row["restored"] == digest(base), "semantic refusal")
            else:
                require(checks == ["unsat", "unsat"], "both semantics required")
            if name == selected:
                require(chosen is None and status == "eligible", "ineligible or duplicate selection")
                chosen = obj
                seal = proof["receipt_sha256"]
                self.confirmed += 1
            line = [result["source_sha256"], name, row["plan_sha256"], digest(obj),
                    proof["receipt_sha256"], status, selected]
            self.stream.update(json.dumps(line, separators=(",", ":")).encode() + b"\n")
        require(chosen is not None and digest(chosen) == result["selected_sha256"], "selected object")
        rollback = job.get("rollback", False)
        require(result["rollback"] is rollback, "rollback")
        active = base if rollback else chosen
        require(digest(active) == result["active_sha256"] and
                b64decode(result["object_base64"], validate=True) == active, "returned bytes")
        require(result["changed"] is (active != base), "change")
        require(result["native_validation"] == dict(
            checker_sha256=CHECK, checked_candidates=total, confirmed_receipt_sha256=seal,
            active_receipt_sha256=None if rollback else seal), "validation summary")

    def summary(self):
        return dict(origins=dict(self.origins), statuses=dict(self.statuses),
                    selected_rechecks=self.confirmed, candidates_sha256=self.stream.hexdigest())


def fixture(env, index):
    """Test-only subprocess. The staged server has no arguments or request fields for this."""
    import server
    from native_gate import NativeRefusal
    gate = env.gate
    called = 0
    rejected = False

    class MismatchedExport:
        def identity(self):
            return gate.identity()

        def inspect(self, arity, symbol, obj):
            nonlocal called, rejected
            called += 1
            if called != index:
                return gate.inspect(arity, symbol, obj)
            other = ("X" if symbol[0] != "X" else "Y") + symbol[1:]
            try:
                gate.inspect(arity, other, obj)
            except NativeRefusal:
                request = f"HIAREG01 {arity} {other}\n".encode("ascii") + obj
                p = subprocess.run([gate.path], input=request, capture_output=True, timeout=5,
                                   env={"PATH": "", "LC_ALL": "C"})
                require(p.returncode == 2 and not p.stdout and not p.stderr, "native refusal")
                rejected = True
                raise
            raise AssertionError("native checker accepted an inconsistent export")

    env.gate = MismatchedExport()
    server.paths = lambda: env
    server.main()
    require(rejected and called == index, "native disagreement did not stop selection")


def rpc(client, name, data):
    reply = client.rpc("tools/call", dict(name=name, arguments=data))
    value = reply["structuredContent"]
    require(json.loads(reply["content"][0]["text"]) == value, "inconsistent MCP content")
    return reply["isError"], value


def close(client):
    client.close()
    require(client.process.returncode == 0, "stdio process failed")


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--home", type=Path, required=True)
    p.add_argument("--fixture", type=int, help=argparse.SUPPRESS)
    opts, args = p.parse_known_args()
    home = opts.home.resolve(strict=True)
    checked(home)
    sys.argv[1:] = args
    sys.path.insert(0, str(home))
    from plan import paths
    env = paths()
    require(not env.replay, "do not pass --replay")
    if opts.fixture:
        return fixture(env, opts.fixture)

    from replay import tests
    from tools.hia_agent_native_transport import MCPStdio
    client = MCPStdio([sys.executable, "-IB", str(home / "server.py"), *args])
    try:
        suite = Audit(home, env)
        names = [t["name"] for t in client.rpc("tools/list", {})["tools"]]
        require(names == [DESCRIBE, PLAN], "discovery")
        failed, manifest = rpc(client, DESCRIBE, {})
        require(not failed and manifest["register_checker"] == CHECK, "checker identity")
        sample = manifest["sample"]
        require(sample == json.loads((home / "job.json").read_text()), "sample")
        require((manifest["assembler"], manifest["register_assembler"]) ==
                (digest(env.hia.read_bytes()), digest(env.reg.read_bytes())), "assembler identities")

        def call(job, _):
            failed, result = rpc(client, PLAN, job)
            if failed:
                require(result == dict(status="rejected", reason="outside_contract_or_unverified",
                                       installed=False), "unexpected rejection")
                raise ValueError("invalid request")
            require(result["status"] == "ok", "tool status")
            try:
                suite.check(job, result)
            except ValueError as exc:
                raise AssertionError("receipt audit failed") from exc
            return result

        old = tests(env, call)
        require(old == json.loads((home / "observed.json").read_text()), "old decisions changed")
        observed = {k: v for k, v in old.items() if k != "decisions"}
        observed.update(suite.summary(), rpc=client.counter)
        require(observed["rpc"] == json.loads((home / "mcp.json").read_text())["rpc"], "RPC count")

        suite = Audit(home, env)
        corrected = dict(sample, proposals=[sample["proposals"][0].replace("clt", "cge")])
        winner = call(corrected, env)
        restored = call(dict(corrected, rollback=True), env)
        require(winner["selected"] == restored["selected"] == "external0", "external plan")
        require(winner["changed"] and not restored["changed"], "rollback")
        require(winner["selected_sha256"] == restored["selected_sha256"], "selection")
        require(winner["native_validation"]["active_receipt_sha256"] ==
                restored["native_validation"]["confirmed_receipt_sha256"], "confirmation")
        extra = dict(suite.summary(), winner=winner["active_sha256"],
                     rollback=restored["active_sha256"],
                     receipt=winner["native_validation"]["active_receipt_sha256"])
        count = client.counter
    finally:
        close(client)

    cases = [("automatic", dict(sample, proposals=[]), 1), ("external", corrected, 1),
             ("automatic_after_eligible_external", corrected, 2),
             ("confirmation", corrected, winner["native_validation"]["checked_candidates"] + 1)]
    for name, job, index in cases:
        client = MCPStdio([sys.executable, "-IB", str(SELF), "--home", str(home),
                           "--fixture", str(index), *args])
        try:
            failed, result = rpc(client, PLAN, job)
            require(failed and result == dict(status="rejected", reason="register_validation_failed",
                                              installed=False), "fixture " + name)
            count += client.counter
        finally:
            close(client)

    summary = dict(assembler=manifest["assembler"], register_assembler=manifest["register_assembler"],
                   register_checker=CHECK, rpc=count, original=observed, external=extra,
                   rejected_export_mismatch=[case[0] for case in cases])
    print(json.dumps(summary, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
