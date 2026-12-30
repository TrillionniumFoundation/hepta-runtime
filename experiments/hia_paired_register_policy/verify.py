# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay the original choices and independently verify both targets through real stdio."""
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
import stage

X64, ARM = "x86_64-linux-gnu", "aarch64-linux-gnu"
MACHINE = {X64:62, ARM:183}
DESCRIBE, PLAN = "hia_register_describe", "hia_register_plan"
ZERO = """hia-asm.v2 hepta.hia.program.v8 simple
exports(zero)
fn zero(a:u32) -> (u32) effects() entry(entry1)
block entry1(*)
  empty:u32 = const 0
  ret(empty)
end
"""
PAIR = ["HIAREG01 1 zero\nmov r0 r1\nxor r0 r1\nret\n", "HIAREG01 1 zero\nlit r0 00000000\nret\n"]


def need(ok, detail):
    if not ok:
        raise AssertionError(detail)


def digest(data):
    return sha256(data).hexdigest()


def run(tool, payload):
    p = subprocess.run([tool], input=payload, check=True, timeout=15, capture_output=True,
                       env={"PATH":"", "LC_ALL":"C"})
    need(not p.stderr and p.stdout, "native response")
    return p.stdout


def rpc(client, name, payload):
    msg = client.rpc("tools/call", dict(name=name, arguments=payload))
    value = msg["structuredContent"]
    need(json.loads(msg["content"][0]["text"]) == value, "MCP representations")
    return msg["isError"], value


def close_client(client):
    client.close()
    need(client.process.returncode == 0, "server exit")
    return client.counter


class Audit:
    def __init__(self, env, home, manifest):
        self.env, self.manifest = env, manifest
        self.tools = {X64:(env.reg, home/"hia-reg-check"), ARM:(home/"hia-reg-arm64", home/"hia-reg-arm64-check")}
        self.objects = Counter()
        self.actions = Counter()
        self.stream = sha256()
        for target, (asm, checker) in self.tools.items():
            spec = manifest["targets"][target]
            need(spec["assembler"] == digest(asm.read_bytes()) and spec["checker"] == digest(checker.read_bytes()),
                 "tool pins")
            need(spec["machine"] == MACHINE[target] and spec["baseline"] is (target == X64), "target")

    def record(self, job, result):
        from flow_core import Flow
        f = Flow(job["source"])
        target = job["target"]
        asm, checker = self.tools[target]
        check = result["native_validation"]
        need(result["installed"] is False and result["executed"] is False, "effect")
        need(result["source_sha256"] == digest(job["source"].encode()) and
             result["core_sha256"] == f.verified.sha256, "source and Core")
        need(result["target"] == target and result["machine"] == MACHINE[target], "identity")
        need(result["register_assembler"] == digest(asm.read_bytes()) and
             check["checker_sha256"] == digest(checker.read_bytes()), "selected tools")
        original = run(self.env.hia, job["source"].encode())
        if target == ARM:
            need(result["baseline"] is None and "changed" not in result, "unknown ARM baseline")
            need(result["reference"]["target"] == X64 and
                 result["reference"]["baseline_sha256"] == digest(original), "x64 semantic reference")
        else:
            need(result["baseline"]["object_sha256"] == digest(original), "x64 baseline")
        header = f"HIAREG01 {f.arity} {f.symbol}\n".encode("ascii")
        count = 0
        winner = None
        cost = None
        obj = None
        seal = None
        for row in result["candidates"]:
            src = row["plan"].encode()
            status = row["status"]
            if status in ("wrong_interface", "invalid_plan"):
                need("native_check" not in row and "object_sha256" not in row, "no invalid object")
                continue
            need(src.startswith(header) and row["plan_sha256"] == digest(src), "plan")
            data = run(asm, src)
            receipt = run(checker, header+data)
            need(data[18:20] == struct.pack("<H", MACHINE[target]) and digest(data) == row["object_sha256"],
                 "object identity")
            magic, n, width, size, extent, ins, bits, flags = struct.unpack("<8s7Q", receipt[:64])
            need(receipt[64:] == data and (magic, n, width, size) ==
                 (b"HIAOKR01", f.arity, len(f.symbol), len(data)), "receipt binding")
            need(row["native_check"] == dict(header_sha256=digest(header), receipt_sha256=digest(receipt),
                  text_bytes=extent, instructions=ins, defined_mask=bits, condition_class=flags), "metadata")
            table, = struct.unpack_from("<Q",data,40)
            need(extent == struct.unpack_from("<Q",data,table+96)[0], "ELF .text length")
            weighted = ins * sum(p[0] for p in job["profile"])
            need(all(row["cost"][k] == v for k,v in
                     (("text_bytes",extent),("instructions",ins),("weighted_instructions",weighted))), "cost")
            if target == ARM:
                need(extent == ins*4 and row["machine"]["different"] == "unsat", "cross-target proof")
            value = row["cost"][job["objective"]]
            if row["core"]["different"] != "unsat" or row["machine"]["different"] != "unsat":
                need(status == "different", "semantic mismatch")
            elif extent > job.get("max_text", 65536):
                need(status == "too_large", "budget rejection")
            elif target == X64 and value >= result["baseline"]["cost"][job["objective"]]:
                need(status == "no_improvement", "baseline wins")
            else:
                need(status == "eligible", "eligibility")
                if cost is None or value < cost:
                    cost, winner, obj, seal = value, row["name"], data, digest(receipt)
            count += 1
            self.objects[target] += 1
            self.stream.update(json.dumps([target, result["source_sha256"], row["name"], digest(receipt),
                                           status, result["selected"]],separators=(",",":")).encode()+b"\n")
        need(check["checked_candidates"] == count and check["confirmed_receipt_sha256"] == seal, "receipt count")
        need(result["selected"] == (winner or ("baseline" if target == X64 else None)), "ranking")
        selected_digest = digest(obj) if winner else (digest(original) if target == X64 else None)
        need(result["selected_sha256"] == selected_digest, "selected object digest")
        rollback = job.get("rollback",False)
        need(result["rollback"] is rollback, "rollback")
        active = winner is not None and not rollback
        need(check["active_receipt_sha256"] == (seal if active else None), "active receipt")
        if active:
            action = "Assemble" if target == ARM else "Replace"
            expected = obj
        elif target == ARM:
            action = "NoUpdate"
            expected = None
            need("object_base64" not in result and "active_sha256" not in result, "no fallback bytes")
        else:
            action, expected = "KeepBaseline", original
        need(result["action"] == action, "action")
        if expected is not None:
            need(result["active_sha256"] == digest(expected) and
                 b64decode(result["object_base64"], validate=True) == expected, "returned object")
        self.actions[action] += 1

    def compare(self, left, right):
        for x, a in zip(left["candidates"], right["candidates"], strict=True):
            need((x["name"],x["plan"]) == (a["name"],a["plan"]), "same proposals")
            if "native_check" in x:
                need(a["reference_object_sha256"] == x["object_sha256"] and
                     a["reference_receipt_sha256"] == x["native_check"]["receipt_sha256"], "same reference")
                need(a["core"]["different"] == x["core"]["different"], "Core verdict")
            else:
                need(a["status"] == x["status"], "syntax status")


def mismatch(env, label):
    """Isolated process. Return a real checker refusal for an inconsistent export expectation."""
    import paired_server
    from native_gate import NativeRefusal
    target, index = label.split("/")
    gate = env.arm if target == ARM else env.gate
    inspect = gate.inspect
    count, refused = 0, False

    def wrong(arity, symbol, obj):
        nonlocal count, refused
        count += 1
        if count != int(index):
            return inspect(arity, symbol, obj)
        try:
            inspect(arity, "X"+symbol[1:], obj)
        except NativeRefusal:
            refused = True
            raise
        raise AssertionError("invalid export accepted")

    gate.inspect = wrong
    paired_server.paths = lambda:env
    paired_server.main()
    need(count == int(index) and refused, "fixture did not reject")


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--home", type=Path, required=True)
    p.add_argument("--fixture", help=argparse.SUPPRESS)
    opt, args = p.parse_known_args()
    home = opt.home.resolve(strict=True)
    stage.verify(home)
    sys.argv[1:] = args
    sys.path.insert(0,str(home))
    import paired
    env = paired.paths()
    need(not env.replay, "replay argument")
    if opt.fixture:
        return mismatch(env,opt.fixture)
    from replay import tests
    from tools.hia_agent_native_transport import MCPStdio
    client = MCPStdio([sys.executable, "-IB", str(home/"paired_server.py"), *args])
    refused = 0
    try:
        tools = client.rpc("tools/list", {})["tools"]
        need([t["name"] for t in tools] == [DESCRIBE,PLAN], "discovery")
        schema = tools[1]["inputSchema"]
        need("target" in schema["required"] and schema["properties"]["target"]["enum"] == list(MACHINE),
             "required target")
        failed, manifest = rpc(client,DESCRIBE,{})
        need(not failed and set(manifest["targets"]) == set(MACHINE), "manifest")
        audit = Audit(env,home,manifest)
        sample = json.loads((home/"job.json").read_text())
        need(manifest["sample"] == dict(sample,target=X64), "sample")

        def both(job):
            nonlocal refused
            pair = []
            for target in MACHINE:
                msg = dict(job,target=target)
                failed, result = rpc(client,PLAN,msg)
                if failed:
                    need(result == dict(status="rejected",reason="outside_contract_or_unverified",
                                        installed=False), "unexpected error")
                    refused += 1
                    pair.append(None)
                else:
                    need(result["status"] == "ok", "status")
                    try:
                        audit.record(msg,result)
                    except ValueError as exc:
                        raise AssertionError("receipt mismatch") from exc
                    pair.append(result)
            if pair == [None,None]:
                raise ValueError("invalid input")
            need(None not in pair, "inconsistent admission")
            audit.compare(*pair)
            return pair

        original = tests(env, lambda job,_:both(job)[0])
        need(original == json.loads((home/"observed.json").read_text()), "original x64 decisions")
        first = dict(jobs=original["jobs"], invalid_per_target=original["invalid"],
                     objects=dict(audit.objects), actions=dict(audit.actions))
        corrected = dict(sample, proposals=[sample["proposals"][0].replace("clt","cge")])
        selected = both(corrected)
        need(all(r["selected"]=="external0" for r in selected), "external selection")
        restored = both(dict(corrected,rollback=True))
        need([r["action"] for r in restored]==["KeepBaseline","NoUpdate"], "rollback")
        budgets = {}
        for limit in (10,11,19,20):
            pair = both(dict(corrected,max_text=limit))
            budgets[limit] = [v["action"] for v in pair]
        zero = dict(source=ZERO,profile=[[3,1]],objective="text_bytes",proposals=PAIR)
        left, right = both(zero)
        rank = {}
        for item in (left, right):
            rank[item["target"]] = dict(selected=item["selected"],
                external_sizes=[x["cost"]["text_bytes"] for x in item["candidates"][:2]])
        need((left["selected"], right["selected"]) == ("external0","external1"), "target-dependent winner")
        left, right = both(dict(zero, objective="weighted_instructions"))
        need(left["selected"] == right["selected"] == "external1", "target instruction rank")
        for extra in ({}, {"target":"armv7"}, {"target":None}, {"target":False},
                      {"target":ARM, "machine":62}, {"target":ARM, "baseline":""}):
            failed, result = rpc(client, PLAN, dict(sample,**extra))
            need(failed and result == dict(status="rejected",reason="outside_contract_or_unverified",
                                           installed=False), "explicit target")
            refused += 1
    finally:
        count = close_client(client)

    checks = []
    for choice in selected:
        target = choice["target"]
        for index in (1,2,choice["native_validation"]["checked_candidates"]+1):
            label = f"{target}/{index}"
            client = MCPStdio([sys.executable, "-IB", str(SELF), "--home", str(home),
                               "--fixture", label, *args])
            try:
                failed, result = rpc(client,PLAN,dict(corrected,target=target))
                need(failed and result == dict(status="rejected",reason="register_validation_failed",
                                               installed=False), "must fail closed")
                checks.append(label)
            finally:
                count += close_client(client)
    summary = dict(targets=manifest["targets"], original=first, rpc=count, invalid_requests=refused,
                   objects=dict(audit.objects), actions=dict(audit.actions),
                   decisions_sha256=audit.stream.hexdigest(), zero=rank, max_text_x64_then_arm=budgets,
                   rejected_export_mismatch=checks, executed=False)
    print(json.dumps(summary, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
