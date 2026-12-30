# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Drive a real JSON-lines editor and its one private MCP connection. No message or object fixtures."""
import argparse
from collections import Counter
from hashlib import sha256
import json
import re
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ZERO = "0"*64


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(text):
    return sha256(text.encode()).hexdigest()


def select(output, *fields, fn="work"):
    return dict(function=fn, block="start", output=output, fields=list(fields))


def change(site=0, **changes):
    return dict(site=site, changes=changes)


def literal(value, site=0):
    return change(site, attrs=dict(value=value))


def program(name, bits, arity, value, subtract, v1, crlf):
    typ, params = f"u{bits}", [f"p{i}" for i in range(arity)]
    defs = ",".join(k + ":" + typ for k in params)
    lines = [f"hia-asm.v{1 if v1 else 2} hepta.hia.program.v8 {name}", "exports(work)",
             f"fn work({defs}) -> ({typ}) effects() entry(start)",
             "block start(" + (defs if v1 else "*") + ")"]
    if not v1:
        lines.append("  # 原文偏移")
    result = params[0]
    for i, p in enumerate(params[1:], 1):
        lines.append(f"  s{i}:{typ} = int.add.wrap({result},{p})")
        result = f"s{i}"
    rhs = ("const() " + json.dumps(dict(value=value), separators=(",", ":"))) if v1 else f"const {value}"
    op = "int.sub.wrap" if subtract else "int.add.wrap"
    lines += [f"  offset:{typ} = {rhs}" + ("" if v1 else "   # keep this comment"),
              f"  result:{typ} = {op}({result},offset)", "  ret(result)", "end", ""]
    return ("\r\n" if crlf else "\n").join(lines)


class Client:
    def __init__(self, process):
        self.process = process
        self.replies, self.errors = Counter(), Counter()
        self.mcp = self.actions = 0
        self.contexts, self.previews, self.recoveries = [], [], []

    def request(self, data, expect):
        wire = data if isinstance(data, bytes) else json.dumps(data, ensure_ascii=False).encode()
        self.process.stdin.write(wire + b"\n")
        self.process.stdin.flush()
        reply = json.loads(self.process.stdout.readline())
        require(reply["status"] == expect, (expect, reply["status"], reply.get("diagnostic")))
        require(not reply["executed"] and not reply["published"] and not reply["adoption"], "unexpected adoption")
        self.actions += 1
        self.replies[expect] += 1
        self.mcp = reply["mcp_requests"]
        if expect == "rejected":
            require("candidate_source" not in reply, "failed candidate exposed")
            self.errors[reply.get("diagnostic", {}).get("code", reply["phase"])] += 1
        return reply

    def plan(self, source, selections, goal):
        before = self.mcp
        result = self.request(dict(action="prepare", source=source, selections=selections, goal=goal,
                                   expected_source_sha256=sha(source)), "prepared")
        require(self.mcp >= before+4 and result["binding"]["source_sha256"] == sha(source), "base assembly")
        require(len(result["sites"]) == len(selections), "selection count")
        require(result["baseline"]["object_sha256"] == result["binding"]["object_sha256"], "baseline identity")
        for site in result["sites"]:
            span = site["span"]
            original = source.encode()[span["byte_start"]:span["byte_end"]].decode()
            require(site["output"] + ":" in original, "instruction identity")
        self.source, self.binding = source, result["binding"]
        self.contexts.append(dict(source_sha256=sha(source), source_bytes=len(source.encode()),
                                  context_bytes=len(result["context"].encode()), sites=len(selections)))
        return result

    def attempt(self, edits, expect="preview", binding=None):
        before = self.mcp
        reply = self.request(dict(action="preview", binding=binding or self.binding, edits=edits), expect)
        if expect == "rejected":
            if reply["phase"] == "return_contract":
                require(reply["evidence"]["core_to_machine"]["different"] == "unsat" and
                        all(reply["evidence"][k]["different"] == "sat" for k in ("core_to_goal", "machine_to_goal")),
                        "missing distinguishing input")
                self.recoveries.append(dict(rejected=reply["rejected_source_sha256"],
                                            restored=reply["recovery"]["source_sha256"]))
                require(self.mcp >= before+5 and reply["recovery"]["status"] == "restored"
                        and reply["recovery"]["object_sha256"] == self.binding["object_sha256"]
                        and reply["recovery"]["source_sha256"] == self.binding["source_sha256"], "live recovery")
            else:
                require(self.mcp == before, "unexpected native submission")
            return reply
        require(self.mcp >= before+4 and reply["receipt"]["claims"]["whole_module_rechecked"], "dual assembly")
        text = self.source.encode()
        for splice in reversed(reply["splices"]):
            i, j = splice["byte_start"], splice["byte_end"]
            require(text[i:j] == splice["before"].encode(), "old bytes")
            text = text[:i] + splice["after"].encode() + text[j:]
        candidate = reply["candidate"]
        require(text.decode() == reply["candidate_source"] and sha(text.decode()) == candidate["source_sha256"],
                "bytes changed outside declared spans")
        require(reply["receipt"]["after_sha256"] == candidate["core_sha256"]
                and reply["receipt"]["before_sha256"] == self.binding["core_sha256"], "receipt identity")
        if reply["goal_checked"]:
            for key in ("core_to_machine", "core_to_goal", "machine_to_goal"):
                require(reply["evidence"][key]["different"] == "unsat", "expected all-input check")
        else:
            require(reply["evidence"] == {"behavior": "not_checked"}, "unexpected proof")
        self.previews.append(dict(source_sha256=self.binding["source_sha256"], candidate=candidate,
                                  behavior=reply["evidence"]["behavior"], splices=len(reply["splices"])))
        return reply

    def rollback(self, candidate):
        before = self.mcp
        result = self.request(dict(action="rollback", binding=self.binding,
                                   candidate_sha256=candidate["candidate"]["source_sha256"]), "restored")
        require(self.mcp > before and result["source"] == self.source and
                result["object_sha256"] == self.binding["object_sha256"], "live explicit rollback")

    def close(self):
        self.request(dict(action="close", binding=self.binding), "closed")


def correct(c):
    checks = []
    for bits, arity, start, target, subtract, v1, crlf in [
            (8, 1, 11, 0, False, False, False), (8, 3, 255, 43, True, True, False),
            (8, 8, 0, 255, False, False, True), (32, 1, 4294967295, 2, True, False, True),
            (32, 2, 0, 4294967295, True, True, False), (32, 7, 19, 0, False, False, False)]:
        mod = 1 << bits
        source = program(f"case_{bits}_{arity}", bits, arity, start, subtract, v1, crlf)
        goal = dict(kind="affine", coefficients=[1]*arity, bias=target)
        if v1:
            original = source.replace("\n", "\r\n")
            refusal = c.request(dict(action="prepare", source=original, selections=[select("offset", "attrs")],
                                     goal=goal), "rejected")
            hint = refusal["spelling_candidate"]
            require(refusal["phase"] == "base_assembly" and refusal["source_sha256"] == sha(original)
                    and hint["source"] == source and hint["source_sha256"] == sha(source)
                    and not hint["native_checked"] and hint["requires_new_plan"], "explicit CRLF correction")
            source = hint["source"]
        plan = c.plan(source, [select("offset", "attrs")], goal)
        if v1:
            require(plan["binding"]["core_sha256"] == hint["core_sha256"], "spelling changed Core")
        require(plan["evidence"]["machine_to_goal"]["different"] == "sat", "base already at target")
        proposed = plan["suggestion"]
        require(not proposed["machine_checked"] and proposed["core_to_goal"]["different"] == "unsat",
                "proposal evidence")
        value = (-target if subtract else target) % mod
        require(proposed["edits"] == [literal(value)], "unexpected correction")
        wrong = (value+1) % mod
        if wrong == start:
            wrong = (wrong + 1) % mod
        bad = c.attempt([literal(wrong)], "rejected")
        for key in ("core_to_goal", "machine_to_goal"):
            witness = bad["evidence"][key]["counterexample"]
            total = sum(witness["arguments"])
            require(witness["left"] == (total + (-wrong if subtract else wrong)) % mod and
                    witness["right"] == (total + target) % mod and witness["left"] != witness["right"],
                    "counterexample did not replay")
        ok = c.attempt(proposed["edits"])
        expected = program(f"case_{bits}_{arity}", bits, arity, value, subtract, v1, crlf)
        require(ok["candidate_source"] == expected, "style or other bytes changed")
        checks.append(dict(bits=bits, inputs=arity, subtract=subtract, v1=v1, crlf=crlf,
                           original=start, target_bias=target, proposed=value, rejected=wrong))
        c.rollback(ok)
        c.close()
    return checks


def snapshots(c, sample):
    c.request(b'{"action":"describe","action":"describe"}', "rejected")
    source = sample["source"]
    first = c.request(dict(action="inspect", source=source, length=1), "inspected")
    second = dict(action="inspect", source=source, offset=first["next_offset"],
                  expected_source_sha256=first["source_sha256"])
    c.request(second | dict(source=source+"\n"), "rejected")
    next_page = c.request(second, "inspected")
    require(next_page["next_offset"] is None and first["total"] == 2 and
            first["sites"][0]["selector"] | {"fields": ["attrs"]} == sample["selections"][0], "selection page")
    before = c.mcp
    constant = re.search(r"const ([0-9]+)", source)
    value = int(constant[1])
    bad = source[:constant.start(1)] + hex(value) + source[constant.end(1):]
    invalid = c.request(dict(action="inspect", source=bad), "rejected")
    tip = invalid["spelling_candidate"]
    require(tip["source"] == source and not tip["native_checked"] and
            invalid["diagnostic"]["source_sha256"] == sha(bad), "spelling correction")
    outside = c.request(dict(action="inspect", source=bad.replace(hex(value), "0x100")), "rejected")
    require("spelling_candidate" not in outside and c.mcp == before, "no guessed truncation")
    c.request({**sample, "source": sample["source"]+"\n"}, "rejected")
    b = c.plan(sample["source"], sample["selections"], sample["goal"])
    edits = b["suggestion"]["edits"]
    for key in ("source_sha256", "core_sha256", "object_sha256", "query_sha256", "goal_sha256",
                "operation_sha256", "epoch"):
        changed = [ZERO] if key == "operation_sha256" else (True if key == "epoch" else ZERO)
        result = c.attempt(edits, "rejected", binding=c.binding | {key: changed})
        require(result["phase"] == "binding", "stale identity")
    c.attempt([change(op="int.sub.wrap")], "rejected")
    c.attempt([literal(256)], "rejected")
    accepted = c.attempt(edits)
    c.request(dict(action="rollback", binding=c.binding, candidate_sha256=ZERO), "rejected")
    c.attempt(edits, "rejected")
    c.rollback(accepted)
    c.close()
    rebuilt = c.plan(sample["source"]+"\n", sample["selections"], sample["goal"])
    require(rebuilt["binding"]["core_sha256"] == b["binding"]["core_sha256"]
            and rebuilt["binding"]["source_sha256"] != b["binding"]["source_sha256"], "exact source digest")
    c.attempt(edits, "rejected", b["binding"])
    c.close()


def typed(c):
    source = program("ordering", 8, 1, 9, False, False, False)
    selection = [select("result", "args", "op")]
    plan = c.plan(source, selection, dict(kind="preserve"))
    for edit, code in [(change(op="bool.or"), "E_HIA_TYPE"), (change(args=["missing", "offset"]), "E_HIA_SSA"),
                       (change(op="int.add.checked"), "E_HIA_EFFECT")]:
        failure = c.attempt([edit], "rejected")["diagnostic"]
        require(failure["code"] == code, "incorrect diagnostic")
        if code == "E_HIA_EFFECT":
            require("original_instruction" not in failure, "invented source location")
        else:
            require(failure["original_instruction"] == plan["sites"][0]["span"], "lost source location")
    c.attempt([change(op="int.sub.wrap")], "rejected")
    result = c.attempt(plan["suggestion"]["edits"])
    c.rollback(result)
    c.close()
    operation = c.plan(source, [select("result", "op")], dict(kind="affine", coefficients=[1], bias=247))
    require(operation["suggestion"]["edits"] == [change(op="int.sub.wrap")], "opcode repair")
    fixed = c.attempt(operation["suggestion"]["edits"])
    c.rollback(fixed)
    c.close()
    # A declared upper bound still cannot be used to increase this site's required effects.
    c.plan(source.replace("effects()", "effects(trap)"), selection, dict(kind="review"))
    result = c.attempt([change(op="int.add.checked")], "rejected")
    require("introduce an effect" in result["diagnostic"]["message"], "local effect guard")
    c.close()


def batches(c):
    src = program("balance", 32, 2, 12, False, False, False)
    src = src.replace("  result:u32", "  extra:u32 = const 30\n  mid:u32 = int.add.wrap(s1,extra)\n  result:u32")
    src = src.replace("int.add.wrap(s1,offset)", "int.add.wrap(mid,offset)")
    plan = c.plan(src, [select("offset", "attrs"), select("extra", "attrs")], dict(kind="preserve"))
    require("@0{attrs}" in plan["context"] and "@1{attrs}" in plan["context"], "unmerged batch")
    c.attempt([literal(16)], "rejected")
    c.attempt([literal(16), literal(26)], "rejected")
    c.attempt([literal(16), literal(30, 1)], "rejected")
    preview = c.attempt([literal(26, 1), literal(16)])
    require(len(preview["splices"]) == 2 and not preview["receipt"]["edit_batch"]["intermediate_candidates_admitted"],
            "batch admission")
    c.rollback(preview)
    c.close()
    src = (HERE / "loans.hepta").read_text()
    selections = [select("reader", "args"), select("writer", "args")]
    unsupported = c.request(dict(action="prepare", source=src, selections=selections,
                                 goal=dict(kind="preserve")), "rejected")
    require(unsupported["phase"] == "goal", "no weaker fallback")
    for idx, arg in enumerate(("b", "a")):
        c.plan(src, [selections[idx]], dict(kind="review"))
        refused = c.attempt([change(args=[arg])], "rejected")
        require(refused["diagnostic"]["code"] == "E_HIA_LOAN", "illegal intermediate loan")
        c.close()
    loan_plan = c.plan(src, selections, dict(kind="review"))
    require(loan_plan["sites"][0]["input_types"] == ["buffer"] and
            loan_plan["sites"][0]["same_type_names"]["buffer"] == ["a", "b"], "typed hints")
    both = c.attempt([change(1, args=["a"]), change(0, args=["b"])])
    require(not both["goal_checked"] and len(both["splices"]) == 2, "explicit review")
    c.rollback(both)
    c.close()
    source = (HERE / "calls.hepta").read_text()
    c.plan(source, [select("result", "attrs")], dict(kind="review"))
    c.attempt([change(attrs={"function": "absent"})], "rejected")
    call = c.attempt([change(attrs={"function": "two"})])
    require(call["candidate_source"] == source.replace("call one(x)", "call two(x)"), "call site")
    c.rollback(call)
    c.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("install", "hepta-root"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--policy", type=Path, default=HERE.parent / "hia_x64_policy")
    args = parser.parse_args()
    cmd = [sys.executable, "-IB", HERE / "edit.py", "--install", args.install.resolve(),
           "--hepta-root", args.hepta_root.resolve(), "--policy", args.policy.resolve()]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env={"PATH": ""}) as p:
        c = Client(p)
        try:
            info = c.request(dict(action="describe"), "ready")
            snapshots(c, info["sample"])
            corrections = correct(c)
            typed(c)
            batches(c)
        finally:
            p.stdin.close()
        require(p.wait(timeout=15) == 0, "editor exit")
    print(json.dumps(dict(editor_requests=c.actions, mcp_requests=c.mcp, outcomes=c.replies,
                          refusals=c.errors, automatic_corrections=corrections,
                          distinct_sources=len({r["source_sha256"] for r in c.contexts}),
                          assembler_sha256=info["assembler_sha256"], previews=c.previews,
                          automatic_recoveries=c.recoveries,
                          strict_previews=sum(r["behavior"] == "scalar_return_only" for r in c.previews),
                          explicit_rollbacks=c.replies["restored"], execution=False, publication=False), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
