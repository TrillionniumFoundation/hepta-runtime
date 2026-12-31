# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent stdio client for the portable proof kit."""
import base64
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys


def verify(root, lean, unavailable=False):
    replies = []
    child = subprocess.Popen([sys.executable, "-ISB", str(root/"server.py"), str(lean)], cwd=root,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    def check(ok, msg):
        if not ok:
            raise ValueError(msg)

    def request(method, params, notify=False):
        msg = dict(jsonrpc="2.0", method=method, params=params)
        if not notify:
            msg["id"] = len(replies) + 1
        child.stdin.write(json.dumps(msg, ensure_ascii=False).encode()+b"\n")
        child.stdin.flush()
        if not notify:
            raw = child.stdout.readline(65537)
            check(raw.endswith(b"\n") and len(raw) <= 65536, "stdio framing")
            row = json.loads(raw)
            check(row["id"] == msg["id"] and row["jsonrpc"] == "2.0", "correlation")
            replies.append(row)
            return row["result"]

    rejected = []
    def tool(op, fields, reason=None):
        out = request("tools/call", dict(name="hia_u8_"+op, arguments=fields))
        result = out["structuredContent"]
        check(json.loads(out["content"][0]["text"]) == result, "protocol representations")
        if reason:
            check(out["isError"] and result == dict(status="rejected", reason=reason), (reason, result))
            rejected.append(reason)
        else:
            check(not out["isError"] and result["status"] == "ok", (op, result))
        return result

    def get(selection, area="object", rejection=None):
        fields = {k: selection[k] for k in ("generation", "sha256")}
        out = tool("read", dict(**fields, area=area, offset=0), rejection)
        if rejection:
            return
        data = base64.b64decode(out["data"], validate=True)
        expected = selection["areas"][area]
        check(out["next_offset"] is None and len(data) == expected["bytes"] and
              sha256(data).hexdigest() == expected["sha256"] == out["page_sha256"], area)
        return data

    def evaluate(args, candidate, reason, expected, counter=None):
        before = tool("assemble", args)
        raw = get(before)
        check(before["selected"]["values"] == sha256(expected).hexdigest(), "source")
        proposal = dict(args, context=before["context"], **candidate)
        leaf = "shape" in proposal
        prefix = "leaf_" if leaf else ""
        preview = tool(prefix+"compare", proposal)
        policy = preview["nativePolicy"]
        check(policy["reason"] == preview["reason"] and len(policy["reply"]) == 32, "native decision")
        check(policy["firstDifference"] == (counter["x"] if counter else None), "first difference")
        check(preview["verification"] is None and preview["action"] == "KeepBaseline", "preview")
        check(preview["counterexample"] == counter and preview["reason"] == reason, "comparison")
        check(get(preview) == raw, "premature change")
        approval = dict(proposal, decision=preview["decision"])
        if unavailable:
            tool("select", approval, "certificate_unavailable")
            get(preview, rejection="generation")
            return
        record = tool(prefix+"select", approval)
        selected, verified = record["selected"], record["verification"]
        check(record["nativePolicy"] == policy, "decision replay")
        proof, gate = verified["proof"], verified["policy"]
        check(gate["kernelChecked"] and gate["lean"] == "4.19.0", "decision theorem")
        check(all(gate[k] == policy[k] for k in ("request", "reply", "firstDifference")), "decision frame")
        check(gate["reason"] == int.from_bytes(bytes.fromhex(policy["reply"])[:8], "little"),
              "decision code")
        signed = dict(verified)
        signature = signed.pop("certificate")
        check(signature == sha256(json.dumps(signed, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
              "proof bundle")
        check(proof["kernelChecked"] is True and proof["lean"] == "4.19.0", "Lean check")
        check(record["decision"] == verified["decision"] == preview["decision"], "decision")
        check(verified["target"] == args["target"] == selected["target"], "target")
        check(verified["objects"][-1] == record["sha256"] == selected["sha256"], "object")
        accepted = reason == "eligible"
        check(record["action"] == ("SelectCandidate" if accepted else "KeepBaseline"), "policy")
        check(("candidate" in proof) == accepted and record["executed"] is False, "proof scope")
        obj, text = get(record), get(record, "text")
        offset = selected["textOffset"]
        check(text == obj[offset:offset+len(text)], "code")
        check(proof["candidate" if accepted else "baseline"]["text"] == sha256(text).hexdigest(), "body")
        check(selected["values"] == before["selected"]["values"], "return")
        check((raw != obj) == accepted, "replacement")
        if leaf and accepted:
            check(selected["stackBytes"] == 0 and selected["encoding"] == "U8LEAF01", "leaf")
            check(proof["returnAgreement"] == ("X0" if args["target"] in targets[:3] else "W0"), "ABI")
        summaries.append(dict(target=record["target"], objective=proposal["objective"],
                              native=policy, leaf=leaf, policyProof=gate["module"],
                              before=before["selected"]["textBytes"], after=len(text),
                              sha256=selected["sha256"], certificate=verified["certificate"],
                              checkedWords=len(text)//4, decision=record["action"], reason=reason,
                              proof=proof["proofSha256"], model=proof["target"],
                              timing=record["timing"].get("name"), counterexample=counter))
        return record, approval

    def emit_x64(fields, expected):
        result = tool("x64_emit", fields)
        check(result["action"] == "EmitChecked" and result["executed"] is False, "x64 emit")
        info, receipt = result["selected"], result["verification"]
        check(receipt["selected"] == info and receipt["profile"] == guide["profile"], "input")
        proof = receipt["proof"]
        check(proof["kernelChecked"] and proof["lean"] == "4.19.0", "x64 Lean")
        check(proof["source"] == sha256(fields["source"].encode()).hexdigest() and
              proof["values"] == sha256(expected).hexdigest(), "x64 source")
        check(proof["target"] == fields["target"] == info["target"], "x64 target")
        check(all(proof["plan"][k] == fields[k] for k in ("shape", "multiplier", "offset")), "x64 plan")
        body, obj = get(result, "text"), get(result)
        check(obj[64:64+len(body)] == body and info["text"] == proof["text"] == sha256(body).hexdigest()
              and info["sha256"] == proof["sha256"] == sha256(obj).hexdigest(), "x64 bytes")
        xproofs.append(dict(target=proof["target"], plan=proof["plan"], proof=proof["proofSha256"],
                            object=proof["sha256"], textBytes=len(body), certificate=receipt["certificate"]))
        return result

    summaries, xproofs = [], []
    try:
        initial = request("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                          clientInfo=dict(name="hia-checked-replay", version="1")))
        check(initial["serverInfo"]["name"] == "hia-u8-checked", "server")
        request("notifications/initialized", {}, True)
        listing = request("tools/list", {})
        guide = tool("guide", {})
        targets = guide["targets"]
        check(len(targets) == 5 and
              listing["tools"][1]["inputSchema"]["properties"]["target"]["enum"] == targets,
              "catalog")
        args, proposal = guide["example"], guide["proposal"]
        triple = bytes(3*x % 256 for x in range(256))
        xcase = guide["x64"]["proposal"]
        if unavailable:
            evaluate(args, proposal, "eligible", triple)
            tool("x64_emit", xcase, "certificate_unavailable")
        else:
            for target in targets:
                req = dict(args, target=target)
                choice = dict(proposal, objective="textBytesWithM5" if target == targets[3] else "textBytes")
                record, approval = evaluate(req, choice, "eligible", triple)
                other = targets[0] if target != targets[0] else targets[1]
                tool("select", dict(approval, target=other), "stale_context")
                get(record, rejection="generation")
            tool("select", dict(approval, minimumSaving=25), "stale_decision")
            mac = dict(args, target=targets[3])
            header = args["source"].split("block start(*)")[0]+"block start(*)\n"
            def program(*lines):
                return header+"".join("  "+line+"\n" for line in lines)+"end\n"
            goal = dict(objective="textBytesWithM5", minimumSaving=1)
            square = program("s:u8 = int.mul.wrap(x,x)", "n:u8 = const 255", "j:u8 = int.add.wrap(s,n)",
                             "one:u8 = const 1", "r:u8 = int.add.wrap(j,one)", "ret(r)")
            evaluate(dict(mac, source=square), dict(goal, candidate=program("v:u8 = int.mul.wrap(x,x)", "ret(v)")),
                     "eligible", bytes(x*x % 256 for x in range(256)))
            sub = program("a:u8 = int.sub.wrap(x,x)", "b:u8 = int.add.wrap(x,a)", "ret(b)")
            evaluate(dict(mac, source=("# 例子\n"+sub).replace("\n", "\r\n")),
                     dict(goal, candidate=program("ret(x)")), "timing_threshold", bytes(range(256)))
            evaluate(dict(mac, source="# fresh\n"+args["source"]), dict(proposal, **goal),
                     "no_matching_measurement", triple)
            evaluate(args, dict(proposal, candidate=proposal["candidate"].replace("const 3", "const 4")),
                     "different_outputs", triple, dict(x=1, expected=3, observed=4))
            evaluate(args, dict(proposal, minimumSaving=21), "size_threshold", triple)
            plans = guide["leaf"]
            check(plans["targets"] == [targets[i] for i in (0, 3, 4, 1, 2)], "leaf targets")
            linear = plans["proposal"]
            identity = dict(linear, multiplier=1)
            squared = dict(linear, shape="square", multiplier=0)
            for target in plans["targets"]:
                evaluate(dict(args, target=target), linear, "eligible", triple)
                evaluate(dict(source=square, target=target), squared, "eligible",
                         bytes(x*x % 256 for x in range(256)))
                evaluate(dict(source=sub, target=target), identity, "eligible", bytes(range(256)))
            poly = program("k:u8 = const 13", "b:u8 = const 231", "v:u8 = int.mul.wrap(k,x)",
                           "r:u8 = int.add.wrap(v,b)", "ret(r)")
            evaluate(dict(mac, source=poly), dict(linear, multiplier=13, offset=231, objective="objectBytes"),
                     "eligible", bytes((13*x + 231) % 256 for x in range(256)))
            shifted = program("k:u8 = const 9", "s:u8 = int.mul.wrap(x,x)", "r:u8 = int.add.wrap(s,k)", "ret(r)")
            evaluate(dict(args, source=shifted), dict(squared, offset=9),
                     "eligible", bytes((x*x + 9) % 256 for x in range(256)))
            evaluate(args, dict(linear, multiplier=4), "different_outputs",
                     triple, dict(x=1, expected=3, observed=4))
            evaluate(mac, dict(linear, minimumSaving=85), "size_threshold", triple)
            frozen = tool("assemble", mac)
            bad = dict(mac, context=frozen["context"], **linear)
            tool("leaf_compare", dict(bad, target=guide["x64"]["targets"][1]), "invalid_target")
            tool("leaf_compare", dict(bad, shape="square"), "unsupported_or_limit")
            tool("leaf_compare", dict(bad, offset=256), "invalid_offset")
            for abi in guide["x64"]["targets"]:
                request_x = dict(xcase, target=abi)
                emit_x64(request_x, triple)
                emit_x64(dict(request_x, source=poly, multiplier=13, offset=231),
                         bytes((13*x+231) % 256 for x in range(256)))
                last = emit_x64(dict(request_x, source=shifted, shape="square", multiplier=0, offset=9),
                                bytes((x*x+9) % 256 for x in range(256)))
                tool("x64_emit", dict(request_x, multiplier=4), "different_outputs")
                get(last, rejection="generation")
            tool("x64_emit", dict(xcase, target=targets[0]), "invalid_target")
            tool("x64_emit", dict(xcase, offset=False), "invalid_offset")
            tool("x64_emit", dict(xcase, shape="square"), "unsupported_or_limit")
        child.stdin.close()
        check(child.wait(timeout=10) == 0 and child.stdout.read() == b"", "stdio exit")
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
    return dict(profile=guide["profile"], replies=len(replies), rejected=rejected, selections=summaries, x64=xproofs,
                executedObjects=0, transcript=sha256(json.dumps(replies, sort_keys=True).encode()).hexdigest())


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("verify.py KIT LEAN")
    kit = Path(sys.argv[1]).resolve(strict=True)
    missing = kit/"no-lean-here"
    if missing.exists():
        raise ValueError("negative control")
    test = verify(kit, missing, True)
    checked = verify(kit, Path(sys.argv[2]).resolve(strict=True))
    print(json.dumps(dict(noLean=test, checked=checked), sort_keys=True, indent=2))
