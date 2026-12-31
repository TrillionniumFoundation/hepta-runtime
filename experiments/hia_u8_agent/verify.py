# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent stdio client for the final-generation u8 kit."""
import base64
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys


def verify(root):
    replies = []
    child = subprocess.Popen([sys.executable, "-ISB", str(root/"server.py")], cwd=root,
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

    def evaluate(args, action, expected, saving, counter=None):
        before = tool("assemble", args)
        linked = get(before)
        check(before["selected"]["values"] == sha256(expected).hexdigest(), "reference")
        proposal = dict(args, context=before["context"], **candidate)
        preview = tool("compare", proposal)
        check(preview["action"] == "KeepBaseline" and preview["counterexample"] == counter
              and preview["equivalent"] == (counter is None), "counterexample")
        check(preview["difference"] == saving and preview["inputsCompared"] == 256, "comparison")
        check(get(preview) == linked, "premature selection")
        selection = tool("select", dict(proposal, decision=preview["decision"]))
        check(selection["action"] == action and selection["executed"] is False, "decision")
        obj, text = get(selection), get(selection, "text")
        check((obj == linked) == (action == "KeepBaseline"), "selection")
        check(obj.startswith(b"\x7fELF") and obj[64:64+len(text)] == text, "ELF")
        check(selection["selected"]["values"] == sha256(expected).hexdigest(), "selected result")
        summaries.append(dict(action=action, original=before["selected"], result=selection["selected"],
                              delta=saving, counterexample=counter))
        return selection, proposal

    summaries = []
    try:
        initial = request("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                          clientInfo=dict(name="hia-u8-test", version="1")))
        check(initial["serverInfo"]["name"] == "hia-u8-agent", "server")
        request("notifications/initialized", {}, True)
        listing = request("tools/list", {})
        check([t["name"] for t in listing["tools"]] ==
              ["hia_u8_"+op for op in ("guide", "assemble", "compare", "select", "read")], "catalog")
        guide = tool("guide", {})
        q, candidate = guide["example"], guide["proposal"]
        expected = bytes(3*x % 256 for x in range(256))
        out, proposal = evaluate(q, "SelectCandidate", expected, 20)
        tool("select", dict(proposal, minimumSaving=21, decision=out["decision"]), "stale_decision")
        get(out, rejection="generation")
        tool("compare", dict(proposal, source="# different bytes\n"+q["source"]), "stale_context")
        candidate = dict(candidate, minimumSaving=21)
        evaluate(q, "KeepBaseline", expected, 20)
        candidate = dict(candidate, candidate=candidate["candidate"].replace("const 3", "const 4"),
                         minimumSaving=1)
        evaluate(q, "KeepBaseline", expected, 20, dict(x=1, expected=3, observed=4))
        header = q["source"].split("block start(*)")[0]+"block start(*)\n"
        def program(*lines):
            return header+"".join("  "+line+"\n" for line in lines)+"end\n"
        src = program("s:u8 = int.mul.wrap(x,x)", "n:u8 = const 255", "j:u8 = int.add.wrap(s,n)",
                      "one:u8 = const 1", "r:u8 = int.add.wrap(j,one)", "ret(r)")
        candidate = dict(candidate, candidate=program("v:u8 = int.mul.wrap(x,x)", "ret(v)"))
        evaluate(dict(q, source=src), "SelectCandidate", bytes(x*x % 256 for x in range(256)), 80)
        sub = program("a:u8 = int.sub.wrap(x,x)", "b:u8 = int.add.wrap(x,a)", "ret(b)")
        candidate = dict(candidate, candidate=program("ret(x)"), objective="objectBytes")
        evaluate(dict(q, source=("# 例子\n"+sub).replace("\n", "\r\n")), "SelectCandidate", bytes(range(256)), 40)
        for source, reason in [
            (program("c:u8 = const 256", "ret(c)"), "literal_range"),
            (program("x:u8 = const 2", "ret(x)"), "duplicate"),
            (program("r:u8 = int.sub.wrap(t,x)", "ret(r)"), "operand"),
            (program("ret(t)"), "return"),
            (program("r:u8 = int.add.checked(x,x)", "ret(r)"), "instruction"),
            (program("ret(x)").replace("effects()", "effects(read)"), "signature"),
            (program(*(f"v{i}:u8 = const {i}" for i in range(33)), "ret(x)"), "source_size")]:
            tool("assemble", dict(q, source=source), reason)
        tool("assemble", dict(q, target="elsewhere"), "invalid_target")
        tool("assemble", dict(q, extra="unrecognized"), "argument_names")
        child.stdin.close()
        check(child.wait(timeout=10) == 0 and child.stdout.read() == b"", "stdio exit")
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
    return dict(profile=guide["profile"], replies=len(replies), rejected=rejected,
                comparisons=summaries, executedObjects=0,
                transcript=sha256(json.dumps(replies, sort_keys=True).encode()).hexdigest())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("verify.py KIT")
    print(json.dumps(verify(Path(sys.argv[1]).resolve()), sort_keys=True, indent=2))
