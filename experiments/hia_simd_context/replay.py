# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run through the installed stdio front, then exercise synthetic binary controls directly."""
from collections import Counter
from hashlib import sha256
import itertools
import json
from pathlib import Path
import struct
import subprocess
import sys

ALLOWED = {"e0a21848f9e85b1eede0b7a287563f8a5c93601cdbd9ae795d52f03ce4a2e8f2",
           "816c12878dd1d9190df35d906eaa7f77d79716feb57883be628b6802ed0d613d",
           "1c7f283dcfe53f850fa4f87c14ea8d9d717d4c68e37c6fadbb55c9c2ec9eed69"}


def check(ok):
    if not ok:
        raise ValueError("reference mismatch")


def digest(b):
    return sha256(b).hexdigest()


def reference(host, a):
    k, profile = a["kernel"], a["evidence"]
    index = host.order.index((k, a["distribution"], a["layout"]))
    data = host.data
    rows = [x[index] for x in data["timings"][profile]]
    words = data["textWords"]
    cost = {w: (words[f"u{w}_batch_{k}"]-words["hia_batch_"+k])*4 for w in (2, 4)}
    candidates = [w for w in (2, 4) if a["candidates"] in ("both", f"u{w}") and cost[w] <= a["extraTextBytes"]]
    check(candidates)
    scores = []
    for span in (range(7), range(7, 14)):
        totals = []
        for w in (2, 4):
            matches = resolved = total = 0
            for r, g in itertools.product(range(len(rows)), span):
                dt = rows[r][g]
                value, ref = dt[3 if w == 2 else 4], min(dt[:3])
                total += value
                resolved += min(value, ref) >= 4200
                margin = (ref*a["marginBps"]+9999)//10000
                matches += (ref-value >= margin+a["chargeNsPerBlock"]+84)
            totals.append((total, matches, resolved))
        scores.append(totals)
    eligible = [(scores[0][i][0], i, w) for i, w in enumerate((2, 4)) if w in candidates]
    _, idx, frozen = min(eligible)
    expected = len(rows)*7
    why = 0
    for phase, record in enumerate(scores):
        _, passed, resolved = record[idx]
        if resolved != expected or passed != expected:
            why = 2+phase*2+int(resolved == expected)
            break
    flat = scores[0]+scores[1]
    return frozen, why, [v[1] for v in flat], [v[2] for v in flat], [v[0] for v in scores[0]]


def synthetic(host, args):
    def base():
        frame = bytearray(host.frame(dict(args, evidence="block", callsPerBlock=64, candidates="both")))
        for i in range(28):
            struct.pack_into("<6Q", frame, 192+i*48, i, 13000, 12000, 12500, 7000, 8900)
        return frame

    def mutation(entries):
        b = base()
        for index, value in entries:
            struct.pack_into("<Q", b, index*8, value)
        return b

    positives = 0
    for k, plan in host.plans.items():
        a = dict(args, kernel=k, baselineSHA256=digest(plan.encode()))
        for width in (2, 4):
            b = bytearray(host.frame(dict(a, candidates="u%d" % width)))
            for i in range(28):
                struct.pack_into("<6Q", b, 192+i*48, i, 13000, 12000, 12500, 7000, 8900)
            r = host.invoke(b)
            check(struct.unpack_from("<3Q", r, 8) == (width, width, 0))
            check(r[256:] == plan.replace("hia_batch_", f"u{width}_batch_").encode())
            positives += 1
    # Pick width two on training only. Never switch to a better holdout.
    controls = [
        ([(8, 0)], 1), ([(24+4, 4000)], 2), ([(20, 10000)], 3),
        ([(24+6*7+4, 4000)], 4), ([(24+6*27+4, 13000)], 5), ([(10, 30)], 6),
        ([(24+4, 11677)], 3), ([(24+4, 11676)], 0),
    ]
    for changes, code in controls:
        b = mutation(changes)
        receipt = host.invoke(b)
        check(struct.unpack_from("<2Q", receipt, 16) == ((1 if code else 2), code))
        if code:
            check(receipt[256:] == host.plans["mix"].encode())
    malformed = [mutation([(i, v)]) for i, v in (
        (0, 0), (1, 0), (2, 99), (3, 6), (4, 3), (5, 10), (6, 131071), (7, 0), (7, 4),
        (8, 513), (9, 199), (9, 2501), (10, 32), (11, 63), (12, 3), (13, 1),
        (14, 4), (15, 1), (16, 2), (17, 2), (18, 2), (19, 131073),
        (20, 1000001), (21, 42), (22, 1), (23, 1), (24, 1),
        (24+6*7, 6), (24+5, 0), (24+6*27+2, 1000000001))]
    malformed.extend([base()[:-1], base()+b"\n", base()[:-1]+b"!", base()[:191]])
    for b in malformed:
        check(host.invoke(b) is None)
    return dict(positive=positives, thresholdAndFallback=len(controls), invalid=len(malformed))


def test(root):
    manifest = (root/"SHA256SUMS").read_bytes()
    check(digest(manifest) in ALLOWED)
    expected = {}
    for line in manifest.decode().splitlines():
        stamp, name = line.split()
        check(not (root/name).is_symlink() and digest((root/name).read_bytes()) == stamp)
        expected[name] = stamp
    sys.path.insert(0, str(root))
    import backend as b
    host = b.Backend(expected)
    host.order = list(itertools.product(b.KEYS, b.MODES, b.LAYOUTS))
    sample = host.describe()["example"]
    cases = []
    for ev, (name, mode, layout), candidates in itertools.product(b.PROFILES, host.order, ("u2", "u4", "both")):
        cases.append(dict(sample, evidence=ev, kernel=name, layout=layout, distribution=mode,
                          baselineSHA256=digest(host.plans[name].encode()), candidates=candidates,
                          callsPerBlock=64 if ev == "block" else 1, rows=host.data["layouts"][layout]))
    invalid = [dict(sample, **v) for v in (dict(cpu="different"), dict(rows=131073), dict(os="other"),
               dict(target="linux"), dict(baselineSHA256="a"*64), dict(callsPerBlock=1),
               dict(marginBps=199), dict(measurements=[1, 2]))]
    messages = [dict(id=1, method="initialize", params=dict(protocolVersion="2025-11-25", capabilities={}, clientInfo={})),
                dict(method="notifications/initialized"), dict(id=2, method="tools/list"),
                dict(id=3, method="tools/call", params=dict(name=b.DESCRIBE, arguments={}))]
    for i, a in enumerate(cases+invalid, start=4):
        messages.append(dict(id=i, method="tools/call", params=dict(name=b.CHOICE, arguments=a)))
    example = host.describe()["conditionalExample"]
    flags = [dict(example, function=name, sourceSHA256=row["source"], coreSHA256=row["core"],
                  objective=tag, minimumBytes=threshold)
             for name, row in host.conditions.items()
             for tag, threshold in (("latency", 1), ("textBytes", 1), ("textBytes", 8), ("textBytes", 9))]
    wrong = [dict(example, sourceSHA256="0"*64), dict(example, coreSHA256="0"*64),
             dict(example, objective="throughput")]
    for a in flags+wrong:
        messages.append(dict(id=len(messages), method="tools/call", params=dict(name=b.CONDITION, arguments=a)))
    raw = "".join(json.dumps(dict(jsonrpc="2.0", **m))+"\n" for m in messages).encode()
    p = subprocess.run([sys.executable, "-ISB", str(root/"server.py")], input=raw, stdout=subprocess.PIPE,
                       timeout=180, check=True)
    replies = list(map(json.loads, p.stdout.splitlines()))
    check([m["id"] for m in replies] == list(range(1, len(messages))))
    check(replies[2]["result"]["structuredContent"]["example"] == sample)
    check([v["name"] for v in replies[1]["result"]["tools"]] == [b.DESCRIBE, b.CONDITION, b.CHOICE])
    reasons = {k: Counter() for k in b.PROFILES}
    receipt = sha256()
    for a, response in zip(cases, replies[3:]):
        item = response["result"]["structuredContent"]
        check(not response["result"]["isError"] and item["status"] == "ok" and item["context"] == a)
        chosen, why, passing, floor, total = reference(host, a)
        check(item["frozenWidth"] == chosen and item["reason"] == b.REASONS[why])
        check(list(item["passing"].values()) == passing and list(item["resolved"].values()) == floor)
        check(list(item["trainingNs"].values()) == total and item["frameSHA256"] == digest(host.frame(a)))
        check(item["action"] == "KeepPrior" and item["plan"] == host.plans[a["kernel"]] and not item["adopted"])
        receipt.update(bytes.fromhex(item["frameSHA256"]+item["receiptSHA256"]))
        reasons[a["evidence"]][item["reason"]] += 1
    for response in replies[3+len(cases):3+len(cases)+len(invalid)]+replies[-len(wrong):]:
        check(response["result"]["isError"] and response["result"]["structuredContent"]["status"] == "rejected")
    scalar = sha256()
    offered = Counter()
    for a, response in zip(flags, replies[3+len(cases)+len(invalid):]):
        item = response["result"]["structuredContent"]
        row = host.conditions[a["function"]]
        gain = row["priorBytes"]-row["newBytes"]
        ok = a["objective"] == "textBytes" and gain >= a["minimumBytes"]
        check(not response["result"]["isError"] and item["context"] == a and not item["adopted"])
        check(item["action"] == ("ReviewCandidate" if ok else "KeepPrior"))
        check(item["savedTextBytes"] == (gain if ok else 0))
        check(item["plan"] == row["candidate" if ok else "baseline"])
        offered[item["reason"]] += 1
        scalar.update(bytes.fromhex(item["frameSHA256"]+item["receiptSHA256"]))
    example = host.conditions["logic"]
    scalar_frame = (struct.pack("<8s7Q", b"HIACND01", 5, 13, 3, 2, 8, 31, 0) +
                    bytes.fromhex(example["source"]+example["core"])+(example["baseline"]+example["candidate"]).encode())
    for where in [8, 16, 24, 56, 64, 96, 128, len(scalar_frame)-1]:
        candidate = bytearray(scalar_frame)
        candidate[where] ^= 1
        check(host.invoke(candidate) is None)
    return dict(conditions=dict(requests=len(flags), malformedMCP=len(wrong), malformedFrame=8,
                                reasons=offered, frameReceiptDigest=scalar.hexdigest()),
                contexts=len(host.order)*3, requests=len(cases), malformedMCP=len(invalid), retained=len(cases),
                reasons=reasons, frameReceiptDigest=receipt.hexdigest(), controls=synthetic(host, sample))


if __name__ == "__main__":
    print(json.dumps(test(Path(sys.argv[1]).resolve()), sort_keys=True, indent=2))
