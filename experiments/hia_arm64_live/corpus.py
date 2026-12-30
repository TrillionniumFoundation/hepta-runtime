# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise public MCP requests for the complete fixed Hepta input set."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

EVENT = "hia_arm64_object"
CHECK = "hia_arm64_verify_calls"
TARGET = "aarch64-unknown-linux-gnu"
MATRIX = "eb82c01329aa63f038e86069c57a12992d14a3052b9625f3110888428a744725"
REGION = "bccb4b96002c5418bd3cb95cc5cb07977761613a3c58830b80f4661b5987db12"


def digest(raw):
    return sha256(raw).hexdigest()


def need(ok, why):
    if not ok:
        raise ValueError(why)


def all_inputs(root, single, region, kit):
    sys.path.insert(0, str(kit))
    import client
    import typed
    raw = client.pinned(single/"results.json", MATRIX)
    ref = json.loads(raw)
    entries = [json.loads(s) for s in client.pinned(region/"result.jsonl", REGION).splitlines()]
    sources = {r["path"]:r["source"] for r in entries if r["group"] == "tree"}
    need(len(sources) == 570 and sources.keys() == ref["cases"].keys(), "set")
    counter = Counter()
    checks = []
    with client.Client(kit, kit) as c:
        need(c.description["arm64"]["image"] == typed.IMAGE, "discovery")
        for index, (name, row) in enumerate(ref["cases"].items(), 1):
            data = client.pinned(root/name, sources[name])
            result = c.call(EVENT, dict(source=data.decode(), target=TARGET))
            need(result["sha256"] == row["object"] and result["source_sha256"] == digest(data)
                 and result["generation"] == index and result["functions"] == row["functions"]
                 and result["assembler_sha256"] == typed.IMAGE and result["target"] == TARGET
                 and result["artifact_execution"] is False, name)
            artifact = c.read(result,"artifact")
            body = c.read(result,"text")
            need(len(artifact) == row["size"] and digest(artifact) == row["object"]
                 and body == artifact[64:64+len(body)], name)
            counter.update(inputs=1, bytes=len(artifact), text_bytes=len(body),
                           functions=result["functions"], exports=result["exports"])
            checks.append(digest(artifact))
        need(counter["bytes"] == ref["bytes"] and counter["functions"] == ref["functions"], "totals")
        return dict(matrix=MATRIX, generation=index, total=counter, read_pages=c.pages,
                    assembler=typed.IMAGE, combined=digest("".join(checks).encode()))


if __name__ == "__main__":
    print(json.dumps(all_inputs(*(Path(v).resolve(strict=True) for v in sys.argv[1:])), sort_keys=True, indent=2))
