# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise public stdio MCP on a fixed Runtime ledger. Never run a returned object."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from install import pin, IMAGE, LEDGER, digest


def need(ok, why):
    if not ok:
        raise ValueError(why)


def replay(kit, ledger, first, extra, smoke=False):
    sys.path.insert(0, str(kit))
    import client
    rows = list(map(json.loads,pin(ledger,LEDGER).splitlines()))
    need(len(rows) == 796,"manifest")
    with client.Client(kit, kit) as c:
        spec = c.description["arm64"]
        need(spec["image"] == IMAGE and spec["contracts"]["ledger"] == LEDGER, "discovery")
        def assemble(raw,reject=False):
            return c.call(spec["object_tool"],dict(source=raw.decode(),target=spec["target"]),reject=reject)
        example = spec["contracts"]["fp"]["example"].encode()
        response = assemble(example)
        info = response["contract"]
        need(response["public"] == ["twice"] and info["profile"] == "fp64_words_research.v1"
             and not info["recorded_bytes"] and not info["fp_sequence_match"], "new example")
        obj = c.read(response,"artifact")
        need(obj.count(bytes.fromhex("0028611e")) == 1, "one fadd")
        assemble(example.replace(b".rne(",b".rtz("),True)
        c.call(client.READ,dict(generation=response["generation"],sha256=response["sha256"],
                                area="artifact",offset=0),reject=True)
        if smoke:
            print(response,flush=True)
        total = Counter()
        groups = Counter()
        rejected = []
        objects = sha256()
        for i,row in enumerate(rows):
            if smoke and i not in (0,5,13,237,238,241,564,795):
                continue
            data = pin((first if i < 791 else extra)/row["path"],row["source"])
            if "object" not in row:
                result = assemble(data,True)
                rejected.append(i)
                continue
            result = assemble(data)
            info = result["contract"]
            if smoke:
                print(i,info,flush=True)
            need(result["source_sha256"] == row["source"] and result["sha256"] == row["object"]
                 and result["assembler_sha256"] == IMAGE and result["target"] == spec["target"]
                 and result["functions"] == row["functions"] and result["artifact_execution"] is False, i)
            need(info["recorded_bytes"] and info["ledger_sha256"] == LEDGER and info["reference"] == row["check"]
                 and info["public_symbols"] == result["exports"]
                 and info["fp_sequence_match"] == (i == 13) and not info["program_proved"]
                 and info["execution_verified"] is False and info["stack_analysis_required"] is True
                 and (info["cumulative_arena_bytes"] == 4194288) == (i in (238,242,247,564)), i)
            base = c.read(result,"artifact")
            code = c.read(result,"text")
            need(len(base) == row["bytes"] and digest(base) == row["object"]
                 and code == base[64:64+len(code)],i)
            objects.update(bytes.fromhex(row["object"]))
            total.update(objects=1,functions=row["functions"],exports=result["exports"],
                         bytes=len(base),text_bytes=len(code))
            groups.update([info["reference"]])
        need(rejected == [237,241] and (smoke or total["objects"] == 794), "coverage")
        return dict(image=IMAGE, ledger=LEDGER, total=total, by_reference=groups, rejected=rejected,
                    pages_with_example=c.pages, objects_sha256=objects.hexdigest(), example=digest(obj),
                    artifact_execution=False, stale_ticket_rejected=True)


if __name__ == "__main__":
    smoke = sys.argv[-1] == "--smoke"
    print(json.dumps(replay(*(Path(p).resolve(strict=True) for p in sys.argv[1:5]),smoke=smoke),
                     sort_keys=True,indent=2))
