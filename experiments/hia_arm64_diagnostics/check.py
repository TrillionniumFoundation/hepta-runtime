# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise one stdio session, with an existing proposal open during diagnosis."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import sys

HERE = Path(__file__).resolve().parent
KIT = "926ad67718796f336ee96312e0ef63823962c5254d21fdd3ab06b57088c78d61"
BINDINGS = "6abf5a126fc27c3e9ef18514b03d0d5930ad2fa86ffcf7dcb8bc0dbec3f7f4c1"


def require(ok):
    if not ok:
        raise ValueError("explain contract")


def digest(raw):
    return sha256(raw).hexdigest()


def test(kit,root):
    require(digest((kit/"SHA256SUMS").read_bytes())==KIT)
    for line in (kit/"SHA256SUMS").read_text().splitlines():
        key,file = line.split()
        require(digest((kit/file).read_bytes())==key)
    proof = (root/"experiments/hia_arm64_leaf_proofs/bindings.json").read_bytes()
    require(digest(proof)==BINDINGS)
    bindings = json.loads(proof)["bindings"]
    sys.path[:0] = [str(kit),str(root/"experiments/hia_arm64_reg_diagnostics")]
    import client,errors,explain
    objects = set()
    hit = set()
    checked = set()
    with client.Client() as c:
        guide = c.description["plan_help"]
        name = client.NAMES["explain"]
        require(name==guide["name"] and len(c.catalog)==9)
        current = c.call(client.NAMES["leaf"],c.description["leaf"]["example"])
        original = c.read(current,"artifact")
        body = c.read(current,"text")
        query = guide["example"]
        bad = c.call(name,query)
        require((bad["code"],bad["byte_offset"],bad["line"],bad["byte_column"],bad["register"])==
                ("undefined",25,2,11,"w3"))
        good = c.call(name,dict(query,plan=query["plan"].replace("w3","w1")))
        require(good["accepted"] and good["words"]==["0x0b010000","0xd65f03c0"])
        for raw,code,at in errors.malformed():
            plan = raw[:4097].decode("ascii")
            result = c.call(name,dict(query,plan=plan))
            require(not result["accepted"] and result["code"]==explain.MESSAGES[code][0])
            require(result["byte_offset"]==at and "words" not in result and "generation" not in result)
            require(result["line"]==plan.count("\n",0,at)+1 and result["byte_column"]==at-plan.rfind("\n",0,at))
            hit.add(code)
        require(hit==set(range(1,22)))
        for mode,d in (("prior","hia_arm64_leaf_mcp"),("new","hia_arm64_shift_mcp")):
            for i in range(5):
                data = json.loads((HERE.parent/d/f"leaf{i}.json").read_bytes())
                target = data["target"]
                for symbol,row in data["cases"].items():
                    ident = mode+"_"+symbol
                    expected = bindings[ident]
                    r = c.call(name,dict(target=target,plan=row["plan"]))
                    require(r["accepted"] and r["source_sha256"]==expected["schedule"])
                    require(r["object_sha256"]==expected["targets"][target]["object"]==row["leaf"])
                    require(r["target"]==target and r["checker_sha256"]==guide["checker"])
                    require("generation" not in r and not r["program_proved"] and not r["artifact_execution"])
                    words = [int(x,16) for x in r["words"]]
                    require([hex(w) for w in words]==expected["words"])
                    require(digest(b"".join(pack("<I",w) for w in words))==r["text_sha256"])
                    checked.add((ident,target))
                    objects.add(r["object_sha256"])
        require(len(checked)==160 and len(objects)==96)
        for args in ({},dict(query,extra=True),dict(query,plan=""),dict(query,plan="a"*4098),
                     dict(query,target="unknown")):
            c.call(name,args,reject=True)
        require(c.read(current,"artifact")==original and c.read(current,"text")==body)
        prof = c.call(client.NAMES["profile"],c.description["profile"]["example"])
        require(prof["decision"]["action"]=="SelectCandidate")
        c.call(name,query)
        require(digest(c.read(prof,"artifact"))==prof["sha256"])
        return dict(kit=KIT,tool=name,catalog=len(c.catalog),bindings=BINDINGS,
                    objects=len(objects),cases=len(checked),diagnostics=len(hit),schema_rejections=5,
                    preserved=[current["sha256"],prof["sha256"]],words=good["words"],pages=c.pages)


if __name__=="__main__":
    print(json.dumps(test(*(Path(p).resolve(strict=True) for p in sys.argv[1:])),sort_keys=True,indent=2))
