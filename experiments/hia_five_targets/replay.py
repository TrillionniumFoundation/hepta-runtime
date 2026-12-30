# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Submit identical source bytes through the public MCP interface, never execute output."""
import json
from pathlib import Path
import sys

kit,root,ledger,win = [Path(x).resolve(strict=True) for x in sys.argv[1:5]]
sys.path.insert(0,str(kit))
import client
from five import digest, TARGETS, IMAGE, LEDGER, NAME, FORMATS
need = client.check
idx = int(sys.argv[5])
platform = TARGETS[idx]
smoke = "--smoke" in sys.argv
records = list(map(json.loads,client.pinned(ledger,LEDGER).splitlines()))
refs = list(map(json.loads,client.pinned(win,"ccc5382a13e52f7830b61e727f3f48d69278e44741750025e3eff627485f42b3").splitlines()))
need(len(records) == len(refs) == 570,"corpus")
with client.Client(kit,kit) as c:
    help = c.description["arm64_platforms"]
    need(help["image"] == IMAGE and help["targets"] == list(TARGETS) and help["name"] == NAME, "catalog")
    def assemble(raw):
        info = c.call(NAME,dict(target=platform,source=raw.decode()))
        obj = c.read(info,"artifact")
        text = c.read(info,"text")
        start = info["areas"]["text"]["offset"]
        need(info["source_sha256"] == digest(raw) and info["sha256"] == digest(obj)
             and info["assembler_sha256"] == IMAGE and info["wire_sha256"] == digest(platform.encode()+b"\n"+raw)
             and info["target"] == platform and info["format"] == FORMATS[idx]
             and obj[start:start+len(text)] == text and not info["artifact_execution"] and not info["program_proved"],
             "binding")
        return info,obj,text
    example = help["example"].replace("adjust_pair","agent_example")
    sample,obj,text = assemble(example.encode())
    need(sample["public"] == ["pair"] and not sample["recorded_bytes"],"new example")
    c.call(NAME,dict(target="no-such-target",source=example),reject=True)
    c.call(client.READ,dict(generation=sample["generation"],sha256=sample["sha256"],
                            area="artifact",offset=0),reject=True)
    c.call(NAME,dict(target=platform,source="hia-asm.v2 unfinished\n"),reject=True)
    cap = help["source_bytes"][platform]
    need(help["wire_bytes"] == 1048576 and cap + len(platform.encode()) + 1 == 1048576, "wire size")
    over = example.ljust(cap+1," ")
    c.call(NAME,dict(target=platform,source=over),reject=True)
    example_pages = c.pages
    sizes = functions = exports = body = 0
    checked = []
    for i,(row,reference) in enumerate(zip(records,refs,strict=True)):
        if smoke and i not in (0,1,288,413,569):
            continue
        need((row["path"],row["source"]) == (reference["path"],reference["source"]),"pairing")
        data = client.pinned(root/row["path"],row["source"])
        info,obj,text = assemble(data)
        need(len(obj) == row["sizes"][idx] and digest(obj) == row["objects"][idx]
             and info["ledger"] == LEDGER and info["recorded_bytes"]
             and info["exports"] == len(reference["exports"])
             and info["public"] == sorted(reference["exports"])[:16],row["path"])
        sizes += len(obj)
        body += len(text)
        functions += info["functions"]
        exports += info["exports"]
        checked.append(info["sha256"])
    if not smoke:
        need((len(checked),functions,exports) == (570,14209,79),"totals")
    print(json.dumps(dict(image=IMAGE, target=platform, objects=len(checked), pages=c.pages-example_pages,
                          functions=functions, exports=exports, bytes=sizes, text=body,
                          object_set=digest("".join(checked).encode()), example=sample["sha256"],
                          controls=4, artifact_execution=False),indent=2,sort_keys=True))
