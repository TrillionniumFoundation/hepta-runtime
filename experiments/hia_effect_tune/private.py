# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author a private f14 transformation and reuse the identical HIA grouped writer."""
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from support import pin
FLAT = "340f351f29a5c1608189e56d85bdaf069bec50a0120f3b737105ef1e4cc310e0"


def recognizer(author,src):
    tests = list(author.chunks(src))
    groups = [tests[i:i+38] for i in range(0,len(tests),38)]
    body = author.CHECK.split("def payload(")[0]
    body += "def accept(s:readbuf, w:mutbuf) -> u64:\n    put(w, 272, 0)\n"
    for i in range(len(groups)):
        body += f"    if group{i}(s, w) != 1:\n        return 0\n"
    body += "    if get(w, 272) != length(s):\n        return 0\n    return 1\n\n"
    for i,group in enumerate(groups):
        body += f"def group{i}(s:readbuf, w:mutbuf) -> u64:\n"
        for test in group:
            body += f"    if {test} != 1:\n        return 0\n"
        body += "    return 1\n\n"
    return body


if __name__=="__main__":
    hepta,ew,src = [Path(v).resolve(strict=True) for v in sys.argv[1:]]
    sys.path[:0] = [str(hepta),str(ew)]
    import author
    from tools import generate_hia_selfhost as g
    from hepta.hia_agent_assembly import render_assembly
    primary = (HERE/"plan.hia.in").read_text()
    operations = (HERE/"private.hia.in").read_text()+"\n"
    operations += primary[primary.index("def bind("):primary.index("def broadcast(")]
    operations += primary[primary.index("def grouped("):]
    operations += "\n\n"+recognizer(author,pin(src,FLAT))
    for name in ("emit8","emit4","emit","emit_bytes","put","get","write4","match",
                 "state_put32","state_get32","elf_begin","elf_finish","elf_section","align8"):
        body = re.search(r"(?ms)^def "+name+r"\(.*?(?=^def |\Z)",g.SOURCE)[0]
        if name=="elf_finish":
            body = body.replace("    if get(w, 344) != 0:\n        return owned_elf_finish(o, w)\n","")
        operations += "\n"+body
    g.SOURCE = operations
    doc,_ = g.document()
    doc["module"] = "selfhost_exec"
    print("private HIA operations",sum(len(b["ops"]) for f in doc["functions"] for b in f["blocks"]),file=sys.stderr)
    sys.stdout.buffer.write(render_assembly(doc).encode())
