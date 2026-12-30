# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author three HIA-only materializers from inspected HIA instruction layouts."""
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from cases import pin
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
        body += "    valid = 1\n"
        for test in group:
            body += f"    valid = valid & {test}\n"
        body += "    return valid\n\n"
    return body


if __name__=="__main__":
    hepta,ew,et,src = [Path(v).resolve(strict=True) for v in sys.argv[1:5]]
    mode = str(int(sys.argv[5]))
    sys.path[:0] = [str(hepta),str(ew)]
    import author
    from tools import generate_hia_selfhost as g
    from hepta.hia_agent_assembly import render_assembly
    from textwrap import dedent,indent
    primary = pin(et/"plan.hia.in","cd83e8e6e9c247925eb2ee5fbd8804bcde93d4b8c245107cadd0b49a3245593b").decode()
    short = pin(et/"short.hia.in","fd2e90dd81e981ac9e64db7263142319cb9f3946a8f283b23da23cfa8e270355").decode()
    operations = (HERE/"plan.hia.in").read_text().replace("MODE",mode)+"\n"
    operations += primary[primary.index("def bind("):primary.index("def count(")]
    operations += primary[primary.index("def classify("):primary.index("def grouped(")]
    operations += "def grouped(o:mutbuf, w:mutbuf, measure:u64) -> u64:\n"
    operations += primary[primary.index("    bind(w, 30)"):]
    operations += "\n\ndef pairs(o:mutbuf, w:mutbuf) -> u64:\n"
    operations += short[short.index("    # VPSHUFB"):short.index("    jump(o, w, 0, 40)",short.index("    # VPSHUFB"))]
    operations += "    return 0\n\ndef lane(o:mutbuf, w:mutbuf) -> u64:\n"
    part = primary[primary.index("        bind(w, 15)"):primary.index("    bind(w, 20)")]
    part = part[:part.index("        jump(o, w, 0, 13)")]
    operations += indent(dedent(part.replace("w, 15)","w, 10)").replace("w, 133, 15)","w, 133, 10)")),"    ")
    operations += "    return 0\n\n"+recognizer(author,pin(src,FLAT))
    for name in ("emit8","emit4","emit","emit_bytes","put","get","write4","match",
                 "state_put32","state_get32","elf_begin","elf_finish","elf_section","align8"):
        body = re.search(r"(?ms)^def "+name+r"\(.*?(?=^def |\Z)",g.SOURCE)[0]
        if name=="elf_finish":
            body = body.replace("    if get(w, 344) != 0:\n        return owned_elf_finish(o, w)\n","")
        operations += "\n"+body
    g.SOURCE = operations
    doc,_ = g.document()
    doc["module"] = "selfhost_exec"
    print("mode",mode,"HIA operations",sum(len(b["ops"]) for f in doc["functions"] for b in f["blocks"]),file=sys.stderr)
    sys.stdout.buffer.write(render_assembly(doc).encode())
