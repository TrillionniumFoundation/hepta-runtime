# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author HIA recognizer + two vector plans. No assembler or oracle call here."""
from hashlib import sha256
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
SOURCE = "0aaa8c4d048dc2ee527ea890dda68f17e1f04a22bc306d042efbe6d3e9aa9b3a"
PATH = "hia/native/process_list_page_wire_v1.hepta"


def require(ok,message):
    if not ok:
        raise ValueError(message)


def chunks(text):
    for offset in range(0,len(text),96):
        raw = text[offset:offset+96]
        words = [int.from_bytes(raw[pos:pos+8],"little") for pos in range(0,96,8)]
        yield f"fixed(s, w, {len(raw)}, "+", ".join(map(str,words))+")"


def constants(raw):
    """Allow only u8 payload literals, never offsets, returns or other effects."""
    fields,stores = [],[]
    start = 0
    for fn,n in ((3,59),(4,20)):
        start = raw.index(f"\nfn f{fn}(".encode(),start)
        stop = raw.index(b"\nend\n",start)
        block = raw[start:stop]
        require(block.count(b"\nblock ")==1,"linear helper")
        literals = {m[1]:m for m in re.finditer(rb"  (v\d+):u64 = const\(\) \{\"value\":(\d+)\}",block)}
        names = {}
        for c in re.finditer(rb"  (v\d+):u8 = int.cast\((v\d+)\)",block):
            m = literals[c[2]]
            if len(re.findall(rb"\b"+c[2]+rb"\b",block))!=2:
                names[c[1]] = -1-int(m[2])  # also an offset or return, keep fixed
                continue
            require(int(m[2])<=255,"wrapped literal outside selected domain")
            names[c[1]] = len(fields)
            fields.append((start+m.start(2),start+m.end(2)))
        out = list(re.findall(rb"buffer.store\(v0,v\d+,(v\d+)\)",block))
        require(len(out)==n,"store count")
        stores.extend(names[k] for k in out)
    require(fields==sorted(fields) and set(x for x in stores if x>=0)==set(range(len(fields))),"payload sources")
    return fields,stores


CHECK = '''
def fixed(s:readbuf, w:mutbuf, n:u64, a:u64, b:u64, c:u64, d:u64, e:u64, f:u64, g:u64, h:u64, i:u64, j:u64, k:u64, m:u64) -> u64:
    p = get(w, 272)
    if p + n > length(s):
        return 0
    put(w, 272, p + n)
    if n <= 32:
        return match(s, p, n, n, a, b, c, d)
    if match(s, p, 32, 32, a, b, c, d) != 1:
        return 0
    if n <= 64:
        return match(s, p + 32, n - 32, n - 32, e, f, g, h)
    if match(s, p + 32, 32, 32, e, f, g, h) != 1:
        return 0
    return match(s, p + 64, n - 64, n - 64, i, j, k, m)

def payload(s:readbuf, w:mutbuf, slot:u64) -> u64:
    p = get(w, 272)
    start = p
    value = 0
    while p < length(s) and byte(s, p) >= 48 and byte(s, p) <= 57:
        if p - start >= 3:
            return 0
        value = value * 10 + byte(s, p) - 48
        p = p + 1
    if start == p or value > 255:
        return 0
    if start + 1 < p and byte(s, start) == 48:
        return 0
    store(w, 512 + slot, value)
    put(w, 272, p)
    return 1

'''


def recognizer(raw):
    fields,stores = constants(raw)
    first = raw.index(b"\n")+1
    h1, = chunks(raw[:first])
    h2, = chunks(raw[:first].rsplit(b" ",1)[0]+b" selfhost_elf\n")
    body = CHECK+f'''def accept(s:readbuf, w:mutbuf) -> u64:
    put(w, 264, 0)
    put(w, 272, 0)
    if {h1} != 1:
        put(w, 272, 0)
        if {h2} != 1:
            return 0
        put(w, 264, 1)
'''
    tests = []
    for i,(left,right) in enumerate(fields):
        tests.extend(chunks(raw[first:left]))
        tests.append(f"payload(s, w, {i})")
        first = right
    tests.extend(chunks(raw[first:]))
    def check(call):
        return "    if "+call+" != 1:\n        return 0\n"
    groups = [tests[i:i+38] for i in range(0,len(tests),38)]
    for i in range(len(groups)):
        body += check(f"group{i}(s, w)")
    body += "    if get(w, 272) != length(s):\n        return 0\n"
    for i,slot in enumerate(stores):
        value = f"byte(w, {512+slot})" if slot>=0 else str(-1-slot)
        body += f"    store(w, {320+i}, {value})\n"
    body += "    return 1\n\n"
    for i,group in enumerate(groups):
        body += f"def group{i}(s:readbuf, w:mutbuf) -> u64:\n"
        body += "".join(map(check,group))+"    return 1\n\n"
    return body


def generate(hepta,runtime,kind):
    sys.path.insert(0,str(hepta))
    from tools import generate_hia_selfhost as g
    from hepta.hia_agent_assembly import render_assembly
    src = (runtime/PATH).read_bytes()
    require(sha256(src).hexdigest()==SOURCE,"unreviewed Runtime revision")
    template = (HERE/"plan.hia.in").read_text()
    plan = template.replace("VECTOR",{"move":"0","wide":"1"}[kind])
    helpers = []
    for name in ("emit8","emit4","emit","emit_bytes","put","get","write4","match",
                 "state_put32","state_get32","elf_begin","elf_finish","elf_section","align8"):
        body = re.search(r"(?ms)^def "+name+r"\(.*?(?=^def |\Z)",g.SOURCE)[0]
        if name=="elf_finish":
            body = body.replace("    if get(w, 344) != 0:\n        return owned_elf_finish(o, w)\n","")
        helpers.append(body)
    g.SOURCE = plan+"\n\n"+recognizer(src)+"\n\n"+"\n".join(helpers)
    doc,_ = g.document()
    doc["module"] = "selfhost_exec"
    print(kind,"variable payloads",len(constants(src)[0]),"HIA operations",
          sum(len(b["ops"]) for f in doc["functions"] for b in f["blocks"]),file=sys.stderr)
    return render_assembly(doc).encode()


if __name__=="__main__":
    hepta,runtime,kind = sys.argv[1:]
    sys.stdout.buffer.write(generate(Path(hepta).resolve(),Path(runtime).resolve(),kind))
