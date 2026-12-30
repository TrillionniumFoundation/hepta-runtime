# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Cross-check the emitted objects without invoking any generated wire routine."""
from pathlib import Path
import sys
import subprocess
import z3 as z

sys.path.insert(0,str(Path(__file__).resolve().parent))
from common import HERE,FILE,RAW,ELF,TOOLS,pin,digest,dump,require,context
from image import examine
from tokens import table


def proof():
    active,escaped = z.BitVecs("active escaped",64)
    pending = z.And(escaped!=0,escaped&~active==0)
    bit = escaped & -escaped
    lower = bit-1
    before = active & lower
    after = active ^ bit ^ before
    left = escaped & (escaped-1)
    statements = {
        "onehot":z.And(bit!=0,bit&lower==0,bit&active==bit),
        "ordinary_prefix":z.And(escaped&before==0,before&bit==0),
        "consume_once":z.And((before|bit|after)==active,after&(before|bit)==0,after&lower==0),
        "remaining_escapes":z.And(after&escaped==left,left&~after==0,z.ULT(left,escaped)),
        "skip_without_clear":(after&escaped)==escaped,
    }
    results = {}
    for k,statement in statements.items():
        s = z.Solver()
        s.set(timeout=15000)
        s.add(pending,z.Not(statement))
        expected = z.sat if k=="skip_without_clear" else z.unsat
        status = s.check()
        require(status==expected,k)
        results[k] = str(status)
    # Width 64 is a valid BZHI pass-through. Every smaller block is masked.
    for width in range(1,65):
        valid = (1<<width)-1
        require([i for i in range(64) if valid>>i&1]==list(range(width)),"BZHI")
    return results


def main():
    runtime,ew,old,work = (Path(p).resolve(strict=True) for p in sys.argv[1:])
    context(ew)
    from obligations import audit
    from shared import expected
    raw = pin(runtime/FILE,RAW)
    elf_input = raw.replace(b"runtime_process_list_page_wire_v1",b"selfhost_elf",1)
    inventory = dict(mask=proof(),old={},new={},source=RAW)
    token = table()
    (work/"tokens.bin").write_bytes(token)
    for kind in ELF:
        if kind not in TOOLS:
            pin(old/(kind+".o"),ELF[kind])
            inventory["old"][kind] = ELF[kind]
            continue
        tool = work/kind
        pin(tool,TOOLS[kind])
        obj,flat = work/(kind+".o"),work/(kind+".flat")
        for file,source in ((obj,elf_input),(flat,raw)):
            file.write_bytes(subprocess.check_output([tool],input=source,timeout=10))
        image = examine(work,kind)
        data = flat.read_bytes()
        require(data[-879:-135]==token and data[-79:]==expected(b"",79)[1],"literal bytes")
        for x in (*range(32),34,92):
            t = token[x*8:x*8+8]
            width = t[7]
            payload = expected(bytes([x]),100)[1][59:-20]
            require(width==len(payload) and t[6]==(1<<width)-1 and t[:width]==payload,"emitted token")
        ref = work/(kind+".ref.o")
        options = ["-DTABLE"] if kind=="keyed" else []
        subprocess.run(["gcc","-DVECTOR",*options,"-c",HERE/"oracle.S","-o",ref],cwd=work,check=True)
        for fname in (obj,ref):
            code = fname.with_suffix(".text")
            subprocess.run(["objcopy","--only-section=.text","-O","binary",fname,code],check=True)
            require(code.read_bytes()==data,"reference disagreement")
        invalid = [raw[:-1],raw+b"\n",raw.replace(b"65536",b"65535",1),
                   raw.replace(b"compare.gt",b"compare.ge",1),raw.replace(b"buffer.store",b"buffer.load",1)]
        for item in invalid:
            p = subprocess.run([tool],input=item,capture_output=True,timeout=5)
            require(p.returncode==2 and not p.stdout,"unreviewed shape")
        inventory["new"][kind] = dict(isa=image,scalar=audit(data),refusals=len(invalid))
    dump(work/"object.json",inventory)
    print(inventory["mask"],"all HIA text matches the comparison assembler",flush=True)


if __name__=="__main__":
    main()
