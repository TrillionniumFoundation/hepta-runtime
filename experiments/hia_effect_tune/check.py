# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Cross-check the emitted objects without invoking any generated wire routine."""
from pathlib import Path
import sys
import subprocess
import z3 as z

sys.path.insert(0,str(Path(__file__).resolve().parent))
from support import HERE,FILE,RAW,ELF,TOOLS,pin,digest,dump,require,context
from image import examine
from literal import literal


def proof():
    active,escaped = z.BitVecs("active escaped",64)
    pending = z.And(escaped!=0,escaped&~active==0)
    bit = escaped & -escaped
    lower = bit-1
    before = active & lower
    after = active ^ (bit | before)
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


def groups(spelling):
    from shared import expected
    # For each input value and each active slot the compressed 8-byte
    # contribution is its unique wire token. Counts add, and concatenation
    # distributes over ordered stable selection by a concatenated mask.
    for i in range(256):
        value = spelling[8*i:8*i+8]
        payload = expected(bytes([i]),100)[1][59:-20]
        require(0 not in payload and value==payload.ljust(8,b"\0"),"zero-free payload")
        require(bytes(c for c in value if c)==payload,"nonzero selection")
    # Prove destination offsets and loads for real 1..8 slots or a pair.
    n,k,src,dst,cap = z.Ints("n k src dst cap")
    a,b = z.Ints("a b")
    domain = z.And(src>=0,k>=1,k<=8,src+k<=n,dst>=0,k<=a,a<=6*k,
                   0<=b,b<=48,dst+a+b<=cap,cap<2**64,n<2**64)
    claims = {
        "bounded_prefix":z.Implies(domain,z.And(src<n,src+k-1<n,dst<=dst+a,dst+a<=cap,dst+a+b<2**64)),
        "pair":z.Implies(z.And(domain,k==8,b>=8),z.And(a+b<=96,dst+a-1<dst+a,dst+a+b-1<cap)),
        # Only the cursor at the closing quote has to fit. f0 separately
        # checks the suffix addition for wrap and then checks capacity.
        "private_cursor":z.Implies(z.And(0<=n,n<=3074457345618258580),64+58+2+6*n<2**64),
        "suffix_guard_needed":64+58+2+6*3074457345618258580+19>=2**64,
    }
    results = {}
    for name,prop in claims.items():
        s = z.Solver()
        s.add(z.Not(prop))
        status = s.check()
        require(status==z.unsat,name)
        results[name] = str(status)
    for n in range(1,9):
        require((255&((1<<n)-1)).bit_count()==n,"low mask")
    return dict(proofs=results,entries=256,masks=8)


def main():
    runtime,ew,em,old,work = (Path(p).resolve(strict=True) for p in sys.argv[1:])
    context(ew,runtime)
    sys.path.append(str(em))
    from tokens import table
    from obligations import audit
    from shared import expected
    raw = pin(runtime/FILE,RAW)
    elf_input = raw.replace(b"runtime_process_list_page_wire_v1",b"selfhost_elf",1)
    inventory = dict(mask=proof(),old={},new={},source=RAW)
    token = table()
    (work/"tokens.bin").write_bytes(token)
    spelling = literal()
    (work/"bytes.bin").write_bytes(spelling)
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
        literals = token if kind=="lane" else spelling
        if kind=="short":
            table16 = b"\0"*8+b"btn\0fr\0\0"
            literals = token+table16*4
            for i in range(256):
                payload = expected(bytes([i]),100)[1][59:-20]
                if len(payload)>2:
                    continue
                value = table16[i] if i<32 else i
                value = (92 | value<<8) if i<32 or i in (34,92) else i
                require(bytes(c for c in value.to_bytes(2,"little") if c)==payload,"short table")
            inventory["short"] = {"inputs":229,"fallback":27,"inactive_zero":True}
        require(data[-135-len(literals):-135]==literals and data[-79:]==expected(b"",79)[1],"literal bytes")
        for x in (*range(32),34,92):
            t = token[x*8:x*8+8]
            width = t[7]
            payload = expected(bytes([x]),100)[1][59:-20]
            require(width==len(payload) and t[6]==(1<<width)-1 and t[:width]==payload,"emitted token")
        ref = work/(kind+".ref.o")
        options = {"short":["-DSHORT"],"lane":[],"gather":["-DGATHER"],"duet":["-DGATHER","-DPAIR"]}[kind]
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
    subprocess.run(["gcc","-c",HERE/"private.S","-o","private.ref.o"],check=True,cwd=work)
    subprocess.run(["objcopy","-O","binary","-j",".text","private.ref.o","private.ref.bin"],check=True,cwd=work)
    require((work/"private.ref.bin").read_bytes()[-2048:]==spelling,"private table")
    inventory["group"] = groups(spelling)
    dump(work/"object.json",inventory)
    print(inventory["mask"],"all HIA text matches the comparison assembler",flush=True)


if __name__=="__main__":
    main()
