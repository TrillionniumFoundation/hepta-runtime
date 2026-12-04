#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the bounded exact continuation-certificate HIA arithmetic owner.

The generated HIA module owns all integer arithmetic and proof serialization.
Python is an author and observer only, and is absent from the native image.
"""
from pathlib import Path
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    root=a.runtime.resolve(strict=True)
    spec=importlib.util.spec_from_file_location("certificate_support",root/"authoring/public_publication_v1/source_support.py")
    support=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api=support.tools(a.hepta)
    literals=json.loads((HERE/"literals.json").read_text())
    constants={name:i for i,name in enumerate(literals)}
    body=["def literal(o:mutbuf,at:u64,key:u64) -> u64:"]
    for i,(name,value) in enumerate(literals.items()):
        body.append("    if key=="+str(i)+":")
        raw=value.encode()
        offset=0
        while offset+8<=len(raw):
            body.append("        put(o,at+"+str(offset)+","+str(int.from_bytes(raw[offset:offset+8],"little"))+")")
            offset+=8
        for pos in range(offset,len(raw)):
            body.append("        store(o,at+"+str(pos)+","+str(raw[pos])+")")
        body.append("        return at+"+str(len(raw)))
    body.append("    return at")
    pseudo="\n".join((HERE/name).read_text() for name in ("arithmetic.pseudo","bigint.pseudo","render.pseudo"))+"\n"+"\n".join(body)+"\n"
    constants.update(LIMBS=352,SLOT=2848,WORK_BYTES=256+340*2848,
        REQUEST=support.WORD("HWCERQ01"),RESULT=support.WORD("HWCERS01"),STATE=support.WORD("HWCES001"),
        MASK=4294967295,INVALID=4294967295,CAPACITY=4294967294)
    source=(root/"native/binary_call_plan.hepta").read_bytes()
    raw,names,proof=support.compile_new(api,source,{"load":"f1","get":"f2","put":"f3"},pseudo,constants,"runtime_continuation_certificate_arithmetic")
    originals={name:support.identity((root/"src/mcp"/name).read_bytes()) for name in ("weight_certificate.rs","weight_certificate_exact.rs")}
    proof.update(schema="hepta.runtime.continuation-certificate-arithmetic.author.v1",aliases=names,constants=constants,
        original=originals,integer_limb_bits=32,integer_capacity_bits=11264,
        exact_finite_binary64=True,maximum_rows=8192,workspace_bytes=constants["WORK_BYTES"],
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
    output=a.output.absolute()
    output.mkdir(parents=True,exist_ok=True)
    (output/"continuation_certificate_arithmetic.hepta").write_bytes(raw)
    (output/"continuation_certificate_arithmetic_composition.json").write_bytes(support.ENCODE(proof))
    print(json.dumps({k:proof[k] for k in ("source","functions","blocks","operations","workspace_bytes")}))
if __name__=="__main__":
    main()
