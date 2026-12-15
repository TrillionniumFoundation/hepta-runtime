# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate a pure HIA classifier for the R2 installation and capability tuples."""
from pathlib import Path
import sys,json,tempfile,itertools,hashlib
from author_config import need,sha,write,B3,NEW
REL='f180887f55b72294d6e7dd6ccdc2935ab482fe958f7d010e0604ea985c9676e2'
WORKER='5f640bb3f5f082c0caafad62e249ae5e77e6faa8006a1e4953aaf00b54f2c83c'
PROFILES=('direct','selfhost','typed')
IDS={}
def frame(release,catalog,worker,profile,backend,semantics):
    encoded=[]
    for h in (release,catalog,worker,backend,semantics):
        data=bytes.fromhex(h)
        need(len(data)==32 and data.hex()==h,'fixed lowercase digest')
        encoded.append(data)
    return b'HIR2CFG1'+b''.join(encoded[:3])+bytes([PROFILES.index(profile)+1])+b''.join(encoded[3:])
def emit_source():
    rows=['hia-asm.v1 hepta.hia.program.v8 hia_r2_contract',
           'fn f0(v0:readbuf,v1:mutbuf,v2:mutbuf) -> (u32) effects(read,write,trap) entry(b0)',
           'block b0(v0:readbuf,v1:mutbuf,v2:mutbuf)',
           '  v3:usize = buffer.len(v0)',
           '  v4:u64 = int.cast(v3) {"mode":"wrap"}',
           '  v5:u64 = const() {"value":169}',
           '  v6:bool = compare.eq(v4,v5)',
           '  branch v6 b2(v0,v1,v2) b1(v0,v1,v2)',
           'block b1(v7:readbuf,v8:mutbuf,v9:mutbuf)',
           '  v10:u64 = const() {"value":0}',
           '  v11:u32 = int.cast(v10) {"mode":"wrap"}',
           '  ret(v11)',
           'block b2(v12:readbuf,v13:mutbuf,v14:mutbuf)']
    counter=itertools.count(15)
    def op(t,x):
        name='v'+str(next(counter))
        rows.append(f'  {name}:{t} = {x}')
        return name
    def const(x):return op('u64','const() {"value":'+str(x)+'}')
    tests=[]
    for i in range(169):
        ix=op('usize','int.cast('+const(i)+') {"mode":"wrap"}')
        byte=op('u8','buffer.load(v12,'+ix+')')
        tests.append(op('u64','int.cast('+byte+') {"mode":"wrap"}'))
    words=[frame(REL,NEW,WORKER,k,*v) for k,v in IDS.items()]
    def equal(word,first,last):
        cond=None
        for i in range(first,last):
            hit=op('bool','compare.eq('+tests[i]+','+const(word[i])+')')
            cond=hit if cond is None else op('bool','bool.and('+cond+','+hit+')')
        return cond
    common=equal(words[0],0,104)
    result=const(0)
    for k,data in enumerate(words,1):
        valid=op('bool','bool.and('+common+','+equal(data,104,len(data))+')')
        result=op('u64','select('+valid+','+const(k)+','+result+')')
    rows.append('  ret('+op('u32','int.cast('+result+') {"mode":"wrap"}')+')')
    rows.append('end')
    return ('\n'.join(rows)+'\n').encode()

def exercise(image):
    def decide(data):
        buf=image(data,8,64)
        code=buf.step()
        need(buf.out[:8]==bytes(8) and buf.work[:64]==bytes(64),'unexpected effects')
        return code
    total=0
    checks=hashlib.sha256()
    def check(data,want):
        nonlocal total
        value=decide(data)
        need(value==want,'classification')
        checks.update(len(data).to_bytes(2,'little')+data+bytes([value]))
        total+=1
    for i,(key,pair) in enumerate(IDS.items(),1):
        word=frame(REL,NEW,WORKER,key,*pair)
        check(word,i)
        for n in range(len(word)):
            check(word[:n],0)
            for bit in range(8):
                check(word[:n]+bytes([word[n]^(1<<bit)])+word[n+1:],0)
        check(word+b'\x00',0)
        for j in IDS:
            for k in IDS:check(frame(REL,NEW,WORKER,key,IDS[j][0],IDS[k][1]),i if j==key==k else 0)
    return dict(frames=total,sha256=checks.hexdigest(),positive=6,negative=total-6)

def main():
    hepta,compiler,release,root,out=[Path(x).resolve() for x in sys.argv[1:]]
    from runtime_config import validate,tuples
    marker,installed,probe=validate(release,root)
    observation=probe.inspect(release,root)
    need(sha((root/'selected.json').read_bytes())==marker,'changed selection')
    IDS.update(tuples(observation,installed))
    need(sha(compiler.read_bytes())==B3,'B3')
    gateway=release/'gateway'
    need(sha((gateway/'native_path.py').read_bytes())=='5eb8ff6f2f95999fef2b0bdb2dd2a0624e17977de580a6558a9da2f000216683','image loader')
    sys.path[:0]=[str(hepta),str(gateway)]
    from native_path import Image
    from tools.qualify_hia_selfhost import compile_stage
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    out.mkdir()
    write(out/'qualify.json',observation)
    src=emit_source()
    core=assemble_program(src).as_dict()
    need(render_assembly(core).encode()==src,'canonical')
    (out/'contract.hepta').write_bytes(src)
    binaries=[]
    with tempfile.TemporaryDirectory() as tmp:
        for fill in [0,85]:
            p,r=compile_stage(Path(tmp),'contract'+str(fill),compiler,src,workspace_fill=fill)
            binaries.append(p.read_bytes())
            write(out/('receipt'+str(fill)+'.json'),r)
    need(binaries[0]==binaries[1],'differing HIA image')
    (out/'contract.bin').write_bytes(binaries[0])
    result=exercise(Image(binaries[0]))
    result.update(program_sha256=sha(src),image_sha256=sha(binaries[0]),size=len(binaries[0]),
        ops=sum(len(b['ops']) for f in core['functions'] for b in f['blocks']),compiler=B3)
    write(out/'contract.json',result)
    authority=dict(schema='hepta.hia.policy-binding.v1',release=REL,selected=marker,
        tuples=IDS,observation=sha((out/'qualify.json').read_bytes()),compiled=result)
    write(out/'binding.json',authority)
    print(sha((out/'binding.json').read_bytes()))
if __name__=='__main__':main()
