# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Differential tests for the successor validators. Private buffers and no external effects."""
from pathlib import Path
import argparse,copy,collections,gzip,hashlib,json,mmap,struct,sys,types
from author_config import sha,need,pins,write,OLD,NEW,SLOTS,UPSTREAM,PUBLIC,B3
from migrate_host import lift_host
BASE=Path(__file__).resolve().parent
LIVE='61325aadc2fa6740c84037227c9410f5e299267d908cfbbd0be6b05eedfbfbf8'
RAW11='ecbaecaa9cf622ce7a0c3513a8da9861998176f55c9c45a6bb82b7ff9c22cf29'
TYPED='87a619c1f79f22d4e8f5074856d0e49ed4fd475bf2809deb91e79d492f65b7c1'
ORIG='b817774c48233e843a9b7b5f3f1577a0306846946694ca9f6be1c4e0517ddee2'
def load(path,name,b):
    m=types.ModuleType(name)
    m.__file__=str(path)
    sys.modules[name]=m
    exec(compile(b,str(path),'exec',dont_inherit=True),m.__dict__)
    return m
def check_words(original,new,proof):
    previous=bytearray(original)
    sites=[]
    for i,t in enumerate(proof['constant_sites']):
        left,right=[t[k].to_bytes(8,'little') for k in ['before','after']]
        index=original.find(left)
        need(original.count(left)==1 and index>1 and original[index-2:index]==bytes.fromhex('48b8')
             and new[index:index+8]==right and index==311926+i*123,'immediate bytes')
        previous[index:index+8]=right
        sites.append(index)
    need(len(sites)==9 and bytes(previous)==new,'nonconstant byte difference')
    l,r=[b''.join(code[i:i+8] for i in sites) for code in [original,new]]
    need(l[1:65]==OLD.encode() and r[1:65]==NEW.encode()
        and l[:1]+l[65:]==r[:1]+r[65:],'spliced digest')
    return dict(offsets=sites,original=sha(original),updated=sha(new),extent=len(new),
        different_bytes=sum(a!=b for a,b in zip(original,new)),other_bytes_unchanged=True)
def digest_rows(rows):return sha(b''.join(w.hex().encode()+b'\n' for _,w in rows))
def main():
    parser=argparse.ArgumentParser()
    for k in ('runtime','images','release','out'):parser.add_argument('--'+k,required=True,type=Path)
    args=parser.parse_args()
    root=args.runtime.resolve(strict=True)
    out=args.out.resolve()
    out.mkdir()
    source=pins(root)
    built=args.images
    manifest=json.loads((built/'build.json').read_bytes())
    pinned=json.loads((BASE/'expected.json').read_bytes())
    need(manifest==pinned and manifest['compiler']==B3 and len(manifest['modules'])==16,'builder')
    data={name:(built/(name+'.bin')).read_bytes() for name in manifest['modules']}
    for name,blob in data.items():
        need(sha(blob)==manifest['modules'][name]['image'],'machine code')
    relations={name:check_words(data[name],data[name+'_r2'],manifest['derived'][name]) for name in [UPSTREAM,PUBLIC]}
    write(out/'byte-check.json',relations)
    def module(file,name):return load(root/file,name,source[file])
    lib=args.release.resolve(strict=True)/'gateway/native_path.py'
    raw=lib.read_bytes()
    need(sha(raw)=='5eb8ff6f2f95999fef2b0bdb2dd2a0624e17977de580a6558a9da2f000216683','loader')
    image=load(lib,'image_r2',raw).Image
    bridge=module('tests/hia_native/config_span/semantic.py','bridge')
    module('scripts/config_schema.py','config_schema')
    versions=module('tests/hia_native/current_hia_catalog_native.py','versions')
    domain=module('tests/hia_native/config_semantics_cases.py','cases')
    typed=module('tests/hia_native/config_typed_cases.py','typed_cases')
    class PairGraph(bridge.Graph):
        # Keep the retained bridge's call, grow, span and return checks. Use
        # R2's real loader for this explicitly different compiler identity.
        def __init__(self,validator,decoder=None,identity=None):
            self.modules={}
            self.work={}
            self.sequences=collections.Counter()
            self.counts=collections.Counter()
            self.case=0
            self.events=[]
            self.h=hashlib.sha256()
            for slot,name in SLOTS.items():
                chosen={2:decoder or name,3:validator,4:identity or name}.get(slot,name)
                instance=image(data[chosen])
                instance._entry=instance.entry
                self.modules[slot]=instance
                n=0 if slot in (2,3) else 65536 if slot==11 else 32<<20 if slot in (4,14) else 256<<20
                self.work[slot]=bridge.Borrow(n)
        def record(self,slot,depth,wire,code,output,footer,workcap,outcap):
            self.counts['actual_native_calls']+=1
            self.counts['slot_'+str(slot)]+=1
            self.h.update(bridge.PACK(self.case,slot,depth,code,workcap,outcap,len(wire),len(output),len(footer)))
            for b in [wire,output,footer]:self.h.update(b)
        def close(self):
            for w in self.work.values():w.close()
            for m in self.modules.values():m.mapping.close()
    rows=domain.cases()
    need(len(rows)==2063 and digest_rows(rows)==ORIG,'semantic inputs')
    initial=typed.cases()
    need(len(initial)==6491 and digest_rows(initial)==TYPED,'typed inputs')
    info=dict(schema='hepta.hia.config-differential.v1',semantic_input=ORIG,typed_input=TYPED,
        families={},public_process_changed=False,shared_runtime_changed=False)
    baseline=PairGraph('config_validation_span','config_json_span','config_identity')
    rea=PairGraph('config_validation_span','config_json_span_rea','config_identity')
    reports=[]
    bridged=[]
    try:
        original=gzip.decompress((root/'tests/hia_native/config_runtime_original_output.txt.gz').read_bytes())
        need(sha(original)=='f749e18917afe6cc798749dd09418bd0682bec2dde92863c4548b26a4f583cbc','historical outcomes')
        target=hashlib.sha256()
        refusals=0
        for index,((category,wire),ref) in enumerate(zip(rows,original.splitlines(),strict=True)):
            baseline.case=index
            code,body=versions.semantic(baseline,wire)
            if code==0xffffffff:
                need(ref.startswith(b'ffffffff:'),'typed error')
                actual=ref=b'ffffffff:'
                refusals+=1
            elif bridge.WORD(wire,8)==4:
                need(code<0xffff0000,'identity')
                actual=b'00000000:'+body.hex().encode()
            else:
                need(code<0xffff0000 and body[:8]==b'HRCFGR01' and bridge.WORD(body,24)==len(body)-32,'frame')
                actual=('%08x:'%bridge.WORD(body,8)).encode()+body[32:].hex().encode()
            need(ref==actual,('original',category,index,ref[:70],actual[:70]))
            target.update(actual+b'\n')
        need(target.hexdigest()=='2432dc5bd65694895ddb055a72d59126bd031087a88fb7ba8d838107b4be8748','oracle')
        info.update(historical_semantic=target.hexdigest(),historical_count=len(rows),
            historical_refusals_code_only=refusals)
        print('oracle',len(rows),refusals,flush=True)
        current=PairGraph(PUBLIC)
        streams=[hashlib.sha256() for _ in range(3)]
        counts=collections.Counter()
        try:
            for index,(category,wire) in enumerate(initial):
                outputs=[]
                for g,stream in zip([baseline,rea,current],streams):
                    g.case=index+5000
                    code,body=g.invoke(2,wire)
                    row=('%08x:'%code+body.hex()+'\n').encode()
                    stream.update(row)
                    outputs.append(row)
                if len(set(outputs))>1:
                    changes=[outputs[0]!=outputs[1],outputs[1]!=outputs[2]]
                    counts[str(changes)]+=1
                    counts['all']+=1
                    counts['codes']+=len({x[:8] for x in outputs})>1
                    need(category=='sequence_prefix' and bridge.WORD(wire,16)==101,'unexplained parser change')
                    length=bridge.WORD(wire,24)
                    raw=wire[40+length:]
                    value=json.loads(raw)
                    need(isinstance(value,list),'expected an old HostConfig sequence')
                    corrected=typed.wire(101,typed.encoded(lift_host(value)),default=wire[40:40+length])
                    code2,body2=current.invoke(2,corrected)
                    corrected_result=('%08x:'%code2+body2.hex()+'\n').encode()
                    bridged.append(dict(index=index,before=outputs[0][:8].decode(),raw=outputs[2][:8].decode(),
                        corrected=corrected_result[:8].decode(),same=corrected_result==outputs[0],fields=len(value),
                        corrected_input=sha(corrected),corrected_result=sha(corrected_result)))
                    reports.append([index,category,changes,[sha(x) for x in outputs]])
        finally:
            current.close()
        need(streams[0].hexdigest()=='7d72f4df20f45a0b2317782dec628048360a79b724d008231d5f6a46439fb9f7','typed oracle')
        info.update(parser_streams=[s.hexdigest() for s in streams],parser_deltas=dict(counts))
        write(out/'parser-deltas.json',reports)
        write(out/'positional.json',bridged)
        print('explicit null',len(bridged),sum(x['same'] for x in bridged),flush=True)
        need(len(bridged)==14 and all(x['same'] for x in bridged),'positional change unresolved')
        write(out/'baseline.json',info)
        print('parser deltas',dict(counts),flush=True)
    finally:
        baseline.close()
        rea.close()
    for k,family in enumerate([PUBLIC,UPSTREAM]):
        a,b=PairGraph(family),PairGraph(family+'_r2')
        try:
            checks=[]
            if not k:
                total=hashlib.sha256()
                for index,(_,wire) in enumerate(initial):
                    a.case=b.case=index
                    left,right=a.invoke(2,wire),b.invoke(2,wire)
                    need(left==right,('parse',index))
                    total.update(('%08x:'%left[0]+left[1].hex()+'\n').encode())
                need(total.hexdigest()==info['parser_streams'][-1],'current parser changed')
                info.update(typed_cases=len(initial),typed_output=total.hexdigest())
                print('typed',info['typed_output'],flush=True)
            nchanges=0
            for index,(category,wire) in enumerate(rows):
                a.case=b.case=10000+index
                op=bridge.WORD(wire,8)
                old,new=[wire if op==4 else wire.replace(domain.CATALOG.encode(),digest.encode()) for digest in (OLD,NEW)]
                result=versions.semantic(a,old)
                next_result=versions.semantic(b,new)
                need(result==next_result,('validation',family,index,category,sha(result[1]),sha(next_result[1])))
                checks.append([index,category,old!=new,result[0],sha(result[1])])
                nchanges+=old!=new
            print('semantic',family,len(checks),nchanges,flush=True)
            explicit=[]
            for i,digest in enumerate([OLD,NEW,domain.CATALOG,RAW11,LIVE,
                    'bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26',
                    NEW.upper(),NEW[:-1],'','b'*64]):
                a.case=b.case=20000+i
                value=domain.variants()['hia']
                value['hia_worker']['catalog_sha256']=digest
                wire=versions.request(value)
                left,right=versions.semantic(a,wire),versions.semantic(b,wire)
                need(all(x[0]<0xffff0000 and x[1][:8]==b'HRCFGR01' for x in [left,right]),'framing')
                status=[bridge.WORD(x[1],8) for x in (left,right)]
                need(status==[int(digest!=OLD),int(digest!=NEW)],('digest',i,status,left[1][:170],right[1][:170]))
                if i>=2:need(left==right,'unrelated refusal')
                explicit.append(dict(catalog=digest,status=status,results=[sha(x[1]) for x in [left,right]]))
            write(out/(family+'.json'),checks)
            info['families'][family]=dict(cases=len(checks),changed=nchanges,explicit=explicit,
                 counts=[dict(x.counts) for x in [a,b]],call_sha256=[x.h.hexdigest() for x in [a,b]],
                 result_file=sha((out/(family+'.json')).read_bytes()))
            write(out/'summary.json',info)
        finally:
            a.close()
            b.close()
    print('profiles verified',len(info['families']))
if __name__=='__main__':main()
