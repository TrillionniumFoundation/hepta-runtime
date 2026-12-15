# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build a distinct HIA config-validation profile from the two retained owners."""
from pathlib import Path
import argparse,copy,hashlib,json,re,sys,tempfile
BASE=Path(__file__).resolve().parent
OLD='faa057a2318d88a0b4cd296f3eaf315c3a1dbbfd98909dc63c8bfa78a8398e74'
NEW='1c6b0533ec7e9487c82efb79f500ccf7030ac83be9456314dd8bc66255a7362d'
B3='2a601d7f3ec02eb39112fdb2f9de8d866f44b719f6522292a611511322849605'
UPSTREAM='config_validation_span_native_jobs_current_catalog_v2'
PUBLIC='public_observation_config_validation'
SLOTS={2:'config_json_span_native_jobs',3:PUBLIC,4:'config_identity_native_jobs',
    10:'regex_syntax',11:'regex_unicode_data',12:'regex_hir',13:'regex_nfa',14:'regex_match',15:'regex_controller'}
def sha(b):return hashlib.sha256(b).hexdigest()
def need(ok,why):
    if not ok:raise ValueError(why)
def write(p,x):p.write_text(json.dumps(x,sort_keys=True,indent=2)+'\n')
def pins(root):
    sources={}
    for row in (BASE/'modules.sha256').read_text().splitlines():
        pin,key=row.split('  ')
        p=root/key
        need(p.is_file() and p.resolve()==p and key not in sources,'source path '+key)
        v=p.read_bytes()
        need(sha(v)==pin,'source hash '+key)
        sources[key]=v
    return sources

def derive(raw,changes):
    # Reconstruct only the 64 ASCII hex bytes. The two adjacent fragments
    # share the first and last words and must not change.
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    need([c['address'] for c in changes]==list(range(24864,24936,8)),'word addresses')
    words=b''.join(c['after'].to_bytes(8,'little') for c in changes)
    need(words[1:65]==OLD.encode(),'retained literal')
    updated=words[:1]+NEW.encode()+words[65:]
    before=assemble_program(raw).as_dict()
    need(render_assembly(before).encode()==raw,'original source round trip')
    current=raw
    reverse=[]
    for i,c in enumerate(changes):
        left=c['new_line'].encode()
        after=int.from_bytes(updated[8*i:8*i+8],'little')
        right=left.replace(str(c['after']).encode(),str(after).encode())
        match=re.fullmatch(rb'  (v[0-9]+):u64 = const\(\) \{"value":([0-9]+)\}\n',left)
        need(match and c['function']=='f57' and current.count(left)==1 and left!=right,'literal site')
        current=current.replace(left,right)
        reverse.append(dict(address=c['address'],out=match[1].decode(),before=c['after'],after=after))
    after=assemble_program(current).as_dict()
    need(render_assembly(after).encode()==current,'result round trip')
    back=copy.deepcopy(after)
    f,=[x for x in back['functions'] if x['name']=='f57']
    block,=f['blocks']
    for c in reverse:
        op,=[o for o in block['ops'] if o['out']==[{'type':'u64','name':c['out']}]]
        need(op['op']=='const' and op['attrs']=={'value':c['after']},'constant semantics')
        op['attrs']['value']=c['before']
    need(back==before and render_assembly(back).encode()==raw,'nonliteral change')
    return current,dict(old_source=sha(raw),new_source=sha(current),functions=len(back['functions']),
        blocks=sum(len(f['blocks']) for f in back['functions']),
        operations=sum(len(b['ops']) for f in back['functions'] for b in f['blocks']),
        constant_sites=reverse,preserved_neighbours=True,whole_inverse_exact=True)

def main():
    p=argparse.ArgumentParser()
    for k in ['runtime','hepta','compiler','out']:p.add_argument('--'+k,type=Path,required=True)
    args=p.parse_args()
    src=args.runtime.resolve(strict=True)
    hepta=args.hepta.resolve(strict=True)
    compiler=args.compiler.resolve(strict=True)
    out=args.out.resolve()
    out.mkdir()
    sys.path.insert(0,str(hepta))
    from tools.qualify_hia_selfhost import compile_stage
    need(sha(compiler.read_bytes())==B3,'compiler')
    need(sha((src/'src/mcp/hia_tool_catalog.json').read_bytes())==OLD,'history')
    blob=(src.parent/'src/mcp/hia_tool_catalog_local_r2_v1.json').read_bytes()
    need(sha(blob)==NEW and blob==(hepta/'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json').read_bytes(),'catalog')
    now=json.loads(blob)['tools']
    then=json.loads((src/'src/mcp/hia_tool_catalog.json').read_bytes())['tools']
    need(len(then)==11 and len(now)==12 and [x['name'] for x in then]+['hia_slot_status']==
        [x['name'] for x in now],'tool order')
    sources=pins(src)
    changes=json.loads(sources['native/'+UPSTREAM+'_composition.json'])['catalog_constant_changes']
    report=dict(schema='hepta.hia.config-r2-rebuild.v1',old_catalog=OLD,catalog=NEW,compiler=B3,derived={},modules={})
    modules={k:sources['native/'+k+'.hepta'] for k in [*SLOTS.values(),UPSTREAM,'config_json_span','config_json_span_rea','config_validation_span','config_identity']}
    for name in [PUBLIC,UPSTREAM]:
        new,relation=derive(modules[name],changes)
        report['derived'][name]=relation
        modules[name+'_r2']=new
        (out/(name+'_r2.hepta')).write_bytes(new)
        print(name,relation['operations'],relation['new_source'],flush=True)
    need(len(modules)==16,'module count')
    for name,code in modules.items():
        with tempfile.TemporaryDirectory() as tmp:
            trials=[]
            for fill in (0,85):
                image,r=compile_stage(Path(tmp),name+'-'+str(fill),compiler,code,workspace_fill=fill)
                data=image.read_bytes()
                need(sha(data)==r['produced_sha256'] and r['input_sha256']==sha(code) and
                    r['artifact_sha256']==B3,'compile')
                trials.append(data)
                write(out/(name+'-'+str(fill)+'.json'),r)
            need(trials[0]==trials[1],'seeding changes output')
            (out/(name+'.bin')).write_bytes(trials[0])
            report['modules'][name]=dict(source=sha(code),image=sha(trials[0]),bytes=len(trials[0]))
            print('built',name,len(trials[0]),flush=True)
            write(out/'build.json',report)

if __name__=='__main__':main()
