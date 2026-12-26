"""Replay adaptive diagnosis on a full, non-served E6 dense network."""
import json,sys,os,tempfile,zlib,random,struct,time
from collections import Counter
from pathlib import Path
from kernels import Native,Golden,digest,bits,value,qualify
from identify import SIZE,OFFSET,MIN,CAP,GRID,plan,evaluate,cast,pick
sys.path.append(str(Path(__file__).resolve().parent.parent/'bridge'))
from stdio_local import server

PIN='dbeb2834378310181358d7ba889e62e7a3339cffbad3bb63dff5b031a1f55895'
RUNTIME='1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52'
KINDS=(*SIZE,'clean','double')
ARMS=('half','same','new','full')
SHAPES=[[48,85],[48],[4,48],[4]]
HEADER=json.dumps({k:dict(dtype='F64',shape=shape,
    data_offsets=[OFFSET[k]*8,(OFFSET[k]+SIZE[k])*8]) for k,shape in zip(SIZE,SHAPES,strict=True)},
    separators=(',',':')).encode()
HEADER+=b' '*(-len(HEADER)%8)
PREFIX=struct.pack('<Q',len(HEADER))+HEADER

def fixture(path):
    raw=zlib.decompress(path.read_bytes())
    assert digest(raw)==PIN
    clean=struct.unpack_from('<4324d',raw)
    x=list(struct.iter_unpack('<85d',raw[4324*8:-768]))
    legal=list(struct.iter_unpack('6B',raw[-768:]))
    assert len(x)==len(set(x))==len(legal)==128
    return clean,x,legal

def damage(clean,i):
    rng=random.Random(719032+5009*i)
    kind=KINDS[i%6]
    fields=rng.sample(list(SIZE),2) if kind=='double' else ([] if kind=='clean' else [kind])
    q=list(clean)
    truth=[]
    for k in fields:
        j=rng.randrange(SIZE[k])
        t=rng.choice([-1,1])*rng.randint(MIN,CAP)
        q[OFFSET[k]+j]+=t/GRID
        truth.append((k,j,-t))
    return q,truth

def serialize(w):
    return PREFIX+struct.pack('<4324d',*w)

def parse(raw):
    assert raw.startswith(PREFIX) and len(raw)==len(PREFIX)+4324*8
    return struct.unpack('<4324d',raw[len(PREFIX):])

def observe(w,rows):
    return [evaluate(w,x)[2] for x in rows]

def challenge(ops,q,wanted,x,mask,bound):
    z=observe(q,x)
    wrong=sum(cast(a,'f')!=cast(b,'f') for a,b in zip(z,wanted,strict=True))
    flips=sum(pick(a,m)!=pick(b,m) for a,b,m in zip(z,wanted,mask,strict=True))
    return dict(bad=wrong,flips=flips,
          approved=ops.confirm(len(z),wrong,flips,int(bound)),peak=max(abs(a-b) for u,v in
                   zip(z,wanted) for a,b in zip(u,v)))

def snapshot(call,root,i,w):
    path=root/(str(i)+'.safetensors')
    data=serialize(w)
    path.write_bytes(data)
    source=dict(path=str(path),expected_sha256=digest(data))
    rec=call('rea_model_session_open',**source)
    assert rec['tensor_count']==4 and not rec['source_modified']
    assert rec['snapshot_sha256']==source['expected_sha256']
    def read():
        parts=[]
        for k in range(0,len(data),4096):
            chunk=call('rea_model_session_read',session_id=rec['session_id'],offset=k,
                       length=min(4096,len(data)-k))
            parts.append(bytes.fromhex(chunk['bytes_hex']))
        current=b''.join(parts)
        assert current==data==path.read_bytes()
        return current
    return source,read

def artifact(root,record):
    path=Path(record['artifact_path']).resolve(strict=True)
    path.relative_to((root.parent/'state').resolve(strict=True))
    blob=path.read_bytes()
    assert digest(blob)==record['sha256']
    return blob

def patch(call,source,w,proposal):
    k,j,t,new=proposal
    item=dict(index=j,expected_hex=struct.pack('<d',w[OFFSET[k]+j]).hex(),replacement_hex=struct.pack('<q',new).hex())
    return call('weight_artifact_patch',**source,tensor_name=k,edits=[item])

def restore(call,root,token,before):
    original=artifact(root,call('weight_artifact_restore',artifact_id=token))
    assert original==before
    return digest(original)

def runtime_config(tmp,root):
    cfg=tmp/'runtime.json'
    cfg.write_text(json.dumps(dict(state_dir=str(tmp/'state'),controller_workspace_roots=[str(root)],
            hosts={'inert':dict(ssh_target='offline.invalid',platform='linux',remote_state_dir='/offline',
                          allow_execute=False,allow_write=False,allow_pty=False)})))
    return cfg

def run(reply,ops,call,root,fixture_data,indices):
    clean,x,mask=fixture_data
    reference=observe(clean,x)
    hold=(reference[64:],x[64:],mask[64:])
    approved=None
    audit={}
    for i in indices:
        q,truth=damage(clean,i)
        if call:
            src,read=snapshot(call,root,i,q)
            before=read()
        else:
            before=serialize(q)
        w=parse(before)
        base=challenge(ops,w,*hold,True)
        rec=dict(i=i,prior_wrong=base['bad'],prior_flips=base['flips'],arms={})
        if call:
            rec['source']=digest(before)
        for arm in ARMS:
            requested=[]
            def teacher(pos,typ):
                assert (pos,typ) not in requested and 0<=pos<64 and typ in ('e','f')
                requested.append((pos,typ))
                return cast(reference[pos],typ)
            start=time.process_time_ns()
            proposal,log=plan(ops,w,x[:64],teacher,arm)
            log.update(cpu_us=(time.process_time_ns()-start)//1000,
                fp16=sum(p=='e' for j,p in requested),fp32=sum(p=='f' for j,p in requested))
            assert log['fp16']==(0 if arm=='full' else 32)
            assert log['fp32']==(32 if arm=='full' else len(log['history']))
            rec['arms'][arm]=log
            if proposal is None:
                continue
            k,j,t,new=proposal
            expected=list(w)
            expected[OFFSET[k]+j]=value(new)
            candidate=serialize(expected)
            real=call and arm=='new'
            if real:
                item=patch(call,src,w,proposal)
            try:
                actual=artifact(root,item) if real else candidate
                assert actual==candidate
                bound=not real or item['source_sha256']==digest(before)
                assert bound
                edited=parse(actual)
                log.update(challenge(ops,edited,*hold,bound))
                log.update(correct=[proposal[:3]]==truth,exact=actual==serialize(clean),
                       max_weight_error=max(abs(u-v) for u,v in zip(edited,clean)))
                if real:
                    log.update(candidate=digest(actual))
                    if approved is None and log['approved']:
                        approved=src,w,proposal,candidate,before
            finally:
                if real:
                    rec['restored']=restore(call,root,item['artifact_id'],before)
        if call:
            assert read()==before
        reply['cases'].append(rec)
    if not call or approved is None or "audit" in reply:
        return
    src,w,prop,want,before=approved
    conflict=[u.copy() for u in hold[0]]
    conflict[-1][0]+=.25
    item=patch(call,src,w,prop)
    try:
        blob=artifact(root,item)
        assert blob==want
        audit['forced']=challenge(ops,parse(blob),conflict,*hold[1:],True)
        assert audit['forced']['approved']==0
    finally:
        audit['after_rejection']=restore(call,root,item['artifact_id'],before)
    cold=patch(call,src,w,prop)
    assert artifact(root,cold)==want and Path(src['path']).read_bytes()==before
    audit['source']=digest(before)
    reply['audit']=audit
    return cold['artifact_id'],before,src

def summarize(cases):
    stats={}
    for group in ('single',*KINDS):
        for arm in ARMS:
            rows=[r for r in cases if (KINDS[r['i']%6] in SIZE if group=='single' else KINDS[r['i']%6]==group)]
            s=Counter()
            for r in rows:
                a=r['arms'][arm]
                ok=a.get('approved',0)
                s.update(dict(n=1,fp16=a['fp16'],fp32=a['fp32'],chosen_new=sum(i>=32 for i in a['history']),
                     written=int('correct' in a),passed=ok,correct=ok*int(a.get('correct',False)),
                     exact=ok*int(a.get('exact',False)),wrong=ok*int(not a.get('correct',False)),
                     ambiguous=int(a['count'][-1]>1),empty=int(a['count'][-1]==0),
                     refused_number=int(a.get('outside',False)),cpu_us=a['cpu_us'],
                     previous_flip_rows=r['prior_flips'],remaining_flip_rows=a['flips'] if ok else r['prior_flips']))
            stats.setdefault(group,{})[arm]=dict(s)
    return stats

def main():
    if not __debug__:
        raise RuntimeError('enable assertions')
    f=fixture(Path(sys.argv[1]))
    out=dict(fixture=PIN,cases=[],activated=False)
    if '--golden' in sys.argv[2:]:
        run(out,Golden,None,None,f,range(96))
    else:
        exe=Path(os.environ['RUNTIME']).resolve(strict=True)
        assert digest(exe.read_bytes())==RUNTIME
        with tempfile.TemporaryDirectory() as d:
            tmp=Path(d)
            ops=Native(tmp)
            out.update(hia=ops.ids,checks=qualify(ops),runtime=RUNTIME)
            # Each independent corruption gets one isolated session and one
            # temporary state store. This Runtime has no session-close RPC.
            for i in range(96):
                with tempfile.TemporaryDirectory(dir=d) as case:
                    root=Path(case)/'inputs'
                    root.mkdir(mode=0o700)
                    cfg=runtime_config(Path(case),root)
                    with server(exe,root,cfg) as call:
                        pending=run(out,ops,call,root,f,[i])
                    if pending:
                        token,before,src=pending
                        with server(exe,root,cfg) as call:
                            out['audit']['after_restart']=restore(call,root,token,before)
                            assert Path(src['path']).read_bytes()==before
            assert out['audit']['after_restart']==out['audit']['source']
    out['results']=summarize(out['cases'])
    print(json.dumps(out,sort_keys=True,separators=(',',':')))
if __name__=='__main__':
    main()
