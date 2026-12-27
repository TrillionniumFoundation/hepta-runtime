"""Tile-by-tile REA application and cold restoration on disposable pinned BF16 spans."""
from release import (HERE,LAYERS,PINS,ROWS,COUNTS,BEFORE,AFTER,PATCH,BASE,MODEL,LOG as LOG_REV,
                     RUNTIME,MASK,H,W,metadata,pairs,digest,check,encode,sha)
from tiles import Scanner,Ref,compile_hia,library,qualify,LOG,binary_entries,END,LENGTH,STRIDE,TILES
from pathlib import Path
from collections import Counter
from contextlib import contextmanager
import tempfile,hashlib,os,sys,struct,json,zlib,subprocess,time

BATCH=4
metadata_header=encode({'block':dict(dtype='BF16',shape=[STRIDE,W],data_offsets=[0,LENGTH])})
metadata_header+=b' '*(-len(metadata_header)%8)
PREFIX=struct.pack('<Q',len(metadata_header))+metadata_header


def probe_digest(h,chunk,inject=None):
    if inject is None:
        h.update(chunk)
        return
    old=chunk[inject]
    h.update(chunk[:inject]+bytes([old^1])+chunk[inject+1:])


def stored(root,j):
    return root/f'candidate-{j}',root/f'undo-{j}'


def hex16(v):
    return struct.pack('<H',v).hex()


@contextmanager
def runtime_batch(native,folder,calls):
    if not native:
        def simulate(i,data,expected,stats):
            out=bytearray(data)
            for idx,a,b in stats:
                assert struct.unpack_from('<H',out,idx*2)[0]==a
                struct.pack_into('<H',out,idx*2,b)
            assert bytes(out)==expected
            return bytes(out)
        yield simulate
        return
    from stdio_local import server
    exe=Path(os.environ['RUNTIME']).resolve(strict=True)
    assert digest(exe)==RUNTIME
    inputs=folder/'inputs'
    inputs.mkdir(mode=0o700)
    config=folder/'runtime.json'
    config.write_bytes(encode(dict(state_dir=str(folder/'state'),controller_workspace_roots=[str(inputs)],
        hosts={'inert':dict(ssh_target='offline.invalid',platform='linux',remote_state_dir='/offline',
                           allow_execute=False,allow_write=False,allow_pty=False)})))
    def retrieve(item):
        path=Path(item['artifact_path']).resolve(strict=True)
        path.relative_to((folder/'state').resolve(strict=True))
        observed=path.read_bytes()
        assert sha(observed)==item['sha256']
        return observed
    tickets=folder/'tickets.json'
    records=[]
    calls['write_servers']+=1
    try:
        with server(exe,inputs,config) as send:
            def stage(i,data,expected,stats):
                path=inputs/f'tile-{i}.safetensors'
                raw=PREFIX+data
                goal=PREFIX+expected
                path.write_bytes(raw)
                src=dict(path=str(path),expected_sha256=sha(raw))
                opened=send('rea_model_session_open',**src)
                calls['open']+=1
                assert opened['snapshot_sha256']==sha(raw) and not opened['source_modified']
                assert opened['tensor_count']==1
                for off in range(0,len(raw),4096):
                    r=send('rea_model_session_read',session_id=opened['session_id'],offset=off,
                           length=min(4096,len(raw)-off))
                    calls['read']+=1
                    assert bytes.fromhex(r['bytes_hex'])==raw[off:off+4096]
                edits=[dict(index=k,expected_hex=hex16(a),replacement_hex=hex16(b)) for k,a,b in stats]
                assert 0<len(edits)<=1024
                obj=send('weight_artifact_patch',**src,tensor_name='block',edits=edits)
                records.append([i,obj['artifact_id'],sha(raw)])
                calls['patch']+=1
                calls['entries']+=len(edits)
                assert obj['source_sha256']==sha(raw)
                observed=retrieve(obj)
                assert observed==goal and path.read_bytes()==raw
                return observed[len(PREFIX):]
            yield stage
    finally:
        # Another Runtime process must be able to resolve every acknowledged ID.
        if records:
            tickets.write_bytes(encode(records))
            calls['fresh_undo_servers']+=1
            with server(exe,inputs,config) as send:
                for i,token,before in reversed(json.loads(tickets.read_bytes())):
                    restored=retrieve(send('weight_artifact_restore',artifact_id=token))
                    assert sha(restored)==before and restored==(inputs/f'tile-{i}.safetensors').read_bytes()
                    calls['restored']+=1


def exercise(ops,col,number,base,stats):
    idx,old,new=stats[0]
    slot=idx+number*W*STRIDE
    row,c=divmod(slot,W)
    ordinal=row*64+col.index(c)
    assert struct.unpack_from('<H',base,2*idx)[0]==old
    # Proof of local diagnostic behavior using an actual support coordinate.
    call=lambda pos,t,current,inverse:ops.item(slot,ordinal,slot-1,number,c,pos,old,t,current,inverse)
    checks=dict(stale=call(slot,new,new^1,1),invalid=call(slot,0x7fc0,old,0),
                same=call(slot,old,old,0),duplicate=ops.item(slot,ordinal,slot,number,c,slot,old,new,old,0),
                wrong_column=ops.item(slot,ordinal,slot-1,number,(c+1)%W,slot,old,new,old,0),
                wrong_tile=ops.item(slot,ordinal,slot-1,number+1,c,slot,old,new,old,0))
    assert all(v==-1 for v in checks.values())
    return len(checks)


def forward(ops,source,folder,j,columns,calls,native):
    candidate,logpath=stored(folder,j)
    original=source/f'span-{LAYERS[j]}'
    scanner=Scanner(ops,j,columns,pairs(source/PATCH,j,COUNTS[j]))
    first=hashlib.sha256();last=hashlib.sha256();drop=hashlib.sha256()
    negatives=0
    with original.open('rb') as f,candidate.open('xb') as output,logpath.open('xb') as log:
        for start in range(0,TILES,BATCH):
            with tempfile.TemporaryDirectory(dir=folder) as batch:
                with runtime_batch(native,Path(batch),calls) as apply:
                    for number in range(start,start+BATCH):
                        base=f.read(LENGTH)
                        first.update(base)
                        after,stats=scanner.tile(number,base)
                        observed=apply(number,base,after,stats)
                        assert observed==after
                        output.write(observed)
                        last.update(observed)
                        for local,a,b in stats:
                            log.write(LOG.pack(number*STRIDE*W+local,a,b))
                        if number==0:
                            negatives=exercise(ops,columns,number,base,stats)
                            index,a,_=stats[0]
                            incomplete=bytearray(observed)
                            struct.pack_into('<H',incomplete,index*2,a)
                            drop.update(incomplete)
                        else:
                            drop.update(observed)
            assert not Path(batch).exists()
            if native and (start+BATCH)%16==0:
                print('checked and restored',LAYERS[j],start+BATCH,'of',TILES,flush=True)
        check(not f.read(1),'unexpected suffix')
        for file in (log,output):
            file.flush()
            os.fsync(file.fileno())
    result=scanner.finish(first.hexdigest(),last.hexdigest())
    assert digest(original)==result['source'] and digest(candidate)==result['target']
    assert digest(logpath)==result['record_sha'] and logpath.stat().st_size==result['words']*8
    args=[j,65536,COUNTS[j],ROWS[j],64,END,1,1]
    assert drop.hexdigest()!=AFTER[j]
    for offset,value in ((2,COUNTS[j]-1),(4,63),(5,END-1),(6,0),(7,0)):
        bad=args[:];bad[offset]=value
        assert ops.finish(*bad)==0
        negatives+=1
    return dict(summary=result,denied=negatives,missing_hash=drop.hexdigest())


def backward(ops,folder,j,columns):
    """No source span or public NPZ is read in the inverse process."""
    candidate,logpath=stored(folder,j)
    base=hashlib.sha256();after=hashlib.sha256();damaged=hashlib.sha256()
    with candidate.open('rb') as f,logpath.open('rb') as log:
        scanner=Scanner(ops,j,columns,binary_entries(log),True)
        for number in range(TILES):
            raw=f.read(LENGTH)
            after.update(raw)
            restored,_=scanner.tile(number,raw)
            base.update(restored)
            if number==0:
                protected=next(i for i in range(W) if i not in columns)
                probe_digest(damaged,restored,2*protected)
            else:
                damaged.update(restored)
        check(not f.read(1),'candidate suffix')
    result=scanner.finish(base.hexdigest(),after.hexdigest())
    assert damaged.hexdigest()!=base.hexdigest()
    assert not ops.finish(j,65536,COUNTS[j],ROWS[j],64,END,int(damaged.hexdigest()==BEFORE[j]),1)
    return dict(summary=result,outside_hash=damaged.hexdigest())


def cold(folder,library_path):
    if library_path:
        assert digest(library_path)==(folder/'binary').read_text()
    ops=library(library_path)
    data=(folder/'mask.json').read_bytes()
    assert sha(data)==PINS[MASK]
    columns=[sorted(json.loads(data)[str(k)]['selected_neurons']) for k in LAYERS]
    result=[backward(ops,folder,j,columns[j]) for j in range(2)]
    print(encode(result).decode())


def run(source,reply,reference):
    start=time.monotonic_ns()
    columns=metadata(source)
    calls=Counter()
    with tempfile.TemporaryDirectory() as tmp:
        folder=Path(tmp)
        binary,compiler=(None,None) if reference else compile_hia(folder)
        ops=library(binary)
        checks=qualify(ops)
        if binary:
            (folder/'binary').write_text(compiler['binary'])
        (folder/'mask.json').write_bytes((source/MASK).read_bytes())
        stage=[forward(ops,source,folder,j,columns[j],calls,not reference) for j in range(2)]
        if not reference:
            assert calls['patch']==calls['restored']==128 and calls['entries']==sum(COUNTS)
        accepted=[v['summary']['allow'] for v in stage]
        assert ops.commit(*accepted,128 if reference else calls['restored'],0)==1
        assert not ops.commit(1,0,128,0) and not ops.commit(1,1,127,0) and not ops.commit(1,1,128,1)
        cmd=[sys.executable,'-B',str(HERE/'execute.py'),'--cold',str(folder),str(binary) if binary else 'none']
        reverse=json.loads(subprocess.check_output(cmd))
        assert [r['summary'] for r in stage]==[r['summary'] for r in reverse]
    assert not folder.exists()
    result=dict(compiler=compiler,runtime=RUNTIME if not reference else None,calls=calls,
        checks=checks,pins=PINS,base_revision=BASE,log_revision=LOG_REV,source=MODEL,
        stage=stage,reverse=reverse,streamed_inverse=True,activated=False,elapsed_ns=time.monotonic_ns()-start,
        sources={k:digest(HERE/k) for k in ('stream.hia','execute.py','tiles.py','release.py','../bridge/stdio_local.py')})
    output=encode(result)
    reply.write_bytes(zlib.compress(output,9))
    print(json.dumps(dict(receipt=sha(output),size=len(output),calls=calls,checks=sum(checks.values()))))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    if sys.argv[1]=='--cold':
        cold(Path(sys.argv[2]),None if sys.argv[3]=='none' else Path(sys.argv[3]))
    else:
        run(Path(sys.argv[1]),Path(sys.argv[2]),'--reference' in sys.argv)
