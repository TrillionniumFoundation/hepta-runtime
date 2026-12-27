"""Isolated, single-writer generation selection. No in-place edits of the trusted parent."""
from train import (HERE,ROLES,SIZE,HEADERS,BAD,Ref,sha,encode,pack,unpack,seal,sample,
                   actual,parent,audit,step,identity)
from pathlib import Path
from contextlib import contextmanager
from collections import Counter
import json,struct,os,sys,ctypes,zlib

RUNTIME='1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52'
sys.path.append(str(HERE.parent/'bridge'))
ABI=dict(draw=1,amplitude=1,clock=8,choose=3,moments=5,word=6,binding=3,gate=7,reader=3)
CASES=((244,'repair'),(245,'repair'),(244,'partial'),(244,'unpublished'),(244,'reverse'),
       (244,'wrong_m'),(244,'wrong_rng'),(244,'mixed'),(244,'restart_inverse'))


def library(path):
    if path is None:
        return Ref
    lib=ctypes.CDLL(str(path))
    for name,n in ABI.items():
        fn=getattr(lib,'tr_'+name)
        fn.argtypes=[ctypes.c_int64]*n
        fn.restype=ctypes.c_int64
        setattr(lib,name,fn)
    return lib


def atomic(path,data):
    """One durable file rename on one filesystem, with one isolated writer."""
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    temp=path.with_suffix('.pending')
    with temp.open('xb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temp,path)
    fd=os.open(path.parent,os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def words(ops,slot,original,current,target,reverse):
    """Check observed bits, type and direction in HIA for all words, including unchanged ones."""
    head=HEADERS[slot]
    assert all(b.startswith(head) for b in (original,current,target))
    def decode(blob):
        return struct.unpack('<%dq'%SIZE[slot],blob[len(head):])
    result=[]
    changes=[]
    for j,(u,v,w) in enumerate(zip(decode(original),decode(current),decode(target),strict=True)):
        out=ops.word(slot,j,u,v,w,int(reverse))
        if out==BAD:
            raise ArithmeticError('unsafe or stale word')
        result.append(out)
        if v!=out:
            changes.append(dict(index=j,expected_hex=struct.pack('<q',v).hex(),
                                replacement_hex=struct.pack('<q',out).hex()))
    observed=head+struct.pack('<%dq'%SIZE[slot],*result)
    assert observed==(original if reverse else target)
    return changes


class Backend:
    def __init__(self,folder,call=None):
        self.base=folder
        self.path=folder/'inputs'
        self.call=call
        self.events=Counter()

    def source(self,slot,which):
        return self.path/which/(ROLES[slot]+'.safetensors')

    def invoke(self,name,**kwargs):
        if name not in ('rea_model_session_open','rea_model_session_read',
                        'weight_artifact_patch','weight_artifact_restore'):
            raise ValueError('unsupported invocation')
        self.events[name]+=1
        return self.call(name,**kwargs)

    def read(self,slot,which):
        src=self.source(slot,which)
        saved=src.read_bytes()
        if self.call is None:
            return saved
        rec=self.invoke('rea_model_session_open',path=str(src),expected_sha256=sha(saved))
        assert rec['snapshot_sha256']==sha(saved) and rec['tensor_count']==1 and not rec['source_modified']
        resp=self.invoke('rea_model_session_read',session_id=rec['session_id'],offset=0,length=len(saved))
        data=bytes.fromhex(resp['bytes_hex'])
        assert data==src.read_bytes()==saved
        return data

    def fetch(self,obj):
        path=Path(obj['artifact_path']).resolve(strict=True)
        path.relative_to((self.base/'state').resolve(strict=True))
        data=path.read_bytes()
        assert sha(data)==obj['sha256']
        return data

    def patch(self,slot,old,edits):
        src=self.source(slot,'A')
        assert edits and old==src.read_bytes()
        if self.call is None:
            data=bytearray(old)
            for rec in edits:
                k=len(HEADERS[slot])+8*rec['index']
                assert data[k:k+8].hex()==rec['expected_hex']
                data[k:k+8]=bytes.fromhex(rec['replacement_hex'])
            return ('local-'+str(slot),bytes(data))
        result=self.invoke('weight_artifact_patch',path=str(src),expected_sha256=sha(old),
                           tensor_name=ROLES[slot],edits=edits)
        assert result['source_sha256']==sha(old)
        return result['artifact_id'],self.fetch(result)

    def restore(self,slot,handle):
        if self.call is None:
            assert handle=='local-'+str(slot)
            return self.source(slot,'A').read_bytes()
        return self.fetch(self.invoke('weight_artifact_restore',artifact_id=handle))


@contextmanager
def backend(folder,native):
    if not native:
        yield Backend(folder)
        return
    from stdio_local import server
    exe=Path(os.environ['RUNTIME']).resolve(strict=True)
    assert sha(exe.read_bytes())==RUNTIME
    config=folder/'runtime.json'
    if not config.exists():
        atomic(config,encode(dict(state_dir=str(folder/'state'),controller_workspace_roots=[str(folder/'inputs')],
                  hosts={'inert':dict(ssh_target='offline.invalid',platform='linux',remote_state_dir='/offline',
                           allow_execute=False,allow_pty=False,allow_write=False)})))
    with server(exe,folder/'inputs',config) as call:
        yield Backend(folder,call)


def save(folder,j):
    atomic(folder/'tx.json',encode(j))


def pointer(folder,which,digest):
    atomic(folder/'HEAD',encode([which,digest]))


def stage(ops,store,seed,kind,e,a):
    folder=store.base
    root=pack(a)
    seal_a=seal(seed,root)
    for slot,data in enumerate(root):
        atomic(store.source(slot,'A'),data)
    pointer(folder,'A',seal_a)
    prior=tuple(store.read(i,'A') for i in range(5))
    assert prior==root
    target=pack(actual(ops,e,unpack(prior),kind))
    offered=seal(seed,target)
    j=dict(parent=seal_a,child=offered,seed=seed,kind=kind,records=[],remaining=0)
    save(folder,j)
    copies=[]
    counts=[]
    for slot,n in enumerate(target):
        changes=words(ops,slot,prior[slot],prior[slot],n,False)
        handle,data=store.patch(slot,prior[slot],changes)
        j['records'].append([slot,handle,sha(data)])
        j['remaining']+=1
        save(folder,j)
        assert data==n
        atomic(folder/'inverse'/(ROLES[slot]+'.bytes'),data)
        atomic(store.source(slot,'B'),data)
        copies.append(data)
        counts.append(len(changes))
        if kind=='partial' and slot==2:
            break
    complete=len(copies)==5 and seal(seed,copies)==offered
    verdict=audit(ops,e,seed,a,copies,kind,complete,True)
    eligible=ops.reader(1,verdict['reason'],1)
    assert eligible in (0,1)
    committed=bool(eligible and kind!='unpublished')
    if committed:
        pointer(folder,'B',offered)
    if kind=='mixed':
        assert committed
        # Alter only the disposable reader replica after committing; preserve Runtime artifacts.
        atomic(store.source(1,'B'),root[1])
    return dict(stage=verdict,published=committed,changed=counts,original=seal_a,candidate=offered,
                before=[sha(v) for v in root],written=[sha(v) for v in copies])


def recover(ops,store,seed,kind,e,a,pass_number):
    folder=store.base
    expected=pack(a)
    j=json.loads((folder/'tx.json').read_bytes())
    head=json.loads((folder/'HEAD').read_bytes())
    root=tuple(store.source(i,'A').read_bytes() for i in range(5))
    clean=root==expected and j['parent']==seal(seed,expected)
    if not clean:
        assert ops.reader(0,2,0)==-1
        raise ValueError('no trusted parent')
    assert j['seed']==seed and j['kind']==kind
    wanted=pack(actual(ops,e,a,kind))
    assert j['child']==seal(seed,wanted)
    n=len(j['records'])
    assert 0<=j['remaining']<=n<=5
    assert all(i==slot and digest==sha(wanted[i]) for i,(slot,name,digest) in enumerate(j['records']))
    # An absent/mixed replica cannot authorize B even if HEAD names that generation.
    copies=[]
    for i in range(n):
        if not store.source(i,'B').is_file():
            break
        copies.append(store.read(i,'B'))
    valid=len(copies)==5 and seal(seed,copies)==j['child']
    request=int(head==['B',j['child']])
    verdict=audit(ops,e,seed,a,copies,kind,valid,clean)
    choice=ops.reader(request,verdict['reason'],int(clean))
    assert choice in (0,1)
    selected=unpack(copies) if choice else unpack(root)
    expected_selection=unpack(wanted) if choice else a
    nxt,g=step(ops,e,selected)
    expected_next,_=step(ops,e,expected_selection)
    assert pack(selected)==pack(expected_selection) and pack(nxt)==pack(expected_next)
    pointer(folder,'A',j['parent'])
    # Revoke the child before resuming reverse-order restoration, even after an interrupted undo.
    restored=[]
    while j['remaining']:
        i,handle,digest=j['records'][j['remaining']-1]
        readback=(folder/'inverse'/(ROLES[i]+'.bytes')).read_bytes()
        assert sha(readback)==digest
        words(ops,i,root[i],readback,wanted[i],True)
        data=store.restore(i,handle)
        assert data==root[i]==expected[i]==store.source(i,'A').read_bytes()
        restored.append(i)
        j['remaining']-=1
        save(folder,j)
        if pass_number==1 and kind=='restart_inverse' and len(restored)==2:
            break
    return dict(request=request,decision=verdict,selected=identity(seed,selected),
                read_child=choice,following=identity(seed,nxt),restored=restored,
                remaining=j['remaining'])


def final(ops,store,seed,kind,e,a):
    j=json.loads((store.base/'tx.json').read_bytes())
    assert j['remaining']==0
    head=json.loads((store.base/'HEAD').read_bytes())
    root=tuple(store.read(i,'A') for i in range(5))
    assert head==['A',seal(seed,root)] and root==pack(a)
    nxt,_=step(ops,e,unpack(root))
    expected,_=step(ops,e,a)
    assert pack(nxt)==pack(expected)
    return dict(after=seal(seed,root),next=identity(seed,nxt),objects=list(map(sha,root)))


def worker(folder,packet,lib,seed,kind,phase):
    ops=library(lib)
    e,w=sample(packet,seed)
    a=parent(ops,e,w,seed)
    with backend(folder,lib is not None) as store:
        if phase=='stage':
            result=stage(ops,store,seed,kind,e,a)
        elif phase in ('cold','again'):
            result=recover(ops,store,seed,kind,e,a,1 if phase=='cold' else 2)
        elif phase=='final':
            result=final(ops,store,seed,kind,e,a)
        else:
            raise ValueError('unsupported worker phase')
        result['calls']=dict(store.events)
        return result


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    root,tape,lib,seed,kind,phase=sys.argv[1:]
    data=zlib.decompress(Path(tape).read_bytes())
    item=worker(Path(root),data,None if lib=='none' else Path(lib),int(seed),kind,phase)
    print(encode(item).decode())
