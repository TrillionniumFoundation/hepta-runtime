"""Fresh controller. A dropped RPC response triggers immediate process exit."""
import os,sys,struct
from engine import Ops,BASE,require
from journal import (A,B,PATCH,RESTORE,OPEN,READ,FILE,Ledger,decode,encode,sha,lease,
                     path,scan,receipt,request,inventory,read,save)
from pathlib import Path


def tell(obj):
    sys.stdout.buffer.write(encode(obj)+b'\n')
    sys.stdout.buffer.flush()


def call(method,**fields):
    tell(dict(method=method,fields=fields))
    line=sys.stdin.buffer.readline()
    if not line:
        os._exit(77)
    return decode(line)


def readback(root,file,want):
    rec=call(OPEN,path=str(file),expected_sha256=sha(want))
    require(rec['snapshot_sha256']==sha(want) and rec['tensor_count']==1 and not rec['source_modified'],'snapshot')
    raw=call(READ,session_id=rec['session_id'],offset=0,length=len(want))
    require(bytes.fromhex(raw['bytes_hex'])==read(file,root)==want,'REA bytes')
    weights=struct.unpack('<4d',want[-32:])
    outputs=[sum(v*w for v,w in zip(row,weights)) for row in [(1,2,3,4),(-1,0,1,2)]]
    require(outputs==([-.25,0.] if want==A else [2.,.75]),'output replay')


def cut(point):
    if point==CUT:
        os._exit(73)


def inspect(root,ops):
    journal=Ledger(root,ops)
    action,facts=journal.inspect()
    tell(dict(action=action,facts=facts))
    return journal,action


def stage(root,ops):
    ledger=Ledger(root,ops)
    readback(root,path(root),A)
    ledger.append(1)
    cut('prepared')
    ledger.append(2)
    cut('issued')
    response=call(PATCH,**request(root,ops))
    cut('patch_reply')
    token=receipt(response,root)
    require(scan(root,ops)==([token],[]),'patch inventory')
    ledger.append(3,token,lambda:cut('patch_draft'))
    cut('registered')
    saved=root/'inputs'/'observed.safetensors'
    save(saved,read(inventory(root)/token/FILE,root))
    readback(root,saved,B)
    ledger.append(4)
    cut('validated')
    return 'staged'


def parent_only(root):
    readback(root,path(root),A)


def verify(root,token):
    parent_only(root)
    saved=root/'inputs'/'returned.safetensors'
    if not saved.exists():
        save(saved,read(inventory(root)/token/FILE,root))
    readback(root,saved,A)


def recover(root,ops):
    for _ in range(8):
        record,action=inspect(root,ops)
        if action<0:
            stop=root/'halt.json'
            if not stop.exists():
                save(stop,encode(dict(halted=True,phase=record.phase)))
            return 'quarantine'
        if action==10:
            parent_only(root)
            record.append(8)
        elif action==11:
            record.append(3,record.found_patch)
            cut('adopted')
        elif action==12:
            record.append(5)
            cut('undo_intent')
        elif action==13:
            response=call(RESTORE,artifact_id=record.patch)
            cut('restore_reply')
            token=receipt(response,root,record.patch)
            require(scan(root,ops)==([record.patch],[(token,record.patch)]),'restore inventory')
            record.append(6,token,lambda:cut('restore_draft'))
            cut('restore_recorded')
        elif action==14:
            record.append(6,record.found_back)
            cut('adopted_back')
        elif action==15:
            verify(root,record.back)
            cut('verified')
            record.append(7)
            cut('closed')
            return 'restored'
        elif action==16:
            verify(root,record.back)
            return 'confirmed'
        elif action==17:
            parent_only(root)
            return 'unchanged'
        else:
            raise ValueError('control')
    raise ValueError('nonterminating')


if __name__=='__main__':
    require(__debug__,'assertions required')
    folder,mode,CUT,library=sys.argv[1:]
    root=Path(folder).resolve(strict=True)
    require(root.parent.parent==BASE and root.parent.name.startswith('run-'),'owned workspace')
    ops=Ops(root.parent,library if library!='-' else None)
    with lease(root):
        if mode=='stage':
            result=stage(root,ops)
        else:
            require(mode=='recover','mode')
            result=recover(root,ops)
        tell(dict(status=result,controls=dict(ops.calls)))
