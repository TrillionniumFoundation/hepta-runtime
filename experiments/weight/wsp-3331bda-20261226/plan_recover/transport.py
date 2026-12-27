"""Stateless test transport. An independent process exits after each controller."""
from contextlib import contextmanager
from collections import Counter
from pathlib import Path
import os,sys,subprocess
from schema_probe import server,RUNTIME
from engine import BASE,require
from journal import (A,B,OLD,NEW,PATCH,RESTORE,OPEN,READ,FILE,inventory,manifest,encode,decode,
                     path,request,read,sha)


class Replica:
    """Reference-only filesystem for local tests. Does not run REA."""
    def __init__(self,root):
        self.root=root
        self.snapshots={}

    def __call__(self,method,**kw):
        if method==OPEN:
            blob=read(Path(kw['path']),self.root)
            require(kw['expected_sha256']==sha(blob),'open')
            index=str(len(self.snapshots))
            self.snapshots[index]=blob
            return dict(session_id=index,snapshot_sha256=sha(blob),tensor_count=1,source_modified=False)
        if method==READ:
            require(kw['offset']==0 and kw['length']==96,'read')
            return dict(bytes_hex=self.snapshots[kw['session_id']].hex())
        restore=method==RESTORE
        parent=kw['artifact_id'] if restore else None
        if restore:
            require(read(inventory(self.root)/parent/FILE,self.root)==B,'candidate')
        else:
            require(method==PATCH and kw==request(self.root) and path(self.root).read_bytes()==A,'patch')
        token='wa1_'+sha(encode([method,kw]))
        slot=inventory(self.root)/token
        slot.mkdir(parents=True)
        (slot/'manifest.json').write_bytes(encode(manifest(self.root,token,parent)))
        (slot/FILE).write_bytes(A if restore else B)
        return dict(schema='hepta.weight.native-artifact-receipt.v1',kind='restore' if restore else 'patch',
            artifact_id=token,artifact_path=str(slot/FILE),manifest_path=str(slot/'manifest.json'),
            sha256=OLD if restore else NEW,source_sha256=NEW if restore else OLD,
            byte_length=96,changed_bytes=2,reused=False,behavior_evaluated=False,
            exact_no_op=False,production_eligible=False,source_modified=False)


@contextmanager
def runtime(root,native):
    if not native:
        yield Replica(root)
        return
    exe=Path(os.environ['RUNTIME']).resolve(strict=True)
    require(sha(exe.read_bytes())==RUNTIME,'runtime')
    with server(exe,root/'inputs',root/'local.json') as call:
        yield call


def launch(root,mode,cut,lib):
    counts=Counter()
    rows=[]
    status='exit'
    controls={}
    with runtime(root,lib!='-') as call:
        args=[sys.executable,'-B',str(BASE/'controller.py'),str(root),mode,cut,lib]
        with subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,cwd=root) as child:
            for line in child.stdout:
                msg=decode(line)
                if 'action' in msg:
                    rows.append([msg['action'],msg['facts']])
                    continue
                if 'status' in msg:
                    status=msg['status']
                    controls=msg['controls']
                    continue
                method=msg['method']
                require(method in (OPEN,READ,PATCH,RESTORE),'unregistered method')
                counts[method]+=1
                response=call(method,**msg['fields'])
                if (method==PATCH and cut=='lost_patch') or (method==RESTORE and cut=='lost_restore'):
                    # The Runtime has acknowledged success. Close only the reply
                    # pipe, before any receipt byte reaches the controller.
                    counts['dropped']+=1
                    child.stdin.close()
                    break
                child.stdin.write(encode(response)+b'\n')
                child.stdin.flush()
            code=child.wait(timeout=20)
            expected=0 if cut=='none' else 77 if cut.startswith('lost_') else 73
            require(code==expected,'controller exit '+str(code))
    require(path(root).read_bytes()==A,'immutable source')
    return dict(mode=mode,cut=cut,status=status,code=code,trace=rows,rpc=dict(counts),complete_controls=controls)


if __name__=='__main__':
    folder,mode,cut,lib=sys.argv[1:]
    root=Path(folder).resolve(strict=True)
    require(__debug__ and root.parent.parent==BASE and root.parent.name.startswith('run-'),'owned workspace')
    print(encode(launch(root,mode,cut,lib)).decode())
