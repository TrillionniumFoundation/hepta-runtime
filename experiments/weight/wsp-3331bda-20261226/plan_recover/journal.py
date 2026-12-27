"""Durable intent, strict local inventory and re-entry. No diagnosis from an agent."""
from contextlib import contextmanager
from pathlib import Path
import json,struct,fcntl,os,re,tempfile
from engine import require
from schema_probe import tensor,encode,sha,RUNTIME

A,B=tensor(0.0),tensor(.75)
OLD,NEW=sha(A),sha(B)
ID=re.compile(r'wa1_[a-f0-9]{64}')
PATCH='weight_artifact_patch'
RESTORE='weight_artifact_restore'
OPEN='rea_model_session_open'
READ='rea_model_session_read'
DIR='weight-artifacts-v1'
FILE='model.safetensors'


def decode(blob):
    def unique(items):
        out={}
        for k,v in items:
            require(k not in out,'duplicate field')
            out[k]=v
        return out
    return json.loads(blob,object_pairs_hook=unique)


def box(path,base):
    require(path.resolve(strict=True)==path and path.is_relative_to(base),'untrusted path')
    return path


def read(path,base):
    box(path,base)
    require(path.is_file() and path.stat().st_nlink==1 and path.stat().st_size<=8192,'untrusted entry')
    return path.read_bytes()


def sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save(path,payload,hook=lambda:None):
    require(not path.exists(),'record occupied')
    with tempfile.NamedTemporaryFile(dir=path.parent,prefix='.draft-',delete=False) as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())
    hook()
    os.replace(f.name,path)
    sync(path.parent)


@contextmanager
def lease(root):
    # No support for multiple writers. A second controller cannot enter concurrently.
    with (root/'writer').open('rb') as f:
        fcntl.flock(f.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield


def path(root):
    return root/'inputs'/'parent.safetensors'


def inventory(root):
    return root/'state'/DIR


def intent(root):
    return dict(version=1,folder=str(root),source=OLD,target=NEW,runtime=RUNTIME,
                tensor='q',index=2,expected=word(False)[0],replacement=word(False)[1])


def word(reverse,ops=None):
    old,new=struct.unpack('<q',A[80:88])[0],struct.unpack('<q',B[80:88])[0]
    if reverse:
        old,new=new,old
    if ops is not None:
        require(ops('word',2,old,new,int(reverse))==new,'invalid edit')
    return struct.pack('<q',old).hex(),struct.pack('<q',new).hex()


def request(root,ops=None):
    x,y=word(False,ops)
    return dict(path=str(path(root)),expected_sha256=OLD,tensor_name='q',
                edits=[dict(index=2,expected_hex=x,replacement_hex=y)])


def manifest(root,token,patch=None,ops=None):
    rev=patch is not None
    x,y=word(rev,ops)
    src=inventory(root)/patch/FILE if rev else path(root)
    return dict(schema='hepta.weight.native-artifact.v1',artifact_id=token,kind='restore' if rev else 'patch',
            source_path=str(src),source_sha256=NEW if rev else OLD,target_sha256=OLD if rev else NEW,
            patch=dict(tensor_name='q',dtype='F64',tensor_file_offset=64,tensor_byte_length=32,
                     source_size_bytes=96,changes=[dict(index=2,file_offset=80,expected_hex=x,replacement_hex=y)]),
            parent_artifact_id=patch,changed_bytes=2,no_op=False)


def receipt(rec,root,patch=None):
    token=rec['artifact_id']
    require(ID.fullmatch(token),'handle')
    target=inventory(root)/token
    expected=dict(artifact_id=token,artifact_path=str(target/FILE),manifest_path=str(target/'manifest.json'),
                  sha256=OLD if patch else NEW,source_sha256=NEW if patch else OLD,
                  kind='restore' if patch else 'patch',production_eligible=False,source_modified=False,
                  behavior_evaluated=False,exact_no_op=False,byte_length=96,changed_bytes=2,reused=False,
                  schema='hepta.weight.native-artifact-receipt.v1')
    require(encode(rec)==encode(expected),'response identity')
    return token


def scan(root,ops):
    place=inventory(root)
    if not place.exists() and not place.is_symlink():
        return [],[]
    box(place,root)
    patches,restores=[],[]
    for sub in sorted(place.iterdir()):
        token=sub.name
        require(ID.fullmatch(token) and box(sub,root).is_dir(),'unexpected artifact entry')
        require({f.name for f in sub.iterdir()}=={'manifest.json',FILE},'partial artifact')
        meta=decode(read(sub/'manifest.json',root))
        rev=meta['kind']=='restore'
        parent=meta['parent_artifact_id']
        require((ID.fullmatch(parent) if rev else parent is None),'artifact parent')
        expected=manifest(root,token,parent,ops)
        require(encode(meta)==encode(expected),'manifest identity')
        raw=read(sub/FILE,root)
        require(ops.equal(sha(raw),expected['target_sha256']) and raw==(A if rev else B),'artifact bytes')
        if rev:
            restores.append((token,parent))
        else:
            patches.append(token)
    return patches,restores


class Ledger:
    def __init__(self,root,ops):
        self.root=root
        self.ops=ops
        self.folder=root/'journal'
        self.entries=[]
        self.plan=intent(root)
        self.phase=0
        self.patch=None
        self.back=None

    def expected(self,phase,token):
        require(self.ops('edge',self.phase,phase)==phase and 1<=phase<=8,'journal order')
        if phase in (3,6):
            require(isinstance(token,str) and ID.fullmatch(token),'journal handle')
        else:
            require(token is None,'unexpected token')
        head=self.entries[-1] if self.entries else self.plan
        return dict(phase=phase,token=token,previous=sha(encode(head)),plan=self.plan if phase==1 else None)

    def accept(self,row):
        self.entries.append(row)
        self.phase=row['phase']
        if self.phase==3:
            self.patch=row['token']
        if self.phase==6:
            self.back=row['token']

    def append(self,phase,token=None,hook=lambda:None):
        rec=self.expected(phase,token)
        save(self.folder/f'{len(self.entries):02d}.json',encode(rec),hook)
        self.accept(rec)

    def load(self):
        box(self.folder,self.root)
        for src in sorted(self.folder.iterdir()):
            if re.fullmatch(r'\.draft-[A-Za-z0-9_-]+',src.name):
                # A staged file is never a committed fact.
                require(box(src,self.root).is_file(),'draft type')
                continue
            require(src.name==f'{len(self.entries):02d}.json','gap')
            original=read(src,self.root)
            row=decode(original)
            expected=self.expected(row['phase'],row['token'])
            require(original==encode(expected),'journal binding')
            self.accept(row)
        require(bool(self.entries),'no durable intent')

    def inspect(self):
        source=chain=disk=trusted=1
        observed=[[],[]]
        try:
            parent=read(path(self.root),self.root)
            source=int(self.ops.equal(sha(parent),OLD) and parent==A)
        except (OSError,ValueError):
            source=0
        try:
            self.load()
        except (OSError,ValueError,TypeError,KeyError):
            chain=0
        try:
            observed=scan(self.root,self.ops)
        except (OSError,ValueError,TypeError,KeyError):
            disk=0
        p,r=observed
        self.found_patch=p[0] if len(p)==1 else None
        self.found_back=r[0][0] if len(r)==1 else None
        if self.patch is not None and self.patch!=self.found_patch:
            trusted=0
        if self.back is not None and self.back!=self.found_back:
            trusted=0
        if any(k!=self.found_patch for token,k in r):
            trusted=0
        approved=int((self.root/'intent.sha').read_bytes()==sha(encode(self.plan)).encode())
        blocked=int((self.root/'halt.json').exists())
        facts=[self.phase,len(p),len(r),source,chain,disk,trusted,approved,1,blocked]
        return self.ops('action',*facts),facts
