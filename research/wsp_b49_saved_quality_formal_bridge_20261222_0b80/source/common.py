"""Host custody/serialization only. This module contains no tensor arithmetic."""
import hashlib, json, os, stat, struct
from pathlib import Path

BASE = Path('/home/qian/HeptaWspRead49F64Bridge0b80V1')
ROOT = Path(__file__).resolve().parent
BRIDGE_ROOT = BASE / 'b49_saved_quality_bridge_v1'
if ROOT.parent != BRIDGE_ROOT or ROOT.name not in ('original_qp','exact_repair','slot_fault_qualification'):
    raise RuntimeError('fixed isolated bridge or exact fault-qualification root')
# The real launch.py separately permits only the first two case roots.
EVENT = 'wsp0b80-hia-b49-saved-quality-' + ROOT.name + '-v1'
CONFIG = BASE / 'runtime-config.json'
STATE = BASE / 'controller-state'
ARM = ROOT.name

def need(ok, message):
    if not ok: raise RuntimeError(message)

def sha(raw): return hashlib.sha256(raw).hexdigest()

def loads(raw):
    def unique(pairs):
        out = {}
        for key, value in pairs:
            need(key not in out, 'duplicate JSON key')
            out[key] = value
        return out
    def invalid(value): raise ValueError('nonfinite JSON')
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)

def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)+'\n').encode()

def read_regular(path, limit=8*1024*1024):
    path = Path(path)
    need(path.resolve() == path, 'symlink path refused')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, 'independent regular file required')
        need(0 <= before.st_size <= limit, 'read byte limit')
        chunks=[]; count=0
        while True:
            raw=os.read(fd,min(65536,limit-count+1))
            if not raw: break
            count+=len(raw);need(count<=limit,'read growth limit');chunks.append(raw)
        after=os.fstat(fd)
        need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
             (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns), 'file changed during read')
        return b''.join(chunks)
    finally: os.close(fd)

def pin(raw): return {'bytes':len(raw),'sha256':sha(raw)}

def checked_file(path, identity):
    raw=read_regular(path,max(identity['bytes'],1))
    need(pin(raw)=={k:identity[k] for k in ('bytes','sha256')}, 'file identity mismatch: '+str(path))
    return raw

class Writer:
    """All Python output has a pre-write 4 MiB aggregate reservation."""
    def __init__(self, root):
        self.root=Path(root); self.total=0; self.sizes={}
    def path(self,name):
        p=Path(name);need(not p.is_absolute() and '..' not in p.parts and name!='', 'output path')
        return self.root/p
    def reserve(self,name,n):
        need(type(n) is int and n>=0,'output length')
        size=self.sizes.get(name,0)+n
        need(size<=2*1024*1024 and self.total+n<=4*1024*1024,'Python output reservation exceeded')
        self.sizes[name]=size;self.total+=n
    def put(self,name,raw):
        self.reserve(name,len(raw));p=self.path(name);p.parent.mkdir(parents=True,exist_ok=True)
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:
            view=memoryview(raw)
            while view:
                n=os.write(fd,view);need(n>0,'short write');view=view[n:]
            os.fsync(fd)
        finally:os.close(fd)
        need(read_regular(p,2*1024*1024)==raw,'output full readback mismatch')
        return pin(raw)
    def obj(self,name,value):return self.put(name,encoded(value))
    def append(self,name,raw):
        self.reserve(name,len(raw));p=self.path(name)
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_APPEND|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:
            view=memoryview(raw)
            while view:
                n=os.write(fd,view);need(n>0,'short append');view=view[n:]
            os.fsync(fd)
        finally:os.close(fd)
    def fsync_root(self):
        for directory in (self.root,self.root.parent):
            fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
            try:os.fsync(fd)
            finally:os.close(fd)

def words(raw):
    need(len(raw)==1568,'body must contain 196 binary64 words')
    return struct.unpack('<196Q',raw)

def body_to_payload(body):
    need(len(body)==1568,'BODY196 W2 then b2 layout')
    return body

def payload_to_body(payload):
    need(len(payload)==1568,'BODY196 W2 then b2 layout')
    return payload

def parse_view(raw):
    need(len(raw)>=8,'short safetensors')
    n=int.from_bytes(raw[:8],'little');need(0<n<=8192 and n%8==0 and len(raw)==8+n+1568,'header bounds')
    header=loads(raw[8:8+n]);need(set(header)=={'__metadata__','network.w2','network.b2'},'tensor names')
    need(header['network.w2']=={'dtype':'F64','shape':[4,48],'data_offsets':[0,1536]},'W2 descriptor')
    need(header['network.b2']=={'dtype':'F64','shape':[4],'data_offsets':[1536,1568]},'b2 descriptor')
    return header,8+n,raw[8+n:]

def make_view(header_prefix,body):
    raw=header_prefix+body_to_payload(body);parse_view(raw);return raw

def pack_wire(current,expected,edits):
    need(len(current)==len(expected)==196 and len(edits)==49,'fixed actual bridge dimensions')
    return struct.pack('<8Q',int.from_bytes(b'HPWORD49','little'),1,196,49,64,0,0,0)+struct.pack('<392Q',*current,*expected)+b''.join(struct.pack('<3Q',*e) for e in edits)

def desired_edits(parent,candidate):
    a,b=words(parent),words(candidate)
    edits=[(i,x,y) for i,(x,y) in enumerate(zip(a,b)) if x!=y]
    need([e[0] for e in edits]==list(range(144,192))+[195],'edit set escaped original B49 mutable49')
    return edits

def mcp_edits_from_native(parent_body,native_body):
    """Replacement bytes can only enter here through the actual native output."""
    desired_edits(parent_body,native_body)
    out={}
    for name, indices, body_indices in (
        ('network.w2',range(144,192),range(144,192)),('network.b2',[3],[195])):
        out[name]=[{'index':i,'expected_hex':parent_body[8*j:8*j+8].hex(),
                    'replacement_hex':native_body[8*j:8*j+8].hex()}
                   for i,j in zip(indices,body_indices)]
    return out
