"""Host custody/serialization only. This module contains no tensor arithmetic."""
import hashlib, json, os, stat, struct
from pathlib import Path

EVENT = 'wsp0b80-hia-read49-x230-formal-bridge-v1'
BASE = Path('/home/qian/HeptaWspRead49F64Bridge0b80V1')
ROOT = BASE / 'hia_read49_bridge_v1'
CONFIG = BASE / 'runtime-config.json'
STATE = BASE / 'controller-state'
ARM = 'minimum_norm_qp49'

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
    need(len(raw)==1568,'theta must contain 196 binary64 words')
    return struct.unpack('<196Q',raw)

def theta_to_payload(theta):
    # Pure byte permutation: four rows [48 W2 words, one bias] -> W2 then b2.
    need(len(theta)==1568,'theta layout')
    return b''.join(theta[392*r:392*r+384] for r in range(4))+b''.join(theta[392*r+384:392*r+392] for r in range(4))

def payload_to_theta(payload):
    need(len(payload)==1568,'payload layout')
    return b''.join(payload[384*r:384*(r+1)]+payload[1536+8*r:1544+8*r] for r in range(4))

def parse_view(raw):
    need(len(raw)>=8,'short safetensors')
    n=int.from_bytes(raw[:8],'little');need(0<n<=8192 and n%8==0 and len(raw)==8+n+1568,'header bounds')
    header=loads(raw[8:8+n]);need(set(header)=={'__metadata__','network.w2','network.b2'},'tensor names')
    need(header['network.w2']=={'dtype':'F64','shape':[4,48],'data_offsets':[0,1536]},'W2 descriptor')
    need(header['network.b2']=={'dtype':'F64','shape':[4],'data_offsets':[1536,1568]},'b2 descriptor')
    return header,8+n,raw[8+n:]

def make_view(header_prefix,theta):
    raw=header_prefix+theta_to_payload(theta);parse_view(raw);return raw

def pack_wire(current,expected,edits):
    need(len(current)==len(expected)==196 and len(edits)==49,'fixed actual bridge dimensions')
    return struct.pack('<8Q',int.from_bytes(b'HPWORD49','little'),1,196,49,64,0,0,0)+struct.pack('<392Q',*current,*expected)+b''.join(struct.pack('<3Q',*e) for e in edits)

def desired_edits(parent,candidate):
    a,b=words(parent),words(candidate)
    edits=[(i,x,y) for i,(x,y) in enumerate(zip(a,b)) if x!=y]
    need([e[0] for e in edits]==list(range(49,98)),'edit set escaped frozen READ49 row')
    return edits

def mcp_edits_from_native(parent_theta,native_theta):
    """Replacement bytes can only enter here through the actual native output."""
    desired_edits(parent_theta,native_theta)
    out={}
    for name, indices, theta_indices in (
        ('network.w2',range(48,96),range(49,97)),('network.b2',[1],[97])):
        out[name]=[{'index':i,'expected_hex':parent_theta[8*j:8*j+8].hex(),
                    'replacement_hex':native_theta[8*j:8*j+8].hex()}
                   for i,j in zip(indices,theta_indices)]
    return out

def saved_rejection(inputs, parent, candidate):
    """Bind a retained failed decision; no scientific evaluation is performed."""
    prior=loads(read_regular(inputs/'HIA_PRIOR_PROTOCOL.json'))
    ep=loads(read_regular(inputs/'EVALUATION_PROTOCOL.json'))
    imraw=read_regular(inputs/'EVALUATION_INPUT_MANIFEST.json');im=loads(imraw)
    need(pin(imraw)==ep['input_manifest']==prior['input_identity']['input_manifest'],'evaluation input identity')
    need(im['files']['v3/fit/direct_joint196/THETA.f64le']==pin(parent),'source parent binding')
    need(prior['input_identity']['parent']==pin(parent) and prior['input_identity']['candidate']==pin(candidate),'prior transaction binding')
    need({k:ep['all_parameters_sealed'][ARM]['parameters'][k] for k in ('bytes','sha256')}==pin(candidate),'frozen candidate binding')
    om=loads(read_regular(inputs/'EVALUATION_OUTPUT_MANIFEST.json'))
    for name,path in [('AGGREGATES.json','AGGREGATES.json'),('RESULT.json','EVALUATION_RESULT.json')]:
        matches=[x for x in om if x['name']==name];need(len(matches)==1,'ambiguous evaluation artifact')
        checked_file(inputs/path,matches[0])
    ev=loads(read_regular(inputs/'EVALUATION_RESULT.json'))
    need(ev['completed'] is True and ev['counts']['worlds']==305,'incomplete original evaluation')
    agg=loads(read_regular(inputs/'AGGREGATES.json'))['all']['arms'][ARM]
    reject=loads(read_regular(inputs/'SAVED_QUALITY_REJECTION.json'))
    need(reject['candidate']==pin(candidate) and reject['quality']==agg,'retained quality mismatch')
    need(reject['reasons']==['learned_mean_utility_not_improved','production_NDU_unqualified'],'unexpected retained decision')
    need(agg['production_NDU_qualified'] is False and agg['all_state_value_and_root_CVaR_nonregression_vs_e6_both_laws'] is False,'saved quality gate mismatch')
    return reject
