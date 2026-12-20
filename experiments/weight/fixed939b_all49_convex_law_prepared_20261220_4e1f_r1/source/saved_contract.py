"""Stable saved-input contract; no scientific work on import."""
from pathlib import Path
from fractions import Fraction as F
import ast, fractions, gzip, hashlib, io, json, math, os, stat, struct, sys, time, zipfile

EVENT='wsp4e1f-fixed939b-all49-convex-law-posthoc-v1'
ARMS=('candidate_939b','r3','f32_576')
PAIRS=(('candidate_939b','r3'),('candidate_939b','f32_576'))
EXPECTED_MODELS={
 'candidate_939b':'939b31f355c84f9ec7ab25ab64572f0f62a2737e6295526b6e59968f9ef00aff',
 'r3':'90bfccc4a25c7facf56fa960f6cd613ee994602a7ed7cc97b3e9ec8ea80b1aff',
 'f32_576':'57645267cdc92df5504804a9bfde44fe4debc46688fd70a45c58b8c591624156'}
SCIENCE={'worlds':49,'states':20592,'old_worlds':33,'old_states':13452,
 'fresh_exposed_worlds':16,'fresh_exposed_states':7140,
 'polynomial_DP_passes':147,'polynomial_state_updates':61776,
 'endpoint_equalities':123552,'comparison_polynomials':41184,
 'saved_forward_containers':147,'embedded_mask_containers':81,'legacy_world_mask_only_containers':66,
 'law_graphs':98,'all_action_edges':44694,
 'root_comparisons_subset':98,'max_degree':7,'max_subdivision_depth':12,
 'Actor_calls':0,'scalar_value_DP_calls':0,'occupancy_DP_calls':0,
 'optimizer_calls':0,'RNG_calls':0,'new_worlds':0,'new_candidates':0}
RESOURCES={'worker_CPU_soft_seconds':180,'worker_CPU_hard_seconds':181,
 'wall_seconds':240,'address_space_bytes':1073741824,'periodic_RSS_bytes':805306368,
 'output_bytes':134217728,'log_bytes':1048576,'minimum_free_bytes':2147483648,
 'worker_affinity':[0],'output_reserve_bytes':1048576}

def need(ok,message):
    if not ok:raise ValueError(message)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def canonical(value):
    def encode(x):
        if type(x) is F:return str(x)
        raise TypeError(type(x).__name__)
    return (json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':'),
                       allow_nan=False,default=encode)+'\n').encode()

def parse(raw):
    def pairs(items):
        out={}
        for k,v in items:
            need(k not in out,'duplicate JSON key');out[k]=v
        return out
    def bad(x):raise ValueError('nonfinite JSON '+x)
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=bad)

def read_pin(pin,cap=64*1024**2):
    need(type(pin) is dict and type(pin['bytes']) is int and 0<=pin['bytes']<=cap,'bounded pinned extent')
    p=Path(pin['path']);need(p.is_absolute(),'absolute pinned path')
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size==pin['bytes'],'regular single-link input')
        with os.fdopen(fd,'rb',closefd=False) as f:raw=f.read(pin['bytes']+1)
        b,c=os.fstat(fd),os.stat(p,follow_symlinks=False)
        fields=('st_dev','st_ino','st_size','st_mode','st_nlink','st_mtime_ns','st_ctime_ns')
        need(all(getattr(a,k)==getattr(b,k)==getattr(c,k) for k in fields),'stable full file/path version')
    finally:os.close(fd)
    need(len(raw)==pin['bytes'] and sha(raw)==pin['sha256'],'complete input SHA identity')
    return raw

def read_json(pin,expanded_cap=64*1024**2):
    raw=read_pin(pin)
    if pin['path'].endswith('.gz'):
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:raw=f.read(expanded_cap+1)
        need(len(raw)<=expanded_cap,'expanded JSON limit')
    return parse(raw)

def pin_of(path):
    p=Path(path);raw=p.read_bytes()
    pin={'path':str(p.absolute()),'bytes':len(raw),'sha256':sha(raw)}
    need(read_pin(pin)==raw,'pin capture stable and regular');return pin

def write_bytes(path,raw):
    p=Path(path);p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    pin={'path':str(p.absolute()),'bytes':len(raw),'sha256':sha(raw)}
    need(read_pin(pin,cap=max(64*1024**2,len(raw)))==raw,'create-only full output readback')
    return pin

def write_json(path,value):return write_bytes(path,canonical(value))

def fraction_string(value):
    need(type(value) is str and len(value)<=16384,'saved exact Fraction string')
    f=F(value);need(str(f)==value,'canonical reduced saved Fraction');return f

def coefficient_words(poly):return [[hex(v.numerator),hex(v.denominator)] for v in poly]

def _npy(raw,descriptor,shape):
    need(raw[:6]==b'\x93NUMPY','NPY magic');version=tuple(raw[6:8])
    need(version in ((1,0),(2,0)),'bounded NPY version')
    offset=10 if version==(1,0) else 12
    size=int.from_bytes(raw[8:offset],'little')
    need(size<=4096 and offset+size<=len(raw),'bounded NPY header')
    h=ast.literal_eval(raw[offset:offset+size].decode('latin1'))
    need(h=={'descr':descriptor,'fortran_order':False,'shape':shape},'exact NPY schema')
    fmt,width={'<i8':('<q',8),'|b1':('?',1)}[descriptor];payload=raw[offset+size:]
    need(len(payload)==math.prod(shape)*width,'complete NPY payload')
    if descriptor=='|b1':need(all(x in (0,1) for x in payload),'canonical saved bool words')
    return tuple(row[0] for row in struct.iter_unpack(fmt,payload))

def saved_actions(pin,n,masks,schema='seven_with_masks'):
    raw=read_pin(pin)
    need(schema in ('seven_with_masks','legacy_six_world_masks'),'predeclared saved forward schema')
    names={'q.npy','actions.npy','belief.npy','logit.npy','mass.npy','bank.npy'}
    if schema=='seven_with_masks':names.add('legal_masks.npy')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        actual=z.namelist()
        need(len(actual)==len(set(actual)) and set(actual)==names,'complete explicitly declared Actor NPZ schema')
        need(all(not z.getinfo(k).flag_bits&1 for k in actual),'unencrypted saved NPZ')
        need(sum(z.getinfo(k).file_size for k in actual)<=8*1024**2,'expanded NPZ limit')
        actions=_npy(z.read('actions.npy'),'<i8',(n,))
        stored=_npy(z.read('legal_masks.npy'),'|b1',(n,6)) if schema=='seven_with_masks' else None
    need(len(masks)==n,'saved mask count')
    for i,a in enumerate(actions):
        need(type(masks[i]) is list and len(masks[i])==6 and all(type(v) is bool for v in masks[i]),'six boolean mask words')
        if stored is not None:need(tuple(masks[i])==stored[i*6:(i+1)*6],'saved original action-mask binding')
        need(type(a) is int and 0<=a<6 and masks[i][a],'saved legal selected action')
    return list(actions)

def verify_profile(pin,enforce_worker_affinity=False):
    p=read_json(pin)
    need(sys.version==p['python_version'],'actual Python version')
    need(str(Path(sys.executable).resolve(strict=True))==p['python_executable']['path'],'actual resolved interpreter')
    need(str(Path(fractions.__file__).resolve(strict=True))==p['fractions_module']['path'],'actual Fraction implementation')
    for k in ('python_executable','fractions_module'):read_pin(p[k])
    if enforce_worker_affinity:need(sorted(os.sched_getaffinity(0))==RESOURCES['worker_affinity'],'fixed CPU affinity')
    return {'profile_sha256':pin['sha256'],'named_runtime_files_verified':2,
            'scope':p['scope'],'actual_affinity':sorted(os.sched_getaffinity(0))}

def bind_all(p):
    for k in ('catalog_pin','runtime_profile_pin','method_pin','artificial_test_pin',
              'retained_math_qualification_pin','origin_receipt_pin'):read_pin(p[k])
    source,inputs=read_json(p['source_manifest_pin']),read_json(p['input_manifest_pin']);seen={}
    for mapping in (source['files'],inputs['files']):
        for pin in mapping.values():
            if pin['path'] in seen:need(seen[pin['path']]==pin,'one physical dependency identity')
            else:read_pin(pin);seen[pin['path']]=pin
    return {'sources':len(source['files']),'logical_inputs':len(inputs['files']),
            'unique_files':len(seen),'unique_bytes':sum(v['bytes'] for v in seen.values()),'all_SHA_verified':True}

def load_protocol(path,expected_sha):
    raw=Path(path).read_bytes();need(len(raw)<=256*1024 and sha(raw)==expected_sha,'frozen protocol SHA')
    p=parse(raw)
    need(p['event_key']==EVENT and p['status']=='FROZEN_APPROVED' and p['automatic_retry'] is False,'released single event')
    need(p['science']==SCIENCE and p['resources']==RESOURCES,'frozen extent/resources')
    need(p['arms']==list(ARMS) and p['contrasts']==[list(x) for x in PAIRS],'fixed policies/contrasts')
    r=read_json(p['root_release_pin']);draft=dict(p,status='PREPARED_NOT_RELEASED',root_release_pin=None)
    need(r['event_key']==EVENT and r['status']=='APPROVED_ONCE' and r['draft_sha256']==sha(canonical(draft)),
         'root binds only two permitted release changes')
    sources=read_json(p['source_manifest_pin'])['files']
    for pin in sources.values():read_pin(pin)
    need(str(Path(__file__).resolve())==sources['saved_contract.py']['path'],'actual support origin')
    tests=read_json(p['artificial_test_pin'])
    need(tests['status']=='PASSED' and tests['real_world_scientific_calls']==0,'synthetic contract qualification')
    for name,digest in tests['source_sha256'].items():need(sources[name]['sha256']==digest,'qualified source identity')
    old=read_json(p['origin_receipt_pin'])
    for name in ('polynomial_core.py','fixed_value_core.py'):
        need(sources[name]['sha256']==old['retained_source_sha256'][name],'unchanged qualified mathematics')
    need(read_json(p['retained_math_qualification_pin'])['status']=='PASSED','retained nine artificial cases')
    return p

def install_parent_guard(parent):
    import ctypes,signal
    need(parent>1 and os.getppid()==parent,'exact living owner parent')
    libc=ctypes.CDLL(None,use_errno=True)
    need(libc.prctl(1,signal.SIGKILL,0,0,0)==0,'PR_SET_PDEATHSIG')
    need(os.getppid()==parent,'parent survived guard setup')
    return {'parent_pid':parent,'pdeathsig':'SIGKILL'}

def output_extent(root,cap):
    total,files=0,0
    if Path(root).exists():
        for p in Path(root).rglob('*'):
            s=p.lstat();need(stat.S_ISREG(s.st_mode) or stat.S_ISDIR(s.st_mode),'regular output or directory')
            if stat.S_ISREG(s.st_mode):
                need(s.st_nlink==1,'single-link output');total+=s.st_size;files+=1
    need(total<=cap,'complete output cap');return {'files':files,'bytes':total}

class Budget:
    def __init__(self,wall,cpu):self.wall,self.cpu=wall,cpu
    def check(self):
        need(time.monotonic()-self.wall<RESOURCES['wall_seconds']-3,'worker wall cap')
        need(time.process_time()-self.cpu<RESOURCES['worker_CPU_soft_seconds']-3,'worker CPU cap')

class Evidence:
    def __init__(self,root):
        self.root=Path(root);need(not self.root.exists(),'fresh output root only')
        self.root.mkdir(parents=True);self.files={};self.total=0
    def raw(self,relative,raw,final=False):
        need(not Path(relative).is_absolute() and '..' not in Path(relative).parts,'relative evidence path')
        reserve=0 if final else RESOURCES['output_reserve_bytes']
        need(self.total+len(raw)<=RESOURCES['output_bytes']-reserve,'incremental evidence cap')
        pin=write_bytes(self.root/relative,raw);self.files[relative]=pin;self.total+=len(raw);return pin
    def save(self,relative,value,final=False):return self.raw(relative,canonical(value),final)
    def compressed(self,relative,value):return self.raw(relative,gzip.compress(canonical(value),mtime=0))
