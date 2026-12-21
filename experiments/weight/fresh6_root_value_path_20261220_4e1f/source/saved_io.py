"""Pinned saved-array I/O; copied function bodies from completed attribution, no model execution."""
from pathlib import Path
from fractions import Fraction as F
import ast,gzip,hashlib,io,json,math,os,resource,struct,sys,time,zipfile
from interval_core import need
ROOT=Path(__file__).resolve().parents[1]
BOOT=time.monotonic()
C={"worlds_completed":0,"model_forwards":0,"Actor_calls":0,"head_calls":0,"value_DP_passes":0,"occupancy_DP_passes":0,"optimizer_calls":0,"scientific_RNG_calls":0,"new_weight_candidates":0,"saved_argmax_checks":0,"changed_action_states":0,"unchanged_endpoint_winner_lemmas":0,"stable_terminal_score_rows":0,"gzip_reads":0,"NPZ_reads":0,"input_reads":0,"input_bytes":0,"output_bytes":0}

def sha(b):return hashlib.sha256(b).hexdigest()


def encode(x):
    if isinstance(x,F):return {'n':hex(x.numerator),'d':hex(x.denominator),'display':float(x)}
    if isinstance(x,dict):return {k:encode(v) for k,v in x.items()}
    if isinstance(x,(list,tuple)):return [encode(v) for v in x]
    return x


def canonical(x):return (json.dumps(encode(x),sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()


def read_pin(pin):
    f=ROOT/pin['path'];s=f.lstat();need(f.is_file() and not f.is_symlink() and s.st_size<=16*1024**2,'bounded fixed input')
    b=f.read_bytes();C['input_reads']+=1;C['input_bytes']+=len(b)
    need(len(b)==pin['bytes'] and sha(b)==pin['sha256'],'fixed input identity '+pin['path'])
    need(s.st_ino==f.stat().st_ino and s.st_mtime_ns==f.stat().st_mtime_ns,'stable read')
    return b


def save(name,x,compressed=False):
    b=canonical(x)
    if compressed:b=gzip.compress(b,compresslevel=3,mtime=0)
    need(len(b)<=8*1024**2 and C['output_bytes']+len(b)<=128*1024**2,'bounded evidence')
    f=ROOT/'run'/name;f.parent.mkdir(parents=True,exist_ok=True)
    with f.open('xb') as h:h.write(b);h.flush();os.fsync(h.fileno())
    C['output_bytes']+=len(b)


def unpack_gzip(b):
    C['gzip_reads']+=1
    with gzip.GzipFile(fileobj=io.BytesIO(b)) as g:r=g.read(16*1024**2+1)
    need(len(r)<=16*1024**2,'bounded decoded saved JSON')
    return json.loads(r)


def npy(b,kind,shape):
    need(b[:6]==b'\x93NUMPY' and b[6:8] in (b'\x01\x00',b'\x02\x00'),'simple NPY version')
    off=10 if b[6]==1 else 12;size=struct.unpack('<H' if off==10 else '<I',b[8:off])[0]
    need(size<=4096,'bounded literal header');h=ast.literal_eval(b[off:off+size].decode('ascii'))
    need(h=={'descr':kind,'fortran_order':False,'shape':shape},'exact saved array schema')
    count=math.prod(shape);code={'<f8':'d','<i8':'q','|b1':'B'}[kind];unit={'d':8,'q':8,'B':1}[code]
    payload=b[off+size:];need(len(payload)==count*unit,'array payload extent')
    return struct.unpack('<'+str(count)+code,payload)


def saved_forward(raw,n,masks):
    C['NPZ_reads']+=1
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        need(len(z.infolist())==7 and sum(x.file_size for x in z.infolist())<=8*1024**2,'saved NPZ closure')
        actions=npy(z.read('actions.npy'),'<i8',(n,));flat=npy(z.read('q.npy'),'<f8',(n,6));mask=npy(z.read('legal_masks.npy'),'|b1',(n,6))
    need(all(math.isfinite(x) for x in flat),'finite saved Q')
    q=[flat[i*6:i*6+6] for i in range(n)]
    need(list(mask)==[int(v) for row in masks for v in row],'same saved legality')
    for i,a in enumerate(actions):
        selected=max((j for j in range(6) if masks[i][j]),key=lambda j:q[i][j])
        need(a==selected,'saved first legal argmax');C['saved_argmax_checks']+=1
    return list(actions),q


def budget():
    need(time.monotonic()-BOOT<=300,'worker wall cap')
    need(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024<=1024**3,'observed RSS cap')

