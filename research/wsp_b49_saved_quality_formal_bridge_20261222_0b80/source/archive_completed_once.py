"""Bounded byte-only archive of two completed transactions; no payload execution."""
import hashlib,io,json,os,resource,signal,stat,sys,time,zipfile
from pathlib import Path
BASE=Path('/home/qian/HeptaWspRead49F64Bridge0b80V1')
ROOT=BASE/'b49_saved_quality_bridge_v1';OUT=ROOT/'delivery_v1'
CASES={
 'original_qp':('a0375cab3ef7f7618cb67468d93e114a2fae17c23d2c74be05f0db84ca06c40e','635761bb8ea7a2d0abbbd964808abc97e824439974703d4bcfc031b7490864da'),
 'exact_repair':('664273ba01e203a078cdb3f813eb58bcb28fcf468b0ee5a0c5dfdc54f634dd33','ec6c38d7b16a052c5291895da2429717008a320821fd3ad7c33c02f9f14ec6f4')}
def need(v,m):
    if not v:raise RuntimeError(m)
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def encode(v):return (json.dumps(v,sort_keys=True,separators=(',',':'))+'\n').encode()
def read(p,cap=2<<20):
    need(p.resolve()==p,'symlink');fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and 0<=a.st_size<=cap,'read extent/type')
        with os.fdopen(fd,'rb',closefd=False) as f:b=f.read(cap+1)
        z=os.fstat(fd);need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns),'changed file')
        need(len(b)==a.st_size<=cap,'read length');return b
    finally:os.close(fd)
def put(p,b):
    need(len(b)<=2<<20,'output extent');fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        view=memoryview(b)
        while view:
            n=os.write(fd,view);need(n>0,'write');view=view[n:]
        os.fsync(fd)
    finally:os.close(fd)
    need(read(p)==b,'published bytes')
def sync():
    for p in (OUT,OUT.parent):
        fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
        try:os.fsync(fd)
        finally:os.close(fd)
def safe(name):
    p=Path(name);need(not p.is_absolute() and '..' not in p.parts and name not in ('','.','..'),'member path');return p
def main():
    started=time.monotonic();resource.setrlimit(resource.RLIMIT_CPU,(10,12));resource.setrlimit(resource.RLIMIT_AS,(256<<20,)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(2<<20,)*2);resource.setrlimit(resource.RLIMIT_NOFILE,(32,)*2)
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))});need(os.geteuid()==1000 and os.getpriority(os.PRIO_PROCESS,0)>=15,'operator')
    def stop(*_):raise TimeoutError('archive deadline')
    signal.signal(signal.SIGALRM,stop);signal.signal(signal.SIGTERM,stop);signal.alarm(15)
    source=read(Path(__file__).resolve(),16384)
    need(len(sys.argv)==3 and sys.argv[2]=='--archive-only' and pin(source)['sha256']==sys.argv[1],'source/invocation')
    put(OUT/'ARCHIVE_CLAIM.json',encode({'source_sha256':sys.argv[1],'only_saved_bytes':True}));sync()
    files={};manifest=[];total=0
    def add(name,path,wanted=None):
        nonlocal total
        safe(name);need(name not in files and len(files)<255,'duplicate/count');b=read(path)
        if wanted is not None:need(pin(b)=={k:wanted[k] for k in ('bytes','sha256')},'source pin')
        need(total+len(b)<=8<<20,'aggregate expanded bytes');total+=len(b);files[name]=b;manifest.append({'name':name,**pin(b)});return b
    add('archive_completed_once.py',Path(__file__).resolve(),pin(source))
    for case,(protocol_sha,manifest_sha) in CASES.items():
        d=ROOT/case;raw=add(case+'/PROTOCOL.json',d/'PROTOCOL.json');need(pin(raw)['sha256']==protocol_sha,'protocol')
        p=json.loads(raw);need(len(p['sources'])==7 and len(p['inputs'])==34,'input axis')
        for row in p['sources']+p['inputs']:add(case+'/'+row['path'],d/safe(row['path']),row)
        add(case+'/EXECUTION_CLAIM',d/'EXECUTION_CLAIM');add(case+'/SLOT_WRITER.lock',d/'SLOT_WRITER.lock')
        raw=add(case+'/output/OUTPUT_MANIFEST.json',d/'output/OUTPUT_MANIFEST.json');need(pin(raw)['sha256']==manifest_sha,'output manifest')
        rows=json.loads(raw);need(len(rows)==38,'fixed completed output count')
        for row in rows:add(case+'/output/'+row['name'],d/'output'/safe(row['name']),row)
        result=json.loads(files[case+'/output/RESULT.json']);need(result['passed'] is True and result['final_parent_bytes_restored'] is True,'original transaction completed')
        for sourcepath,identity in result['runtime_artifacts'].items():
            path=Path(sourcepath);rel=path.relative_to(BASE/'controller-state/weight-artifacts-v1')
            add(case+'/confirmed_runtime/'+str(rel),path,identity)
    q=ROOT/'slot_fault_qualification'
    raw=add('qualification/PROTOCOL.json',q/'PROTOCOL.json');need(pin(raw)['sha256']=='4d05c7c452c108f1f96ae58352fed98327ffa8298228b83a8903c39fd5b6fc14','qualification protocol')
    for name,identity in json.loads(raw)['sources'].items():add('qualification/'+name,q/name,identity)
    add('qualification/ONCE.claim',q/'ONCE.claim')
    for name in ('RESULT.json','HEAD.json','generation-0.safetensors','generation-1.safetensors','generation-2.safetensors'):
        add('qualification/output/'+name,q/'output'/name)
    body=encode({'files':manifest,'members':len(manifest),'expanded_bytes':total,'new_native_MCP_model_calls':0})
    need(len(body)<=65536,'manifest extent');files['ARCHIVE_MANIFEST.json']=body;stream=io.BytesIO()
    with zipfile.ZipFile(stream,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for name,b in sorted(files.items()):z.writestr(name,b)
    packed=stream.getvalue();need(len(packed)<=2<<20,'packed size')
    with zipfile.ZipFile(io.BytesIO(packed)) as z:need(z.testzip() is None and len(z.namelist())==len(files),'archive CRC')
    name='Hepta_B49_Saved_Quality_Formal_Bridge_20261222_0b80.remote.private.zip'
    put(OUT/name,packed);put(OUT/'ARCHIVE_MANIFEST.json',body);sync()
    result={'complete':True,'archive':{'path':str(OUT/name),**pin(packed)},'manifest':pin(body),'members':len(files),'expanded_bytes_including_manifest':total+len(body),'cpu_seconds':time.process_time(),'wall_seconds':time.monotonic()-started,'new_native_MCP_model_calls':0}
    put(OUT/'RESULT.json',encode(result));sync();print(json.dumps(result,sort_keys=True),flush=True)
    need(time.process_time()<=10 and time.monotonic()-started<15,'archive postflush budget')
if __name__=='__main__':main()
