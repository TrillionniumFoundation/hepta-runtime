"""Reconstruct frozen transfer bytes from pinned existing sources; never execute them."""
from pathlib import Path
import base64,hashlib,io,json,os,resource,signal,stat,sys,time,zipfile
resource.setrlimit(resource.RLIMIT_CPU,(5,5))
resource.setrlimit(resource.RLIMIT_AS,(134217728,134217728))
resource.setrlimit(resource.RLIMIT_FSIZE,(2097152,2097152));signal.alarm(30)
def need(x,s):
    if not x:raise ValueError(s)
def sha(b):return hashlib.sha256(b).hexdigest()
def read(path,pin):
    p=Path(path);need(p.is_absolute() and p.resolve()==p,'ordinary original source')
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size==pin['bytes'],'source extent')
        b=b''
        while len(b)<a.st_size:
            piece=os.read(fd,min(65536,a.st_size-len(b)));need(piece,'complete source');b+=piece
        c=os.fstat(fd)
        need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(c.st_dev,c.st_ino,c.st_size,c.st_mtime_ns,c.st_ctime_ns),'stable source')
        need(sha(b)==pin['sha256'],'source SHA');return b
    finally:os.close(fd)
def publish(path,raw):
    p=Path(path);pin={'bytes':len(raw),'sha256':sha(raw)}
    if p.exists():read(p,pin);return {**pin,'path':str(p),'already_identical':True}
    tmp=p.with_name(p.name+'.source-reconstruct-v1.partial')
    with tmp.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    os.link(tmp,p);tmp.unlink();read(p,pin)
    return {**pin,'path':str(p),'already_identical':False}
need(len(sys.argv)==3,'packet base64 and SHA')
packet=base64.b64decode(sys.argv[1],validate=True);need(len(packet)<=96000 and sha(packet)==sys.argv[2],'frozen small transfer packet')
with zipfile.ZipFile(io.BytesIO(packet)) as z:
    spec=json.loads(z.read('TRANSFER_SPEC.json'));contents={}
    for pin in spec['members']:
        name=pin['path']
        if name in spec['reuse']:raw=read(spec['reuse'][name],pin)
        else:raw=z.read(name)
        need((len(raw),sha(raw))==(pin['bytes'],pin['sha256']),'complete original member '+name);contents[name]=raw
buffer=io.BytesIO()
with zipfile.ZipFile(buffer,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
    for name in sorted(contents):
        info=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o600<<16
        z.writestr(info,contents[name])
raw=buffer.getvalue();need((len(raw),sha(raw))==(spec['bundle']['bytes'],spec['bundle']['sha256']),'original ZIP byte identity')
results=[publish(spec['deployment_path'],contents['deploy_once.py']),publish(spec['bundle']['remote_path'],raw)]
print(json.dumps({'schema':'hepta.gamma34.source-only-transfer.v1','passed':True,'outputs':results,
    'source_packet_sha256':sha(packet),'reused_original_members':len(spec['reuse']),
    'native_calls':0,'science_launches':0,'source_functions_executed':0,'compile_calls':0,
    'CPU_seconds':time.process_time(),'maxrss_KiB':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss},sort_keys=True),flush=True)
