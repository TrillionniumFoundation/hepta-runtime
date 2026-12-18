"""Create-only verified source installation, then the sole bounded launcher."""
from pathlib import Path
import hashlib,io,json,os,resource,runpy,signal,stat,sys,time,zipfile
START=time.monotonic();sys.dont_write_bytecode=True

def need(ok,message):
    if not ok:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def read(path,maximum):
    p=Path(path);need(p.is_absolute() and p.resolve()==p,'absolute ordinary source')
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=maximum,'bounded single-link source')
        raw=b''
        while len(raw)<=maximum:
            block=os.read(fd,min(65536,maximum+1-len(raw)))
            if not block:break
            raw+=block
        b=os.fstat(fd);keys=('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_nlink')
        need(all(getattr(a,k)==getattr(b,k) for k in keys) and len(raw)==a.st_size,'unchanged complete source');return raw
    finally:os.close(fd)
def write(path,raw):
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        view=memoryview(raw)
        while view:
            n=os.write(fd,view);need(n>0,'durable source write');view=view[n:]
        os.fsync(fd)
    finally:os.close(fd)

need(len(sys.argv)==4 and sys.flags.isolated==sys.flags.no_site==1,'ZIP, ZIP SHA, protocol SHA in isolated stdlib process')
# This same process later becomes the launcher. Its CPU includes installation.
# The child inherits70 before setting60; the parent lowers itself to10 only
# after Popen. The alarm includes deployment and remains active through runpy.
resource.setrlimit(resource.RLIMIT_CPU,(70,70))
resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
resource.setrlimit(resource.RLIMIT_FSIZE,(16777216,16777216))
signal.alarm(105)
signal.signal(signal.SIGPROF,signal.SIG_DFL)
signal.setitimer(signal.ITIMER_PROF,max(0.001,10-time.process_time()))
need(0 in os.sched_getaffinity(0),'CPU0 available');os.sched_setaffinity(0,{0})
bundle=read(sys.argv[1],1048576);need(sha(bundle)==sys.argv[2],'reviewed complete ZIP')
with zipfile.ZipFile(io.BytesIO(bundle)) as z:
    infos=z.infolist();names=z.namelist()
    need(len(names)==len(set(names))<=32,'bounded unique source members')
    need(all(not x.is_dir() and not Path(x.filename).is_absolute() and '..' not in Path(x.filename).parts
        and x.file_size<=1048576 and not x.flag_bits&1 and x.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED)
        for x in infos) and sum(x.file_size for x in infos)<=4<<20,'bounded ordinary source-only ZIP')
    manifest=json.loads(z.read('SOURCE_BUNDLE_MANIFEST.json'));records=manifest['files'];pins={x['path']:x for x in records}
    need(len(records)==len(pins) and set(names)==set(pins)|{'SOURCE_BUNDLE_MANIFEST.json'},'complete member manifest')
    contents={}
    for name,pin in pins.items():
        raw=z.read(name);need((len(raw),sha(raw))==(pin['bytes'],pin['sha256']),'member '+name);contents[name]=raw
    contents['SOURCE_BUNDLE_MANIFEST.json']=z.read('SOURCE_BUNDLE_MANIFEST.json')
raw=contents['PROTOCOL_FROZEN.json'];need(sha(raw)==sys.argv[3],'frozen exact protocol')
p=json.loads(raw)
need(p['schema']=='hepta.gamma34.saved71433_protocol.v1','saved gamma34 schema')
actual=read(str(Path(__file__).resolve()),65536)
need(contents['deploy_once.py']==actual and p['deployment']['sha256']==sha(actual),'actual reviewed deployment source')
root=Path(p['payload_root'])
need(str(root)=='/tmp/wsp601614-hia-gamma34-saved71433-payload-20261218-v1','single fixed payload identity')
need(p['source_root']==str(root/'source') and p['kernel_root']==str(root/'kernels'),'declared source layout')
need(p['execution_root']=='/tmp/wsp601614-hia-gamma34-saved71433-run-20261218-v1','single fixed execution identity')
need(os.statvfs('/tmp').f_bavail*os.statvfs('/tmp').f_frsize>=67108864,'64MiB installation disk gate')
root.mkdir(mode=0o700,exist_ok=False)
for name,data in contents.items():write(root/name,data)
receipt={'schema':'hepta.gamma34.saved71433_deployment.v1','protocol_sha256':sha(raw),
         'bundle_sha256':sha(bundle),'members':len(contents),'deployment_wall_seconds':time.monotonic()-START,
         'own_CPU_seconds_including_python_startup':time.process_time(),'outer_alarm_seconds':105,
         'parent_CPU_profile_timer_total_seconds':10,'inheritable_CPU_hard_seconds':70,
         'native_calls_before_launcher':0,'source_only_create_exclusive':True,'automatic_retry':False}
write(root/'DEPLOYMENT_RESULT.json',(json.dumps(receipt,sort_keys=True,separators=(',',':'))+'\n').encode())
need(time.monotonic()-START<10,'deployment leaves105-second outer window')
worker=root/'source/launch_once.py'
sys.argv=[str(worker),str(root/'PROTOCOL_FROZEN.json'),sha(raw)]
runpy.run_path(str(worker),run_name='__main__')
