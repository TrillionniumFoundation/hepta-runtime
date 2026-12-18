"""Exact source copy and isolated formatting only; no compilation or model call."""
from pathlib import Path
import hashlib,io,json,os,resource,signal,stat,subprocess,sys,time,traceback,zipfile
START=time.monotonic()
def need(ok,label):
    if not ok:raise ValueError(label)
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(v):return (json.dumps(v,sort_keys=True,indent=2)+'\n').encode()
def read(path,cap=32<<20):
    need(path.is_absolute() and path.resolve()==path,'canonical source')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=cap,'bounded source')
        chunks=[];n=0
        while True:
            b=os.read(fd,65536)
            if not b:break
            n+=len(b);need(n<=cap,'read cap');chunks.append(b)
        z=os.fstat(fd);need(all(getattr(a,k)==getattr(z,k) for k in ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_nlink')),'stable source')
        return b''.join(chunks)
    finally:os.close(fd)
def write(path,b):
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    with path.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
BOOTSTRAP="""import ctypes,os,signal,sys
parent=int(sys.argv[1]);libc=ctypes.CDLL(None,use_errno=True)
if libc.prctl(1,signal.SIGKILL,0,0,0)!=0:raise OSError(ctypes.get_errno(),'PDEATHSIG')
if os.getppid()!=parent:raise RuntimeError('parent exited')
os.execv(sys.argv[2],sys.argv[2:])
"""

def main():
    raw=read(Path(sys.argv[1]),65536);expected=sys.argv[2];need(sha(raw)==expected,'protocol SHA')
    p=json.loads(raw);run=Path(p['root']);run.mkdir(mode=0o700,exist_ok=False)
    resource.setrlimit(resource.RLIMIT_CPU,(30,30));resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
    resource.setrlimit(resource.RLIMIT_FSIZE,(33554432,33554432));os.sched_setaffinity(0,{0})
    child=None;result={};passed=False;error=None
    try:
        bundle=read(Path(p['bundle_path']),1048576);need(sha(bundle)==p['bundle_sha256'],'overlay ZIP SHA')
        with zipfile.ZipFile(io.BytesIO(bundle)) as z:
            names=z.namelist();need(set(names)=={x['path'] for x in p['overlay_files']}|{'ORIGINAL_SOURCE_MANIFEST.json'} and len(names)==9,'exact nine entries')
            old_raw=z.read('ORIGINAL_SOURCE_MANIFEST.json');need(sha(old_raw)==p['base_manifest_sha256'],'tested source manifest')
            old=json.loads(old_raw);need(len(old['all_source_files'])==669 and sum(x['bytes'] for x in old['all_source_files'])==17882650,'base extent')
            overlay={}
            for pin in p['overlay_files']:
                b=z.read(pin['path']);need((len(b),sha(b))==(pin['bytes'],pin['sha256']),'overlay pin');overlay[pin['path']]=b
        oldroot=Path(p['base_source_root']);dest=run/'runtime';dest.mkdir(mode=0o700);before={}
        for pin in old['all_source_files']:
            rel=Path(pin['path']);need(not rel.is_absolute() and '..' not in rel.parts,'contained baseline')
            b=read(oldroot/rel);need((len(b),sha(b))==(pin['bytes'],pin['sha256']),'old source unchanged')
            b=overlay.get(str(rel),b);write(dest/rel,b);before[str(rel)]={'path':str(rel),'bytes':len(b),'sha256':sha(b)}
        for rel,b in overlay.items():
            if rel not in before:write(dest/rel,b);before[rel]={'path':rel,'bytes':len(b),'sha256':sha(b)}
        need(len(before)==674 and sum(x['bytes'] for x in before.values())<19<<20,'new source extent')
        write(run/'BASE_SOURCE_MANIFEST.json',old_raw);write(run/'PROTOCOL_FROZEN.json',raw)
        write(run/'BEFORE_FORMAT_MANIFEST.json',enc({'files':list(before.values()),'new_compile':0,'new_tests':0,'new_native':0}))
        tool=p['rustfmt'];binary=read(Path(tool['path']));need((len(binary),sha(binary))==(tool['bytes'],tool['sha256']),'pinned rustfmt')
        command=[tool['path'],'--edition','2021','--config-path',str(dest/'rustfmt.toml'),
            str(dest/'src/mcp/server.rs'),str(dest/'src/mcp/runtime/config.rs'),str(dest/'src/mcp/weight_artifact_cohort.rs')]
        env={k:v for k,v in os.environ.items() if not k.startswith(('RUST','CARGO','HEPTA_HIA_'))};env['PATH']='/usr/bin:/bin';env['CARGO_NET_OFFLINE']='true'
        with (run/'rustfmt.stdout').open('xb') as stdout,(run/'rustfmt.stderr').open('xb') as stderr:
            child=subprocess.Popen(['/usr/bin/python3.12','-I','-S','-c',BOOTSTRAP,str(os.getpid()),*command],cwd=dest,env=env,stdout=stdout,stderr=stderr,start_new_session=True)
            resource.setrlimit(resource.RLIMIT_CPU,(10,10))
            code=child.wait(timeout=max(.001,85-(time.monotonic()-START)));need(code==0,'single formatter completed')
        after=[];changed=[]
        for rel,prior in sorted(before.items()):
            b=read(dest/rel);row={'path':rel,'bytes':len(b),'sha256':sha(b)};after.append(row)
            if row!=prior:changed.append(rel)
        need(set(changed)<=set(overlay),'formatter changed only task overlay')
        for pin in old['all_source_files']:need(sha(read(oldroot/pin['path']))==pin['sha256'],'old source unchanged after format')
        need(sha(read(Path(tool['path'])))==tool['sha256'],'formatter unchanged')
        manifest={'schema':'hepta.saved-head-consumer.formatted-source-closure.v1','base_manifest_sha256':p['base_manifest_sha256'],
            'base_git_commit':p['base_git_commit'],'all_source_files':after,'format_changed_paths':changed,
            'original_669_unchanged':True,'new_compile':0,'new_tests':0,'new_native':0,'new_Actor':0}
        write(run/'FORMATTED_SOURCE_MANIFEST.json',enc(manifest));returned={'FORMATTED_SOURCE_MANIFEST.json':enc(manifest)}
        for rel in overlay:returned[rel]=read(dest/rel)
        archive=run/'FORMATTED_OVERLAY.zip'
        with archive.open('xb') as out:
            with zipfile.ZipFile(out,'w',compression=zipfile.ZIP_DEFLATED) as z:
                for name,b in sorted(returned.items()):z.writestr(name,b)
            out.flush();os.fsync(out.fileno())
        with zipfile.ZipFile(archive) as z:need(all(z.read(k)==b for k,b in returned.items()),'archive roundtrip')
        passed=True;result={'source_files':len(after),'source_bytes':sum(x['bytes'] for x in after),'format_changed_paths':changed,
            'source_manifest_sha256':sha(enc(manifest)),'formatted_archive':{'path':str(archive),'bytes':archive.stat().st_size,'sha256':sha(read(archive)),'members':len(returned)}}
    except BaseException as exc:
        error={'repr':repr(exc),'traceback':traceback.format_exc()}
        if child is not None and child.poll() is None:os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=5)
    result.update(passed=passed,error=error,protocol_sha256=expected,wall_seconds=time.monotonic()-START,
        parent_CPU_seconds=time.process_time(),new_compile=0,new_tests=0,new_native=0,new_Actor=0,
        formatter_invocations=0 if child is None else 1,maximum_child_CPU_seconds=30,maximum_parent_CPU_seconds=10)
    write(run/'PREPARATION_RESULT.json',enc(result));print(json.dumps(result,sort_keys=True),flush=True);return 0 if passed else 1
if __name__=='__main__':raise SystemExit(main())
