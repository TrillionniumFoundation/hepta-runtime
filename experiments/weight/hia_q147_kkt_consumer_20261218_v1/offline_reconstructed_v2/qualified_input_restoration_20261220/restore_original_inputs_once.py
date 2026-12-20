"""Restore nineteen already-qualified byte strings; do not load any ELF or model."""
import base64,hashlib,json,os,resource,signal,stat,sys,time,traceback,zipfile
from pathlib import Path
START=time.monotonic()
def need(value,label):
    if not value:raise ValueError(label)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def encode(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
def write(path,raw):
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    if not isinstance(raw,bytes):raw=encode(raw)
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    path.chmod(0o600)
def read(path,cap):
    p=Path(path);before=p.lstat()
    need(p.is_absolute() and p.resolve()==p and stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size<=cap,'canonical bounded single-link source')
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        opened=os.fstat(fd)
        with os.fdopen(fd,'rb',closefd=False) as f:raw=f.read(cap+1)
        after=os.fstat(fd)
    finally:os.close(fd)
    fields=('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_nlink','st_mode')
    need(all(getattr(before,k)==getattr(opened,k)==getattr(after,k)==getattr(p.lstat(),k) for k in fields) and len(raw)==before.st_size,'unchanged exact source')
    return raw
def main():
    resource.setrlimit(resource.RLIMIT_CPU,(10,10));resource.setrlimit(resource.RLIMIT_AS,(256<<20,256<<20))
    resource.setrlimit(resource.RLIMIT_FSIZE,(8<<20,8<<20));signal.setitimer(signal.ITIMER_REAL,max(.001,30-(time.monotonic()-START)));os.umask(0o077)
    need(len(sys.argv)==3 and len(sys.argv[1])<=32768 and len(sys.argv[2])==64,'bounded protocol args')
    raw=base64.b64decode(sys.argv[1],validate=True);need(sha(raw)==sys.argv[2],'frozen restoration protocol')
    p=json.loads(raw);driver=sys.orig_argv[sys.orig_argv.index('-c')+1].encode()
    need(p['schema']=='hepta.q147-kkt-consumer.byte-restoration-protocol.v1' and sha(driver)==p['driver_sha256'],'exact restoration driver')
    root=Path(p['root']);need(root.is_absolute() and root.parent.resolve()==root.parent and root.name=='qualified-inputs','fixed isolated restore root')
    archive=Path(p['archive']['path']);archive_raw=read(archive,2<<20)
    need(len(archive_raw)==p['archive']['bytes'] and sha(archive_raw)==p['archive']['sha256'],'exact transferred original-input archive')
    root.mkdir(mode=0o700,exist_ok=False)
    write(root/'RESTORE_CLAIM.json',{'protocol_sha256':sha(raw),'pid':os.getpid(),'automatic_retry':False,'native_compile_oracle_encoding_Actor_DP':0})
    write(root/'RESTORE_PROTOCOL_FROZEN.json',raw);write(root/'RESTORE_DRIVER.py',driver)
    result={'passed':False,'written_original_files':0,'native_compile_oracle_encoding_Actor_DP':0,'automatic_retry':False}
    try:
        import io
        with zipfile.ZipFile(io.BytesIO(archive_raw)) as z:
            names=z.namelist();need(len(names)==len(set(names))==20,'exact twenty distinct archive members')
            manifest_raw=z.read('RESTORE_MANIFEST_FROZEN.json')
            need(len(manifest_raw)==p['manifest']['bytes'] and sha(manifest_raw)==p['manifest']['sha256'],'frozen original-member manifest')
            manifest=json.loads(manifest_raw);files=manifest['files']
            need(len(files)==19 and len({x['path'] for x in files})==19 and sum(x['bytes'] for x in files)==3950005,'nineteen complete source extents')
            need(set(names)=={x['path'] for x in files}|{'RESTORE_MANIFEST_FROZEN.json'},'no undeclared archive member')
            for f in files:
                rel=Path(f['path']);need(not rel.is_absolute() and all(x not in ('','.','..') for x in f['path'].split('/')),'contained member path')
                info=z.getinfo(f['path']);need(not info.is_dir() and info.file_size==f['bytes'] and info.file_size<=1048576,'bounded retained file')
                content=z.read(f['path']);need(len(content)==f['bytes'] and sha(content)==f['sha256'],'original complete member bytes')
                write(root/rel,content);result['written_original_files']+=1
            write(root/'RESTORE_MANIFEST_FROZEN.json',manifest_raw)
        for f in files:
            actual=read(root/f['path'],1048576);need(len(actual)==f['bytes'] and sha(actual)==f['sha256'],'restored member full readback')
        need(read(archive,2<<20)==archive_raw,'transferred archive unchanged')
        result.update(passed=True,all_original_files_verified=19,original_file_bytes=3950005,
            archive_sha256=p['archive']['sha256'],manifest_sha256=p['manifest']['sha256'],
            original_qualification_repeated=False,byte_recovery_only=True)
    except BaseException as exc:result.update(error=repr(exc),traceback=traceback.format_exc())
    result.update(protocol_sha256=sha(raw),wall_seconds=time.monotonic()-START,parent_CPU_seconds=time.process_time())
    write(root/'RESTORE_RESULT.json',result);print(json.dumps(result,sort_keys=True),flush=True)
    return 0 if result['passed'] else 1
if __name__=='__main__':raise SystemExit(main())
