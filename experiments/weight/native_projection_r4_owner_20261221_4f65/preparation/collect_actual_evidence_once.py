"""Archive the stopped transaction's original files, including failed prefixes."""
from pathlib import Path
import hashlib,json,os,stat,time,zipfile

BASE=Path('/home/qian-qi/.local/state/hepta-research/wsp4f65-e6-native-owner-20261221-v1')
RUN=BASE/'execution_v1'

def need(ok,label):
    if not ok:raise ValueError(label)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return (json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def stable(path,cap):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=cap,'plain bounded evidence')
        chunks=[];size=0
        while True:
            b=os.read(fd,65536)
            if not b:break
            size+=len(b);need(size<=cap,'bounded read');chunks.append(b)
        z=os.fstat(fd)
        need(all(getattr(a,k)==getattr(z,k) for k in ['st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_nlink']),'stable evidence descriptor')
        raw=b''.join(chunks);need(len(raw)==a.st_size,'complete read');return raw,a
    finally:os.close(fd)
def write(path,raw):
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    os.chmod(path,0o600)

def main():
    start=time.process_time();wall=time.monotonic()
    parent_raw,_=stable(RUN/'LAUNCH_RESULT.json',65536);parent=json.loads(parent_raw)
    need(parent['schema']=='hepta.e6-owner.actual-launch.v1','actual parent terminal schema')
    need(parent['reaped'] is True and parent['adopted_children_unreaped'] is False,'stopped owned process tree')
    need(type(parent['pid']) is int and parent['pid']>0,'child group identity')
    try:os.killpg(parent['pid'],0)
    except ProcessLookupError:pass
    else:raise ValueError('owned group still exists; do not snapshot concurrent work')
    paths=[]
    for path in sorted(RUN.rglob('*')):
        need(not path.is_symlink(),'no evidence symlink')
        if path.is_file():paths.append(path)
    paths.extend(BASE/name for name in ['ACTUAL_DEPLOYMENT_CLAIM.json','ACTUAL_DEPLOYMENT.json','ACTUAL_TRANSFER_MANIFEST.json'])
    need(len(paths)<=512,'bounded evidence file count')
    captured=[];total=0
    for path in paths:
        raw,mode=stable(path,32<<20);total+=len(raw);need(total<=64<<20,'bounded evidence total')
        captured.append((str(path.relative_to(BASE)),raw,stat.S_IMODE(mode.st_mode)))
    pins=[{'path':name,'bytes':len(raw),'sha256':sha(raw),'mode':mode} for name,raw,mode in captured]
    manifest={'schema':'hepta.e6-owner.actual-raw-evidence-manifest.v1','files':pins,'file_count':len(pins),
        'total_bytes':total,'original_parent_passed':parent['passed'],'original_parent_sha256':sha(parent_raw),
        'contains_failed_prefixes_without_rewriting':True,'new_native_calls':0,'new_MCP_launches':0,
        'runtime_binary_not_archived':True}
    manifest_raw=canonical(manifest);write(BASE/'ACTUAL_EXECUTION_EVIDENCE_MANIFEST.json',manifest_raw)
    archive=BASE/'ACTUAL_EXECUTION_EVIDENCE.zip'
    with archive.open('xb') as raw_file:
        with zipfile.ZipFile(raw_file,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as target:
            for name,raw,mode in captured:
                info=zipfile.ZipInfo(name);info.external_attr=(stat.S_IFREG|mode)<<16;info.compress_type=zipfile.ZIP_DEFLATED
                target.writestr(info,raw)
            target.writestr('ACTUAL_EXECUTION_EVIDENCE_MANIFEST.json',manifest_raw)
        raw_file.flush();os.fsync(raw_file.fileno())
    os.chmod(archive,0o600);raw,_=stable(archive,64<<20)
    result={'schema':'hepta.e6-owner.actual-evidence-collection.v1','archive_path':str(archive),'archive_bytes':len(raw),
        'archive_sha256':sha(raw),'manifest_sha256':sha(manifest_raw),'original_files':len(pins),'original_bytes':total,
        'CPU_seconds':time.process_time()-start,'wall_seconds':time.monotonic()-wall,
        'new_native_calls':0,'new_MCP_launches':0,'new_model_JSON_parses':0,'new_norms':0,'new_candidates':0}
    write(BASE/'ACTUAL_COLLECTION_RESULT.json',canonical(result));print(json.dumps(result))

if __name__=='__main__':main()
