"""Create-only copy of an independently admitted package; never starts a worker."""
from pathlib import Path,PurePosixPath
import hashlib,json,os,stat,sys,time,traceback,zipfile

BASE=Path('/home/qian-qi/.local/state/hepta-research/wsp4f65-e6-native-owner-20261221-v1')
ZIP=Path('/home/qian-qi/.local/state/hepta-research/wsp4f65-e6-actual-frozen-v1.zip')
TARGET=BASE/'frozen'

def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return (json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def need(value,message):
    if not value:raise ValueError(message)
def write(path,raw):
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    os.chmod(path,0o600)
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def main():
    need(not sys.flags.optimize and sys.flags.isolated==sys.flags.no_site==1,'isolated unoptimized deployer')
    need(len(sys.argv)==4,'archive, protocol and independent review SHAs')
    need(BASE.is_dir() and BASE.resolve()==BASE,'existing isolated root')
    need(not TARGET.exists() and not (BASE/'execution_v1').exists(),'create-only actual package/key')
    raw=ZIP.read_bytes();need(len(raw)<=1<<20 and sha(raw)==sys.argv[1],'one bounded original transfer archive')
    start=time.process_time();wall=time.monotonic();error=None;copied=0;total=0
    claim={'schema':'hepta.e6-owner.actual-deployment-claim.v1','archive_sha256':sys.argv[1],
        'protocol_sha256':sys.argv[2],'review_sha256':sys.argv[3],'native_calls':0,'MCP_launches':0,'no_actual_execution':True}
    write(BASE/'ACTUAL_DEPLOYMENT_CLAIM.json',canonical(claim))
    try:
        with zipfile.ZipFile(ZIP) as archive:
            info=archive.infolist();names=[x.filename for x in info]
            need(len(names)==len(set(names)) and len(names)<=200 and sum(x.file_size for x in info)<=16<<20,'bounded unique archive')
            need('TRANSFER_MANIFEST.json' in names,'complete transfer manifest')
            for member in info:
                path=PurePosixPath(member.filename);mode=(member.external_attr>>16)&0xffff
                need(not member.is_dir() and not path.is_absolute() and all(x not in ('','..','.') for x in path.parts),'plain contained names')
                need(not stat.S_ISLNK(mode),'no archive symlink')
            manifest_raw=archive.read('TRANSFER_MANIFEST.json');manifest=json.loads(manifest_raw)
            pins=manifest['files'];need(type(pins) is list,'transfer file list')
            need(set(names)=={x['path'] for x in pins}|{'TRANSFER_MANIFEST.json'},'all archive members bound')
            contents={}
            for item in pins:
                data=archive.read(item['path'])
                need(len(data)==item['bytes'] and sha(data)==item['sha256'],'transfer bytes '+item['path'])
                contents[item['path']]=data
            need(sha(contents['PROTOCOL_FROZEN.json'])==sys.argv[2] and sha(contents['INDEPENDENT_REVIEW.json'])==sys.argv[3],'frozen admission pair')
            p=json.loads(contents['PROTOCOL_FROZEN.json']);review=json.loads(contents['INDEPENDENT_REVIEW.json'])
            need(p['frozen_root']==str(TARGET) and p['execution_root']==str(BASE/'execution_v1'),'exact deploy/execution paths')
            need(review['review_status']=='PASS' and review['protocol_sha256']==sys.argv[2]
                 and review['execution_key']==p['execution_key'],'independent admitted actual protocol')
            need(set(contents)=={x['path'] for x in p['files']}|{'PROTOCOL_FROZEN.json','INDEPENDENT_REVIEW.json'},'no unbound package members')
            for item in p['files']:
                data=contents[item['path']];need(len(data)==item['bytes'] and sha(data)==item['sha256'],'protocol payload '+item['path'])
            TARGET.mkdir(mode=0o700)
            for name,data in sorted(contents.items()):
                destination=TARGET/name;destination.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
                write(destination,data);copied+=1;total+=len(data)
            for directory in [q for q in TARGET.rglob('*') if q.is_dir()]+[TARGET]:
                os.chmod(directory,0o700);fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
                try:os.fsync(fd)
                finally:os.close(fd)
            write(BASE/'ACTUAL_TRANSFER_MANIFEST.json',manifest_raw)
    except BaseException as exc:error={'type':type(exc).__name__,'message':str(exc),'traceback':traceback.format_exc()}
    result={**claim,'schema':'hepta.e6-owner.actual-deployment-result.v1','passed':error is None,'error':error,
        'files_copied':copied,'bytes_copied':total,'CPU_seconds':time.process_time()-start,
        'wall_seconds':time.monotonic()-wall,'runtime_binary_copied':False,'actual_execution_directory_exists':(BASE/'execution_v1').exists()}
    write(BASE/'ACTUAL_DEPLOYMENT.json',canonical(result));print(json.dumps(result));return 0 if error is None else 1

if __name__=='__main__':raise SystemExit(main())
