"""Archive already-finished MCP artifacts; no model or native execution."""
from pathlib import Path
import argparse,hashlib,json,os,resource,stat,time,zipfile

ROOT=Path('/home/qian-qi/.local/state/hepta-research/wsp601614-saved-head-batched-consumer-20261218-v1')
Q=ROOT/'qualification-v1'
OUT=ROOT/'archives-stdio-v1'
START=time.monotonic()

def sha(raw):return hashlib.sha256(raw).hexdigest()
def enc(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
def read(path,cap):
    assert path.is_absolute() and path.resolve()==path
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);assert stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=cap
        chunks=[];n=0
        while True:
            x=os.read(fd,65536)
            if not x:break
            n+=len(x);assert n<=cap;chunks.append(x)
        b=os.fstat(fd);assert all(getattr(a,k)==getattr(b,k) for k in ['st_dev','st_ino','st_size','st_nlink','st_mtime_ns','st_ctime_ns'])
        raw=b''.join(chunks);assert len(raw)==a.st_size
        return raw,{'size':a.st_size,'device':a.st_dev,'inode':a.st_ino,'mtime_ns':a.st_mtime_ns,'ctime_ns':a.st_ctime_ns,'links':a.st_nlink,'sha256':sha(raw)}
    finally:os.close(fd)
def write(path,raw):
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    assert path.read_bytes()==raw

def main():
    resource.setrlimit(resource.RLIMIT_CPU,(10,10));resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
    resource.setrlimit(resource.RLIMIT_FSIZE,(64<<20,64<<20));os.sched_setaffinity(0,{0});os.umask(0o077)
    a=argparse.ArgumentParser();a.add_argument('--result-sha256',required=True);a.add_argument('--mcp-session',required=True);args=a.parse_args()
    assert len(args.result_sha256)==64 and args.mcp_session.startswith('dpty-')
    raw,_=read(Q/'STDIO_RESULT.json',65536)
    assert sha(raw)==args.result_sha256
    result=json.loads(raw);assert type(result['passed']) is bool and 0<=result['tool_calls_started']<=8
    if result['passed']:assert result['tool_calls']==8 and result['close']['graceful_exit']
    OUT.mkdir(mode=0o700,exist_ok=False)
    write(OUT/'CLAIM.json',enc({'automatic_retry':False,'archive_only':True,'pid':os.getpid(),'new_MCP':0,'new_native':0,'new_Actor':0,'new_DP':0}))
    entries={};ledger=[];omitted=[];total=0
    def add(path,name,cap=4<<20):
        nonlocal total
        assert name not in entries and not name.startswith('/') and '..' not in Path(name).parts
        raw,meta=read(path,cap);total+=len(raw);assert total<=32<<20 and len(entries)<768
        entries[name]=raw;ledger.append({'path':name,'source':str(path),**meta})
    for path in sorted(Q.rglob('*')):
        assert not path.is_symlink()
        if path.is_dir():continue
        assert path.is_file()
        if path==Q/'executed-mcp':
            binary,meta=read(path,128<<20)
            assert len(binary)==93613528 and sha(binary)=='ddea2f55fc1a79906776c6895dcb30a20cb4be30643459ef15d9fb6ff8cbcdd4'
            omitted.append({'path':'qualification/executed-mcp','source':str(path),'reason':'93 MB qualified binary preserved remotely; full source and build identity in separately retained public archive',**meta})
            del binary
        else:add(path,'qualification/'+str(path.relative_to(Q)))
    for path in sorted((ROOT/'qualification-stdio-source-v1').iterdir()):
        assert path.is_file();add(path,'source/'+path.name,131072)
    for path in sorted((ROOT/'build-v1').iterdir()):
        assert path.is_file() and not path.is_symlink()
        if path.name=='installed-mcp':
            binary,meta=read(path,128<<20)
            assert len(binary)==93613528 and sha(binary)=='ddea2f55fc1a79906776c6895dcb30a20cb4be30643459ef15d9fb6ff8cbcdd4'
            omitted.append({'path':'build/installed-mcp','source':str(path),'reason':'Same qualified binary retained on desktop; exact full file hashed during this archive',**meta})
            del binary
        else:add(path,'build/'+path.name,8<<20)
    for path in sorted((ROOT/'qualification-source-v1').iterdir()):
        assert path.is_file();add(path,'build_source/'+path.name,131072)
    add(ROOT/'BUILD_SOURCE_MANIFEST_FROZEN.json','source_identity/BUILD_SOURCE_MANIFEST_FROZEN.json',262144)
    add(ROOT/'PREPARATION_RESULT.json','source_identity/PREPARATION_RESULT.json',65536)
    add(Path('/home/qian-qi/.local/state/hepta-runtime-mac-worker/terminals/dpty-68d2a4e3090aa57be9d40a0ba8d127d1b89e1a54754c7ac18b2c1ae8a0d9861f/output.log'),'terminal/build.log',16384)
    for label,session in [('source_delivery','dpty-60116c1152adc104e43c47712169e94820ba128151b202e4073725efa624857b'),('MCP',args.mcp_session)]:
        add(Path('/home/qian-qi/.local/state/hepta-runtime-mac-worker/terminals')/session/'output.log','terminal/'+label+'.log',16384)
    calls=[]
    for i in range(1,result['tool_calls_started']+1):
        name='qualification/CALL_%02d.private.json'%i;row=json.loads(entries[name])
        item={'ordinal':i,'label':row['label'],'tool':row['tool'],'private_original_sha256':sha(entries[name]),'private_original_bytes':len(entries[name]),'expected_refusal_matched':row.get('expected_refusal_matched',False)}
        parsed=row.get('parsed')
        if parsed is not None:
            for key in ['passed','quality_admission','recovery_complete','native_call_intents','native_calls_returned','sha256','artifact_id','production_eligible','incumbent_pointer_modified']:
                if key in parsed:item[key]=parsed[key]
        calls.append(item)
    assert len(calls)==result['tool_calls_started']
    if result['passed']:assert len(calls)==8 and [v['expected_refusal_matched'] for v in calls]==[False,False,True,False,True,False,False,False]
    manifest={'schema':'hepta.batched-T-saved-head-stdio.private-complete-archive.v1','MCP_passed':result['passed'],'complete_regular_files_under_finished_qualification_root_except_named_binary':True,'snapshot_scope':'independent stable file reads after authoritative MCP terminal exit; not a filesystem-wide atomic snapshot','files':ledger,'omitted_binary':omitted,'prior_public_source_library_id':'libfile_fde3_f-b39859f6f6d481919db9932e55bf97d0_8da960a3c0b48191a74898256d846263','prior_public_source_archive_sha256':'4d898232592ba1388bb3fe1d6b08eb39b52301f5d0bb05d572c1dd3c1dcab125','new_MCP':0,'new_native':0,'new_Actor':0,'new_DP':0}
    entries['ARCHIVE_CONTENT_MANIFEST.json']=enc(manifest)
    out=OUT/'HeptaRuntime_Batched_Head_Consumer_MCP_Eight_Call_Full_Evidence_20261218.private.zip'
    with zipfile.ZipFile(out,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for name,raw in sorted(entries.items()):
            info=zipfile.ZipInfo(name,date_time=(2026,12,18,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o600<<16;z.writestr(info,raw)
    with zipfile.ZipFile(out) as z:
        assert set(z.namelist())==set(entries)
        for name,raw in entries.items():assert z.read(name)==raw
    for name,value in [('ARCHIVE_INDEX_PUBLIC.json',manifest),('CALL_SUMMARY_PUBLIC.json',calls)]:write(OUT/name,enc(value))
    raw,meta=read(out,64<<20)
    done={'passed':True,'archive_path':str(out),'archive_bytes':len(raw),'archive_sha256':sha(raw),'member_count':len(entries),'original_file_count':len(ledger),'original_file_bytes':total,'all_member_bytes_verified':True,'call_summary_sha256':sha(enc(calls)),'index_sha256':sha(enc(manifest)),'new_MCP':0,'new_native':0,'new_Actor':0,'new_DP':0,'new_optimizer':0,'new_compile':0,'CPU_seconds':time.process_time(),'wall_seconds':time.monotonic()-START}
    write(OUT/'COLLECTION_RESULT.json',enc(done));print(json.dumps(done,sort_keys=True),flush=True)
if __name__=='__main__':main()
