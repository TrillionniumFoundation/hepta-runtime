"""Archive already-finished MCP artifacts; no model or native execution."""
from pathlib import Path
import hashlib,json,os,resource,stat,time,zipfile

ROOT=Path('/home/qian-qi/.local/state/hepta-research/wsp6016-saved-head-consumer-20261218-v1')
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
    raw,_=read(Q/'STDIO_RESULT.json',65536)
    assert sha(raw)=='f606461ff7c5c964e9880f47389d889dd0a4f7e44eb4d71896b1bd55ee01843c'
    result=json.loads(raw);assert result['passed'] and result['tool_calls']==10 and result['close']['graceful_exit']
    OUT.mkdir(mode=0o700,exist_ok=False)
    write(OUT/'CLAIM.json',enc({'automatic_retry':False,'archive_only':True,'pid':os.getpid(),'new_MCP':0,'new_native':0,'new_Actor':0,'new_DP':0}))
    entries={};ledger=[];omitted=[];total=0
    def add(path,name,cap=4<<20):
        nonlocal total
        assert name not in entries and not name.startswith('/') and '..' not in Path(name).parts
        raw,meta=read(path,cap);total+=len(raw);assert total<=32<<20 and len(entries)<256
        entries[name]=raw;ledger.append({'path':name,'source':str(path),**meta})
    for path in sorted(Q.rglob('*')):
        assert not path.is_symlink()
        if path.is_dir():continue
        assert path.is_file()
        if path==Q/'executed-mcp':
            binary,meta=read(path,128<<20)
            assert len(binary)==93374400 and sha(binary)=='ac8165cb5bda042f02f8cd07d4228c42fa50628e0e7563a38622e0bf9bc14042'
            omitted.append({'path':'qualification/executed-mcp','source':str(path),'reason':'93 MB qualified binary preserved remotely; full source and build identity in separately retained public archive',**meta})
            del binary
        else:add(path,'qualification/'+str(path.relative_to(Q)))
    for path in sorted((ROOT/'qualification-stdio-source-v1').iterdir()):
        assert path.is_file();add(path,'source/'+path.name,131072)
    for name in ['STDIO_SOURCE_PREPARATION_CLAIM.json','STDIO_SOURCE_PREPARATION_RECOVERY_CLAIM.json','STDIO_SOURCE_READY.json']:
        add(ROOT/name,'source_preparation/'+name,16384)
    add(ROOT/'build-v1/BUILD_RESULT.json','build/BUILD_RESULT.json',65536)
    for label,session in [('source_failed','dpty-9294282e0d73974f53a021237d9b52c441227776d8cfd9a64bf6529808b294c9'),('source_recovered','dpty-6d655bb62076c26b796966c9bf1db667ad4f928882fd2307d8bc09de5275c242'),('MCP','dpty-426291182df7cd387ce3383466527839c803776b4bcc051aca5c2eeb33b11207')]:
        add(Path('/home/qian-qi/.local/state/hepta-runtime-mac-worker/terminals')/session/'output.log','terminal/'+label+'.log',16384)
    calls=[]
    for i in range(1,11):
        name='qualification/CALL_%02d.private.json'%i;row=json.loads(entries[name])
        item={'ordinal':i,'label':row['label'],'tool':row['tool'],'private_original_sha256':sha(entries[name]),'private_original_bytes':len(entries[name]),'expected_refusal_matched':row.get('expected_refusal_matched',False)}
        parsed=row.get('parsed')
        if parsed is not None:
            for key in ['passed','quality_admission','recovery_complete','native_call_intents','native_calls_returned','sha256','artifact_id','production_eligible','incumbent_pointer_modified']:
                if key in parsed:item[key]=parsed[key]
        calls.append(item)
    assert len(calls)==10 and [v['expected_refusal_matched'] for v in calls]==[False,False,True,True,True,False,True,False,False,False]
    manifest={'schema':'hepta.saved-head-stdio.private-complete-archive.v1','complete_regular_files_under_finished_qualification_root_except_named_binary':True,'snapshot_scope':'independent stable file reads after authoritative MCP exit0; not a filesystem-wide atomic snapshot','files':ledger,'omitted_binary':omitted,'prior_public_source_library_id':'libfile_fde3_f-c452224703308191bdf5a9b9dc82eeb3_8da960a3c0b48191a74898256d846263','prior_public_source_archive_sha256':'22668cfbbfc13c479a0297be95283fea7e6b77da667a589033edc52897688e92','new_MCP':0,'new_native':0,'new_Actor':0,'new_DP':0}
    entries['ARCHIVE_CONTENT_MANIFEST.json']=enc(manifest)
    out=OUT/'HeptaRuntime_Saved_Head_MCP_Ten_Call_Full_Evidence_20261218.private.zip'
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
