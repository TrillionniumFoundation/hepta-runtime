from pathlib import Path
import hashlib,json,os,resource,stat,time,zipfile
START=time.monotonic()
resource.setrlimit(resource.RLIMIT_CPU,(15,15))
resource.setrlimit(resource.RLIMIT_AS,(256<<20,256<<20))
resource.setrlimit(resource.RLIMIT_FSIZE,(16<<20,16<<20))
os.sched_setaffinity(0,{1});os.umask(0o077)
ROOT=Path('/home/qian-qi/.local/state/hepta-research/wsp601614-q147-kkt-consumer-20261218-v2/stdio-v1/output')
TARGET=Path('/home/qian-qi/.local/state/hepta-research/wsp601614-q147-kkt-consumer-20261218-v2/audit-fix-v1/HeptaRuntime_Q147_KKT_Failed_Audit_Session_20261220.private.zip')
EXPECTED=json.loads(r'''[{"bytes":89,"path":".request-archive-v11-anchor.json","sha256":"c8b84088226a14dbbeb3d3e44a08e56a6df2a3ea4ad2e3e3082084b875c15c53"},{"bytes":0,"path":"controller.lock","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},{"bytes":0,"path":"controller.owner.lock","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},{"bytes":260,"path":"request-archive-v11/2cf0de90f03307dad553355a8b86c32cbc706dffd8431627d49074cb10f462fd.json","sha256":"16e3fa9a501fb8e2b4a9a350fb94a5dd9ffd794fbb99da62e528b7b664a48cde"},{"bytes":260,"path":"request-archive-v11/95acccba963cc4b61629b4526a444479f38904cbff13b89c32e2718d47ed9c2e.json","sha256":"9dc107a3ea436553440bff67c26f9f1004fc01403091ad47483b6b238188fdcb"},{"bytes":260,"path":"request-audit/2cf0de90f03307dad553355a8b86c32cbc706dffd8431627d49074cb10f462fd.json","sha256":"16e3fa9a501fb8e2b4a9a350fb94a5dd9ffd794fbb99da62e528b7b664a48cde"},{"bytes":260,"path":"request-audit/95acccba963cc4b61629b4526a444479f38904cbff13b89c32e2718d47ed9c2e.json","sha256":"9dc107a3ea436553440bff67c26f9f1004fc01403091ad47483b6b238188fdcb"},{"bytes":26510,"path":"weight-artifacts-v1/wc1_3cb2f4e5643a488a32dc0279d8368de7535794e42e0e3a4b093dae40227971ff/manifest.json","sha256":"fe934c5be335868ab5d559906f7c8fdc99003cdacf5057b33fc9a40fae06f44a"},{"bytes":17592,"path":"weight-artifacts-v1/wc1_3cb2f4e5643a488a32dc0279d8368de7535794e42e0e3a4b093dae40227971ff/model.safetensors","sha256":"6c97919fcac25af82e61691c05e66ad2fa4dd101cedfcb6c63c0066a51ae9d95"},{"bytes":2887,"path":"weight-artifacts-v1/wc1_9890e1bcdc0a4c7e5866667d4ef72237468502e3c786ed29ecc7b450e6a52caa/manifest.json","sha256":"007fda0d47bfa08d9a5260eda13d467be8f309c67012b9438e84a07f0a7fba07"},{"bytes":17592,"path":"weight-artifacts-v1/wc1_9890e1bcdc0a4c7e5866667d4ef72237468502e3c786ed29ecc7b450e6a52caa/model.safetensors","sha256":"1bdaf05d66424bf5659a4f3fe9bad4a185aec1ae4bb38b5bee97bca8fe05b134"},{"bytes":296,"path":"weight-cohort-journal-v1/68f2f74d2a60b50a1e1d771c29aa12337ea6d49522052691119869ab838aaa7a/intent.json","sha256":"882fb36a1809a87ca6b8c1ae090675b68fd8347f2c11a3ee7a6d1ddec1e9934f"},{"bytes":460,"path":"weight-cohort-journal-v1/68f2f74d2a60b50a1e1d771c29aa12337ea6d49522052691119869ab838aaa7a/outcome.json","sha256":"e6ba26c443c2ae73160243e1274f5cbb9ca62ec075792945cba53f711f617e14"},{"bytes":296,"path":"weight-cohort-journal-v1/f1ff5c26d3c624ab7b94571c8d1b0a29d89c3a8e0449be03709b03360ad50be8/intent.json","sha256":"232ee8d9474423c1de321315917f565c9dcd485cbcc67bb380352c9c66a10849"},{"bytes":460,"path":"weight-cohort-journal-v1/f1ff5c26d3c624ab7b94571c8d1b0a29d89c3a8e0449be03709b03360ad50be8/outcome.json","sha256":"6cb7c5d4661d55869cb5f281804b9f4014770bf8158e972e3053294efce568fa"}]''')
def need(v,label):
    if not v:raise ValueError(label)
def sha(b):return hashlib.sha256(b).hexdigest()
def read(p,cap):
    need(p.resolve()==p and p.is_absolute(),'canonical retained file')
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_size<=cap and a.st_nlink==1,'bounded stable regular retained file')
        chunks=[];total=0
        while True:
            b=os.read(fd,65536)
            if not b:break
            total+=len(b);need(total<=cap,'bounded read');chunks.append(b)
        z=os.fstat(fd);keys=('st_dev','st_ino','st_size','st_nlink','st_mtime_ns','st_ctime_ns')
        need(all(getattr(a,k)==getattr(z,k) for k in keys),'unchanged during retained file read')
        return b''.join(chunks),a
    finally:os.close(fd)
def names():
    result=[]
    for here,dirs,files in os.walk(ROOT,followlinks=False):
        need(len(result)<=128,'bounded archive file count')
        for d in dirs:need(not (Path(here)/d).is_symlink(),'no symlink directory')
        result.extend(Path(here)/f for f in files)
    need(len(result)<=128,'bounded complete archive file count')
    return sorted(result)
need(not TARGET.exists(),'create-only private archive')
paths=names();data={};records=[];excluded=[];total=0
for p in paths:
    rel=str(p.relative_to(ROOT))
    if rel=='executed-mcp':
        b,m=read(p,128<<20)
        need(len(b)==94763312 and sha(b)=='1d5e05b382f0977f492c0fdd01f5521eabb4e9f282a7b831f1e037452b67255a' and m.st_nlink==1,'original executable preserved')
        excluded.append({'path':rel,'bytes':len(b),'sha256':sha(b),'reason':'large installed executable stays on desktop; exact full-byte pin retained'})
        del b
        continue
    cap=2814374 if rel=='request-02.private.json' else 2<<20
    b,m=read(p,cap)
    if rel=='request-02.private.json':need(len(b)==2814374,'exact observed catalog capture extent')
    total+=len(b);need(total<=8<<20,'bounded retained archive aggregate')
    data[rel]=b;records.append({'path':rel,'bytes':len(b),'sha256':sha(b),'link_count':m.st_nlink})
need(len(excluded)==1,'only the known executable excluded')
state={x['path'][6:]:x for x in records if x['path'].startswith('state/')}
need(set(state)=={x['path'] for x in EXPECTED},'same complete original15 state file set')
for x in EXPECTED:
    y=state[x['path']];need((x['bytes'],x['sha256'])==(y['bytes'],y['sha256']),'original state byte pin')
need(sha(data['STDIO_RESULT.json'])=='24210cf6a11bb724fbc49bd5e4bf00c4c61d4baa7aa4be945265bcb73bbf137d','failed result exact')
need(sha(data['CONFIG.private.json'])=='83233b52e164552da076e84dc7a59f8283ca0f505770a68e8ff9c06cb12c4668','original config exact')
failure=json.loads(data['STDIO_RESULT.json'])
need(failure['passed'] is False and failure['tool_calls_started']==3 and failure['counts']['KKT_native_receipts_verified']==0,'failure never relabelled')
manifest={'schema':'hepta.q147-kkt-consumer.failed-audit-session-private-archive.v1','source_root':str(ROOT),
          'original_protocol_sha256':'4ad6b21fda28ee39215d15cda260fd11f3588276a1654e99434c031b4cd0ffc0',
          'original_session_id':'dpty-e73fc3906d692a726a93a7ffaa935e1968c621f1c29811cb45f54b8e06b1819e',
          'original_exit_code':1,'original_failed_result_unchanged':True,'files':records,'excluded':excluded,
          'checkpoint_processing':'raw immutable byte copies only; no model parsing, forward, native or oracle',
          'new_MCP_native_model_oracle_calls':0,
          'prior_archive_preparation_failure':{'session_id':'dpty-34599e84115cf8109e608aa41ba48b7e017c8182a24b91ce51785cf99162c666','exit_code':1,'archive_created':False,'CPU_measurement_available':False,'cause':'the actual2814374-byte tools-list capture exceeded the generic2MiB file cap before archive creation','metadata_reconciliation_session':'dpty-c9b5b91e6490a252688836d8d086ff397bc4a41f65aadc13c2dbe243206ce673'}}
with TARGET.open('xb') as handle:
    with zipfile.ZipFile(handle,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as archive:
        for name,b in list(data.items())+[('ARCHIVE_MANIFEST.json',(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode())]:
            info=zipfile.ZipInfo(name,date_time=(2026,12,20,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED
            info.external_attr=(stat.S_IFREG|0o600)<<16
            archive.writestr(info,b)
    handle.flush();os.fsync(handle.fileno())
need(names()==paths,'source path set unchanged after archive')
for x in records:
    cap=2814374 if x['path']=='request-02.private.json' else 2<<20
    b,m=read(ROOT/x['path'],cap)
    need((len(b),sha(b),m.st_nlink)==(x['bytes'],x['sha256'],x['link_count']),'source bytes unchanged after archive')
raw,metadata=read(TARGET,16<<20)
print(json.dumps({'passed':True,'archive':{'path':str(TARGET),'bytes':len(raw),'sha256':sha(raw)},
 'source_files_archived':len(records),'archive_members':len(records)+1,'source_bytes_archived':total,
 'excluded':excluded,'original_state_files':len(state),'source_unchanged':True,
 'state_link_counts':sorted(set(x['link_count'] for x in state.values())),
 'new_MCP_native_model_oracle_calls':0,'wall_seconds':time.monotonic()-START,'parent_CPU_seconds':time.process_time()},sort_keys=True),flush=True)
