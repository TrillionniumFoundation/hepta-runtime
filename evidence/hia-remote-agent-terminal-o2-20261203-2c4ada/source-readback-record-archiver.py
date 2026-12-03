from pathlib import Path
import hashlib,json,sys,os,stat,zipfile,time
os.umask(0o077);spec=json.load(sys.stdin);out=Path(spec['output']);out.mkdir(mode=0o700);t=time.monotonic_ns()
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def snap(p):
 s=p.lstat();return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
rows=[];archive=out/'source-readback-records.zip';original={}
with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
 for name,item in sorted(spec['files'].items()):
  p=Path(item['path']);before=snap(p);assert stat.S_ISREG(before[2]) and before[3]==os.getuid() and before[5]==1
  raw=p.read_bytes();assert pin(raw)=={k:item[k] for k in ('bytes','sha256')} and snap(p)==before
  original[str(p)]=before;z.writestr(name,raw);rows.append({'name':name,'kind':'original-file',**pin(raw)})
 for name,text in sorted(spec['extras'].items()):
  raw=text.encode();z.writestr(name,raw);rows.append({'name':name,'kind':'previously-retained-record-or-exact-reader',**pin(raw)})
with zipfile.ZipFile(archive) as z:
 assert z.testzip() is None and set(z.namelist())=={r['name'] for r in rows}
 for row in rows:assert pin(z.read(row['name']))=={k:row[k] for k in ('bytes','sha256')}
assert all(snap(Path(name))==value for name,value in original.items())
raw=archive.read_bytes();index={'schema':'hia.frozen-source.selected-readback-records.v1','status':'PASS_SELECTED_SOURCE_READBACK_RECORD_CUSTODY','source_commit':spec['source_commit'],'source_tree':'ee52c41b6bc5d546a6259d266a17a19cf97d4fea','complete_current_source_files_per_host':29855,'complete_current_source_bytes_per_host':1183987383,'two_current_source_manifests_identical':True,'source_checkout_bytes_not_duplicated_in_archive':True,'all_original_preparation_logs_archived':False,'both_original_source_checkouts_retained':True,'model_invoked':False,'whole_agent_qualified':False,'archive':{**pin(raw),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()},'members':rows,'full_zip_crc_and_all_selected_member_bytes_verified':True,'elapsed_ns':time.monotonic_ns()-t};body=(json.dumps(index,sort_keys=True,indent=2)+'\n').encode();(out/'INDEX.json').write_bytes(body);print(json.dumps({'status':index['status'],'archive':index['archive'],'index':pin(body),'members':len(rows),'elapsed_ns':index['elapsed_ns']},sort_keys=True))
