# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Export one retained, terminal original19 qualification; never run a gate."""
import hashlib, json, os, resource, signal, stat, sys, time, zipfile
from pathlib import Path
ROOT=Path('/home/qq/wsp22_p1_full_ci_ef7f2d66edc9_v2')
SOURCE=ROOT/'qualification_attempt_v1'
DEST=ROOT/'original19_export_attempt_v1'
SEAL_SHA='f1d3063483cbe417df202dce0d3cf4e71309744b768af3e8bf0ad75e4c2bf490'
HEAD='711deab7dcbec77a1a750d7b28c5b074aad649e0'
resource.setrlimit(resource.RLIMIT_CPU,(60,70))
resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
resource.setrlimit(resource.RLIMIT_FSIZE,(67108864,67108864))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
signal.alarm(100)
os.umask(0o077)
def need(ok,why):
 if not ok:raise RuntimeError(why)
def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False).encode()+b'\n'
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def parse(b):
 def unique(pairs):
  d={}
  for k,v in pairs:
   need(k not in d,'duplicate JSON');d[k]=v
  return d
 return json.loads(b,object_pairs_hook=unique)
def read(path,limit):
 need(path.resolve(strict=True)==path,'real file')
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_uid==os.geteuid() and a.st_nlink==1 and a.st_size<=limit,'owned bounded regular file')
  parts=[];n=0
  while True:
   b=os.read(fd,1048576)
   if not b:break
   n+=len(b);need(n<=limit,'read bound');parts.append(b)
  z=os.fstat(fd)
  need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns),'same inode and metadata throughout read')
  raw=b''.join(parts);need(len(raw)==a.st_size,'whole original file')
  return raw
 finally:os.close(fd)
def save(name,raw):
 with (DEST/name).open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
 return {'path':str(DEST/name),**pin(raw)}
need(len(sys.argv)==3 and all(len(x)==64 and all(c in '0123456789abcdef' for c in x) for x in sys.argv[1:]),'actual terminal result and completion SHA')
need(os.uname().nodename=='ai395' and os.geteuid()==1000 and os.environ.get('HOME')=='/home/qq','fixed original host')
need(ROOT.resolve(strict=True)==ROOT and SOURCE.resolve(strict=True)==SOURCE and stat.S_IMODE(ROOT.stat().st_mode)==0o700,'private original root')
need(not DEST.exists() and not DEST.is_symlink(),'create-only export')
seal_raw=read(ROOT/'controls/SEAL.json',65536);need(pin(seal_raw)['sha256']==SEAL_SHA,'frozen controls')
result_raw=read(SOURCE/'RESULTS.json',1048576);complete_raw=read(SOURCE/'COMPLETE.json',65536)
need(pin(result_raw)['sha256']==sys.argv[1] and pin(complete_raw)['sha256']==sys.argv[2],'exact terminal originals supplied after authoritative job status')
result=parse(result_raw);completion=parse(complete_raw)
need(result['schema']=='wsp22-p1-actual-source-full-CI.v1' and result['source_commit']==HEAD and result['source_seal_sha256']==SEAL_SHA,'published source and execution binding')
need(result['status']!='RUNNING' and type(result['complete']) is bool,'owner terminal report')
need(completion['result']=={'path':str(SOURCE/'RESULTS.json'),**pin(result_raw)} and completion['status']==result['status'] and completion['complete']==result['complete'] and completion['gates_completed']==result['gates_completed'],'completion exact result binding')
need(completion['all_descendants_reaped']==result['all_descendants_reaped'],'completion custody binding')
paths=[];private=[];total=0
for p in sorted(SOURCE.rglob('*')):
 rel=p.relative_to(SOURCE).as_posix();m=p.lstat()
 need(not stat.S_ISLNK(m.st_mode),'no archive symlinks')
 if stat.S_ISDIR(m.st_mode):continue
 need(stat.S_ISREG(m.st_mode) and m.st_uid==os.geteuid() and m.st_nlink==1,'only original owner files')
 need(len(paths)+len(private)<512 and m.st_size<=4194304,'bounded original namespace')
 raw=read(p,4194304);total+=len(raw);need(total<=67108864,'bounded public qualification originals')
 row={'path':rel,**pin(raw)}
 if rel=='FAILURE.private.txt':private.append(row)
 else:paths.append(row)
need('RESULTS.json' in [r['path'] for r in paths] and 'COMPLETE.json' in [r['path'] for r in paths],'terminal originals included')
DEST.mkdir(mode=0o700)
manifest={'schema':'wsp22-p1-original19-public-archive.v1','source_commit':HEAD,'source_root':str(SOURCE),
 'job_id':'1a283468aad-774e-13aa','source_seal_sha256':SEAL_SHA,
 'terminal_result':pin(result_raw),'terminal_completion':pin(complete_raw),
 'qualification_status':result['status'],'qualification_complete':result['complete'],
 'all_descendants_reaped':result['all_descendants_reaped'],'gates_completed':result['gates_completed'],
 'files':paths,'retained_private_files_excluded':private,'all_regular_qualification_files_included':not private,
 'native_calls':0,'model_calls':0,'original_files_modified':False,'release_binaries_not_copied':True}
manifest_raw=canonical(manifest);manifest_ref=save('MANIFEST.json',manifest_raw)
archive=DEST/'ORIGINAL19.zip'
with archive.open('xb') as out:
 with zipfile.ZipFile(out,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
  for row in paths:
   raw=read(SOURCE/row['path'],4194304);need(pin(raw)=={k:row[k] for k in ('bytes','sha256')},'original unchanged before archive member')
   info=zipfile.ZipInfo(row['path'],date_time=(1980,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100600<<16
   z.writestr(info,raw)
  info=zipfile.ZipInfo('MANIFEST.json',date_time=(1980,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100600<<16
  z.writestr(info,manifest_raw)
 out.flush();os.fsync(out.fileno())
need(read(SOURCE/'RESULTS.json',1048576)==result_raw and read(SOURCE/'COMPLETE.json',65536)==complete_raw,'terminal originals unchanged after export')
need(read(ROOT/'controls/SEAL.json',65536)==seal_raw,'controls unchanged after export')
archive_raw=read(archive,67108864)
with zipfile.ZipFile(archive) as z:
 need(set(z.namelist())=={r['path'] for r in paths}|{'MANIFEST.json'} and len(z.namelist())==len(paths)+1,'complete archive namespace')
 for row in paths:need(pin(z.read(row['path']))=={k:row[k] for k in ('bytes','sha256')},'whole archive member readback')
 need(z.read('MANIFEST.json')==manifest_raw,'whole manifest readback')
record={'schema':'wsp22-p1-original19-export-result.v1','status':'EXPORTED_ORIGINALS_NO_GATE_RERUN',
 'archive':{'path':str(archive),**pin(archive_raw)},'manifest':manifest_ref,'member_count':len(paths)+1,
 'original_files':len(paths),'original_bytes':sum(r['bytes'] for r in paths),
 'retained_private_files_excluded':private,'terminal_result':pin(result_raw),'terminal_completion':pin(complete_raw),
 'native_calls':0,'model_calls':0,'original_files_modified':False,'full_CI_result_not_relabelled':True}
record_ref=save('EXPORT_RESULT.json',canonical(record))
for p in [DEST,ROOT]:
 fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
print(json.dumps({'result':record_ref,**record},sort_keys=True))
