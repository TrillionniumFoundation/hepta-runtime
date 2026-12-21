"""Deterministic evidence volumes; no model execution or process-limit changes."""
from pathlib import Path
import hashlib,json,os,resource,stat,time,zipfile
VOLUMES=16
RAW_PER_VOLUME=16*1024**2
RAW_TOTAL=128*1024**2
ZIP_EXTENT=17*1024**2
MEMBERS=4096
CHUNK=1024**2
def need(value,message):
 if not value:raise ValueError(message)
def encode(value):
 return (json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def digest_file(path):
 h=hashlib.sha256()
 with path.open("rb") as f:
  while True:
   part=f.read(CHUNK)
   if not part:break
   h.update(part)
 return h.hexdigest()
def identity(info):
 return [info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns,info.st_mode,info.st_nlink]
def inherited_extent():
 limits=resource.getrlimit(resource.RLIMIT_FSIZE)
 finite=[int(x) for x in limits if x!=resource.RLIM_INFINITY]
 cap=min([ZIP_EXTENT]+finite)
 need(cap>=22,"INHERITED_FILE_LIMIT_CANNOT_HOLD_EMPTY_ZIP")
 return cap,list(limits)
class ExtentWriter:
 """Limit maximum file position, allowing ZipFile to rewrite earlier headers."""
 def __init__(self,raw,cap):
  self.raw=raw;self.cap=cap;self.high_water=0;self.write_bytes=0
 def write(self,data):
  end=self.raw.tell()+len(data)
  need(end<=self.cap,"ZIP_FILE_EXTENT_CAP")
  n=self.raw.write(data);need(n==len(data),"SHORT_ZIP_WRITE")
  self.high_water=max(self.high_water,end);self.write_bytes+=n
  return n
 def tell(self):return self.raw.tell()
 def seek(self,offset,whence=0):
  if whence==0:destination=offset
  elif whence==1:destination=self.raw.tell()+offset
  elif whence==2:destination=os.fstat(self.raw.fileno()).st_size+offset
  else:raise ValueError("SEEK_WHENCE")
  need(0<=destination<=self.cap,"ZIP_SEEK_CAP")
  return self.raw.seek(offset,whence)
 def flush(self):return self.raw.flush()
 def fileno(self):return self.raw.fileno()
 def seekable(self):return True
def plan_volumes(entries,volume_count=VOLUMES,raw_per_volume=RAW_PER_VOLUME,total_cap=RAW_TOTAL):
 need(len(entries)<=MEMBERS,"COLLECTION_MEMBER_COUNT")
 need(sum(x["bytes"] for x in entries)<=total_cap,"COLLECTION_TOTAL_RAW_CAP")
 bins=[[] for _ in range(volume_count)];loads=[0]*volume_count;names=set()
 for item in sorted(entries,key=lambda x:(-x["bytes"],x["path"])):
  need(item["path"] not in names,"DUPLICATE_MEMBER");names.add(item["path"])
  need(0<=item["bytes"]<=raw_per_volume,"COLLECTION_MEMBER_RAW_CAP")
  choice=next((j for j in range(volume_count) if loads[j]+item["bytes"]<=raw_per_volume),None)
  need(choice is not None,"COLLECTION_VOLUME_COUNT_CAP")
  bins[choice].append(item);loads[choice]+=item["bytes"]
 return [sorted(items,key=lambda x:x["path"]) for items in bins],loads
def snapshot(source):
 entries=[];total=0
 for path in sorted(source.rglob("*")):
  info=path.lstat();need(not stat.S_ISLNK(info.st_mode),"COLLECTION_SYMLINK")
  if stat.S_ISDIR(info.st_mode):continue
  need(stat.S_ISREG(info.st_mode) and info.st_nlink==1,"COLLECTION_REGULAR_SINGLE_LINK")
  rel=path.relative_to(source).as_posix()
  need(not rel.startswith("/") and ".." not in Path(rel).parts and len(rel.encode())<=512,"COLLECTION_MEMBER_NAME")
  need(info.st_size<=RAW_PER_VOLUME,"COLLECTION_MEMBER_RAW_CAP")
  item={"path":rel,"bytes":info.st_size,"sha256":digest_file(path),"identity":identity(info)}
  need(identity(path.lstat())==item["identity"],"COLLECTION_INPUT_CHANGED")
  entries.append(item);total+=info.st_size
  need(len(entries)<=MEMBERS,"COLLECTION_MEMBER_COUNT");need(total<=RAW_TOTAL,"COLLECTION_TOTAL_RAW_CAP")
 return entries
def write_volume(path,source,items,extent):
 with path.open("xb") as raw:
  bounded=ExtentWriter(raw,extent)
  with zipfile.ZipFile(bounded,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=3,allowZip64=False) as archive:
   for item in items:
    src=source/item["path"];need(identity(src.lstat())==item["identity"],"BEFORE_PACK_SOURCE_CHANGED")
    zi=zipfile.ZipInfo(item["path"],date_time=(1980,1,1,0,0,0))
    zi.compress_type=zipfile.ZIP_DEFLATED;zi._compresslevel=3
    zi.external_attr=(stat.S_IFREG|0o600)<<16;zi.file_size=item["bytes"]
    h=hashlib.sha256();count=0
    with src.open("rb") as inp,archive.open(zi,"w",force_zip64=False) as out:
     while True:
      part=inp.read(CHUNK)
      if not part:break
      count+=len(part);need(count<=item["bytes"],"DURING_PACK_SOURCE_GREW");h.update(part);out.write(part)
    need(count==item["bytes"] and h.hexdigest()==item["sha256"] and identity(src.lstat())==item["identity"],"PACK_SOURCE_IDENTITY")
  bounded.flush();os.fsync(bounded.fileno());info=os.fstat(bounded.fileno())
  need(info.st_size==bounded.high_water and info.st_size<=extent,"ZIP_FINAL_EXTENT")
  write_stats={"write_bytes_including_header_rewrites":bounded.write_bytes,"maximum_file_extent":bounded.high_water}
 with zipfile.ZipFile(path) as archive:
  observed=archive.infolist()
  need([x.filename for x in observed]==[x["path"] for x in items],"ZIP_EXACT_MEMBER_ROSTER")
  for member,item in zip(observed,items):
   need(member.file_size==item["bytes"] and member.compress_type==zipfile.ZIP_DEFLATED,"ZIP_MEMBER_EXTENT")
   h=hashlib.sha256();count=0
   with archive.open(member) as f:
    while True:
     part=f.read(CHUNK)
     if not part:break
     count+=len(part);h.update(part)
   need(count==item["bytes"] and h.hexdigest()==item["sha256"],"ZIP_MEMBER_SHA_OR_CRC")
 return {"name":path.name,"bytes":path.stat().st_size,"sha256":digest_file(path),"raw_bytes":sum(x["bytes"] for x in items),"members":len(items),"member_names":[x["path"] for x in items],**write_stats}
def collect(source,destination,prefix):
 wall=time.monotonic();cpu=time.process_time();source=Path(source).resolve();destination=Path(destination).resolve()
 need(source.is_dir() and destination.is_dir() and source!=destination and source not in destination.parents,"COLLECTION_ROOTS")
 need(prefix and all(c.isalnum() or c=="_" for c in prefix) and len(prefix)<=80,"COLLECTION_PREFIX")
 targets=[destination/(prefix+f"_PART_{i:02d}.zip") for i in range(VOLUMES)]
 index_path=destination/(prefix+"_INDEX.json")
 need(all(not p.exists() for p in targets+[index_path]),"COLLECTION_CREATE_ONLY")
 extent,inherited=inherited_extent();entries=[];loads=None;volumes=[];failure=None
 inventory_complete=False;index_estimate=None;stage="SNAPSHOT"
 try:
  entries=snapshot(source);inventory_complete=True
  stage="PLAN";bins,loads=plan_volumes(entries)
  stage="INDEX_PREFLIGHT"
  index_estimate=len(encode(entries))+sum(len(encode(x["path"])) for x in entries)+VOLUMES*4096+65536
  need(index_estimate<=min(2*1024**2,extent),"COLLECTION_INDEX_PREFLIGHT_CAP")
  stage="PACK"
  for path,items in zip(targets,bins):volumes.append(write_volume(path,source,items,extent))
  stage="FINAL_SOURCE_VERIFY"
  for item in entries:
   path=source/item["path"]
   need(identity(path.lstat())==item["identity"] and digest_file(path)==item["sha256"],"FINAL_SOURCE_IDENTITY")
  need(sorted(x["path"] for x in entries)==sorted(p.relative_to(source).as_posix() for p in source.rglob("*") if p.is_file()),"FINAL_SOURCE_ROSTER")
 except BaseException as exc:failure={"stage":stage,"type":type(exc).__name__,"message":str(exc)[:1024]}
 complete_names={v["name"] for v in volumes}
 partial=[{"name":p.name,"bytes":p.stat().st_size,"sha256":digest_file(p)} for p in targets if p.is_file() and p.name not in complete_names]
 placeholders=[];placeholder_errors=[]
 for path in targets:
  if path.exists():continue
  try:
   item=write_volume(path,source,[],extent)
   item["status"]="PLACEHOLDER_UNPROCESSED_NOT_COMPLETED_VOLUME"
   placeholders.append(item)
  except BaseException as exc:
   placeholder_errors.append({"name":path.name,"type":type(exc).__name__,"message":str(exc)[:1024]})
 if placeholder_errors and failure is None:failure={"stage":"PLACEHOLDERS","type":"IncompleteArtifacts","message":"At least one required volume placeholder could not be written."}
 inventory_bytes=encode(entries);omit_entries=index_estimate is not None and index_estimate>min(2*1024**2,extent)
 result={"schema":"wsp.qwen.bounded-evidence-volumes.v1","status":"COMPLETE" if failure is None else "INCOMPLETE_PRESERVED_NO_RETRY","volume_count_planned":VOLUMES,"volume_count_complete":len(volumes),"inventory_complete":inventory_complete,"member_count":len(entries) if inventory_complete else None,"raw_bytes":sum(x["bytes"] for x in entries) if inventory_complete else None,"limits":{"raw_per_volume":RAW_PER_VOLUME,"raw_total":RAW_TOTAL,"members":MEMBERS,"configured_zip_extent":ZIP_EXTENT,"effective_zip_extent":extent,"inherited_RLIMIT_FSIZE":inherited,"limits_modified":False},"algorithm":"FIRST_FIT_DECREASING_BYTES_THEN_NAME; WITHIN_VOLUME_NAME_ORDER","raw_loads":loads,"entries":[] if omit_entries else entries,"inventory_entries_omitted_due_to_cap":omit_entries,"inventory_encoded_bytes":len(inventory_bytes),"inventory_sha256":hashlib.sha256(inventory_bytes).hexdigest(),"volumes":volumes,"partial_volumes":partial,"placeholder_volumes":placeholders,"placeholder_errors":placeholder_errors,"all_declared_volumes_exist":all(p.is_file() for p in targets),"index_preflight_upper_estimate":index_estimate,"failure":failure,"CPU_seconds_before_index":time.process_time()-cpu,"wall_seconds_before_index":time.monotonic()-wall,"original_files_removed":False,"hard_kill_finalization_guaranteed":False}
 data=encode(result);need(len(data)<=2*1024**2 and len(data)<=extent,"COLLECTION_INDEX_CAP")
 with index_path.open("xb") as out:out.write(data);out.flush();os.fsync(out.fileno())
 return result
