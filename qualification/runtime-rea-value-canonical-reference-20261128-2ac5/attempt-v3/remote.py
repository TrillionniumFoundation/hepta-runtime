from pathlib import Path
import os,sys,json,hashlib,subprocess,shutil,stat,time,tomllib,tarfile,gzip,signal,ctypes,resource,traceback
os.umask(0o022)
B=Path("/home/qian-qi/hia-runtime-rea-value-canonical-reference-v3-20261128-2ac5");B.mkdir(mode=0o700,exist_ok=False)
T=Path("/dev/shm/hia-runtime-rea-value-canonical-reference-v3-20261128-2ac5");T.mkdir(mode=0o700,exist_ok=False)
original=Path("/home/qian-qi/hia-runtime-rea-elf-native34-zlib-blocks-20261128-2ac5")
tool=Path("/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin")
payload=json.load(sys.stdin);sha=lambda raw:hashlib.sha256(raw).hexdigest();(B/"remote.py").write_text(payload["remote"])
for name,row in payload["files"].items():
 assert "/"not in name;raw=bytes.fromhex(row["hex"]);assert sha(raw)==row["sha256"];p=B/name;p.write_bytes(raw);p.chmod(0o644)
libc=ctypes.CDLL(None,use_errno=True);assert libc.prctl(36,1,0,0,0)==0
resource.setrlimit(resource.RLIMIT_CORE,(0,0));commands=[];adopted=[];start=time.monotonic();report={}
env=dict(os.environ,PATH=str(tool)+":/usr/bin:/bin",RUSTC=str(tool/"rustc"),CARGO_HOME=str(B/"cargo-home"),CARGO_TARGET_DIR=str(B/"target"),CARGO_NET_OFFLINE="true",CARGO_BUILD_JOBS="2",LANG="C",LC_ALL="C")
def record(p):
 s=p.lstat();assert stat.S_ISREG(s.st_mode)and not p.is_symlink()
 with p.open("rb")as f:d=hashlib.file_digest(f,"sha256").hexdigest()
 return {"bytes":s.st_size,"sha256":d,"mode":stat.S_IMODE(s.st_mode)}
def snapshot(root):return {p.relative_to(root).as_posix():record(p)for p in sorted(root.rglob("*"))if p.is_file()}
def save(name,data):(B/name).write_text(json.dumps(data,sort_keys=True,indent=2)+"\n")
def run(label,args,cap,cwd=None,stdin=None,stdout=None):
 tick=time.monotonic();usage=resource.getrusage(resource.RUSAGE_CHILDREN)
 with (stdout or B/(label+".stdout")).open("xb")as out,(B/(label+".stderr")).open("xb")as err:
  inp=stdin.open("rb")if stdin else subprocess.DEVNULL
  try:p=subprocess.Popen(args,cwd=cwd,env=env,stdin=inp,stdout=out,stderr=err,start_new_session=True)
  finally:
   if stdin:inp.close()
  save(label+".process.json",{"argv":args,"pid":p.pid,"timeout":cap,"cwd":str(cwd)if cwd else None,"stdin":str(stdin)if stdin else None,"stdout":str(stdout)if stdout else None})
  timed=False
  try:rc=p.wait(timeout=cap)
  except subprocess.TimeoutExpired:
   timed=True;os.killpg(p.pid,signal.SIGKILL);rc=p.wait(timeout=3)
  for value in Path("/proc/self/task/"+str(os.getpid())+"/children").read_text().split():
   child=int(value);fd=os.pidfd_open(child)
   try:
    assert os.getpgid(child)==p.pid;signal.pidfd_send_signal(fd,signal.SIGKILL);pid,status=os.waitpid(child,0);adopted.append({"label":label,"pid":pid,"status":status})
   finally:os.close(fd)
 after=resource.getrusage(resource.RUSAGE_CHILDREN)
 row={"label":label,"returncode":rc,"seconds":time.monotonic()-tick,"timeout":cap,"timed_out":timed,"user_cpu_seconds":after.ru_utime-usage.ru_utime,"system_cpu_seconds":after.ru_stime-usage.ru_stime}
 commands.append(row);save(label+".result.json",row)
 with (B/"progress.jsonl").open("ab")as f:f.write((json.dumps(row)+"\n").encode())
 assert rc==0 and not timed and not adopted,row
 return row
try:
 previous=Path("/home/qian-qi/hia-runtime-rea-value-canonical-reference-v2-20261128-2ac5")
 failed=json.loads((previous/"failed.json").read_bytes());assert failed["status"]=="FAILED"and "windows-sys"in failed["error"]and not any(r["label"]=="build-reference"for r in failed["commands"])
 previous_files=snapshot(previous);save("prior-preflight-failure-files.json",previous_files)
 with (B/"prior-preflight-failure.tar.gz").open("xb")as raw:
  with gzip.GzipFile(fileobj=raw,mode="wb",mtime=0)as packed:
   with tarfile.open(fileobj=packed,mode="w")as tar:
    for name in previous_files:tar.add(previous/name,arcname=name,recursive=False)
 seen=set()
 with tarfile.open(B/"prior-preflight-failure.tar.gz","r:gz")as tar:
  for m in tar:
   assert m.isfile()and m.name in previous_files and m.name not in seen;seen.add(m.name);data=tar.extractfile(m).read();row=previous_files[m.name]
   assert len(data)==row["bytes"]and sha(data)==row["sha256"]and m.mode==row["mode"]
 assert seen==set(previous_files)and snapshot(previous)==previous_files
 save("prior-preflight-failure-capture.json",{"status":"COMPLETE_PREPRODUCT_FAILURE_PRESERVED","files":len(seen),"archive":record(B/"prior-preflight-failure.tar.gz"),"product_executed":False,"correction":"Retain target-filtered metadata as dependency resolution evidence; validate the exact native compiled features from every compiler-artifact. Cargo metadata includes a Windows-only dependency feature union even under target filtering. No dependency declarations, original lock, compiler, profile, source, or execution budget changed."})
 projection=json.loads((B/"dependency-projection.json").read_bytes());lock=(B/"original-Cargo.lock").read_bytes()
 assert sha(lock)==projection["original_lock_sha256"]=="b868d2529f17dfb78ba390e078eb281a98d9850e4eaa12245739fec43ec97823"
 assert (original/"project/Cargo.lock").read_bytes()==lock
 assert sha((B/"reference-Cargo.toml").read_bytes())=="8e307706ac3d3b973ffdc4840902b309c70a027618756f3f35dca4a12d22a12c"
 assert tomllib.loads((B/"reference-Cargo.toml").read_text())["profile"]==tomllib.loads((original/"project/Cargo.toml").read_text())["profile"]
 locked={(x["name"],x["version"]):x["checksum"]for x in tomllib.loads(lock.decode())["package"]if x.get("source")}
 selected={(x["name"],x["version"]):x["checksum"]for x in projection["packages"]}
 assert all(locked[k]==v for k,v in selected.items())
 cache=original/"cargo-home/registry/cache/index.crates.io-1949cf8c6b5b557f"
 vendor=B/"vendor";vendor.mkdir();archives=B/"original-crate-archives";archives.mkdir()
 original_archives={};source_rows=[]
 for (name,version),checksum in sorted(selected.items()):
  archive=cache/(name+"-"+version+".crate");raw=archive.read_bytes();assert sha(raw)==checksum
  original_archives[str(archive)]=record(archive);(archives/archive.name).write_bytes(raw)
  crate_name=name+"-"+version;dest=vendor/crate_name;dest.mkdir();seen=set();hashes={}
  with tarfile.open(archive,"r:gz")as tar:
   for m in tar:
    parts=Path(m.name).parts;assert parts and parts[0]==crate_name and all(p not in (".","..")for p in parts)and not m.name.startswith("/")
    rel=Path(*parts[1:]);assert m.name not in seen;seen.add(m.name)
    if m.isdir():(dest/rel).mkdir(parents=True,exist_ok=True);continue
    assert m.isfile()and not m.issym()and not m.islnk(),m.name
    data=tar.extractfile(m).read();assert len(data)==m.size;p=dest/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data);p.chmod(m.mode&0o777);hashes[rel.as_posix()]=sha(data)
  assert not(dest/".cargo-checksum.json").exists()
  (dest/".cargo-checksum.json").write_text(json.dumps({"files":hashes,"package":checksum},sort_keys=True)+"\n")
  source_rows.append({"name":name,"version":version,"checksum":checksum,"files":len(hashes),"bytes":sum((dest/p).stat().st_size for p in hashes)})
 save("original-archives-before.json",original_archives);save("vendor-package-projection.json",source_rows);vendor_before=snapshot(vendor);save("vendor-before.json",vendor_before)
 crate=B/"rust";(crate/"src").mkdir(parents=True);(crate/".cargo").mkdir()
 shutil.copy2(B/"reference-Cargo.toml",crate/"Cargo.toml");shutil.copy2(B/"canonical_reference.rs",crate/"src/main.rs")
 (crate/".cargo/config.toml").write_text('[source.crates-io]\nreplace-with = "captured-original"\n[source.captured-original]\ndirectory = '+json.dumps(str(vendor))+'\n')
 run("rustc-version",[str(tool/"rustc"),"-Vv"],30);assert b"rustc 1.95.0 "in(B/"rustc-version.stdout").read_bytes()
 run("resolve",[str(tool/"cargo"),"generate-lockfile","--offline"],60,crate)
 packages=tomllib.loads((crate/"Cargo.lock").read_text())["package"]
 for p in packages:
  if p.get("source"):assert p["source"]=="registry+https://github.com/rust-lang/crates.io-index"and selected[(p["name"],p["version"])]==p["checksum"]
 save("resolved-projection.json",{"original_lock_sha256":sha(lock),"qa_lock":record(crate/"Cargo.lock"),"packages":packages,"scope":"Exact original selected dependency versions/checksums/features and unchanged release profile; mechanical streaming reference, not whole Runtime qualification."})
 run("metadata",[str(tool/"cargo"),"metadata","--locked","--offline","--filter-platform","x86_64-unknown-linux-gnu","--format-version","1"],60,crate)
 metadata=json.loads((B/"metadata.stdout").read_bytes())
 actual_features={}
 for node in metadata["resolve"]["nodes"]:
  pkg=next(p for p in metadata["packages"]if p["id"]==node["id"])
  if pkg["name"]in projection["features"]:actual_features[pkg["name"]]=node["features"]
 expected_metadata={k:list(v)for k,v in projection["features"].items()}
 expected_metadata["tokio"]=sorted(expected_metadata["tokio"]+["windows-sys"])
 assert actual_features==expected_metadata,(actual_features,expected_metadata)
 save("metadata-resolution-features.json",{"observed":actual_features,"expected_native_compiled":projection["features"],"known_resolution_only_difference":{"tokio":["windows-sys"]},"native_feature_authority":"actual compiler-artifact.features below; exact equality mandatory before reference execution"})
 source_before=snapshot(crate);save("reference-source-before.json",source_before)
 run("build-reference",[str(tool/"cargo"),"build","--release","--offline","--locked","-j","2","--message-format=json-render-diagnostics"],600,crate)
 actual_compiled={}
 for line in (B/"build-reference.stdout").read_text().splitlines():
  try:artifact=json.loads(line)
  except ValueError:continue
  if artifact.get("reason")=="compiler-artifact":
   target=artifact.get("target",{});name=target.get("name","").replace("_","-")
   key=next((k for k in projection["features"]if k.replace("_","-")==name),None)
   if key and "custom-build"not in target.get("kind",[]):actual_compiled[key]=artifact["features"]
 assert actual_compiled==projection["features"],(actual_compiled,projection["features"])
 save("actual-compiled-features.json",actual_compiled)
 exe=B/"target/release/hia-rea-value-stream-original-reference";frozen=B/"original-canonical-reference";shutil.copy2(exe,frozen);frozen.chmod(0o500)
 # Restore every original worker reply byte, including its final newline.
 original_input=T/"worker-reply.json";digest=hashlib.sha256();length=0
 with gzip.open(B/"original-worker-reply.gz","rb")as src,original_input.open("xb")as dst:
  while True:
   block=src.read(4*1024*1024)
   if not block:break
   dst.write(block);digest.update(block);length+=len(block)
 assert length==3221225760 and digest.hexdigest()=="108fb5e26831da02859b6fa2dbde54baa0015cc8e6329576460e8241091ff9b7"
 save("complete-input.json",{"raw_bytes":length,"raw_sha256":digest.hexdigest(),"gzip":record(B/"original-worker-reply.gz"),"materialized":str(original_input),"scope":"Exact complete original maximum worker stdout, including newline; no synthetic or truncated JSON."})
 canonical=T/"canonical.json"
 run("canonical-reference",[str(frozen)],30,crate,original_input,canonical)
 assert not(B/"canonical-reference.stderr").read_bytes()
 digest=hashlib.sha256();count=0
 with canonical.open("rb")as src,(B/"canonical.stdout.gz").open("xb")as raw:
  with gzip.GzipFile(fileobj=raw,mode="wb",mtime=0,compresslevel=1)as dst:
   while True:
    block=src.read(4*1024*1024)
    if not block:break
    digest.update(block);count+=len(block);dst.write(block)
 compressed_digest=hashlib.sha256();compressed_count=0
 with gzip.open(B/"canonical.stdout.gz","rb")as src,canonical.open("rb")as original_out:
  while True:
   block=src.read(4*1024*1024)
   if not block:break
   assert original_out.read(len(block))==block;compressed_digest.update(block);compressed_count+=len(block)
  assert not original_out.read(1)
 assert compressed_count==count and compressed_digest.digest()==digest.digest()
 assert record(original_input)["sha256"]=="108fb5e26831da02859b6fa2dbde54baa0015cc8e6329576460e8241091ff9b7"
 canonical_record={"bytes":count,"sha256":digest.hexdigest(),"gzip":record(B/"canonical.stdout.gz"),"materialized":str(canonical),"complete_compressed_bytes_independently_read_back":True,"appended_newline":False,"not_worker_typed_field_order_hash":True}
 save("canonical-output.json",canonical_record)
 assert snapshot(crate)==source_before and snapshot(vendor)==vendor_before
 for p,row in original_archives.items():assert record(Path(p))==row
 for name,row in payload["files"].items():assert record(B/name)["sha256"]==row["sha256"]
 assert (original/"project/Cargo.lock").read_bytes()==lock
 # Preserve compiler artifacts as well as source, dependency archives, output and all observations.
 artifact_records={}
 for line in (B/"build-reference.stdout").read_text().splitlines():
  try:r=json.loads(line)
  except ValueError:continue
  if r.get("reason")=="compiler-artifact":
   for name in r.get("filenames",[]):
    p=Path(name)
    if p.is_file():artifact_records[str(p)]=record(p)
 save("compiler-artifact-files.json",artifact_records)
 report={"status":"ACTUAL_ORIGINAL_LOCKED_STREAMING_CANONICAL_REFERENCE_PASS","commands":commands,"canonical":canonical_record,"input_bytes":length,"input_sha256":"108fb5e26831da02859b6fa2dbde54baa0015cc8e6329576460e8241091ff9b7","reference_binary":record(frozen),"original_reference_profile_unchanged":True,"dependency_packages":len(selected),"compiled_features_exact":True,"all_sources_and_original_archives_unchanged":True,"adopted":adopted,"seconds":time.monotonic()-start,"whole_runtime_qualified":False}
 save("terminal.json",report)
 members=snapshot(B);save("file-manifest.json",members)
 cap=B.parent/(B.name+".tar.gz")
 with cap.open("xb")as raw:
  with gzip.GzipFile(fileobj=raw,mode="wb",mtime=0,compresslevel=6)as packed:
   with tarfile.open(fileobj=packed,mode="w")as tar:
    for p in sorted(B.rglob("*")):
     if p.is_file():tar.add(p,arcname=p.relative_to(B).as_posix(),recursive=False)
 for name,row in members.items():assert record(B/name)==row
 sys.stdout.buffer.write(cap.read_bytes());sys.stdout.buffer.flush()
except BaseException as e:
 save("failed.json",{"status":"FAILED","error":repr(e),"traceback":traceback.format_exc(),"commands":commands,"adopted":adopted,"seconds":time.monotonic()-start});raise
