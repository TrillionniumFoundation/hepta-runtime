import pathlib,hashlib,json,os,sys,subprocess,time,platform,shutil
os.umask(0o077)
task=pathlib.Path("/Users/qianqi/hepta-wsp-darwin-119312d02645-20261204")
base=task/"owner-runtime-003";root=task/"deployment-bridge-001/shadow-runtime-001";source=root/"source"
packet=json.load(sys.stdin);expected=packet["expected_compiler_inputs"];qr=packet["qr_files"]
sha=lambda b:hashlib.sha256(b).hexdigest()
root.mkdir(mode=0o700,exist_ok=False)
before={}
for name,want in sorted(expected.items()):
 p=pathlib.PurePosixPath(name)
 if p.is_absolute() or ".." in p.parts or not (name.startswith(("src/","vendor/")) or name in ("Cargo.toml","Cargo.lock")):raise ValueError("input path scope")
 raw=qr[name].encode() if name in qr else (base/name).read_bytes()
 if sha(raw)!=want:raise ValueError("source mismatch: "+name)
 target=source/name;target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 with target.open("xb") as f:f.write(raw)
 before[name]=want
shadow=packet["shadow_script"].encode()
if sha(shadow)!=packet["shadow_script_sha256"]:raise ValueError("shadow driver hash")
(root/"shadow_mcp.py").write_bytes(shadow)
manifest={"schema":"hepta.mac-wsp-shadow-source.v1","compiler_inputs":before,"source_mix":"main0d649 plus exact Darwin13Rust and QR4Rust; every compiled source matches independent Linux manifest projection","linux_source_manifest_sha256":packet["linux_source_manifest_sha256"],"base":packet["main_base"],"qr_commit":packet["qr_source_commit"],"darwin_patch_sha256":packet["darwin_patch_sha256"],"shadow_script_sha256":sha(shadow),"installed_controller_source_not_used":True,"legacy_retirement_ported":False}
(root/"SOURCE_MANIFEST.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
def verify():
 actual={str(p.relative_to(source)) for p in source.rglob("*") if p.is_file()}
 if actual!=set(expected):raise ValueError("source set changed")
 for name,want in expected.items():
  p=source/name
  if p.is_symlink() or sha(p.read_bytes())!=want:raise ValueError("source drift "+name)
verify()
toolbin=pathlib.Path("/Users/qianqi/.rustup/toolchains/1.98.0-aarch64-apple-darwin/bin")
targetdir=task/"owner-runtime-001/target"
tmp=root/"tmp";tmp.mkdir(mode=0o700)
env=dict(os.environ,PATH=str(toolbin)+":"+os.environ.get("PATH",""),RUSTC=str(toolbin/"rustc"),CARGO_BUILD_JOBS="2",CARGO_TARGET_DIR=str(targetdir),TMPDIR=str(tmp))
argv=[str(toolbin/"cargo"),"build","--locked","--offline","--no-default-features","--bin","hepta-runtime","--message-format=json"]
begin=time.monotonic()
with (root/"BUILD.stdout").open("xb") as out,(root/"BUILD.stderr").open("xb") as err:
 result=subprocess.run(argv,cwd=source,env=env,stdout=out,stderr=err,timeout=600)
receipt={"schema":"hepta.mac-wsp-shadow-build.v1","argv":argv,"elapsed_seconds":time.monotonic()-begin,"exit_code":result.returncode,"source_manifest_sha256":sha((root/"SOURCE_MANIFEST.json").read_bytes()),"compiler":subprocess.check_output([str(toolbin/"rustc"),"--version"],text=True).strip(),"platform":platform.platform(),"source_inputs":len(expected),"source_unchanged":False,"source_mix":manifest["source_mix"],"cargo_target_dir":str(targetdir),"shadow_script_sha256":sha(shadow),"live_controller_modified":False}
verify();receipt["source_unchanged"]=True
for name in ["BUILD.stdout","BUILD.stderr"]:
 raw=(root/name).read_bytes();receipt[name]={"bytes":len(raw),"sha256":sha(raw)}
if result.returncode==0:
 artifacts=[]
 for line in (root/"BUILD.stdout").read_text().splitlines():
  try:item=json.loads(line)
  except ValueError:continue
  if item.get("reason")=="compiler-artifact" and item.get("target",{}).get("name")=="hepta-runtime" and item.get("executable"):artifacts.append(item["executable"])
 if len(artifacts)!=1:raise ValueError("no unique CLI binary")
 original=pathlib.Path(artifacts[0]);binroot=root/"bin";binroot.mkdir(mode=0o700)
 binary=binroot/"hepta-runtime";shutil.copyfile(original,binary);binary.chmod(0o700)
 receipt["binary"]={"path":str(binary),"bytes":binary.stat().st_size,"sha256":sha(binary.read_bytes())}
with (root/"BUILD_RESULT.json").open("x") as f:json.dump(receipt,f,indent=2,sort_keys=True);f.write("\n")
print(json.dumps({"stage":"build","result":receipt},sort_keys=True),flush=True)
if result.returncode:raise SystemExit(result.returncode)
shadow_argv=["/usr/bin/python3","-I","-B",str(root/"shadow_mcp.py"),"--binary",str(binary),"--expected-binary-sha256",receipt["binary"]["sha256"],"--source",str(source),"--output",str(root/"mcp-run-001")]
begin=time.monotonic()
with (root/"SHADOW.stdout").open("xb") as out,(root/"SHADOW.stderr").open("xb") as err:
 tested=subprocess.run(shadow_argv,cwd=root,env=env,stdout=out,stderr=err,timeout=180)
verify()
record={"schema":"hepta.mac-wsp-shadow-execution.v1","argv":shadow_argv,"exit_code":tested.returncode,"elapsed_seconds":time.monotonic()-begin,"source_unchanged":True,"binary_unchanged":sha(binary.read_bytes())==receipt["binary"]["sha256"],"binary_sha256":receipt["binary"]["sha256"],"source_manifest_sha256":receipt["source_manifest_sha256"],"live_controller_modified":False,"legacy_retirement_ported":False}
for name in ["SHADOW.stdout","SHADOW.stderr"]:
 raw=(root/name).read_bytes();record[name]={"bytes":len(raw),"sha256":sha(raw)}
with (root/"SHADOW_RESULT.json").open("x") as f:json.dump(record,f,indent=2,sort_keys=True);f.write("\n")
print(json.dumps({"stage":"shadow","result":record,"stderr":(root/"SHADOW.stderr").read_text(),"summary":json.loads((root/"mcp-run-001/result.json").read_text()) if (root/"mcp-run-001/result.json").exists() else None},sort_keys=True),flush=True)
raise SystemExit(tested.returncode)
