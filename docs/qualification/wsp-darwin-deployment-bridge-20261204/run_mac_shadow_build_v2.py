import pathlib,hashlib,json,os,sys,subprocess,time,platform,shutil
os.umask(0o077)
task=pathlib.Path("/Users/qianqi/hepta-wsp-darwin-119312d02645-20261204")
root=task/"deployment-bridge-001/shadow-runtime-001";source=root/"source"
sha=lambda b:hashlib.sha256(b).hexdigest()
manifest_bytes=(root/"SOURCE_MANIFEST.json").read_bytes()
if sha(manifest_bytes)!="f6efc1d687e942cb5ffed3643361cd3d266c6b4e913304013a238f2d6f88e62c":raise ValueError("source manifest changed")
manifest=json.loads(manifest_bytes);expected=manifest["compiler_inputs"]
shadow=(root/"shadow_mcp.py").read_bytes()
if sha(shadow)!="d59a87a02afe1fe74ce3b7a896d5a1a5a9383917de3a0cf8e2119dd617b448cc":raise ValueError("shadow driver changed")
def verify():
 actual={str(p.relative_to(source)) for p in source.rglob("*") if p.is_file()}
 if actual!=set(expected):raise ValueError("source set changed")
 for name,want in expected.items():
  p=source/name
  if p.is_symlink() or sha(p.read_bytes())!=want:raise ValueError("source drift "+name)
verify()
toolbin=pathlib.Path("/Users/qianqi/.rustup/toolchains/1.98.0-aarch64-apple-darwin/bin")
targetdir=task/"owner-runtime-001/target"
tmp=root/"tmp";tmp.mkdir(mode=0o700,exist_ok=True)
env=dict(os.environ,PATH=str(toolbin)+":"+os.environ.get("PATH",""),RUSTC=str(toolbin/"rustc"),CARGO_BUILD_JOBS="2",CARGO_TARGET_DIR=str(targetdir),TMPDIR=str(tmp))
argv=[str(toolbin/"cargo"),"build","--locked","--all-features","--bin","hepta-runtime","--message-format=json"]
begin=time.monotonic()
with (root/"BUILD_V2.stdout").open("xb") as out,(root/"BUILD_V2.stderr").open("xb") as err:
 result=subprocess.run(argv,cwd=source,env=env,stdout=out,stderr=err,timeout=780)
receipt={"schema":"hepta.mac-wsp-shadow-build.v1","argv":argv,"elapsed_seconds":time.monotonic()-begin,"exit_code":result.returncode,"source_manifest_sha256":sha((root/"SOURCE_MANIFEST.json").read_bytes()),"compiler":subprocess.check_output([str(toolbin/"rustc"),"--version"],text=True).strip(),"platform":platform.platform(),"source_inputs":len(expected),"source_unchanged":False,"source_mix":manifest["source_mix"],"cargo_target_dir":str(targetdir),"shadow_script_sha256":sha(shadow),"live_controller_modified":False}
verify();receipt["source_unchanged"]=True
for name in ["BUILD_V2.stdout","BUILD_V2.stderr"]:
 raw=(root/name).read_bytes();receipt[name]={"bytes":len(raw),"sha256":sha(raw)}
if result.returncode==0:
 artifacts=[]
 for line in (root/"BUILD_V2.stdout").read_text().splitlines():
  try:item=json.loads(line)
  except ValueError:continue
  if item.get("reason")=="compiler-artifact" and item.get("target",{}).get("name")=="hepta-runtime" and item.get("executable"):artifacts.append(item["executable"])
 if len(artifacts)!=1:raise ValueError("no unique CLI binary")
 original=pathlib.Path(artifacts[0]);binroot=root/"bin";binroot.mkdir(mode=0o700)
 binary=binroot/"hepta-runtime";shutil.copyfile(original,binary);binary.chmod(0o700)
 receipt["binary"]={"path":str(binary),"bytes":binary.stat().st_size,"sha256":sha(binary.read_bytes())}
with (root/"BUILD_V2_RESULT.json").open("x") as f:json.dump(receipt,f,indent=2,sort_keys=True);f.write("\n")
print(json.dumps({"stage":"build","result":receipt},sort_keys=True),flush=True)
if result.returncode:raise SystemExit(result.returncode)
shadow_argv=["/usr/bin/python3","-I","-B",str(root/"shadow_mcp.py"),"--binary",str(binary),"--expected-binary-sha256",receipt["binary"]["sha256"],"--source",str(source),"--output",str(root/"mcp-run-001")]
begin=time.monotonic()
with (root/"SHADOW_V2.stdout").open("xb") as out,(root/"SHADOW_V2.stderr").open("xb") as err:
 tested=subprocess.run(shadow_argv,cwd=root,env=env,stdout=out,stderr=err,timeout=180)
verify()
record={"schema":"hepta.mac-wsp-shadow-execution.v1","argv":shadow_argv,"exit_code":tested.returncode,"elapsed_seconds":time.monotonic()-begin,"source_unchanged":True,"binary_unchanged":sha(binary.read_bytes())==receipt["binary"]["sha256"],"binary_sha256":receipt["binary"]["sha256"],"source_manifest_sha256":receipt["source_manifest_sha256"],"live_controller_modified":False,"legacy_retirement_ported":False}
for name in ["SHADOW_V2.stdout","SHADOW_V2.stderr"]:
 raw=(root/name).read_bytes();record[name]={"bytes":len(raw),"sha256":sha(raw)}
with (root/"SHADOW_V2_RESULT.json").open("x") as f:json.dump(record,f,indent=2,sort_keys=True);f.write("\n")
print(json.dumps({"stage":"shadow","result":record,"stderr":(root/"SHADOW_V2.stderr").read_text(),"summary":json.loads((root/"mcp-run-001/result.json").read_text()) if (root/"mcp-run-001/result.json").exists() else None},sort_keys=True),flush=True)
raise SystemExit(tested.returncode)
