"""Collect the completed native MCP HIA route without invoking any policy or owner."""
from pathlib import Path
import hashlib,io,json,os,stat,tarfile
ROOT=Path('/home/qian-qi/.local/state/hepta-research/wsp2a7-native-mcp-hia-route-20261217-v1')
BASE=Path('/home/qian-qi/.local/state/hepta-research/wsp2a7-hia-f32-owner-20261217-v1')
OLD=Path('/home/qian-qi/.local/state/hepta-research/wsp2a7-mcp-hia-agent-chain-20261217-v2')
PROVIDER=Path('/home/qian-qi/.local/state/hepta-research/wsp2a7-fit53-t6-provider-20261217-v1')
OUT=ROOT.parent/'wsp2a7-native-mcp-hia-route-evidence-20261217-v1'
os.umask(0o077);OUT.mkdir(mode=0o700,exist_ok=False)
sha=lambda b:hashlib.sha256(b).hexdigest()
payload={}
def add(path,name):
 s=path.lstat();assert stat.S_ISREG(s.st_mode) and not path.is_symlink() and s.st_size<=32<<20
 data=path.read_bytes();t=path.stat()
 assert (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(t.st_dev,t.st_ino,t.st_size,t.st_mtime_ns,t.st_ctime_ns)
 assert name not in payload;payload[name]=data
for p in sorted(ROOT.iterdir()):
 if p.is_file():add(p,'route/'+p.name)
for dirname in ['build-v1','build-v2','qualification-v1']:
 for p in sorted((ROOT/dirname).rglob('*')):
  if p.is_file() and p.name!='installed-mcp':add(p,'route/'+str(p.relative_to(ROOT)))
for n in ['f32_patch_batch.profile.json','f32_patch_batch.so']:add(BASE/'kernels'/n,'original-hia-install/'+n)
add(PROVIDER/'inputs/parent_f32.safetensors','original-inputs/parent_f32.safetensors')
for n in ['CANDIDATE_FROZEN.safetensors','PATCH_REQUEST.json']:add(OLD/'output'/n,'original-inputs/'+n)
add(OLD/'ACTUAL_TOOL_SCHEMAS.json','original-inputs/ACTUAL_TOOL_SCHEMAS.json')
manifest=json.loads((ROOT/'SOURCE_MANIFEST_FROZEN.json').read_bytes())
for row in manifest['all_source_files']:
 p=ROOT/'runtime'/row['path'];data=p.read_bytes();assert len(data)==row['bytes'] and sha(data)==row['sha256']
for name in ['src/mcp/runtime/config.rs','src/mcp/runtime/config_tests.rs','src/mcp/server.rs','src/mcp/weight_artifact_cohort.rs','src/mcp/weight_artifact_cohort_tests.rs','src/mcp/weight_artifact_hia_patch.rs','src/mcp/weight_artifact_hia_patch_tests.rs','Cargo.toml','Cargo.lock']:
 add(ROOT/'runtime'/name,'native-source/'+name)
assert len(payload)<=2000 and sum(map(len,payload.values()))<=100<<20
result=json.loads(payload['route/qualification-v1/RESULT.json'])
assert result['passed'] and result['mcp_tool_calls']==20 and result['new_quality_episodes']==0
index={'schema':'hepta.weight.native-mcp-hia-route-evidence-manifest.v1','new_model_or_owner_invocations':0,'source_files_reverified':len(manifest['all_source_files']),'file_count':len(payload),'files':[{'path':n,'bytes':len(b),'sha256':sha(b)} for n,b in sorted(payload.items())]}
payload['FILES_MANIFEST.json']=(json.dumps(index,sort_keys=True,indent=2)+'\n').encode()
archive=OUT/'REMOTE_EVIDENCE.private.tar.gz'
with tarfile.open(archive,'w:gz',compresslevel=9) as tf:
 for name,data in sorted(payload.items()):
  info=tarfile.TarInfo(name);info.size=len(data);info.mode=0o600;info.mtime=0;tf.addfile(info,io.BytesIO(data))
record={'path':str(archive),'sha256':sha(archive.read_bytes()),'bytes':archive.stat().st_size,'files':len(payload),'payload_bytes':sum(map(len,payload.values())),'source_files_reverified':660,'new_model_or_owner_invocations':0}
(OUT/'COLLECTION_RESULT.json').write_text(json.dumps(record,sort_keys=True,indent=2)+'\n')
print(json.dumps(record,sort_keys=True),flush=True)
