from pathlib import Path
import hashlib,importlib.metadata,json,os,sys
os.umask(0o077)
out=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/wsp31_repair_20261214_v1/label_retention_rog_transport_v1")
out.mkdir(mode=0o700,parents=True,exist_ok=True)
root=Path(sys.executable).parents[3]
deps=root/'deps'
def ident(path):
 h=hashlib.sha256()
 with path.open('rb') as stream:
  for block in iter(lambda:stream.read(1048576),b''):h.update(block)
 return {'path':str(path),'bytes':path.stat().st_size,'sha256':h.hexdigest()}
result={'schema':'wsp31-label-rog-existing-runtime-v1','python_version':list(sys.version_info[:3]),
 'python_executable':ident(Path(sys.executable)),'runtime_root':str(root),'deps':str(deps),
 'deps_exists':deps.is_dir(),'new_installs':0,'solver_calls':0,'model_calls':0,
 'private_arrays_deserialized':0,'network_requests':0}
if deps.is_dir():
 result['distributions']={dist.metadata['Name']:dist.version for dist in importlib.metadata.distributions(path=[str(deps)]) if dist.metadata['Name'].lower() in ('numpy','scipy')}
 paths=[deps/'scipy/optimize/_highspy/_core.cpython-312-x86_64-linux-gnu.so',
        Path(sys.executable).parents[1]/'lib/libpython3.12.so.1.0']
 for pattern in ('numpy/_core/_multiarray_umath*.so','numpy.libs/*.so*','scipy.libs/*.so*'):
  paths.extend(sorted(deps.glob(pattern)))
 result['numeric_binary_files']=[ident(p) for p in paths if p.is_file()]
 result['missing_required_highs_core']=not paths[0].is_file()
else:
 result['root_directory_names']=sorted(p.name for p in root.iterdir())
raw=(json.dumps(result,indent=2,sort_keys=True)+'\n').encode()
with (out/'EXISTING_RUNTIME_BINDING.json').open('xb') as stream:stream.write(raw)
print(json.dumps({'result':result,'receipt_bytes':len(raw),'receipt_sha256':hashlib.sha256(raw).hexdigest()},sort_keys=True),flush=True)
