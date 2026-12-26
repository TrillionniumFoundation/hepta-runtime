"""Recover exact source bytes and an explicitly new dependency closure; no HIA import."""
import argparse,hashlib,json,os,stat,zipfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def ordinary(path,expected):
 path=Path(path);assert path.resolve(strict=True)==path and not path.is_symlink()
 with path.open('rb') as f:
  before=os.fstat(f.fileno());assert stat.S_ISREG(before.st_mode) and before.st_nlink==1
  data=f.read();after=os.fstat(f.fileno())
 assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
 assert pin(data)=={k:expected[k] for k in ('bytes','sha256')};return data

def main():
 p=argparse.ArgumentParser();p.add_argument('--inputs-sha256',required=True);a=p.parse_args();os.umask(0o077)
 raw=(HERE/'OFFLINE_INPUTS.json').read_bytes();assert pin(raw)['sha256']==a.inputs_sha256;m=json.loads(raw)
 assert m['schema']=='hepta.f64-linear-local-offline-recovery.v1' and m['native_execution_authorized_by_preparation'] is False
 root=Path(m['target']);assert root==Path('/dev/shm/e044_f64_linear_local_v1') and not root.exists() and not root.is_symlink()
 arc=ordinary(m['archive']['path'],m['archive']);original=json.loads(ordinary(m['original_binding']['path'],m['original_binding']))
 total=sum(v['bytes'] for part in ('source','dependencies') for v in m[part].values());assert total<=m['maximum_restored_bytes']
 assert len(m['source'])==513 and len(m['dependencies'])==131
 # Validate every input before publishing a fresh private closure.
 with zipfile.ZipFile(m['archive']['path']) as z:
  for part in ('source','dependencies'):
   for name,desc in m[part].items():
    rel=Path(name);assert not rel.is_absolute() and '..' not in rel.parts and '__pycache__' not in rel.parts and rel.suffix!='.pyc'
    data=z.read(desc['member']) if 'member' in desc else ordinary(desc['path'],desc)
    assert pin(data)=={k:desc[k] for k in ('bytes','sha256')}
  root.mkdir(mode=0o700)
  for part in ('source','dependencies'):
   for name,desc in sorted(m[part].items()):
    dest=root/part/name;dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    data=z.read(desc['member']) if 'member' in desc else ordinary(desc['path'],desc)
    assert pin(data)=={k:desc[k] for k in ('bytes','sha256')}
    with dest.open('xb') as f:f.write(data);f.flush();os.fsync(f.fileno())
    dest.chmod(0o600);assert pin(dest.read_bytes())=={k:desc[k] for k in ('bytes','sha256')}
 bindings={'hepta_package_sha256':original['hepta_package_sha256'],'support_files':original['support_files'],'dependencies':{k:{f:v[f] for f in ('bytes','sha256')} for k,v in m['dependencies'].items()},'origin':{'original_binding':m['original_binding'],'original_archive':m['archive'],'unchanged_original_dependency_files':114,'old_rpds_files_removed':m['original_dependencies_removed'],'new_distributions':m['new_distributions'],'excluded_bytecode':m['excluded_bytecode'],'note':'Complete new local dependency identity; not the ROG121 dependency closure.'}}
 b=(json.dumps(bindings,sort_keys=True,indent=2)+'\n').encode()
 with (HERE/'SOURCE_BINDINGS.json').open('xb') as f:f.write(b)
 result={'schema':'hepta.f64-linear-local-offline-preparation.v1','passed':True,'target':str(root),'inputs':pin(raw),'restored_bytes':total,'source_files':513,'dependency_files':131,'source_bindings':pin(b),'original_package_sha256':original['hepta_package_sha256'],'new_native_calls':0,'new_Core_calls':0,'HIA_imports':0,'Rust_binary_copies':0}
 with (HERE/'OFFLINE_PREPARATION.json').open('x') as f:f.write(json.dumps(result,sort_keys=True,indent=2)+'\n')
 print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
