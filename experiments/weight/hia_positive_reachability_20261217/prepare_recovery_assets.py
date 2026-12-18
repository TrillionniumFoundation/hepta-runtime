"""Restore fixed source/input bytes only; never import HIA or a model."""
from pathlib import Path,PurePosixPath
import hashlib,json,zipfile
root=Path(__file__).resolve().parent
sha=lambda b:hashlib.sha256(b).hexdigest()
archives=[('COMPILER_52_EXACT.zip','625e845b0081b6d6b854da35446448ae59811ae64c423c392c85a8ab2b0e2fa4'),('REVIEW_ASSETS_EXACT.zip','429614866d6c88fef74b6dfb30e2fc9ed7903d5200ea4dfc14a6c9acadd932cb')]
for name,expected in archives:
 raw=(root/name).read_bytes();assert sha(raw)==expected
 with zipfile.ZipFile(root/name) as z:
  for info in z.infolist():
   rel=PurePosixPath(info.filename);assert not rel.is_absolute() and '..' not in rel.parts and not info.is_dir()
   path=root/rel;assert not path.exists()
   path.parent.mkdir(parents=True,exist_ok=True)
   with path.open('xb') as f:f.write(z.read(info))
mraw=(root/'COMPILER_SOURCE_CLOSURE.json').read_bytes()
assert sha(mraw)=='4c6f28feef5fe9211087e97ea80890c4374362528b9ff173cc360390eeea85e4'
manifest=json.loads(mraw);assert len(manifest['files'])==52
for row in manifest['files']:
 b=(root/'compiler_snapshot'/row['path']).read_bytes()
 assert len(b)==row['bytes'] and sha(b)==row['sha256']
praw=(root/'old_primary_PROTOCOL_reconstructed_final.json').read_bytes()
assert sha(praw)=='fdfbda13b35b4e74ee39c5d88f90945b5ad6fb78eeee182b34acfc02b88c8f60'
checked=[]
for row in json.loads(praw)['source_files']:
 if row['path']=='REAL_INPUTS_FROZEN.json':continue
 b=(root/row['path']).read_bytes()
 assert len(b)==row['bytes'] and sha(b)==row['sha256'],row['path']
 checked.append(row['path'])
fixtures=json.loads((root/'FIXTURES_FROZEN.json').read_bytes())
for row in fixtures['cases']:
 b=(root/row['path']).read_bytes();assert len(b)==row['bytes'] and sha(b)==row['sha256']
out={'status':'exact_assets_restored_without_native_execution','compiler_files':52,'old_primary_source_files_verified':checked,'fixture_payloads_verified':len(fixtures['cases']),'pending_original_world_input_manifest':True,'HIA_compile_calls':0,'native_calls':0,'Actor_calls':0,'value_dp_calls':0}
(root/'ASSET_RECOVERY_RESULT.json').write_text(json.dumps(out,indent=2)+'\n')
print(json.dumps(out),flush=True)
