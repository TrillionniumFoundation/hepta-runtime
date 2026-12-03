"""Restore the two original shell metadata files in an owned source view.

The complete older materializer runs first, unchanged. Its exact two displaced
preimages remain physically retained, so the additional transformation is fully
invertible and every other selected source byte and mode is checked. The current
production packer, Rust sources and vendor metadata are never modified.
"""
from pathlib import Path
import ast,hashlib,json,stat

PREFIX=Path('tests/hia_native/historical_public58')
PROFILE=PREFIX/'RECIPE_PROFILE.json'
PROFILE_PIN={'bytes': 18020, 'sha256': '2f48464f6f26a8cdd2dd9d0cb13bf9249b9778960fb84f03362973896bce1629', 'git_blob': '7dacb0bde6bbdd79696ca20f9b3ac6dc78c9cb3d'}
PREIMAGES=Path('HISTORICAL_RECIPE_PREIMAGES')
RECEIPT='HISTORICAL_RECIPE_SOURCE.json'
VENDOR_PATHS={'vendor/ruzstd/HEPTA_PATCH.md','vendor/ruzstd/UPSTREAM_SOURCE.json'}
SHELL_COMMIT='93f320a8e02b522e4bafd4a2cf346d68069ec74b'

def require(value,label):
 if not value:raise ValueError(label)

def authority(root,old):
 raw=old.read(root,PROFILE);require(old.pin(raw)==PROFILE_PIN,'original recipe authority changed')
 value=json.loads(raw);restore=value['restore']
 require(value['schema']=='hepta.historical-public58.vendor-source-profile.v1' and set(restore)==VENDOR_PATHS,'original recipe scope changed')
 require(value['original_shell_commit']==SHELL_COMMIT,'original recipe commits changed')
 require(value['original_shell_tree']=='fa9ed3d5ac507f2f8a7f15aa5716e5a235282188','original recipe trees changed')
 for field in ['whole_runtime_replaced','old_path_removed','production_activated']:require(value[field] is False,'source custody is not runtime qualification')
 fixture=root/PREFIX/'recipe_source'
 require({p.relative_to(fixture).as_posix() for p in fixture.rglob('*') if p.is_file()}==set(restore),'complete original recipe fixture inventory changed')
 captured={PROFILE.as_posix():raw}
 for name,row in restore.items():
  require(row['fixture']==(PREFIX/'recipe_source'/name).as_posix() and row['mode']==0o644,'recipe path or mode changed')
  require(row['commit']==SHELL_COMMIT,'recipe source attribution changed')
  raw=old.read(root,row['fixture']);require(old.pin(raw)==row['retained'],'original recipe bytes changed: '+name);captured[row['fixture']]=raw
 metadata=value['shell_metadata_authority'];raw=old.read(root,metadata['path']);require(old.pin(raw)=={k:metadata[k] for k in ['bytes','sha256','git_blob']},'complete shell metadata authority changed')
 require(json.loads(raw)['production_metadata_inputs']==value['complete_original_shell_metadata_inputs'] and len(value['complete_original_shell_metadata_inputs'])==71,'complete original shell metadata domain changed')
 captured[metadata['path']]=raw
 for name,raw in captured.items():require(old.read(root,name)==raw,'recipe authority drifted at terminal readback: '+name)
 return value

def snapshot(root,old):
 result={}
 for name,path in old.selected(root).items():
  before=path.lstat();raw=old.read(root,name);after=path.lstat()
  require((before.st_dev,before.st_ino,before.st_mode,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_mode,after.st_size,after.st_mtime_ns,after.st_ctime_ns),'source changed while snapshotting')
  require(stat.S_ISREG(after.st_mode),'recipe input is not regular')
  result[name]={**old.pin(raw),'mode':after.st_mode&0o777}
 return result

def metadata_domains(root,old,value,projected):
 for name,expected in value['complete_original_shell_metadata_inputs'].items():
  selected=value['restore'][name]['fixture'] if not projected and name in VENDOR_PATHS else name
  raw=old.read(root,selected);actual=old.pin(raw)
  require(all(actual['git_blob' if k=='git_blob_sha1' else k]==v for k,v in expected.items()),'complete original shell metadata differs: '+name)

def project(root,old):
 root=root.resolve(strict=True)
 require(not (root/RECEIPT).exists() and not (root/PREIMAGES).exists(),'recipe output was already populated')
 original_verification=old.verify_original_materialized(root)
 value=authority(root,old);original=snapshot(root,old);receipt_raw=old.read(root,'HISTORICAL_PUBLIC_SOURCE.json');prior=json.loads(receipt_raw)
 require(prior['output_source']==str(root),'only this owned materialized output may be transformed')
 reference,required=old.reference_authority(root);profile=json.loads(old.read(root,PREFIX/'PROFILE.json'))
 require(not set(value['restore'])&(set(required)|set(profile['restore'])),'recipe changes an immutable earlier reference or graph domain')
 for name,row in value['restore'].items():require(original[name]=={**row['current'],'mode':row['mode']},'historical recipe preimage changed: '+name)
 metadata_domains(root,old,value,False)
 expected=dict(original)
 # Mutate only the directory just created by the exact older materializer.
 for name,row in value['restore'].items():
  raw=old.read(root,name);target=root/PREIMAGES/name;target.parent.mkdir(parents=True,exist_ok=True)
  with target.open('xb') as stream:stream.write(raw)
  target.chmod(row['mode']);replacement=old.read(root,row['fixture'])
  with (root/name).open('wb') as stream:stream.write(replacement)
  (root/name).chmod(row['mode']);expected[name]={**row['retained'],'mode':row['mode']}
 require(snapshot(root,old)==expected,'recipe projection changed an undeclared byte or mode')
 metadata_domains(root,old,value,True)
 receipt=dict(schema='hepta.historical-public58.recipe-source-receipt.v1',status='ORIGINAL_RECIPES_PROJECTED',authority=PROFILE_PIN,source_root=str(root),
  original_materialized_receipt=old.pin(receipt_raw),original_materialized_verification=original_verification,
  input_files=original,projected_files=expected,restored_paths=sorted(value['restore']),
  original_shell_commit=SHELL_COMMIT,
  native_or_rust_executed=False,historical_pass_relabelled=False,current_production_sources_unchanged=True,
  whole_runtime_replaced=False,old_path_removed=False)
 with (root/RECEIPT).open('x') as stream:json.dump(receipt,stream,sort_keys=True,indent=2);stream.write('\n')
 return verify(root,old)

def verify(root,old):
 root=root.resolve(strict=True);value=authority(root,old);receipt=json.loads(old.read(root,RECEIPT));prior_raw=old.read(root,'HISTORICAL_PUBLIC_SOURCE.json');prior=json.loads(prior_raw)
 require(receipt['schema']=='hepta.historical-public58.recipe-source-receipt.v1' and receipt['status']=='ORIGINAL_RECIPES_PROJECTED' and receipt['authority']==PROFILE_PIN,'recipe receipt authority changed')
 require(receipt['source_root']==prior['output_source']==str(root),'recipe receipt belongs to another root')
 require(receipt['original_materialized_receipt']==old.pin(prior_raw),'whole older source receipt changed')
 require(receipt['restored_paths']==sorted(value['restore']) and receipt['original_shell_commit']==SHELL_COMMIT,'recipe receipt scope changed')
 for flag in ['native_or_rust_executed','historical_pass_relabelled','whole_runtime_replaced','old_path_removed']:require(receipt[flag] is False,'recipe receipt falsely qualifies runtime behavior')
 require(receipt['current_production_sources_unchanged'] is True,'recipe may only alter its owned qualification output')
 actual=snapshot(root,old);expected=dict(receipt['input_files'])
 preimages=root/PREIMAGES
 require({p.relative_to(preimages).as_posix() for p in preimages.rglob('*') if p.is_file()}==set(value['restore']),'recipe inverse preimage inventory changed')
 for name,row in value['restore'].items():
  raw=old.read(root,PREIMAGES/name);require(old.pin(raw)==row['current'] and (root/PREIMAGES/name).stat().st_mode&0o777==row['mode'],'complete recipe preimage changed: '+name)
  require(expected[name]=={**row['current'],'mode':row['mode']},'recipe input source relation changed')
  expected[name]={**row['retained'],'mode':row['mode']}
 require(actual==expected==receipt['projected_files'],'complete projected recipe bytes or modes changed')
 inverse={name:{k:v for k,v in row.items() if k!='mode'} for name,row in receipt['input_files'].items()}
 require(inverse==prior['files'],'complete original materialized source cannot be reconstructed')
 # All original protected domains still execute the original readers against
 # real files in this output. Neither metadata change intersects these sets.
 reference,required=old.reference_authority(root);profile_raw=old.read(root,PREFIX/'PROFILE.json');profile=json.loads(profile_raw)
 require(not set(value['restore'])&(set(required)|set(profile['restore'])),'recipe overlaps the old immutable source domain')
 require(prior['schema']=='hepta.historical-public58.materialized-source.v2' and prior['status']=='SOURCE_PROFILE_MATERIALIZED' and prior['profile_sha256']==old.SHA(profile_raw),'old materializer authority changed')
 require(prior['reference_profile']==old.REFERENCE_PROFILE_PIN and prior['historical_public_images']==58 and prior['current_default_images']==126,'older source profile identity changed')
 require(prior['original_reference_domains']==old.verify_reference_domains(root,reference,required) and prior['native_reference_inventory']==old.verify_native_reference_inventory(root,reference),'original reference source domain changed')
 require(prior['original_reference_restored_paths']==sorted(reference['restore']) and prior['historical_graph_restored_paths']==sorted(profile['restore']) and prior['restored_paths']==sorted(set(profile['restore'])|set(reference['restore'])),'original restore scope changed')
 require(prior['excluded_current_only_paths']==profile['remove_current_public_only'] and prior['additional_excluded_current_only_paths']==sorted(reference['excluded_current_only_files']),'original exclusion scope changed')
 for name,identity in profile['restore'].items():require(old.pin(old.read(root,name))==identity,'original historical graph bytes changed: '+name)
 for name in profile['remove_current_public_only']:require(not (root/name).exists(),'original excluded source returned: '+name)
 old_result=dict(status='HISTORICAL58_COMPLETE_SOURCE_PROFILE_VERIFIED',files=len(prior['files']),profile_sha256=old.SHA(profile_raw),reference_profile=old.REFERENCE_PROFILE_PIN,original_reference_domains=prior['original_reference_domains'],historical_images=58,current_default_images=126,native_or_rust_executed=False,historical_pass_relabelled=False)
 require(receipt['original_materialized_verification']==old_result,'older source verification receipt changed')
 metadata_domains(root,old,value,True)
 require(snapshot(root,old)==actual,'recipe source changed at terminal readback')
 return dict(status='ORIGINAL_QUALIFICATION_RECIPES_VERIFIED',restored_recipe_paths=2,complete_original_shell_metadata_paths=71,original_native_components=195,files=len(actual),authority=PROFILE_PIN,native_or_rust_executed=False,historical_pass_relabelled=False,current_production_sources_unchanged=True)
