from pathlib import Path
import json,hashlib,struct,os,stat,zipfile
P=Path('/workspace/scratch/601614ff46a5/research_resume21/hia_common/dual_block_execution_preparation_v1')
T=Path('/tmp/wsp601614-dual-coordinate-block-functional-20261220-v1')
W=T/'worker';D=P.parent/'dual_block_execution_claim_v1';Q=P.parent/'dual_block_qualified_v1'
def sha(b):return hashlib.sha256(b).hexdigest()
def raw(p):
 s=p.lstat();assert stat.S_ISREG(s.st_mode) and not p.is_symlink();return p.read_bytes()
def pin(p):
 b=raw(p);return {'path':str(p),'bytes':len(b),'sha256':sha(b)}
def save(p,b):
 with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
def js(p):return json.loads(raw(p))
p=js(P/'PROTOCOL_FROZEN.json');r=js(W/'RESULT.json');l=js(T/'LAUNCH_RESULT.json');calls=js(W/'CALL_RESULTS.json');fixtures=js(W/'FIXTURE_MANIFEST.json')['cases']
assert not (Q/'SAVED_OUTPUT_READBACK.json').exists()
assert l['passed'] and l['child_returncode']==0 and r['passed']
assert len(calls)==len(fixtures)==32
assert [c['name'] for c in calls]==p['case_names']
assert r['source_function_entries']==p['source_entry_caps']==l['source_function_entries']
readback=[]
for c,f in zip(calls,fixtures):
 assert c['name']==f['name'] and c['ordinal']==f['ordinal']
 assert c['passed'] and c['ABI_status_high32']==0
 assert c['full_u64_return']==c['expected_full_u64_return']==f['expected_return']==p['expected_core_returns'][c['name']]
 for k in ['canaries_unchanged','complete_output_equal','inputs_physically_readonly','mxcsr_preserved_and_original_restored','readonly_inputs_unchanged']:assert c[k] is True
 for j,i in enumerate(f['inputs']):
  b=raw(W/i['path']);assert len(b)==i['bytes'] and sha(b)==i['sha256']==c['input_readback_sha256'][j]
 b=raw(W/f['expected_output']['path']);out=raw(W/c['output']['path']);assert out==b
 assert len(out)==c['output']['bytes']==f['output_bytes'] and sha(out)==c['output']['sha256']==f['expected_output']['sha256']
 if f['pre_store_refusal']:assert c['pre_store_refusal_output_unchanged'] is True
 assert c['mxcsr_before_target']==c['mxcsr_after_target'] and c['original_mxcsr']==c['mxcsr_restored']
 readback.append({'name':c['name'],'ordinal':c['ordinal'],'return':c['full_u64_return'],'output_bytes':len(out),'output_sha256':sha(out),'saved_expected_equal':True,'state_summary':c.get('state_summary')})
chain=[]
for i in range(1,4):
 prev=raw(W/f'native_outputs/{i-1:02}.bin');wire=raw(W/f'fixtures/{i:02}.wire');a=struct.unpack_from('<16Q',wire);d,m=a[2],a[3]
 assert wire[288:320]==hashlib.sha256(prev).digest()
 assert wire[384+8*d:384+16*d]==prev[384:384+8*d]
 assert wire[384+16*d:384+16*d+8*m]==prev[384+8*d:384+8*(d+m)]
 chain.append({'from_ordinal':i-1,'to_ordinal':i,'actual_previous_output_sha256':sha(prev),'complete_x_and_lambda_bytes_equal':True})
assert r['counters']['synthetic_row_attempts']==527 and r['counters']['synthetic_row_commits']==523
assert l['wait4_usage']['CPU_seconds']<=30 and l['worker_reported_self_plus_reaped_children_CPU_seconds']<=30
elf=raw(W/'dual_coordinate_block.so');assert len(elf)==75352 and sha(elf)==r['kernel_sha256']=='47f4415cf7a44cf34f2a255f756f1c805c3f281c76178e453983f5ff9d950f28'
accept={'schema':'hepta.dual32.saved-output-byte-readback.v1','passed':True,'source_of_numbers':'original saved results; no oracle, fixture, compiler or native recomputation','calls':readback,'actual_chain_edges':chain,'all_32_outputs_equal_retained_independent_expected_bytes':True,'source_counts_equal_frozen_caps':True,'kernel':pin(W/'dual_coordinate_block.so'),'new_scientific_calls':0}
save(Q/'SAVED_OUTPUT_READBACK.json',(json.dumps(accept,ensure_ascii=False,indent=2,sort_keys=True)+'\n').encode())
for name in ['RESULT.json','CALL_RESULTS.json','FIXTURE_MANIFEST.json','OUTPUT_INVENTORY.json','DUAL_BLOCK_RESEARCH_PROFILE.json','BUILD_RECEIPT.json','EMISSION_RECEIPT.json','COMMAND_LOG.json','dual_coordinate_block.so']:
 save(Q/name,raw(W/name))
save(Q/'LAUNCH_RESULT.json',raw(T/'LAUNCH_RESULT.json'))
A=Path('/tmp/Hepta_Native_Dual_Block_32Case_Qualification_20261220_v1.zip');assert not A.exists();entries={}
def add(name,b):assert name not in entries;entries[name]=b
for root,prefix in [(T,'actual_execution/'),(D,'durable_claim/'),(P,'execution_preparation/'),(Q,'qualification/')]:
 for f in sorted(root.rglob('*')):
  if f.is_file():add(prefix+f.relative_to(root).as_posix(),raw(f))
prep=Path('/tmp/Hepta_Native_Dual_Block_Execution_Preparation_20261220_v1.zip');b=raw(prep)
assert len(b)==415719 and sha(b)=='2102afd02ec9b18942c6751450431219dcdbda4931ef2495e9b7ef748838573d'
add('retained_archives/'+prep.name,b)
manifest={'schema':'hepta.dual32.complete-actual-evidence.v1','execution_key':p['execution_key'],'source_git_commit':p['source_git_commit'],'original_protocol_sha256':sha(raw(P/'PROTOCOL_FROZEN.json')),'complete_actual_source_and_library_preparation_in_nested_archive':True,'payload_members':len(entries),'payload_bytes':sum(map(len,entries.values())),'files':[{'path':n,'bytes':len(b),'sha256':sha(b)} for n,b in sorted(entries.items())]}
mb=(json.dumps(manifest,ensure_ascii=False,indent=2,sort_keys=True)+'\n').encode();add('MANIFEST.json',mb)
with zipfile.ZipFile(A,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
 for n,b in sorted(entries.items()):
  info=zipfile.ZipInfo(n,(2026,12,20,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100600<<16;z.writestr(info,b)
with zipfile.ZipFile(A) as z:
 assert len(z.namelist())==len(entries) and set(z.namelist())==set(entries)
 for n,b in entries.items():assert z.read(n)==b,n
save(Q/'ACTUAL_ARCHIVE_MANIFEST.json',mb)
receipt={'schema':'hepta.dual32.actual-archive-receipt.v1','archive':pin(A),'members':len(entries),'payload_bytes':manifest['payload_bytes'],'all_member_bytes_verified':True,'nested_preparation_members':104,'actual_scientific_run_count':1,'actual_target_calls':32,'no_scientific_rerun_for_retention':True}
save(Q/'ACTUAL_ARCHIVE_RECEIPT.json',(json.dumps(receipt,indent=2,sort_keys=True)+'\n').encode())
print(json.dumps({'archive_receipt':receipt,'saved_readback':pin(Q/'SAVED_OUTPUT_READBACK.json'),'report':pin(Q/'QUALIFICATION_REPORT_ZH.md'),'actual_ELF':pin(W/'dual_coordinate_block.so')},sort_keys=True))

