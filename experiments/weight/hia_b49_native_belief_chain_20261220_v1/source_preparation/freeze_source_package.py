from pathlib import Path
import ast, hashlib, json, zipfile
R=Path('/workspace/scratch/601614ff46a5/research_resume21/hia_common/belief_chain_source_preparation_v1')
C=Path('/workspace/scratch/601614ff46a5/research_resume21/hia_common/execution_preparation_v2')
def pin(p):
 b=p.read_bytes();return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def write(name,j):
 p=R/name
 with p.open('x') as f:json.dump(j,f,sort_keys=True,indent=2,allow_nan=False);f.write('\n')
 return pin(p)
orig=json.loads((C/'COMPILER_FROZEN_MANIFEST.json').read_text())
for item in orig['files']:
 if pin(C/'compiler'/item['path'])!={k:item[k] for k in ('bytes','sha256')}:raise ValueError(item['path'])
assert len(orig['files'])==52
retained={'schema':'hepta.b49-chain.retained-compiler.v1','root':str(C/'compiler'),
 'original_manifest':pin(C/'COMPILER_FROZEN_MANIFEST.json'),'files':orig['files'],
 'total_bytes':sum(x['bytes'] for x in orig['files']),'expected_implementation_sha256':orig['expected_implementation_sha256'],
 'original_archive_sha256':orig['original_archive_sha256'],'exact_reuse':True,'new_imports_or_calls':0}
write('RETAINED_COMPILER_BINDING.json',retained)
math_files=sorted((R/'source').glob('*.py'))+[R/'source/CONSTANTS_FROZEN.json',R/'source/b49_sigmoid_chain.hepta']
closure={'schema':'hepta.b49-chain.math-source-manifest.v1','retained_compiler_implementation_sha256':orig['expected_implementation_sha256'],
 'files':[{'path':p.relative_to(R).as_posix(),**pin(p)} for p in math_files]}
mp=write('MATH_SOURCE_MANIFEST.json',closure)
for p in (R/'source').glob('*.py'):ast.parse(p.read_bytes(),filename=str(p))
actual=json.loads((R/'source_preparation_run_v1/RESULT.json').read_text())
assert actual['passed'] and actual['counts']['compiler_native_model_DP_solver_calls']==0
counts=ast.literal_eval(next(n.value for n in ast.parse((R/'source/functional_cases.py').read_bytes()).body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='GATE_COUNTS' for t in n.targets)))
protocol={'schema':'hepta.b49-chain.source-only-protocol.v1',
 'execution_key':'wsp601614-b49-native-chain-functional-20261220-v1',
 'stage':'SOURCE_ONLY_NATIVE_EXECUTION_PENDING_REVIEW',
 'actual_source_preparation':{'protocol':pin(R/'SOURCE_PREPARATION_PROTOCOL.json'),'result':pin(R/'source_preparation_run_v1/RESULT.json'),'counts':actual['counts'],'CPU_seconds':actual['CPU_seconds'],'wall_seconds':actual['wall_seconds']},
 'math_source_manifest':mp,'retained_compiler_binding':pin(R/'RETAINED_COMPILER_BINDING.json'),
 'ABI':pin(R/'ABI_ZH.md'),'method':pin(R/'METHOD_ZH.md'),
 'planned_counts':counts,
 'ABI_maxima':{'head_rows':2288,'probe_rows':64,'head_input_bytes':897544,'head_output_bytes':164864},
 'finite_gate_semantics':{'valid_calls':2,'rejections':12,'target_entries':['hia_saved_b49_sigmoid_chain_v1','hia_b49_sigmoid_probe_v1'],'complete_before_and_after_input_bytes':True,'all_refusal_output_bytes_unchanged':True,'separate_integer_IEEE_and_true_sigmoid_interval_references':True},
 'preliminary_resource_envelope':{'aggregate_CPU_terminal_gate_seconds':30,'worker_wall_seconds':45,'outer_seconds':55,'execution_request_frozen':False,'remaining_to_freeze':['complete_worker_and_launcher','actual_host_and_linker_closure','preflight_full_source_pins','same_key_claim_and_call_budget','exact_argv']},
 'candidate_context':{'sha256':'b980a64de159f9f6c1b7aaf4881d088c62a5e64599d76549b46f4b0950635feb','actual_candidate_rows_in_this_functional_gate':0,'original_PAIRED2288_result_sha256':'e8f808cfe34af37bc36e46e8b8d866babca27aa0cb25f80efbcdeaab7396b062','same_platform_baseline_matches':2267,'same_platform_candidate_matches':2186,'regressions':86,'quality_passed':False},
 'new_native_execution_authorized_by_this_file':False,'production_eligible':False,'NDU_qualification':False,'automatic_scientific_retry':False}
write('SOURCE_ONLY_PROTOCOL.json',protocol)
files=sorted(p for p in R.rglob('*') if p.is_file())
manifest=[{'path':p.relative_to(R).as_posix(),**pin(p)} for p in files]
archive_manifest={'schema':'hepta.b49-chain.source-preparation-archive.v1','source_members':manifest,'retained_compiler_members':[{'path':'retained_compiler/'+v['path'],'bytes':v['bytes'],'sha256':v['sha256']} for v in orig['files']],'new_native_calls':0}
write('ARCHIVE_MANIFEST.json',archive_manifest)
archive=Path('/tmp/Hepta_HIA_B49_Native_Belief_Chain_Source_20261220_v1.zip')
with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
 for p in files+[R/'ARCHIVE_MANIFEST.json']:
  z.write(p,p.relative_to(R).as_posix())
 for v in orig['files']:z.write(C/'compiler'/v['path'],'retained_compiler/'+v['path'])
with zipfile.ZipFile(archive) as z:
 expected={i['path']:{k:i[k] for k in ('bytes','sha256')} for i in manifest+archive_manifest['retained_compiler_members']}
 expected['ARCHIVE_MANIFEST.json']=pin(R/'ARCHIVE_MANIFEST.json')
 assert set(z.namelist())==set(expected) and len(z.namelist())==len(expected)
 for n,v in expected.items():
  b=z.read(n)
  assert {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}==v,n
receipt={'archive_path':str(archive),**pin(archive),'complete_member_verification':True,'member_count':len(expected),'uncompressed_bytes':sum(v['bytes'] for v in expected.values()),'source_only':True,'new_native_or_compiler_calls':0}
write('PREPARATION_ARCHIVE_RECEIPT.json',receipt)
print(json.dumps({'receipt':receipt,'protocol':pin(R/'SOURCE_ONLY_PROTOCOL.json'),'math_manifest':mp,'ABI':pin(R/'ABI_ZH.md'),'method':pin(R/'METHOD_ZH.md'),'source_count':13,'native_source':pin(R/'source/b49_sigmoid_chain.hepta')},sort_keys=True))

