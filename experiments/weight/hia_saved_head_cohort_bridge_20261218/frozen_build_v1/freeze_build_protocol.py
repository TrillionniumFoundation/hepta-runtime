"""Metadata-only envelope creation; does not execute a compiler, test or model."""
from pathlib import Path
import ast,hashlib,json,re,zipfile
R=Path(__file__).resolve().parent
ROOT='/home/qian-qi/.local/state/hepta-research/wsp6016-saved-head-consumer-20261218-v1'
PAYLOAD=ROOT+'/qualification-source-v1'
CACHE='/home/qian-qi/.local/state/hepta-research/wsp2a7-hia-f32-owner-20261217-v1'
TC='/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin'
def digest(raw):return hashlib.sha256(raw).hexdigest()
def enc(x):return (json.dumps(x,indent=2,sort_keys=True)+'\n').encode()
def pin(name,path=None):
 b=(R/name).read_bytes();return {'path':path or name,'bytes':len(b),'sha256':digest(b)}
for n in ['build_once.py','qualify_stdio.py','mcp_fixture_client.py']:ast.parse((R/n).read_bytes())
config=[]
for v in ['profile.dev.package.hepta-runtime.codegen-units=16','profile.test.package.hepta-runtime.codegen-units=16',
          'profile.dev.package.hepta-runtime.opt-level=0','profile.test.package.hepta-runtime.opt-level=0']:config.extend(['--config',v])
tests=re.findall(r'^fn ([a-z0-9_]+)\(\)',Path('/workspace/repos/runtime_saved_head_bridge_20261218/src/mcp/weight_saved_head_exact_tests.rs').read_text(),re.M)
assert len(tests)==5
p={'schema':'hepta.saved-head-consumer.build-qualification.v1','review_state':'FROZEN_FOR_REVIEW_NOT_AUTHORIZED_TO_EXECUTE',
 'source_root':ROOT+'/runtime-build-v1','output_root':ROOT+'/build-v1','cache_root':CACHE,'cache_lock':CACHE+'/mcp-main-build.lock',
 'source_manifest':pin('BUILD_SOURCE_MANIFEST_FROZEN.json',PAYLOAD+'/BUILD_SOURCE_MANIFEST_FROZEN.json'),
 'formatted_source_root':ROOT+'/runtime','formatted_source_manifest':pin('FORMATTED_SOURCE_MANIFEST.json',ROOT+'/FORMATTED_SOURCE_MANIFEST.json'),
 'catalog_overlay':pin('BUILD_SERVER_OVERLAY.rs',PAYLOAD+'/BUILD_SERVER_OVERLAY.rs'),
 'catalog_only_amendment':pin('CATALOG_ONLY_DIFF.patch'),'driver':pin('build_once.py'),
 'source_copy':'Create a separate674-file runtime-build-v1 from already formatted immutable source; only listed one-line catalog fix. Never edit or reformat the preserved source-preparation tree.',
 'source_files':674,'source_bytes':17930242,'formatter_invocations_additional':0,
 'toolchain_files':json.loads((R/'TOOLCHAIN_FILES_OBSERVED.json').read_bytes()),
 'toolchain_scope':'Pinned rustc/cargo/nextest executables and674 project files. Cargo.lock offline dependencies and original toolchain shared libraries remain original installed/cache inputs; this is not a complete compiler OS image attestation.',
 'old_installed':{'path':'/home/qian-qi/.local/state/hepta-research/wsp6016-native-reachability-consumer-20261218-v1/build-v2/installed-mcp',
 'bytes':92428280,'sha256':'a940be91c5d8de5a1614ddff92d3796d0ed0343c92b0961b860303fa93ad1ec4'},
 'steps':[{'name':'main-all-features','wall_seconds':900,'argv':[TC+'/cargo',*config,'build','--offline','--locked','--all-features','--bin','hepta-runtime']},
 {'name':'five-exact-tests','wall_seconds':600,'argv':[TC+'/cargo','nextest','run',*config,'--verbose','--offline','--locked','--lib','--all-features','--test-threads','1','--retries','0','--no-fail-fast','-E','test(weight_artifact::cohort::saved_head::exact::tests::)']}],
 'expected_tests':['mcp::weight_artifact::cohort::saved_head::exact::tests::'+n for n in tests],
 'environment':{'CARGO_HOME':CACHE+'/cargo-home','CARGO_TARGET_DIR':CACHE+'/target','CARGO_BUILD_JOBS':'2','CARGO_INCREMENTAL':'0',
 'CARGO_PROFILE_DEV_DEBUG':'0','CARGO_PROFILE_TEST_DEBUG':'0','CARGO_PROFILE_DEV_CODEGEN_UNITS':'1','CARGO_PROFILE_TEST_CODEGEN_UNITS':'1',
 'RUSTC':TC+'/rustc','PATH':TC+':/home/qian-qi/.cargo/bin:/usr/bin:/bin','RAYON_NUM_THREADS':'2','CARGO_NET_OFFLINE':'true'},
 'limits':{'CPU_affinity':[0,1],'CPU_hard_seconds_per_process':1500,'aggregate_CPU1500_claimed':False,
 'aggregate_CPU_measurement':'actual service cpu.stat before/after; each cargo/test invocation separately timed',
 'physical_CPU_upper_bound_seconds_including_systemd5s_grace':3210,'AS_bytes_per_process':10<<30,'MemoryMax_bytes':12<<30,
 'CPUQuota_percent':200,'TasksMax':128,'internal_total_wall_seconds':1550,'systemd_wall_seconds':1600,'systemd_kill_grace_seconds':5,
 'PTY_outer_wall_seconds':1620,'minimum_cache_free_bytes':4<<30,'minimum_available_memory_KiB':14<<20,'target_expected_growth_budget_bytes':2<<30},
 'systemd':{'unit':'hepta-wsp-saved-head-consumer-build-20261218-6016-v1.service'},
 'cost_caps':{'cargo_invocations':2,'main_builds':1,'filtered_test_builds':1,'exact_tests':5,'new_HIA_calls':0,'new_Actor':0,'new_value_DP':0,'new_dot_oracle':0},
 'test_scope':'Only5 exact integer/tie/storage boundary tests under all-features. Full release CI and no-default-features qualification are not claimed.',
 'failure':'No automatic retry; preserve source, logs, explicit started counts, failure/timeout and old executable. Result must pass with authoritative terminal status before any MCP qualification.',
 'publication_does_not_modify_production_service':True}
pb=enc(p);(R/'BUILD_PROTOCOL_FROZEN.json').write_bytes(pb);ps=digest(pb)
argv=['--signal=TERM','--kill-after=5','1620','/usr/bin/systemd-run','--user','--wait','--pipe','--collect','--unit='+p['systemd']['unit']]
for prop in ['Type=exec','ExitType=main','RemainAfterExit=no','RuntimeMaxSec=1600','MemoryMax='+str(12<<30),'CPUQuota=200%',
             'TasksMax=128','Nice=15','KillMode=control-group','TimeoutStopSec=5','SendSIGKILL=yes','KillSignal=SIGTERM','FinalKillSignal=SIGKILL']:argv.append('--property='+prop)
argv+=['/usr/bin/python3.12','-I','-S','-B',PAYLOAD+'/build_once.py','--protocol',PAYLOAD+'/BUILD_PROTOCOL_FROZEN.json','--sha256',ps]
req={'host':'desktop','executable':'/usr/bin/timeout','args':argv,'cwd':ROOT,
     'idempotency_key':'wsp601614-saved-head-consumer-build-20261218-v1','cols':120,'rows':40}
(R/'BUILD_EXECUTION_REQUEST_FROZEN.json').write_bytes(enc(req))
profile={'schema':'hepta.weight.saved-head-native-profile.v1','head_sha256':'a91b8a073120cb9f650c7bde48736e57bb7149586bd3ad3b68a88c9f4191c76d',
'argmax_sha256':'d101fb3671fbdf609d25273d485c649a41e88a01b97887c79644e1fb83d4bd24',
'prior_qualification_sha256':'7012382ede07d1c3d89c4bd6ded61c6f28d5067988928e613d3bcfbd7a2c1fc5',
'maximum_rows':2048,'head_semantics':'F32_widen48_sequential_RN64_then_separate_bias_v1'}
mp={'schema':'hepta.saved-head-consumer.stdio-qualification.v1','review_state':'DRAFT_NOT_EXECUTABLE_UNTIL_EXACT_BUILD_RESULT_AND_BINARY_PINS_REVIEWED',
 'output_root':ROOT+'/qualification-v1','build_protocol_sha256':ps,'source_manifest_sha256':p['source_manifest']['sha256'],
 'qualified_build_result':None,'executed_binary':None,'source_files':[pin(x) for x in ['build_once.py','qualify_stdio.py','mcp_fixture_client.py']],
 'head_profile':profile,'head_profile_sha256':digest(enc(profile)),
 'qualification_root':'/tmp/wsp601614-hia-f64-head-saved71433-20261218-v2',
 'qualified_inputs_sha256':'171de4856f55caf8c6bce5d51f604fa350fcf0292e0619e5c2c1ba978ba6e793',
 'expected_policy_sha256':'551831eb2d9d41cc8b0fbc4ee5cb0ffc98b48ce2457d4ccbf922cbe259cc98d7',
 'checkpoints':{k:{'path':'/tmp/wsp601614-fixed-candidate-unresolved-native-20261218-v1/output/private/'+k+'.safetensors','bytes':17592,'sha256':s} for k,s in [('BP4','1bdaf05d66424bf5659a4f3fe9bad4a185aec1ae4bb38b5bee97bca8fe05b134'),('direct','6c97919fcac25af82e61691c05e66ad2fa4dd101cedfcb6c63c0066a51ae9d95')]},
 'kernels':{'head':{'path':'/tmp/wsp601614-fixed-candidate-unresolved-native-source-20261218-v1/kernels/saved_head_seq48.so','bytes':34384,'sha256':profile['head_sha256']},
 'argmax':{'path':'/tmp/wsp601614-fixed-candidate-unresolved-native-source-20261218-v1/kernels/f64_first_legal_argmax.so','bytes':26152,'sha256':profile['argmax_sha256']},
 'patch_profile':{'path':CACHE+'/kernels/f32_patch_batch.profile.json','bytes':504,'sha256':'c2ac4c38ae57e9e092d308cedd4d3f39d7a71ea783b12d0bbc9155defdabea56'},
 'patch':{'path':CACHE+'/kernels/f32_patch_batch.so','bytes':None,'sha256':'3328b2689f05799479ad4f46ca501cf2d65038ce2d0747432cda6d7f2264420b'}},
 'cohort_identity':{'code_sha256':'c91ef40c484000e2a2b923425467c03fbbfb4e15a1f54856f6c850f9242c8e26',
 'data_manifest_sha256':'171de4856f55caf8c6bce5d51f604fa350fcf0292e0619e5c2c1ba978ba6e793',
 'tensor_map_sha256':'1550fdcff2d430bdf5d5e80c0aaff858af23da27928ca845308fe01b39e395ab',
 'dependency_manifest_sha256':'27ce694c5890e148659c571ae184ed78b11cf9e64672a0febcb876abbd19d9ff',
 'objective_sha256':digest(b'Fixed D saved71433 policy replay only; original planning gate false; no quality admission')},
 'systemd':{'unit':'hepta-wsp-saved-head-consumer-stdio-20261218-6016-v1.service'},
 'limits':{'CPU_affinity':[0],'CPU_seconds_per_process':90,'aggregate_CPU90_claimed':False,
 'AS_bytes_per_process':2<<30,'MemoryMax_bytes':2<<30,'CPUQuota_percent':100,'TasksMax':64,
 'stdio_internal_response_cutoff_seconds':220,'systemd_wall_seconds':240,'systemd_kill_grace_seconds':5},
 'call_order':['parent exact-noop anchor','fixed D Q147 cohort','wrong operator profile refusal','wrong candidate generation refusal',
 'forbidden caller kernel choice refusal','successful D saved-head pair','same-key content conflict','successful completed same-key replay',
 'zero-head-budget failure with original inverse','failed completed same-key replay'],
 'cost_caps':{'MCP_sessions':1,'tool_calls':10,'head_native':1,'argmax_native':1,'actual_new_head_rows':323,
 'HIA_patch_forward_calls_including_noop_anchor':2,'HIA_patch_inverse_calls':1,'model_descriptor_parser_inferred':5,
 'model_snapshot_parser_inferred':4,'new_Actor':0,'new_DP':0,'new_dot_oracle':0,'new_optimizer':0},
 'count_scope':'Native head/argmax and patch counts come from completed execution receipts; parser logical counts come from audited successful source paths, not OS syscall tracing. Partial counts are lower bounds.',
 'prepared_and_policy_actual_JSON_bytes_must_be_at_most':524288,'original_D_planning_gate':False,
 'owner_radius_is_only_exact_storage_budget':0.03125,'quality_admission':False,'whole_Actor_equivalence':False,
 'interrupted_started_journal_recovery':'Static review only in this bounded session; no synthetic or real crash injection is claimed.'}
(R/'STDIO_PROTOCOL_DRAFT.json').write_bytes(enc(mp))
manifest={'schema':'hepta.saved-head-consumer.build-static-review.v1','new_compile':0,'new_tests':0,'new_native':0,
 'build_protocol':pin('BUILD_PROTOCOL_FROZEN.json'),'build_execution_request':pin('BUILD_EXECUTION_REQUEST_FROZEN.json'),
 'files':[pin(x) for x in ['build_once.py','qualify_stdio.py','mcp_fixture_client.py','BUILD_SOURCE_MANIFEST_FROZEN.json','BUILD_SERVER_OVERLAY.rs','CATALOG_ONLY_DIFF.patch','STDIO_PROTOCOL_DRAFT.json','SOURCE_PREP_THREE_TRANSPORT_AMENDMENT.json','SOURCE_PREPARATION_ACCEPTANCE.json']],
 'source_artifact_scope':'674 complete project file pins; no claim that all dependency/OS/toolchain bytes are enumerated.',
 'MCP_status':'No launch until actual build result and executed binary pins are frozen and separately accepted.'}
(R/'BUILD_REVIEW_MANIFEST.json').write_bytes(enc(manifest))
print(json.dumps({'build_protocol_sha256':ps,'review_manifest_sha256':digest(enc(manifest)),'build_source_manifest_sha256':p['source_manifest']['sha256'],'expected_tests':p['expected_tests'],'no_compiler_or_payload_executed':True}))
