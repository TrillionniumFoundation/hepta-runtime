"""Freeze the pending qualification only; never launches any MCP or kernel."""
from pathlib import Path
import ast,difflib,hashlib,json
R=Path(__file__).resolve().parent
OLD=R.parents[1]/'hia_saved_head_bridge_20261218/stdio_frozen_v1'
F=R/'stdio_frozen_v1'
REMOTE='/home/qian-qi/.local/state/hepta-research/wsp601614-saved-head-gamma34-consumer-20261218-v2'
def enc(x):return (json.dumps(x,sort_keys=True,indent=2)+'\n').encode()
def sha(x):return hashlib.sha256(x).hexdigest()
def save(path,raw):
    if not isinstance(raw,bytes):raw=enc(raw)
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb') as out:out.write(raw)
    return {'path':str(path),'bytes':len(raw),'sha256':sha(raw)}
p=json.loads((OLD/'STDIO_PROTOCOL_FROZEN.json').read_bytes())
br=(R/'build_verified_originals/BUILD_RESULT.json').read_bytes();build=json.loads(br)
assert build['passed'] and build['cargo_invocations_started']==2 and len(build['passed_tests'])==5
assert build['protocol_sha256']=='7e51444cfe7e6ea1f4ad0d46ff635d7ed475dfdec8d0933b71b8638141bb2ce6'
assert sha(br)=='cffd402f470fb6a3959e790a57fd6fa9029c84e3d4573ea0dcdae311a9b643f4'
p.update(schema='hepta.saved-head-gamma34.stdio-qualification.v1',
 build_protocol_sha256=build['protocol_sha256'],source_manifest_sha256=build['source_manifest_sha256'],
 executed_binary={k:build['binary'][k] for k in ('path','bytes','sha256')},
 qualified_build_result={'path':REMOTE+'/build-v1/BUILD_RESULT.json','bytes':len(br),'sha256':sha(br)},
 output_root=REMOTE+'/qualification-v1',expected_stable_mask_sha256='ae62ee5560ae02509a09be55424a3584cc638f2299de1a1825669ff556e7999e')
p['systemd']['unit']='hepta-wsp-gamma34-consumer-stdio-20261218-601614-v1.service'
p['head_profile'].update(schema='hepta.weight.saved-head-native-profile.v2',
 screen_sha256='160a8d6f14451966c6c6b0287b031ef577382dfded445762cce758fbbdd184a9',
 screen_qualification_sha256='8418f692c6f693441a4049faae09e1af0ae3694623e80d5040bf53c2279d2207',
 screen_maximum_rows=4096,screen_borrowed_cap=262144,screen_semantics='Gamma100_L1_F32_34x64_first_legal_v1')
p['head_profile_sha256']=sha(enc(p['head_profile']))
p['kernels']['screen']={'path':'/tmp/wsp601614-hia-gamma34-saved71433-payload-20261218-v1/kernels/gamma34_screen.so','bytes':71848,'sha256':p['head_profile']['screen_sha256']}
p['kernels']['screen_qualification']={'path':'/tmp/wsp601614-hia-gamma34-saved71433-run-20261218-v1/output/RESULT.json','bytes':2891,'sha256':p['head_profile']['screen_qualification_sha256']}
p['cost_caps']={'MCP_sessions':1,'tool_calls':12,'screen_native':36,'head_native':1,'argmax_native':1,
 'actual_screen_rows':142866,'actual_new_head_rows':323,'HIA_patch_forward_calls_including_noop_anchor':2,
 'HIA_patch_inverse_calls':2,'model_descriptor_parser_inferred':7,'model_snapshot_parser_inferred':4,
 'new_Actor':0,'new_DP':0,'new_dot_oracle':0,'new_optimizer':0,'new_compile':0,
 'host_stability_margin_comparisons':0,'external_stable_mask_runtime_consumption':0}
p['call_order']=['parent exact-noop anchor','fixed D Q147 cohort','wrong operator profile refusal',
 'wrong candidate generation refusal','forbidden caller kernel choice refusal',
 'budget20 successful D native18screen plus head and argmax','same-key content conflict',
 'successful completed same-key replay','budget18 actual18screen then refusal and original inverse',
 'budget18 completed refusal same-key replay','budget0 early refusal and original inverse',
 'budget0 completed refusal same-key replay']
p['parser_cost_derivation']={'scope':'Source control-flow inference, not traced native parser export counts.',
 'parent_noop_descriptor':1,'fixed_D_descriptor':2,'positive_trial_snapshots':2,'budget18_trial_snapshots':2,
 'budget18_inverse_descriptor':2,'budget0_inverse_descriptor':2,'zero_trial_snapshots':0,
 'refusals_before_trial_and_replays':0,'total':11}
p['budget_case_contract']={
 'budget20':{'screen':18,'head':1,'argmax':1,'selected':'complete fixed D generation'},
 'budget18':{'screen':18,'head':0,'argmax':0,'inverse_patch':1,'selected':'exact full BP4 restored generation'},
 'budget0':{'screen':0,'head':0,'argmax':0,'trial_snapshot_parsers':0,'inverse_patch':1,'selected':'exact full BP4 restored generation'},
 'same_D_immutable_candidate_for_both_failures':'Original candidate is not a restored artifact; each trial derives a distinct inverse request ID. Parent owner rules are unchanged.'}
p['count_scope']='Consumer screen/head/argmax and patch counts are verified completed receipts; parser counts are source-derived successful-branch counts, not OS traced. Partial counts are lower bounds; zero consumer budget does not imply zero inverse/descriptor native calls.'
p['qualification_scope']='Research generation and complete saved71433 policy equality only. No whole Actor bit-equivalence, new value quality, original direct planning admission, production incumbent change, or crash-injection qualification.'
p['source_observation_only_amendment']='Previous runtime host-BigInt screen is replaced by already qualified Gamma34 ELF; twelve-call driver adds actual budget18 refusal/restoration. memory.peak recording is retained.'
p['source_files']=[]
for name in ['build_once.py','qualify_stdio.py','mcp_fixture_client.py']:
 raw=(R/'stdio_source'/name).read_bytes();ast.parse(raw);save(F/'source'/name,raw)
 p['source_files'].append({'path':name,'bytes':len(raw),'sha256':sha(raw)})
profile_pin=save(F/'HEAD_PROFILE_FROZEN.json',p['head_profile'])
protocol_pin=save(F/'STDIO_PROTOCOL_FROZEN.json',p)
req=json.loads((OLD/'STDIO_EXECUTION_REQUEST_FROZEN.json').read_bytes())
previous_remote='/home/qian-qi/.local/state/hepta-research/wsp6016-saved-head-consumer-20261218-v1'
req['cwd']=REMOTE;req['idempotency_key']='wsp601614-gamma34-consumer-stdio-20261218-v1'
req['args']=[x.replace(previous_remote,REMOTE).replace('hepta-wsp-saved-head-consumer-stdio-20261218-6016-v1.service',p['systemd']['unit']) for x in req['args']]
req['args'][-1]=protocol_pin['sha256'];request_pin=save(F/'STDIO_EXECUTION_REQUEST_FROZEN.json',req)
old=(OLD/'source/qualify_stdio.py').read_text().splitlines(True)
new=(F/'source/qualify_stdio.py').read_text().splitlines(True)
save(F/'STDIO_DRIVER_DIFF.patch',''.join(difflib.unified_diff(old,new,fromfile='qualified_previous/qualify_stdio.py',tofile='gamma34_consumer/qualify_stdio.py')).encode())
save(F/'PREVIOUS_STDIO_PROTOCOL_FROZEN.json',(OLD/'STDIO_PROTOCOL_FROZEN.json').read_bytes())
manifest={'schema':'hepta.gamma34-consumer.stdio-review.v1','protocol':protocol_pin,'request':request_pin,
 'head_profile':profile_pin,'build_result_sha256':sha(br),'binary':p['executed_binary'],
 'full676_source_manifest_sha256':build['source_manifest_sha256'],'source_pins':p['source_files'],
 'MCP_calls_executed':0,'pending_root_execution_review':True,'scientific_new_Actor_DP_optimizer':0}
save(F/'STDIO_REVIEW_MANIFEST.json',manifest)
print(json.dumps(manifest,sort_keys=True,indent=2))
