"""Offline retained-evidence verification; no HIA/model/network execution."""
from pathlib import Path
import hashlib,json
ROOT=Path(__file__).resolve().parent
def obj(name):return json.loads((ROOT/name).read_bytes())
accept=obj('QUALIFICATION_ACCEPTANCE.json')
for pin in accept['files']:
    raw=(ROOT/pin['path']).read_bytes()
    assert len(raw)==pin['bytes'] and hashlib.sha256(raw).hexdigest()==pin['sha256'],pin['path']
f=obj('INPUTS_FROZEN.json');calls=obj('CALL_RESULTS.json');r=obj('RESULT.json')
s=obj('SUPERVISOR_RESULT.json');j=obj('JOB_STATUS.json')
assert f['native_calls']==f['native_calls_returned']==0
assert len(calls)==len(f['cases'])==r['native_calls']==r['native_calls_returned']==322
for i,(call,case) in enumerate(zip(calls,f['cases'])):
    assert call['ordinal']==i and call['name']==case['name'] and call['status']==0
    assert call['passed'] and call['input_unchanged'] and call['canaries_unchanged'] and call['exact_bitmap_equal']
    assert call['output_sha256']==call['expected_sha256']==case['expected_sha256']
assert s['passed'] and s['result']==r and r['passed']
assert j['exit_code']==0 and j['output_complete'] and j['output_durable'] and j['terminal_publication_confirmed'] and not j['timed_out']
assert r['worlds']==161 and r['states']==71433 and sum(u['reachable_union_nodes'] for u in f['unions'])==r['protected_union_states']==1387
for k in ('actor_calls','solver_calls','value_dp_calls','compiler_calls','model_weight_writes'):assert r[k]==0
c=obj('INDEPENDENT_PREFLIGHT_CROSSCHECK.json');a=obj('EXACT_ALIAS_RESULT.json');g=obj('OVERRIDE_INDEX_REVIEW.json')
assert c['passed'] and c['world_union_bitmaps_compared']==161 and c['protected_states']==1387 and all(x['match'] for x in c['rows'])
assert c['pistar_complete_action_sha256']==r['pistar_complete_action_sha256']
assert a['protected_rows']==a['unique_keys']==1387 and a['conflict_groups']==0 and not a['Q147_only_exact_alias_obstruction_found']
assert g['passed'] and g['derived_global_state']==g['indexed_world']['offset']+g['native_override']['local_state']==23824
print(json.dumps({'passed':True,'native_calls_retained':322,'world_union_crosschecks':161,'protected_states':1387,'exact_alias_conflicts':0,'new_native_model_solver_DP_calls':0},sort_keys=True))
