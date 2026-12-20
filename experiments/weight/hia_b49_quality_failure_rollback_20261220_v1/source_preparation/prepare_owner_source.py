"""Prepare the quality-conditioned owner source from the retained exact driver.

This is source text processing and AST syntax parsing only. No imports of the
generated driver/validator, no MCP, model, or numerical evaluation occur.
"""
from pathlib import Path
import ast, difflib, hashlib, json

BASE = Path("/workspace/scratch/601614ff46a5/research_resume21")
OLD = BASE / "belief49_owner_preparation_v1"
NEW = BASE / "belief49_failure_rollback_preparation_v1"
def sha(b): return hashlib.sha256(b).hexdigest()
def write_new(path, data):
    if isinstance(data, str): data = data.encode()
    with path.open("xb") as f: f.write(data)
old = (OLD / "run_b49_owner.py").read_bytes()
assert sha(old) == "57d66b07c008c7fdd5028e0a0e21cac1e805ef4f6f2428aeece720eb5070365b"
text = old.decode()
text = text.replace('One isolated actual MCP patch and original-owner restore of the stored B49.',
                    'One isolated MCP patch, saved-quality decision, and conditional owner inverse.')
text = text.replace("wsp601614-belief49-actual-f32-owner-20261220-v1",
                    "wsp601614-belief49-quality-failure-rollback-20261220-v1")
text = text.replace("hepta.belief49-owner-two-call.v1", "hepta.belief49-quality-rollback-owner.v1")
text = text.replace("hepta.belief49-owner-actual-two-call-result.v1", "hepta.belief49-quality-rollback-owner-result.v1")
text = text.replace("hepta.belief49-owner-complete-archive.v1", "hepta.belief49-quality-rollback-owner-archive.v1")
text = text.replace("assets/'run_b49_owner.py'", "assets/'run_b49_quality_rollback.py'")
text = text.replace("'new_candidates':0,'new_model_or_DP_calls':0,", "'saved_quality_validation_attempts':0,'saved_quality_validation_completed':0,'saved_quality_integer_rows':0,\n 'new_candidates':0,'new_model_or_DP_calls':0,")
text = text.replace("'crash_recovery_exercised':False,'quality_or_NDU_admission':False,",
                    "'crash_recovery_exercised':False,'quality_or_NDU_admission':False,'quality_rejection_observed':False,\n 'quality_failure_triggered_inverse':False,'unconditional_cleanup_restore':False,")
text = text.replace("p['maximum_model_or_DP_calls']==0,'frozen finite work'",
                    "p['maximum_model_or_DP_calls']==0 and p['maximum_saved_quality_validations']==1,'frozen finite work'")
start = text.index("  write(OUT/'RESTORE_DECISION.json',")
end = text.index("\n except BaseException as e:error=", start)
replacement = """  write(OUT/'POST_PATCH_STATE.json',{'stage':'candidate_immutable_artifact_verified',
   'artifact_id':patched['artifact_id'],'candidate_sha256':p['candidate_sha256'],
   'quality_decision_not_yet_computed':True,'incumbent_pointer_modified':False})
  # This module is loaded only after every source/asset passed the frozen full-byte pins.
  quality_ns={'__name__':'_pinned_saved_paired_quality'}
  exec(compile(input_bytes['validate_saved_quality.py'],str(assets/'validate_saved_quality.py'),'exec'),quality_ns)
  counts['saved_quality_validation_attempts']+=1
  write(OUT/'QUALITY_VALIDATION_INTENT.json',{'ordinal':1,'artifact_id':patched['artifact_id'],
   'candidate_sha256':p['candidate_sha256'],'original_result_sha256':sha(input_bytes['PAIRED2288_RESULT.json']),
   'scope':'integer saved-action and receipt validation; no new model invocation',
   'attempt_is_not_a_completed_validation':True})
  quality=quality_ns['validate_saved_quality'](
   input_bytes,p,read(Path(patched['artifact_path']),32768),patched['artifact_id'])
  counts['saved_quality_validation_completed']+=1
  counts['saved_quality_integer_rows']=quality['new_integer_rows_validated']
  write(OUT/'QUALITY_VALIDATION_RESULT.json',quality)
  result['quality_decision']=quality
  result['patched_artifact_id']=patched['artifact_id']
  # The second native tool exists only in the actual rejected-data branch.
  if quality['decision']=='rollback':
   need(quality['complete_binding_verified'] is True and quality['label_gate_passed'] is False,
    'inverse requires a completed bound quality rejection')
   result['quality_rejection_observed']=True
   write(OUT/'RESTORE_DECISION.json',{'reason':'saved complete PAIRED2288 protection policy rejected applied candidate',
    'candidate_artifact_id':patched['artifact_id'],'candidate_sha256':p['candidate_sha256'],
    'quality_result_sha256':sha(enc(quality)),'computed_gates':quality['gates'],
    'computed_regressions':quality['summary']['regressions'],
    'conditional_on_completed_quality_failure':True,'unconditional_cleanup_restore':False,
    'same50_failure_asserted':False,'new_scientific_failure_run_claimed':False})
   inverse={'request_id':p['restore_request_id'],'artifact_id':patched['artifact_id']}
   restored=call('quality_failure_triggered_original_owner_inverse','weight_cohort_restore',inverse)
   second=verify_owner(restored,parent,p['candidate_sha256'],p,state)
   need(second['parent_artifact_id']==patched['artifact_id'] and second['restored_source_sha256']==p['parent_sha256'],
    'inverse bound to exact original generation')
   need(restored['global_budget']==patched['global_budget'],'same exact inverse norm')
   need(second['request']['identity']==request['identity'] and second['request']['request_id']==p['restore_request_id'],
    'same inverse provenance and fixed request')
   inverse_expected=json.loads(json.dumps(request));inverse_expected['request_id']=p['restore_request_id']
   inverse_expected['path']=patched['artifact_path'];inverse_expected['expected_sha256']=p['candidate_sha256']
   for member in inverse_expected['members']:
    for edit in member['edits']:edit['expected_hex'],edit['replacement_hex']=edit['replacement_hex'],edit['expected_hex']
   need(second['request']==inverse_expected,'owner manifest contains the exact canonical inverse request')
   counts['native_patch_receipts_verified']+=1
   need(pin(assets/'BP4.safetensors',next(x for x in p['assets'] if x['path']=='BP4.safetensors'))==parent,
    'original BP4 unchanged')
   need(read(Path(patched['artifact_path']),32768)==candidate,'candidate immutable after original-owner inverse')
   write(OUT/'ROLLBACK_COMMITTED.json',{'stage':'failed_candidate_inverse_confirmed',
    'failed_artifact_id':patched['artifact_id'],'restored_artifact_id':restored['artifact_id'],
    'restored_sha256':sha(parent),'full_original_bytes_equal':True,
    'candidate_artifact_retained_for_audit':True,'incumbent_pointer_modified':False})
   result.update(passed=True,restored_artifact_id=restored['artifact_id'],
    quality_failure_triggered_inverse=True,full_candidate_bytes_equal=True,full_restored_BP4_bytes_equal=True,
    original_parent_unchanged=True,candidate_artifact_unchanged_after_inverse=True,exact_original_R4_retained=True,
    owner_step_norm_matches_independent_integer_check=True,actual_tool_names=['weight_cohort_patch','weight_cohort_restore'])
  elif quality['decision']=='retain_immutable_research_artifact':
   # Do not restore after a passed saved-label gate. This branch is not an admission to production.
   need(quality['label_gate_passed'] is True,'retention requires passed saved-label protection gate')
   result.update(passed=False,unexpected_fixed_receipt_outcome=True,quality_failure_triggered_inverse=False,
    actual_tool_names=['weight_cohort_patch'],candidate_retained_as_immutable_research_artifact=True)
  else:
   raise ValueError('unknown quality decision; no inverse is authorized by an unverified receipt')
"""
text = text[:start] + replacement.rstrip() + text[end:]
ast.parse(text)
write_new(NEW / "run_b49_quality_rollback.py", text)
write_new(NEW / "OWNER_DRIVER_FROM_QUALIFIED_DIFF.patch", "".join(difflib.unified_diff(
    old.decode().splitlines(True), text.splitlines(True),
    fromfile="qualified/run_b49_owner.py", tofile="failure_rollback/run_b49_quality_rollback.py")))
bootstrap = (OLD / "bootstrap_owner.py").read_bytes()
assert sha(bootstrap) == "b85b68a1da50bccfe5369adcd889dea887e3edc72b5d9c610774d8f950794b67"
bs = bootstrap.decode().replace("wsp601614-belief49-actual-f32-owner-20261220-v1",
    "wsp601614-belief49-quality-failure-rollback-20261220-v1").replace(
    "wsp601614-belief49-owner-20261220-v1", "wsp601614-belief49-failure-rollback-20261220-v1").replace(
    "run_b49_owner.py", "run_b49_quality_rollback.py")
ast.parse(bs)
write_new(NEW / "bootstrap_quality_rollback.py", bs)
write_new(NEW / "BOOTSTRAP_FROM_QUALIFIED_DIFF.patch", "".join(difflib.unified_diff(
    bootstrap.decode().splitlines(True), bs.splitlines(True),
    fromfile="qualified/bootstrap_owner.py", tofile="failure_rollback/bootstrap_quality_rollback.py")))
validator = (NEW / "validate_saved_quality.py").read_bytes()
ast.parse(validator)
report = {"source_processing_only":True,"driver_original_sha256":sha(old),
    "bootstrap_original_sha256":sha(bootstrap),"MCP_model_DP_native_calls":0,
    "saved_quality_evaluations":0,
    "files":[{"path":p.name,"bytes":p.stat().st_size,"sha256":sha(p.read_bytes())}
       for p in sorted(NEW.glob("*.py"))]}
write_new(NEW / "SOURCE_PREPARATION_RECEIPT.json", json.dumps(report,indent=2)+"\n")
print(json.dumps(report,indent=2))

