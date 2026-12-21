"""Combine retained independent control/input review with source-math auxiliary."""
from pathlib import Path
import hashlib,json,time,shutil,datetime
B=Path('/workspace/scratch/4f65de059a71');S=B/'native_exact_q147_head_preparation';R=B/'pocket4_audit/native_q147_head_review';O=R/'final_admission'
def pin(p):
 b=p.read_bytes();return {'path':str(p),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def read(p):return json.loads(p.read_bytes())
def save(p,d):
 with p.open('x')as f:json.dump(d,f,ensure_ascii=False,indent=2);f.write('\n')
c=time.process_time();w=time.monotonic();O.mkdir();save(O/'CLAIM.json',{'review_key':'wsp4f65-q147-native-combined-admission-20261221-v1','native_calls':0})
p=read(S/'PROTOCOL_FROZEN.json');sha='b0f3a6d087e6029d472d42a739311a9504791639f3d73c6a5050d095d80f5a35';assert pin(S/'PROTOCOL_FROZEN.json')['sha256']==sha
control=R/'control_input_v1/INDEPENDENT_CONTROL_INPUT_REVIEW.json';assert pin(control)['sha256']=='e96eedb26c199274eb7cdd194ac01b1c0c29c1d8ab1d61cb0c62be2330beabf1'
math=B/'neuron_audit/native_q147_math_review/execution_v1/RESULT.json';doc=math.parent.parent/'INDEPENDENT_MATH_SOURCE_REVIEW_ZH.md'
assert pin(math)['sha256']=='577cf3f8312683b567dc90a2030d5c7309c545f72f7c9c2f4a5c6f084275cd7e'
assert pin(doc)['sha256']=='fb22ea15cc1fef4830c2201b11df89ba5f9c53e7ae67a93285927963ce9455d3'
m=read(math);assert m['status']=='PASS_MATHEMATICS_AND_SOURCE_SEMANTICS'and m['protocol']['sha256']==sha
for x in p['source_files']:
 a=pin(S/'source'/x['path']);assert(a['bytes'],a['sha256'])==(x['bytes'],x['sha256'])
for x in p['driver_files']:
 if x['path']in ['launch_once.py','qualify_head.py','terminal_validation_v2.py','native_binding_v2.py']:
  a=pin(S/x['path']);assert(a['bytes'],a['sha256'])==(x['bytes'],x['sha256'])
assert not (S/'native_execution_v1').exists()and not (S/'REQUEST_FROZEN.json').exists()
report={'schema':'wsp.independent.q147-native.final-admission.v1','review_status':'PASS','protocol_sha256':sha,'generated_source_sha256':p['generated_source']['sha256'],'execution_key':p['execution_key'],'control_input_review':pin(control),'source_math_auxiliary':pin(math),'source_math_document':pin(doc),
'combined_scope':'Frozen synthetic105 native qualification only: 43 valid batches/361 rows and62 prevalidation refusals; source math,544 input/source/compiler/host pins, strict105 control and full guarded outputs.',
'source_and_driver_unchanged_at_final':True,'all_original_input_pins_previously_verified':544,
'no_native_request_or_execution_yet':True,'root_unique_execution_authorization_required':True,
'semantic_label_clarification':'The native ABI fixes action0 score to zero and channels1..3 to Q. The auxiliary prose says WAIT for zero; do not inherit that business-action name. Numeric action indexing, zero score and first-legal selection are unchanged.',
'cost':{'final_combination_CPU_seconds':time.process_time()-c,'wall_seconds':time.monotonic()-w,'control_input_review_CPU_seconds':read(control)['cost']['CPU_seconds'],'aux_metadata_CPU_seconds':m['metadata_checker_cpu_seconds'],'manual_source_reading_CPU_unmeasured':True},
'zero_work':{'native':0,'assembler':0,'compiler':0,'ELF_load':0,'reference_head_reexecution':0,'host_qualification_replay':0,'model_Actor_DP_training_candidate':0},
'limitations':['No machine-code result is claimed before actual native qualification.','Exact-real stored linear head is not an equivalence proof for NumPy/BLAS/Actor floating arithmetic.','Synthetic payload identities are not real checkpoint/source attestation.','all_safe and complete functional execution are separate; no owner or NDU/model quality admission.','Abnormal terminal preserves unknown native/fenv/descendant consumption; frozen key cannot be replayed.']}
save(O/'INDEPENDENT_REVIEW.json',report);shutil.copyfile(O/'INDEPENDENT_REVIEW.json',S/'INDEPENDENT_REVIEW.json');shutil.copyfile(math,O/'AUXILIARY_MATH_RESULT.json');shutil.copyfile(doc,O/doc.name)
print(json.dumps({'result':pin(O/'INDEPENDENT_REVIEW.json'),'author_copy':pin(S/'INDEPENDENT_REVIEW.json'),'CPU_seconds':report['cost']['final_combination_CPU_seconds']},sort_keys=True))

