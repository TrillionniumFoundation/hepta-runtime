#!/usr/bin/env python3
"""Static supplementary review; no Rust/compiler/MCP/model execution."""
from pathlib import Path
import ast,hashlib,json,re,subprocess,datetime,shutil
from zoneinfo import ZoneInfo

ROOT=Path('/workspace/scratch/4f65de059a71/runtime-wsp')
HERE=Path(__file__).resolve().parent
P=ROOT/'experiments/weight/required_gate_repairs_20261221_4f65'
BASE='c6cefc305ee2255522d67ebf297d83c9c4f84e4f'
MSHA='465e70a2efcf39ee87f6b3c68130b481a022f70daca11d584385bae4935e9b7c'
DSHA='243d221bfc0438b29d957b5b43f5307acdcf0e6261c72a738fd23117865269e8'
sha=lambda b:hashlib.sha256(b).hexdigest()
old=lambda n:subprocess.check_output(['git','show',BASE+':'+n],cwd=ROOT)
new=lambda n:(ROOT/n).read_bytes()
def require(x,why):
    if not x:raise ValueError(why)
manifest_raw=(P/'REPAIR_SOURCE_MANIFEST.json').read_bytes();require(sha(manifest_raw)==MSHA,'snapshot manifest')
m=json.loads(manifest_raw);files=m['source_files']
require(len(files)==len({x['path'] for x in files})==1078,'complete unique source manifest')
total=0
for pin in files:
    b=new(pin['path']);total+=len(b)
    require(len(b)==pin['bytes'] and sha(b)==pin['sha256'],'source '+pin['path'])
rust=[x for x in m['overlay'] if x['role']=='new_rust_repair']
ancillary=[x for x in m['overlay'] if x['role']=='already_published_noncompiled_driver_or_document']
require(len(rust)==7 and len(ancillary)==2,'seven plus two overlay classes')
actual_changed=subprocess.check_output(['git','diff','--name-only',BASE,'--','src'],cwd=ROOT,text=True).splitlines()
require(set(actual_changed)=={x['path'] for x in rust},'exact seven current Rust differences')
for pin in rust:
    require(sha(old(pin['path']))==pin['before_sha256'] and sha(new(pin['path']))==pin['after_sha256'],'Rust before/after '+pin['path'])
model='src/mcp/rea_model.rs'
expected=old(model).replace(b'\tlet mut buffer = [0_u8; HASH_BUFFER_BYTES];',
 b'\t// Keep the 64 KiB I/O buffer out of every enclosing async future.\n\tlet mut buffer = vec![0_u8; HASH_BUFFER_BYTES];',1)
require(expected==new(model),'model source only moves fixed buffer to heap')
tests='src/mcp/rea_model_tests.rs'
require(new(tests).startswith(old(tests)),'all original model tests unchanged')
appended=new(tests)[len(old(tests)):].decode()
require('prefix_hash_future_keeps_its_io_buffer_off_the_stack' in appended and 'std::mem::size_of::<F>()' in appended and 'bytes <= 4096' in appended,'future layout regression test')
require('block_on' not in appended and '.await' not in appended,'new test does not poll the future')
previous=json.loads((HERE/'SOURCE_REPAIR_INDEPENDENT_REVIEW.json').read_bytes())
for pin in previous['source_pins']:
    if pin['path']=='src/mcp/server.rs':continue
    require(sha(new(pin['path']))==pin['sha256'],'previous review unchanged '+pin['path'])
server='src/mcp/server.rs'
server_expected=old(server).replace(b'weight_artifact::cohort::evaluation::',b'weight_artifact::cohort::saved_head::evaluation::')
server_expected=server_expected.replace(b'Parameters(params): Parameters<weight_artifact::cohort::saved_head::evaluation::SubjectParams>,',
 b'Parameters(params): Parameters<\n\t\t\tweight_artifact::cohort::saved_head::evaluation::SubjectParams,\n\t\t>,',1)
require(server_expected==new(server),'server only reviewed route and rustfmt wrapping')
core=[]
source_test=new('src/mcp/weight_gzip_tools_tests.rs')
require(source_test==old('src/mcp/weight_gzip_tools_tests.rs'),'historical test expectations unchanged')
for name,expected in re.findall(r'include_bytes!\("([^"]+)"\),\s*"([0-9a-f]{64})"',source_test.decode()):
    p=(ROOT/'src/mcp'/name).resolve();b=p.read_bytes();require(sha(b)==expected,'core digest '+name)
    core.append({'path':p.relative_to(ROOT).as_posix(),'sha256':expected})
require(len(core)==8,'all eight owner inputs')
driver=(P/'run_targeted_repair_validation.py').read_bytes();require(sha(driver)==DSHA,'validation driver pin');ast.parse(driver)
helper=ROOT/'experiments/weight/complete_subject_mcp_20261221/run_required_gates_continuation.py'
require(sha(helper.read_bytes())=='9ab1ea24d7ec44b6757bf8212be9742b208808afd9fab967f9300b80da50172e','imported recorder source')
names=['weight_guard.rs','weight_norm.rs','weight_forward.rs','weight_tensor.rs','weight_artifact.rs','weight_config.rs','rea_files.rs','rea_model.rs','rea_evidence.rs','weight_guard_journal.rs','../../Cargo.toml','../../Cargo.lock']
guard=[]
for name in names:
    path=(ROOT/'src/mcp'/name).resolve().relative_to(ROOT).as_posix()
    a,b=sha(old(path)),sha(new(path));guard.append({'path':path,'baseline_sha256':a,'proposed_sha256':b,'changed':a!=b})
require([x['path'] for x in guard if x['changed']]==['src/mcp/rea_model.rs'],'only named guard rea_model identity changes')
cohort_names=['weight_artifact_cohort.rs','weight_artifact.rs','weight_tensor.rs','weight_norm.rs','weight_artifact_hia_patch.rs']
cohort_identity={'baseline':sha(b''.join(old('src/mcp/'+n) for n in cohort_names)),
 'proposed':sha(b''.join(new('src/mcp/'+n) for n in cohort_names))}
gzip_names=['weight_artifact_f64_gzip.rs','weight_artifact_f64_gzip_codec.rs','weight_artifact_f64_gzip_kernel.rs','weight_artifact.rs','weight_artifact_cohort.rs','weight_artifact_hia_patch.rs','rea_files.rs','../../Cargo.lock']
paths=[(ROOT/'src/mcp'/n).resolve().relative_to(ROOT).as_posix() for n in gzip_names]
gzip_identity={'baseline':sha(b''.join(old(n) for n in paths)),'proposed':sha(b''.join(new(n) for n in paths))}
report={
 'schema':'hepta.runtime.seven-file-repair-independent-review.v1',
 'status':'STATIC_PASS_TARGETED_BUILD_AND_TEST_RESULTS_SEPARATE',
 'reviewed_at_new_york':datetime.datetime.now(ZoneInfo('America/New_York')).isoformat(),
 'baseline_commit':BASE,'source_manifest_sha256':MSHA,'validation_driver_sha256':DSHA,
 'snapshot':{'files':1078,'bytes_rehashed':total,'all_pins_match':True,'rust_overlay_count':7,'already_published_ancillary_overlay_count':2},
 'reviewed_rust_overlay':rust,'core8':core,
 'checks':{'fixed_64KiB_buffer_length_and_all_prefix_read_hash_logic_unchanged':True,
 'new_future_size_test_does_not_construct_or_poll_IO_future':True,
 'prior_four_source_pins_preserved_and_server_difference_is_rustfmt_only':True,
 'new_type_path_is_cohort_saved_head_evaluation':True,'same_artifact_id_only_MCP_request_and_complete_readback_logic':True,
 'owner_confinement_permissions_snapshot_limit_inverse_verification_unchanged':True,
 'readback_quality_and_production_flags_stay_false':True,
 'no_larger_stack_or_RUST_MIN_STACK_override':True,
 'driver_uses_new_source_and_target_offline_locked_and_zero_test_retries':True,
 'driver_filters_new_evaluation_module_and_affected_model_guard_journal_codec_gzip_tests':True,
 'driver_explicitly_does_not_claim_full_matrix_or_release_qualification':True},
 'identity_boundaries':{
  'guard_named_source_entries':guard,
  'guard_journal_effect':'canonical_request includes named rea_model SHA; same request/roots/state now derives a different wgj1 intent-derived journal ID. Historical journals are retained and are not same-record reconciliation under this build.',
  'cohort_five_file_implementation':cohort_identity,
  'gzip_eight_file_implementation':gzip_identity,
  'saved_head_and_Q147_implementation':previous['implementation_identity_effects'],
  'all_existing_receipts_retain_their_original_implementation_identities':True,
  'named_source_scopes_are_not_full_binary_execution_closures':True},
 'limitations':['This supplementary review does not execute Rust, nextest, compiler, MCP, HIA, models or trading actions.',
 'The future size assertion is a direct layout regression guard; it is not a proof of every surrounding call stack size.',
 'Moving a buffer to a Vec preserves admitted byte/hash logic but changes allocation behavior; the exact new binary needs its own qualification.',
 'The source move preserves public request/response fields; compiled schema/binary verification remains with the separately running targeted job.',
 'The two ancillary overlays are compared against the retained old v2 snapshot by the driver, not claimed to be additional production Rust changes.',
 'Historical all-features/no-default/release/Clippy failures and incomplete gates cannot be relabeled as passed from a targeted filter.',
 'Old owner/source pin restoration does not mean all consumer/journal identities remain unchanged.'],
 'review_execution_counts':{'Rust_build':0,'Rust_test':0,'MCP':0,'native_kernel':0,'model':0,'solver':0,'training':0,'live_mutation':0}
}
out=HERE/'SEVEN_FILE_SUPPLEMENTARY_REVIEW.json';require(not out.exists(),'preserve previous review')
payload=(json.dumps(report,ensure_ascii=False,indent=2)+'\n').encode();out.write_bytes(payload)
snap=HERE/'seven_file_snapshot';snap.mkdir(exist_ok=False)
shutil.copy2(P/'REPAIR_SOURCE_MANIFEST.json',snap/'REPAIR_SOURCE_MANIFEST.json')
shutil.copy2(P/'run_targeted_repair_validation.py',snap/'run_targeted_repair_validation.py')
(snap/'SEVEN_FILE.diff').write_bytes(subprocess.check_output(['git','diff',BASE,'--','src'],cwd=ROOT))
print(json.dumps({'status':report['status'],'bytes':len(payload),'sha256':sha(payload),'path':str(out),'source_files_rehashed':1078,'review_scientific_calls':0,'guard_named_identity_changed':['rea_model']},indent=2))
