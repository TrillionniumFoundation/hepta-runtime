"""Metadata-only origin preflight; no new composite admission."""
import sys
sys.dont_write_bytecode=True
import hashlib,json,os,resource,time,traceback
from pathlib import Path
ROOT=Path('/workspace/scratch/bd719729a748/recovery_2243')
P=ROOT/'native_shadow_v3_preparation'
sys.path.insert(0,str(P/'source_v3_r2'))
import continuation_shadow_contract as C
import composite_v5_provenance as N
def write(path,obj):
 b=(json.dumps(obj,indent=2,sort_keys=True)+'\n').encode()
 with path.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
 assert path.read_bytes()==b
 return dict(path=str(path),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
out=P/'METADATA_PREFLIGHT.v3.r2';out.mkdir(exist_ok=False)
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
start=time.monotonic()
report=dict(schema='hepta.shadow-v3-origin-metadata-preflight.v1',status='running',
 source_freeze_sha256='897a7ccc52df54803d33c8e6a8ad653c2ee56e21aac4ed42ccc5dfb2bf64be7a',
 source_review_sha256='824503fe3ad53c81c82a3357c5d03916e704b4ef88f410bc53cd110dce37ba3b',
 driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
 model_calls=0,cached_head_calls=0,native_calls=0,reference_recursions=0,
 generator_replays=0,bootstrap_replays=0,training_steps=0,production_adoptions=0,
 composite_admission_created=False,shadow_execution_admitted=False,
 stops_before_verify_new_origin_admission=True,phases=[])
write(out/'INTENT.json',report);code=1
try:
 raw={'shadow_source_freeze':(P/'SOURCE_FREEZE.v3.r2.json').read_bytes(),
      'shadow_source_review':(P/'SOURCE_REVIEW.v3.r2.json').read_bytes()}
 assert C.digest(raw['shadow_source_freeze'])==report['source_freeze_sha256']
 assert C.digest(raw['shadow_source_review'])==report['source_review_sha256']
 C.verify_shadow_source_review(raw);before=C.source_identity()
 v=ROOT/'saved_numeric_audit_v5'
 paths={'audit_artifact':v/'SAVED_NUMERIC_AUDIT_V5_EVIDENCE.zip',
 'audit_owner_terminal':v/'actual_once/OWNER_TERMINAL.json',
 'audit_transport_result':P/'external_reviews/V5_EXTERNAL_TERMINAL_OBSERVATION.json',
 'numeric_evidence_review':P/'external_reviews/NUMERIC_EVIDENCE_REVIEW.v5.json',
 'full_archive_independent_review':v/'post_terminal_evidence/FULL_ARCHIVE_INDEPENDENT_REVIEW.v1.json'}
 descriptors={}
 for role,path in paths.items():
  b=path.read_bytes();N.check_bytes(b,N.FIXED_EXTERNAL[role],role);raw[role]=b
  descriptors[role]=dict(path=str(path),bytes=len(b),sha256=C.digest(b))
 report['descriptors']=write(out/'COMPOSITE_ASSET_DESCRIPTORS.json',descriptors)
 raw,f=N.read_archive(raw);report['phases'].append('full_archive')
 N.validate_original_and_panel(raw,f);report['phases'].append('original_failed_prefix_panel')
 N.verify_preserved_v2(raw);report['phases'].append('v2_actual_main_cold_failed_checker')
 actual=N.verify_failed_v5(raw,f);report['phases'].append('v5_actual_failed_guard4')
 cert=N.verify_complete_certificates(raw);report['phases'].append('768_pair_intents_certificates_6_families')
 accounting=N.verify_prior_and_evidence_review(raw,f,actual);report['phases'].append('reviews_and_accounting')
 assert C.source_identity()==before
 assert 'numpy' not in sys.modules and 'original.shadow_native' not in sys.modules
 report.update(status='completed',metadata_origin_checks_passed=True,
  certificate_index=write(out/'CERTIFICATE_INDEX.json',cert),
  accounting=write(out/'DERIVED_ACCOUNTING.json',accounting),
  original_task_gates={r:N.j(raw,'fresh_results')['task_admission'][r]['gates'] for r in C.REPRESENTATIONS},
  source_files=before,source_unchanged=True,numpy_imports=0,scientific_source_imports=0)
 code=0
except BaseException as e:
 report.update(status='failed',metadata_origin_checks_passed=False,error=type(e).__name__+': '+str(e),traceback=traceback.format_exc())
finally:
 report['elapsed_seconds']=time.monotonic()-start
 report['maximum_rss_bytes']=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024
 report['process_exit_code']=code
 desc=write(out/'RESULT.json',report)
 print(json.dumps(dict(exit_code=code,result=desc,status=report['status'],model_calls=0,native_calls=0,shadow_execution_admitted=False)),flush=True)
raise SystemExit(code)
