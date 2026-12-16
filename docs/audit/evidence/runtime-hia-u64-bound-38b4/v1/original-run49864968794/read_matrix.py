from pathlib import Path
import json,hashlib
ROOT=Path(__file__).resolve().parent
def pin(raw):
 return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
def main():
 jobs=json.loads((ROOT/'FINAL_JOBS_API.json').read_bytes())['jobs']
 run=json.loads((ROOT/'FINAL_RUN_API.json').read_bytes())
 assert run['status']=='completed' and run['conclusion']=='failure' and run['head_sha']=='d80ba95db6a31da117aca12e5d3cfd664edc98fb' and run['run_attempt']==1
 reports=[];formats=[]
 for job in jobs:
  assert job['status']=='completed' and job['conclusion']=='failure'
  p=ROOT/('job'+str(job['id']));r=json.loads((p/'READBACK.json').read_bytes())
  assert r['status']=='READBACK_PASS_ORIGINAL_FORMAT_FAILURE' and not r['rust_tests_executed']
  steps={x['name']:x['conclusion'] for x in job['steps']}
  assert steps['Check original source formatting']=='failure' and steps['HIA provider, catalog and native job controls for selected mode']=='skipped'
  log=(p/'JOB.log').read_bytes()
  assert b'##[error]Process completed with exit code 1.' in log and b'cargo fmt --all -- --check' in log
  fmt=(p/'members/format.log').read_bytes();formats.append(fmt)
  reports.append({'job_id':job['id'],'name':job['name'],'conclusion':'failure','formatting':'failure',
   'nextest':'not_executed_step_skipped','source_before_after_identical':r['source_physical_before_after_identical'],
   'whole_source_files':r['source_count'],'source_tree':r['source_tree'],'artifact':r['archive'],'artifact_id':r['artifact_id'],
   'all_original_members':r['members'],'expanded_member_bytes':r['expanded_member_bytes'],'job_log':pin(log)})
 assert len(reports)==4 and len(set(formats))==1
 result={'schema':'runtime.u64.original-four-mode-format-failure.v1','status':'FULL_ORIGINAL_READBACK_PASS_ORIGINAL_MATRIX_FAILED',
  'run_id':49864968794,'attempt':1,'source':'dc0e3bce92f418fc200d835afae9ddc140505b67',
  'tree':'307f368dc49af1aa19c69395e587ab72a14aabdd','runner':run['head_sha'],'matrix':reports,
  'total_original_members':sum(x['all_original_members'] for x in reports),
  'total_artifact_bytes':sum(x['artifact']['bytes'] for x in reports),'full_public_transport_pending':True,
  'same_one_hunk_formatter_failure_all_four':True,'tests_executed':False,'nextest_pass_count':None,'nextest_skip_count':None,
  'qualification':False,'successor_source':'0ab452df9000a52a7c212a85ff6add51b3a28c05','successor_run':49872238896,
  'data_reader_attempt001':'preserved: incorrect log-literal expectation, no product execution',
  'scope':'Source artifact readback and actual formatting failure; no Rust test result exists for this run.'}
 (ROOT/'MATRIX_READBACK.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
 print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
