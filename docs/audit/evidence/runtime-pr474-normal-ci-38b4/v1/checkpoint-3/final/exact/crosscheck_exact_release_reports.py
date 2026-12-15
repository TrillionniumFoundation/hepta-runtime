from pathlib import Path
import hashlib,json,zipfile
R=Path('/tmp/runtime-pr474-exact-release-readback-r37')
report=json.loads((R/'RESULT.json').read_text())
out={'status':'PASS','scope':'data-only original release artifact crosschecks','product_rerun':False,'checks':[]}
for a in report['artifacts']:
 idx={m['path']:m for m in a['members']}
 jr=a['json_reports']
 if 'qualification.json' in jr:
  q=jr['qualification.json']
  assert q['qualified'] is True and all(q['gates'].values())
  assert q['production_worker_deadline_seconds']==20
  assert q['source_bytes_unchanged'] is True
  assert q['runtime']['sha256']==q['runtime_copy_sha256_after']=='b29698742d785982de3e652af72b1e76eaba1a1932f65a1beb81bfafe6abc525'
  assert q['cleanup']['manual_worker_sigkill_sent'] is False
  assert q['cleanup']['worker_proc_absent_before_parent_close'] is True
  assert q['cleanup']['parent']['owner_reaped'] is True and q['cleanup']['parent']['exit_code']==0
  for p,v in q['artifacts'].items():
   assert idx[p]['bytes']==v['bytes'] and idx[p]['sha256']==v['sha256'],p
  out['checks'].append({'artifact':a['artifact']['id'],'subject':'js-cancellation','declared_artifacts':len(q['artifacts']),'all_match':True,'qualified':True,'same_owner_recovery':q['gates']['same_owner_next_call_recovers'],'no_manual_worker_sigkill':True,'production_worker_deadline_seconds':20})
 if 'report.json' in jr:
  q=jr['report.json']
  assert q['status']=='PASS' and q['source_commit']=='91eb6262ee4e0d5f3a67eec7325732180b8e5a04'
  assert q['source_tree']=='6714f8d293ce4a2e566458d4be1655f8014e1b12' and q['tracked_status']==''
  assert q['production_modified'] is False and q['whole_release_qualified'] is False and q['installed_image_unchanged'] is True
  assert q['image_sha256']=='b29698742d785982de3e652af72b1e76eaba1a1932f65a1beb81bfafe6abc525'
  for c in q['cases']:
   assert c['dispatch_refused'] is True and c['returncode']==0 and c['cleanup_signals']==[] and c['stdout_only_expected_responses'] is True
   base='trace-on' if c['trace_enabled'] else 'trace-off'
   for role,ext in [('config','json'),('stdout','log'),('stderr','log')]:
    p=base+'/'+role+'.'+ext
    if p not in idx:
     suffix=base+'/'+role+'.bin'
     assert suffix in idx,(p,list(idx))
     p=suffix
    assert idx[p]['bytes']==c[role]['bytes'] and idx[p]['sha256']==c[role]['sha256'],p
  out['checks'].append({'artifact':a['artifact']['id'],'subject':'stderr-backpressure','source_commit':q['source_commit'],'source_tree':q['source_tree'],'all_stream_config_refs_match':True,'both_dispatch_refused':True,'no_cleanup_signal':True,'before_release_elapsed_ns':[c['before_release_elapsed_ns'] for c in q['cases']]})
 if 'observed.json' in jr:
  assert jr['observed.json']['rea_evidence_compatible'] is False
  assert jr['signing-block-structure.json']['rea_evidence_compatible'] is False
  assert jr['observed.json']['normalized_result']['header_facts']['apk_signing_block_structure_present'] is False
  assert jr['signing-block-structure.json']['normalized_result']['header_facts']['apk_signing_block_structure_present'] is True
  out['checks'].append({'artifact':a['artifact']['id'],'subject':'independent-static-zip-fixtures','member_count':len(idx),'scope':'structure only; no APK signature or application execution qualification','rea_evidence_compatible':False})
text=json.dumps(out,indent=2,sort_keys=True)+'\n'
(R/'CROSSCHECKS.json').write_text(text)
files={p.name:p.read_text() for p in R.glob('*.json')}
print(json.dumps(files))
