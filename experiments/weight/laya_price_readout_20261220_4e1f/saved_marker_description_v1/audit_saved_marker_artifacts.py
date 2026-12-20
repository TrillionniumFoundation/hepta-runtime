"""Verify saved source/input/output bytes and counters; no numerical imports."""
from pathlib import Path
import argparse,hashlib,json
def sha(b):return hashlib.sha256(b).hexdigest()
def main(a):
 r=Path(a.root);o=Path(a.output);o.mkdir()
 checked={}
 for name,key in [('SOURCE_MANIFEST.json','relative_path'),('INPUT_MANIFEST.private.json','relative_path'),('OUTPUT_MANIFEST.json','relative_path'),('FREEZE.json','path')]:
  d=json.loads((r/name).read_text());total=0
  for f in d['files']:
   b=(r/f[key]).read_bytes();assert len(b)==f['bytes'] and sha(b)==f['sha256'];total+=len(b)
  checked[name]={'files':len(d['files']),'bytes':total,'sha256':sha((r/name).read_bytes())}
 w=json.loads((r/'run/RESULT.private.json').read_text());owner=json.loads((r/'OWNER_RESULT.json').read_text())
 assert owner['status']=='COMPLETE' and owner['returncode']==0 and owner['identity_recheck_error'] is None
 assert w['status']=='DESCRIPTIVE_DIAGNOSTIC_COMPLETE' and w['profile_before']==w['profile_after']
 expected={'SVD_started':12,'SVD_completed':12,'decompositions':6,'PRICE_label_arrangements':32,'feature_alignment_summaries':64,'logit_label_summaries':32,'framework_imports':1,'head_forwards':0,'encoder_forwards':0,'fits':0,'explicit_RNG_calls':0,'weights_written':0}
 assert w['counts']==owner['counts']==expected
 journal=[json.loads(x) for x in (r/'run/JOURNAL.jsonl').read_text().splitlines()]
 assert len(journal)==25 and journal[-1]['event']=='COMPUTATION_COMPLETE'
 for i in range(12):
  b,z=journal[2*i:2*i+2];assert b['event']=='BEFORE_SVD' and z['event']=='AFTER_SVD'
  assert b['counts']['SVD_started']==i+1 and b['counts']['SVD_completed']==i
  assert z['counts']['SVD_started']==z['counts']['SVD_completed']==i+1
 d={'status':'SAVED_BYTES_COUNTS_JOURNAL_VERIFIED','checks':checked,'counts':expected,'journal_entries':25,'result_sha256':sha((r/'run/RESULT.private.json').read_bytes()),'protocol_sha256':sha((r/'PROTOCOL_FROZEN.json').read_bytes()),'new_framework_imports':0,'new_SVD':0,'new_model_calls':0}
 (o/'SAVED_ARTIFACT_AUDIT.json').write_text(json.dumps(d,sort_keys=True,indent=2)+'\n');print(json.dumps(d,sort_keys=True))
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--root',required=True);p.add_argument('--output',required=True);main(p.parse_args())

