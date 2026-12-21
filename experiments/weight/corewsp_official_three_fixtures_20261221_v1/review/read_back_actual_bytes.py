"""Completed evidence byte reconstruction only. No scientific imports or calls."""
import hashlib,json,os,struct,sys,zipfile,io
from pathlib import Path
KEY='wsp601614-corewsp-official-three-fixtures-20261221-v1'
def need(v,m):
 if not v:raise ValueError(m)
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def run(actual,protocol,destination):
 root=Path(actual);s=root/'scientific';dst=Path(destination)
 need(root.is_absolute() and root.is_dir() and not dst.exists(),'actual source and create-only destination')
 p=json.loads(Path(protocol).read_bytes());need(p['scientific_key']==KEY,'same fixed key')
 ib=(s/'INDEX.json').read_bytes();idx=json.loads(ib)
 need(not idx['missing_complete_objects'] and not idx['incomplete_object'] and not idx['raw_poisoned'] and not idx['event_poisoned'] and not idx['close_errors'],'complete producer original stream')
 bodies=[];need(len(idx['parts'])==6,'six original parts')
 for i in range(6):
  name='PART_%02d.bin'%i;b=(s/name).read_bytes()
  need(len(b)<=4194304 and b[:32]==struct.pack('<8sIIQQ',b'CWSPP01\x00',i,6,4194272,0),'full fixed header')
  need(idx['parts'][i]=={'path':name,**pin(b)},'entire physical original SHA');bodies.append(b[32:])
 body=b''.join(bodies);need(len(body)==idx['raw_actual_bytes']<=20840448,'aggregate original bytes')
 need(pin((s/'EVENTS.jsonl').read_bytes())==idx['events'],'original event identity')
 names={'INPUT_BINDING.json','PROFILE_BEFORE.json','PROFILE_AFTER.json'}
 for c in ('churn','credit_g','blood'):
  names.update(c+'/models/fold_%d.npz'%i for i in range(5))
  names.update(c+'/fold_%d_logits.bin'%i for i in range(5))
  names.update((c+'/models/full_development.npz',c+'/oof_logits.bin',c+'/SUMMARY.json',c+'/COMPARISON.json'))
 need(len(names)==len(idx['objects'])==45 and {x['name'] for x in idx['objects']}==names,'all fixed logical originals')
 objects={};at=0;models=[]
 for row in idx['objects']:
  need(row['offset']==at and row['complete'] is True,'complete contiguous original')
  b=body[at:at+row['bytes']];need(pin(b)=={k:row[k] for k in ('bytes','sha256')},'entire logical original SHA')
  objects[row['name']]=b;at+=len(b)
  if row['name'].endswith('.npz'):
   with zipfile.ZipFile(io.BytesIO(b)) as z:
    need(sum(x.file_size for x in z.infolist())<=4194304,'bounded saved model container')
    need(z.testzip() is None and len(z.namelist())==len(set(z.namelist())),'serialized model CRC and unique members')
    models.append({'name':row['name'],'members':z.namelist(),**pin(b)})
 need(at==len(body) and len(models)==18,'no missing tail and eighteen complete models')
 rb=(s/'RESULT.json').read_bytes();r=json.loads(rb);e=json.loads((root/'ENTRY_RESULT.json').read_bytes());c=json.loads((root/'CLOUD_SOURCE_RESULT.json').read_bytes())
 need(r['scientific_key']==e['scientific_key']==c['scientific_key']==KEY,'same result identity')
 need(r['fixed_evaluation_completed'] and not r['errors'] and r['actual_counts']==p['expected_actual_counters'],'functional completion and exact actual counts')
 need(e['entry_completed'] and not e['errors'] and e['worker']['result_original']==pin(rb) and e['worker']['index_original']==pin(ib),'entry binds exact worker originals')
 need(c['scientific_completed'] and c['entry_exit_code']==0 and not c['errors'] and not c['missing_original_markers'],'source complete without missing markers')
 need(len(c['complete_declared_artifacts'])==12,'all preceding source artifacts')
 physical={'scientific/PART_%02d.bin'%i for i in range(6)}|{'scientific/EVENTS.jsonl','scientific/INDEX.json','scientific/RESULT.json','ENTRY_BEFORE.json','ENTRY_RESULT.json','CLOUD_BEFORE.json'}
 need({x['path'] for x in c['complete_declared_artifacts']}=={KEY+'/'+n for n in physical},'fixed physical source namespace')
 for x in c['complete_declared_artifacts']:
  need(x['path'].startswith(KEY+'/'),'same namespace')
  b=(root/x['path'][len(KEY)+1:]).read_bytes();need(pin(b)=={k:x[k] for k in ('bytes','sha256')},'full source artifact SHA')
 dst.mkdir(mode=0o700,parents=False)
 for name,b in objects.items():
  path=dst/name;path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
  with path.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
  os.chmod(path,0o600);need(path.read_bytes()==b,'exact original byte copy')
 review={'logical_objects':45,'logical_bytes':len(body),'models':models,'result':pin(rb),'index':pin(ib),'actual_counts':r['actual_counts'],'reproduction_within_abs_tolerance':r['reproduction_within_abs_tolerance'],'complete_numeric_words_equal':r['complete_numeric_words_equal'],'new_scientific_calls':0,'external_provider_terminal_and_attestations_still_required':True}
 with (dst/'BYTE_RECONSTRUCTION_REVIEW.json').open('x') as f:json.dump(review,f,sort_keys=True,indent=2);f.write('\n')
 return review
if __name__=='__main__':print(json.dumps(run(*sys.argv[1:]),sort_keys=True,indent=2))
