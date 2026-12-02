"""Authenticate retained original packages and serialize words, without DP or model calls."""
import gzip
import hashlib
import io
import json
import math
import os
from pathlib import Path
import struct
import sys
import time
import zipfile
import zlib
import numpy as np

PINS={
 'events':('download/Hepta_Four_Ray_Global_Optimum_Certificate_20261130.zip',2103331,'f36adf44bdd83f21846d0b925b03e636c1306fdf88b9d5cd92cd9e602c31034e','BUNDLE_MEMBERS.json',111),
 'rivals':('predecessors/Hepta_Common_Alpha_Rival_Bounds_20261130.zip',1900784,'8e89021a4239b67ab43cf1b8a3dec63e7b4371b313ca987febacda0053ff37cd','BUNDLE_MEMBERS.json',163),
 'parents':('predecessors/Hepta_Shared_Alpha_Complete_Ray_Bounds_20261130.zip',43288964,'4c7e487f3f1a1313a926a3745a0f01eceaffd8c53aae3b1605bf78a2a3ba9ec7','COMPLETE_MEMBERS.json',196),
}
CELLS=(315,991,315,958)
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def exact(b,s):
 if pin(b)!={k:s[k] for k in ('bytes','sha256')}:raise ValueError('complete original pin')
 return b
def archive(raw,manifest,expected_count=None):
 z=zipfile.ZipFile(io.BytesIO(raw));names=z.namelist()
 if len(names)!=len(set(names)) or (expected_count is not None and len(names)!=expected_count):raise ValueError('unique complete archive names')
 specs=json.loads(z.read(manifest))
 if set(names)!=set(specs)|{manifest}:raise ValueError('complete original manifest coverage')
 total=0
 for n,spec in specs.items():
  b=z.read(n);total+=len(b)
  if total>256<<20:raise ValueError('archive total cap')
  exact(b,spec)
 return z
def frames(raw):
 if raw[:8]!=b'HEV1\r\n\x00\x00':raise ValueError('original event framing')
 pos=8
 while pos<len(raw):
  h=raw[pos:pos+40]
  if len(h)!=40:raise ValueError('frame header')
  n=struct.unpack('>Q',h[:8])[0]
  if n>4<<20:raise ValueError('frame cap')
  payload=raw[pos+40:pos+40+n]
  if len(payload)!=n or hashlib.sha256(payload).digest()!=h[8:]:raise ValueError('frame payload identity')
  d=zlib.decompressobj();b=d.decompress(payload,(4<<20)+1)
  if len(b)>4<<20 or not d.eof or d.unused_data or d.unconsumed_tail:raise ValueError('whole frame decompression')
  v=json.loads(b)
  if json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False).encode()!=b:raise ValueError('canonical old frame')
  yield v
  pos+=40+n
 if pos!=len(raw):raise ValueError('whole event file')
def bits(row):
 if len(row)!=6 or any(type(x) not in (bool,np.bool_) for x in row):raise ValueError('six actual boolean masks')
 return sum(int(b)<<i for i,b in enumerate(row))
def word(value):
 value=float(value)
 if not math.isfinite(value):raise ValueError('finite original binary64 scalar')
 return struct.unpack('<Q',struct.pack('<d',value))[0]
def record(path,value):
 b=(json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
 with path.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
 return pin(b)

def main():
 begin=time.monotonic();cpu=time.process_time();root=Path(sys.argv[1]);out=Path(sys.argv[2]);out.mkdir(parents=True,exist_ok=False)
 archives={};input_pins={}
 for role,(name,size,sha,manifest,n) in PINS.items():
  b=(root/name).read_bytes();exact(b,{'bytes':size,'sha256':sha})
  archives[role]=archive(b,manifest,n);input_pins[role]=pin(b)
 e,r,p=(archives[k] for k in ('events','rivals','parents'))
 historical=json.loads(p.read('original_inputs/historical_protocol'))
 specs=historical['fits']['53']['graphs']
 if len(specs)!=32:raise ValueError('complete32 original worlds')
 graphs=[];graph_pins=[]
 for wi,spec in enumerate(specs):
  raw=exact(p.read(f'original_inputs/graph_{wi:02}'),spec['graph'])
  b=gzip.decompress(raw)
  if len(b)>2<<20:raise ValueError('bounded original graph JSON')
  g=json.loads(b)
  if g['state_order_sha256']!=spec['state_order_sha256']:raise ValueError('original state order')
  graph_pins.append(pin(raw))
  graphs.append({'order':g['order'],'initial':g['initial'],'legal':[bits(row) for row in g['masks']],
    'terminal_words':[[word(x) for x in row] for row in g['terminal']],
    'edges':[[[(word(prob),after,word(fee)) for prob,after,fee in action] for action in row] for row in g['edges']]})
 rays=[];lineage=[];census={'cells':0,'masks':0,'changed_words':0,'initial_words':0}
 for ri in range(4):
  ep=f'jobs/ray_{ri}/';rp=f'pairwise_repair1_jobs/ray_{ri}/'
  protocol_raw=e.read(ep+'source/PROTOCOL.json');protocol=json.loads(protocol_raw)
  request=json.loads(e.read(ep+'REQUEST.private.json'));owner=json.loads(e.read(ep+'owner/OWNED_FINAL.json'))
  if request['protocol_sha256']!=pin(protocol_raw)['sha256'] or owner['protocol_sha256']!=request['protocol_sha256'] or owner['terminal']!='SUCCEEDED':raise ValueError('original event owner')
  for wi in range(32):
   if protocol['inputs'][f'graph_{wi:02}']!=graph_pins[wi]:raise ValueError('same complete original graph input')
  old_events_raw=e.read(ep+'owner/RESULTS.zip');old_events=archive(old_events_raw,'ARTIFACT_MEMBERS.json')
  if pin(old_events_raw)!={k:owner['archive'][k] for k in ('bytes','sha256')}:raise ValueError('original returned event archive')
  old_result=json.loads(old_events.read('RESULT.json'))
  if old_result['status']!='COMPLETE' or old_result['completed_cells']!=CELLS[ri] or not old_result['complete_parent_cover']:raise ValueError('complete old event coverage')
  parent_raw=exact(r.read(rp+'owner/RESULTS.zip'),protocol['inputs']['archive']);parent=archive(parent_raw,'ARTIFACT_MEMBERS.json')
  result=json.loads(parent.read('RESULT.json'));ix=protocol['interval_index']
  row=next(x for x in result['intervals'] if x['index']==ix)
  if result['status']!='COMPLETE' or row['dominated_by_old_witness'] or (row['lo'],row['hi'])!=(protocol['lo'],protocol['hi']):raise ValueError('unchanged one retained parent interval')
  arr_raw=exact(parent.read(f'INTERVAL_{ix:02}.npz'),row['artifact'])
  with np.load(io.BytesIO(arr_raw),allow_pickle=False) as z:
   if set(z.files)!=set(row['arrays']):raise ValueError('original complete array set')
   arrays={k:z[k] for k in z.files}
  for k,a in arrays.items():
   actual={'shape':list(a.shape),'dtype':a.dtype.str,'bytes':a.nbytes,'sha256':hashlib.sha256(a.tobytes()).hexdigest()}
   if actual!=row['arrays'][k]:raise ValueError('all original parent array words')
  offsets=arrays['offsets'];mask=arrays['possible'];values=arrays['values']
  if offsets.dtype!=np.dtype('<i8') or offsets.shape!=(33,) or int(offsets[0])!=0 or int(offsets[-1])!=14413 or mask.shape!=(14413,6) or mask.dtype!=np.dtype(bool) or values.shape!=(14413,) or values.dtype!=np.dtype('<f8') or not np.isfinite(values).all():raise ValueError('complete parent layout')
  journal=old_events.read('EVENTS.frames');exact(journal,old_result['journal']);records=iter(frames(journal));header=next(records)
  if (header['stage']!='HEADER' or header['protocol_sha256']!=pin(protocol_raw)['sha256'] or header['ray']!=ri or header['parent_artifact']!=row['artifact'] or header['parent_arrays']!=row['arrays'] or header['expected_cells']!=CELLS[ri]):raise ValueError('original journal parent binding')
  events=[];next_key=row['lo']
  for event in records:
   if event['stage']!='CELL' or event['index']!=len(events) or event['lo']!=next_key or event['hi']>row['hi']:raise ValueError('complete original event order')
   next_key=event['hi']+1
   events.append({k:event[k] for k in ('index','lo','hi','mask_changes','world_updates','initial_words')})
   census['cells']+=1;census['masks']+=len(event['mask_changes']);census['initial_words']+=len(event['initial_words']);census['changed_words']+=sum(len(x['value_changes']) for x in event['world_updates'])
  if len(events)!=CELLS[ri] or next_key!=row['hi']+1:raise ValueError('exact original whole event interval')
  rays.append({'index':ri,'lo':row['lo'],'hi':row['hi'],'offsets':offsets.tolist(),'parent_masks':[bits(row) for row in mask],
    'parent_value_words':values.view('<u8').tolist(),'events':events})
  lineage.append({'ray':ri,'event_protocol':pin(protocol_raw),'event_archive':pin(old_events_raw),'parent_archive':pin(parent_raw),'parent_arrays':pin(arr_raw),'journal':pin(journal),'original_work':old_result['work']})
 if census!={'cells':2579,'masks':4110,'changed_words':5195,'initial_words':82528}:raise ValueError('original event census')
 capsule=record(out/'INPUT.private.json',{'schema':'hepta-original-four-ray-incremental-input-v1','graphs':graphs,'rays':rays})
 receipt={'schema':'hepta-original-events-preparation-v1','status':'COMPLETE','source':pin(Path(__file__).read_bytes()),'original_packages':input_pins,'original_graphs':graph_pins,'lineage':lineage,'census':census,'capsule':capsule,'model_calls':0,'hidden_or_head_calls':0,'DP_calls':0,'new_event_planning':0,'new_candidate_or_statistics':0,'scope':'Authenticate all archive bytes and original arrays; serialize original numeric words and event records. Stored original owner/proof premises are inherited, not numerically reexecuted.','cpu_before_final':time.process_time()-cpu,'wall_before_final':time.monotonic()-begin}
 record(out/'PREPARATION.private.json',receipt)
 print(json.dumps({'status':'COMPLETE','capsule':capsule,'census':census,'new_model_DP':0}),flush=True)

if __name__=='__main__':main()
