import gzip,hashlib,io,json,os,stat,zipfile
from fractions import Fraction as F
from pathlib import Path
BASE=Path('/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/belief_policy_cells_science_attempt_v1')
SPECS={'public':('belief_policy_cells_public.zip',39193,'8f03b90fac55866a52a68f0d160e7912d4182624839794c6549d427eb6fabc13'),'private':('belief_policy_cells_private.zip',168898,'412a32dfed713ebcc0fad6c03fde30e41f12a8ad947e2748c917910a99054477')}
def sha(b):return hashlib.sha256(b).hexdigest()
def frozen(path,size,wanted):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  a=os.fstat(fd)
  if not stat.S_ISREG(a.st_mode) or a.st_size!=size:raise ValueError('exact regular archive')
  b=b''
  while len(b)<=size:
   q=os.read(fd,min(65536,size+1-len(b)))
   if not q:break
   b+=q
  c=os.fstat(fd)
  if (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)!=(c.st_dev,c.st_ino,c.st_size,c.st_mtime_ns,c.st_ctime_ns):raise ValueError('archive changed')
  if len(b)!=size or sha(b)!=wanted:raise ValueError('archive identity')
  return b
 finally:os.close(fd)
archives={};zipreports={}
for kind,(name,size,wanted) in SPECS.items():
 raw=frozen(BASE/name,size,wanted)
 with zipfile.ZipFile(io.BytesIO(raw)) as z:
  names=z.namelist()
  if len(set(names))!=len(names) or any(i.is_dir() for i in z.infolist()) or sum(i.file_size for i in z.infolist())>2000000:raise ValueError('bounded exact archive members')
  manifest_raw=z.read('EVIDENCE_MANIFEST.json')
  if sha(manifest_raw)!='1b432b5c242fa2acca49d7a67deb2865bf804dfdc9a4280377a391085de9f386':raise ValueError('manifest identity')
  manifest=json.loads(manifest_raw);expected=set(manifest['files'])|{'EVIDENCE_MANIFEST.json'}
  if kind=='public':expected={n for n in expected if not n.startswith('private/')}
  if set(names)!=expected:raise ValueError('exact member set')
  contents={};identities={}
  for n in names:
   b=z.read(n);got=dict(bytes=len(b),sha256=sha(b))
   if n!='EVIDENCE_MANIFEST.json' and got!=manifest['files'][n]:raise ValueError('member identity')
   contents[n]=b;identities[n]=got
  archives[kind]=contents
  zipreports[kind]=dict(bytes=len(raw),sha256=sha(raw),member_count=len(names),all_members_crc_and_sha_match=True,members=identities)
if any(archives['private'][n]!=b for n,b in archives['public'].items()):raise ValueError('public/private projection')
pub=archives['public'];cells=json.loads(pub['public/ALL_CELLS.json']);result=json.loads(pub['public/RESULTS.json']);complete=json.loads(pub['public/COMPLETE.json']);transport=json.loads(pub['HOST_TRANSPORT_RECEIPT.json']);progress=json.loads(pub['PROGRESS.json'])
if complete!=dict(status=result['status'],results_sha256=sha(pub['public/RESULTS.json'])):raise ValueError('completion chain')
if transport['publication_commit']!='4083f478e12e6fcae8d1cc9bd7fa54c0060e0840' or not transport['completed_ideal_analysis'] or result['counters']!=progress['counters'] or result['counters']!=transport['last_durable_progress']['counters']:raise ValueError('transport/progress')
keys=[(g['world_id'],g['law']) for g in cells[0]['groups']]
means=[];feasible=[]
for index,cell in enumerate(cells):
 if cell['index']!=index or [(g['world_id'],g['law']) for g in cell['groups']]!=keys:raise ValueError('ordered population')
 for k,g in enumerate(cell['groups']):
  if sum(g[n] for n in ('negative','positive','zero'))!=[459,459,545,545][k]:raise ValueError('full state population')
 mean=sum((F(g['root_delta_exact']) for g in cell['groups']),F(0))/4
 ok=all(g['negative']==0 for g in cell['groups'])
 if str(mean)!=cell['equal_four_root_mean_delta_exact'] or ok!=cell['all_state_nondrop_all_four_groups']:raise ValueError('summary mean or feasible')
 means.append(mean);feasible.append(ok)
if len(cells)!=2*result['counters']['unique_events']+3 or result['counters']['world_law_DP_completed']!=4*len(cells):raise ValueError('finite enumeration counts')
best=max(m for m,ok in zip(means,feasible) if ok);bestu=max(means)
fi=[i for i,(m,ok) in enumerate(zip(means,feasible)) if ok and m==best];ui=[i for i,m in enumerate(means) if m==bestu]
if result['feasible_optimum']!=dict(mean_delta_exact=str(best),all_tied_region_indices=fi):raise ValueError('feasible optimum')
if result['unconstrained_diagnostic_optimum']['mean_delta_exact']!=str(bestu) or result['unconstrained_diagnostic_optimum']['all_tied_region_indices']!=ui:raise ValueError('diagnostic optimum')
def bounded_gzip(raw,cap):
 with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
  b=f.read(cap+1)
  if len(b)>cap:raise ValueError('bounded output decomposition')
 return b
geometry=json.loads(bounded_gzip(archives['private']['private/GEOMETRY_CERTIFICATE.json.gz'],16000000))
witness=bounded_gzip(archives['private']['private/ALL_STATE_DELTAS.jsonl.gz'],67108864)
first_nonfeasible=next(i for i,ok in enumerate(feasible) if not ok)
first_root_negative=next(i for i,c in enumerate(cells) if any(F(g['root_delta_exact'])<0 for g in c['groups']))
wanted={0,first_nonfeasible,first_root_negative};selected={}
lines=witness.splitlines()
if len(lines)!=len(cells):raise ValueError('witness complete count')
for i,line in enumerate(lines):
 if i in wanted:
  item=json.loads(line)
  if item['index']!=i:raise ValueError('witness index')
  for k,g in enumerate(item['groups']):
   strings=g['delta_exact'];digest=sha(json.dumps(strings,sort_keys=True,separators=(',',':'),allow_nan=False).encode())
   if digest!=cells[i]['groups'][k]['delta_vector_sha256']:raise ValueError('private/public delta binding')
  selected[i]=item
first=selected[first_nonfeasible];base=selected[0];negatives=[]
for k,g in enumerate(first['groups']):
 entries=[dict(state_index=i,delta_exact=x) for i,x in enumerate(g['delta_exact']) if F(x)<0]
 negatives.append(dict(world_id=g['world_id'],law=g['law'],negative_states=entries))
changed=[dict(global_state=i,old=a,new=b) for i,(a,b) in enumerate(zip(base['actions'],first['actions'])) if a!=b]
groups=geometry['certificate']['groups'];event0=groups[0];root_event=groups[cells[first_root_negative]['region']['event_index']] if cells[first_root_negative]['region']['kind']=='event_point' else None
report=dict(schema='retained-ideal-ray-output-audit-v1',status='passed',archives=zipreports,
 completion_chain=True,all_cells_summary_checks=len(cells),exact_feasible_optimum=dict(mean_delta_exact=str(best),indices=fi),
 exact_unconstrained_optimum=dict(mean_delta_exact=str(bestu),indices=ui),
 feasible_regions=[cells[i]['region'] for i in fi],
 first_event=event0,first_event_bounds_approx=[float(F(event0['lower_exact'])),float(F(event0['upper_exact']))],
 first_nonfeasible_region=first_nonfeasible,first_nonfeasible_changed_actions=changed,first_nonfeasible_negative_states=negatives,
 unconstrained_best_has_all_four_individual_root_deltas_zero=all(F(g['root_delta_exact'])==0 for i in ui for g in cells[i]['groups']),
 first_negative_root_region=first_root_negative,first_negative_root_region_geometry=cells[first_root_negative]['region'],
 first_negative_root_groups=[dict(world_id=g['world_id'],law=g['law'],root_delta_exact=g['root_delta_exact']) for g in cells[first_root_negative]['groups']],
 first_negative_root_event=root_event,original_unknown_history_preserved=True,
 input_arrays_decoded=0,model_forward_calls=0,LP_calls=0,native_calls=0,new_DP_calls=0,new_candidate_encodings=0,
 existing_output_gzip_records_selected=len(selected),existing_public_cell_summaries_compared=len(cells),actual_numeric_attempts_started=0,
 scope='read and exact arithmetic on retained outputs only; no private input/checkpoint read; not a new ray or machine candidate')
print(json.dumps(report,sort_keys=True),flush=True)
