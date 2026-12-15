from pathlib import Path
import hashlib,json,zipfile,stat,os,sys,time
R=Path('/dev/shm/wsp_q_bias_axis_inputs_5177_v1');W=Path('/workspace/scratch/51771058d29e')
P=json.loads(Path('/dev/shm/wsp_q_bias_axis_prepare_5177_v1/source_v1/INPUT_IDENTITIES.json').read_bytes())
start=time.monotonic();paths={};members=[]
def rec(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def read(p,pin):
 b=p.read_bytes();assert rec(b)==pin;return b
def put(p,b,pin):
 assert rec(b)==pin;p.parent.mkdir(parents=True,exist_ok=True)
 with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
 return str(p)
for k in ('capture_manifest','capture_result','capture_root_audit','targetfree_manifest','targetfree_result'):
 p=R/'global'/(k+'.json');read(p,P['global_roles'][k]);paths[k]=str(p)
src=W/'pending_sources/wsp_new32_rog_execution_v2/evidence_archive_v1'
b=read(src/'MANIFEST.json',P['global_roles']['original_manifest']);M=json.loads(b)
paths['original_manifest']=put(R/'global/original_manifest.json',b,P['global_roles']['original_manifest'])
H=json.loads((R/'global/capture_manifest.json').read_bytes())
b=read(W/'recovered_inputs/fit_53_A.json.gz',P['global_roles']['parent_gzip'])
paths['parent_gzip']=put(R/'global/fit_53_A.json.gz',b,P['global_roles']['parent_gzip'])
worlds=[f'{s}_{i:02d}' for s in ('iid','ood') for i in range(16)]
archives={}
def opened(p,pin,expected):
 archives[str(p)]=rec(read(p,pin));z=zipfile.ZipFile(p);infos=z.infolist()
 assert len(infos)==len(expected) and {i.filename for i in infos}==set(expected)
 assert all(not i.is_dir() and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG) and not i.flag_bits&1 and i.compress_type in (0,8) and i.file_size==expected[i.filename]['bytes'] for i in infos)
 return z
E={k:v for k,v in M['files'].items() if k.startswith('private/')}
with opened(R/'PRIVATE_ORIGINALS.zip',P['origin_archives']['original_new32'],E) as z:
 for w in worlds:
  for n in ('INPUTS','FORWARD'):
   role='private/'+w+'/'+n+'.json';paths[w+'/'+n]=put(R/'roles'/w/(n+'.json'),z.read(role),E[role]);members.append(role)
  n='worlds/'+w+'.json'
  paths[w+'/SUMMARY']=put(R/'roles'/w/'SUMMARY.json',read(src/'public_originals'/n,M['files'][n]),M['files'][n])
E={'capture_attempt_v1/'+k:v for k,v in H['files'].items() if k.startswith('private/')}
pin={k:P['origin_archives']['original_H'][k] for k in ('bytes','sha256')}
with opened(R/'incoming/PRIVATE_HIDDEN.zip',pin,E) as z:
 for w in worlds:
  n='capture_attempt_v1/private/'+w+'.H49.f64'
  paths[w+'/H49']=put(R/'roles'/w/'H49.f64',z.read(n),E[n]);members.append(n)
E={'evidence/private/CLASS_MAXIMA.jsonl.gz':P['global_roles']['targetfree_classes'],'evidence/private/ROOT_DECOMPOSITION.json':P['global_roles']['targetfree_roots']}
with opened(R/'incoming/T5_PRIVATE_ORIGINALS.zip',{'bytes':557955,'sha256':'cb797fef680ac5923d3a9e37c22405ea2616bb0ad41abeb139211fbd1dc1bdd1'},E) as z:
 for n,k in (('evidence/private/CLASS_MAXIMA.jsonl.gz','targetfree_classes'),('evidence/private/ROOT_DECOMPOSITION.json','targetfree_roots')):
  paths[k]=put(R/'global'/Path(n).name,z.read(n),E[n]);members.append(n)
identities={k:rec(Path(v).read_bytes()) for k,v in paths.items()}
assert len(paths)==137 and len(members)==98 and sum(x['bytes'] for x in identities.values())==33995889
exe=Path(sys.executable).resolve()
meta={'kind':'local','python_path':str(exe),'python_executable':rec(exe.read_bytes()),'python_version':list(sys.version_info[:3]),'available_affinity':sorted(os.sched_getaffinity(0))}
result={'status':'ALL137_ORIGINAL_ROLES_BYTE_VERIFIED','paths':paths,'role_identities':identities,'roles':137,'logical_role_bytes':33995889,'selected_ZIP_members_CRC_verified':98,'archive_identities':archives,'numeric_arrays_or_state_model_class_JSON_decodes':0,'science':0,'metadata':meta,'wall_seconds':time.monotonic()-start}
raw=(json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
with (R/'ROLE_RESTORATION.json').open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
print(json.dumps({'status':result['status'],'receipt':rec(raw),'wall_seconds':result['wall_seconds'],'metadata':meta,'science':0}))
