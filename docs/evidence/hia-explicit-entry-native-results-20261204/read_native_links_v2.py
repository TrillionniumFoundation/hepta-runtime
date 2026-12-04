"""Read original component bytes only. No native image or supplied script executes."""
from pathlib import Path, PurePosixPath
from hashlib import sha256, sha1
import base64,json,re,stat,struct,time,zipfile
ROOT=Path(__file__).resolve().parent
PREFIX='hia-explicit-environment-result/'
RAW_SIZE=17616569
RAW_SHA='ed3b0b2e7d61dd6f9f799a6695ba47b5feb9a39030d0728471d78619e53c35b6'
B3=(641344,'acb6478d1a466d17210611c5fcbbd5aeec3109b0813e917f0bb5c8419f3c33a9')
ROLES={
 'hia-job-entry':(166035,'a8acb7e0c4c86ba85c19b73e85ad80711a59f011d6da705d19af26492f74c3a7'),
 'hia-job-launch':(600557,'b17454f57893e5dcfada68309251dc95c9c69b1e3d58195231a0652d1aafd86b'),
 'hia-worker-prepare':(321288,'9f225ac172ca158621efc5bd26ef4e9358bc2920a53925f52cdc447c68404e3d'),
 'hia-job-receipt':(187327,'8e1a74c42f54ebe24dbddc4476e33eb4a11b7e178899142ff1c86754ea4c24d2'),
 'hia-job-supervisor':(443564,'2a5a14a31ada0092ea57030c7605b11541d43ac9facbf88fcb295edc44ae1126'),
}
def pin(raw):return {'bytes':len(raw),'sha256':sha256(raw).hexdigest(),'git_blob':sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
def bind(raw,identity):
 p=pin(raw);assert all(identity[k]==v for k,v in p.items() if k in identity)
 assert identity['bytes']==len(raw) and identity['sha256']==p['sha256']
 if 'physical' in identity:
  st=identity['physical'];assert len(st)==9 and all(type(v)is int for v in st)
  assert stat.S_ISREG(st[2]) and st[6]==len(raw)
 return p
def typed_json(raw):
 def pairs(items):
  out={}
  for k,v in items:
   assert k not in out,'duplicate JSON field '+k
   out[k]=v
  return out
 return json.loads(raw,object_pairs_hook=pairs)
def complete_execs(raw):
 pending={};executed=[]
 for line in raw.splitlines():
  match=re.match(rb'^(\d+)\s+(\d+\.\d+)\s+(.*)$',line)
  assert match,line[:160]
  pid,when,body=match.groups();pid=int(pid)
  resumed=re.match(rb'<\.\.\. (\w+) resumed>(.*)',body)
  if resumed and resumed.group(1) in (b'execve',b'execveat'):
   key=pid,resumed.group(1);assert key in pending
   body=pending.pop(key)+resumed.group(2)
  call=re.match(rb'(execve|execveat)\(',body)
  if not call:continue
  if body.endswith(b'<unfinished ...>'):
   key=pid,call.group(1);assert key not in pending
   pending[key]=body[:-len(b'<unfinished ...>')];continue
  if not body.endswith(b'= 0'):continue
  argv=re.search(rb'\["([^"]+)"',body);env=re.findall(rb'/\* (\d+) vars \*/',body)
  assert argv and len(env)==1
  executed.append({'pid':pid,'syscall':call.group(1).decode(),'argv0':argv.group(1).decode(),'environment_count':int(env[0])})
 assert not pending
 return executed

def main():
 started=time.monotonic_ns();archive=ROOT/'ORIGINAL.zip';before=archive.stat();raw=archive.read_bytes()
 assert (len(raw),sha256(raw).hexdigest())==(RAW_SIZE,RAW_SHA)
 with zipfile.ZipFile(archive) as z:
  files={};inventory=[]
  for item in z.infolist():
   p=PurePosixPath(item.filename)
   assert not p.is_absolute() and '..' not in p.parts and item.filename not in files
   data=z.read(item);assert len(data)==item.file_size
   files[item.filename]=data;inventory.append({'name':item.filename,**pin(data),'crc32':item.CRC})
  assert z.testzip() is None
 assert len(files)==557 and sum(map(len,files.values()))==88811957
 def get(name):return files[PREFIX+name]
 def doc(name):return typed_json(get(name))
 report=doc('RESULT.json');owner=doc('OWNER.json');req=doc('OWNER.json.request.json')
 assert report['passed'] is True and report['error'] is None
 assert report['original_hepta']=='c3796719e1a57028d33ae3de28a67a39c14466d1'
 assert report['current_hepta']=='1c53794955bea6f5bfcd63a37977da8b12264255'
 for key in ('common_campaign_qualified','complete_cold_qualified','installed_worker_qualified','original_64_workload_and_128_entry_caps_changed','original_failed_job_replayed'):assert report[key] is False
 assert report['new_business_mcp_requests']==0
 assert owner['status']=='OWNED_PROCESS_COMPLETED' and owner['returncode']==0 and owner['timed_out'] is False
 assert owner['exit_observed_before_deadline'] is True and owner['subreaper_enabled'] is True
 clean=owner['cleanup'];assert clean['complete'] is True and clean['observed_echild'] is True and clean['leader_reaped'] is True
 assert clean['remaining_direct_children']==[] and clean['errors']==[] and clean['deadline_exceeded'] is False
 assert (req['qualification_seconds'],req['cleanup_seconds'])==(120,3)
 assert req['deadline_ns']==req['started_ns']+120_000_000_000==report['original_deadline_ns']
 assert owner['request_sha256']==sha256(get('OWNER.json.request.json')).hexdigest()
 assert clean['started_ns']<req['deadline_ns'] and clean['elapsed_ns']<=3_000_000_000
 assert report['initial_sources']==report['terminal_sources']
 assert report['initial_sources']['observer']['sha256']=='7ad3df49284518894ae019158d052813ebf6f55baa1c4e31f15681c413442a0f'
 for label in ('original','current'):
  for relative,identity in report['initial_sources'][label]['selected_files'].items():
   assert identity['physical'][6]==identity['bytes'] and stat.S_IMODE(identity['physical'][2]) in (0o644,0o755)
 for name,expected in ROLES.items():
  matches=[data for path,data in files.items() if path.endswith('/roles/'+name)]
  assert len(matches)==1 and (len(matches[0]),sha256(matches[0]).hexdigest())==expected
 bind(get('hia-job-entry'),report['original_inputs']['roles']['hia-job-entry'])
 construction=report['construction'];assert construction['original_complete_elf_reproduced'] is True and construction['all_machine_emission_and_packing_native'] is True and construction['python_machine_emitter_used'] is False
 captured_construction=doc('construction/CONSTRUCTION.json')
 for key in ('compiled','calls','compiler_fixed_point'):assert construction[key]==captured_construction[key]
 calls=construction['calls'];assert len(calls)==26
 for index,row in enumerate(calls):
  area='construction/compile-call-%03d/'%index
  assert doc(area+'RESULT.json')==row
  intent=doc(area+'INTENT.json')
  assert intent['command']==row['command'] and intent['executable']==row['executable']
  assert intent['environment']=={'PATH':'','LANG':'C','LC_ALL':'C','TZ':'UTC'}
  assert row['absolute_deadline_ns']==intent['original_absolute_deadline_ns']==req['deadline_ns']
  assert 0<intent['timeout_seconds']<=30 and row['returncode']==0
  assert get(area+'stderr.bin')==b''
  for role,key in [('stdin','input'),('stdout','stdout'),('stderr','stderr')]:bind(get(area+role+'.bin'),row[key])
  bind(get(area+'stdin.bin'),intent['stdin'])
  tool=row['command'][0].split('/hia-explicit-environment-result/',1)[1]
  bind(get(tool),row['executable']);assert stat.S_IMODE(row['executable']['physical'][2])==0o500
 fixed=construction['compiler_fixed_point'];assert fixed['complete_cold_qualification_claimed'] is False
 predecessors=[]
 for gen in fixed['generations']:
  name=gen['generation'];assert name in ('B1','B2','B3')
  body=get('construction/selfhost-'+name+'.flat');assert (len(body),sha256(body).hexdigest())==B3
  bind(body,gen['image']);bind(get('construction/selfhost-for-'+name),gen['executed_filter'])
  previous=get('construction/selfhost-'+('B0' if name=='B1' else 'B'+str(int(name[1])-1))+'.flat')
  bind(previous,gen['predecessor']);assert get('construction/selfhost-for-'+name).endswith(previous)
  if predecessors:assert body==predecessors[-1]
  predecessors.append(body)
 assert len(predecessors)==3
 bind(get('construction/selfhost-B3-compiler'),fixed['actual_compiler_filter']);bind(predecessors[-1],fixed['actual_compiler'])
 launchers={name:get('construction/'+name+'-hia-job-launch') for name in ('original','explicit')}
 assert (len(launchers['original']),sha256(launchers['original']).hexdigest())==ROLES['hia-job-launch']
 assert (len(launchers['explicit']),sha256(launchers['explicit']).hexdigest())==(625104,'c8101963fc6275fa1ab94b918c13476889fa4f437d2cfb576044fcd44a74e849')
 for name,body in launchers.items():
  bind(body,report['launchers'][name]);parts=[get('construction/'+name+'-job_launch.flat'),get('construction/job_launch_json.flat'),get('construction/sha256_stream.flat')]
  assert get('construction/'+name+'.pack-input')==struct.pack('<8s3Q',b'HIAJLNK1',*map(len,parts))+b''.join(parts)
  assert body.endswith(b''.join(parts))
 expected=doc('CASE-INVENTORY.json');cases=report['cases'];assert len(expected)==len(cases)==30
 assert len({c['name'] for c in cases})==30
 result=[]
 for index,(case,row) in enumerate(zip(expected,cases,strict=True)):
  assert case['name']==row['name'] and case['family']==row['family'] and row['passed'] is True
  area='case-%02d-%s/'%(index,row['name']);job=area+'state/jobs/job/'
  assert doc(area+'RESULT.json')==row
  actual_names={name[len(PREFIX+area):] for name in files if name.startswith(PREFIX+area)}
  assert actual_names==set(row['inventory'])|{'RESULT.json'}
  for name,identity in row['inventory'].items():bind(get(area+name),identity)
  intent=doc(area+'INTENT.json');assert intent['case']==case and intent['environment']==case['inherited']
  assert intent['original_absolute_deadline_ns']==req['deadline_ns']
  command=intent['command'];at=command.index('--launch-base64')
  assert command[at+1]==sha256(launchers['explicit']).hexdigest()
  assert base64.b64decode(''.join(command[at+4:]),validate=True)==launchers['explicit']
  assert json.loads(command[at+3])==intent['binding']
  request_raw=get(job+'request.json');bind(request_raw,intent['request_raw'])
  if case.get('duplicate_request'):
   assert request_raw.count(b'"PUBLIC_VALUE":"first","PUBLIC_VALUE":"second"')==1
   request=json.loads(request_raw)
  else:request=typed_json(request_raw)
  assert request['job_dir']==command[at+2] and request['job_id']=='job' and request['launch_nonce']=='a'*32
  assert request['request_fingerprint']==request['request_digest']==intent['binding']['request_fingerprint']
  if case.get('omit_env'):assert 'env' not in request
  elif not case.get('duplicate_request'):assert request['env']==case['request']
  if case['profile_present']:assert request['hia_environment_profile']==case['profile']
  else:assert 'hia_environment_profile' not in request
  trace=get(area+'entry.trace');bind(trace,row['trace']);executed=complete_execs(trace)
  assert executed[0]['argv0'].endswith('/hia-job-entry') and executed[0]['environment_count']==len(case['inherited'])
  entry=[x for x in executed if x['argv0']=='hia-job-launch']
  supervisors=[x for x in executed if x['argv0']=='hia-job-supervisor']
  assert bool(entry)==row['entry_launch']==case['expected_entry_launch']
  assert bool(supervisors)==row['native_supervisor']==case['expected_started']
  if entry:assert len(entry)==1 and entry[0]['environment_count']==len(case['inherited'])
  for alias,role in [('encoder','hia-worker-prepare'),('writer','hia-job-receipt'),('supervisor','hia-job-supervisor')]:
   image=get(job+'hia-terminal-'+alias);assert (len(image),sha256(image).hexdigest())==ROLES[role]
   assert request['hia_terminal_publisher'][alias]==intent['binding']['hia_terminal_publisher'][alias]==ROLES[role][1]
  if case['expected_started']:
   assert row['returncode']==0 and row['child_started'] is True
   started_doc=doc(job+'started.json');terminal=doc(job+'exit.json');witness=doc(job+'exit.witness.json');child=doc(job+'child.json')
   assert (started_doc,terminal,witness)==(row['started'],row['terminal'],row['witness'])
   assert get(job+'owner-intent.json')==get(job+'started.json')
   assert started_doc['job_id']==terminal['job_id']==witness['job_id']=='job'
   assert started_doc['launch_nonce']==terminal['launch_nonce']==witness['launch_nonce']=='a'*32
   assert witness['exit_sha256']==sha256(get(job+'exit.json')).hexdigest()
   assert type(witness['terminal_publication_protocol']) is int and type(terminal['terminal_publication_protocol']) is int
   assert witness['terminal_publication_protocol']==terminal['terminal_publication_protocol']==1
   assert terminal['exit_code']==0 and terminal['timed_out'] is False and terminal['cancelled'] is False
   assert terminal['output_complete'] is True and terminal['output_durable'] is True
   for stream in ('stdout','stderr'):
    data=get(job+stream+'.log');assert terminal['log_bytes'][stream]=={'seen':len(data),'stored':len(data)}
    assert terminal['log_eof'][stream] is True and terminal['log_synced'][stream] is True
    assert terminal['log_errors'][stream] is None and terminal['log_truncated'][stream] is False
   assert get(job+'stderr.log')==b'' and len(get(job+'native-exit.bin'))==128
   assert type(child['pid']) is int and child['identity']['kind']=='proc_start_ticks'
   assert len(supervisors)==1 and supervisors[0]['pid']==started_doc['supervisor_pid']
   workload_exec=[x for x in executed if x['argv0']==request['executable']]
   assert len(workload_exec)==1 and workload_exec[0]['pid']==child['pid']
   if case['family']=='explicit':
    data=get(job+'stdout.log');assert data.endswith(b'\0')
    pairs=[x.decode().split('=',1) for x in data[:-1].split(b'\0')]
    assert len(pairs)==len({k for k,v in pairs})
    env=dict(pairs);assert env==row['actual_workload_environment']
    assert env.pop('HEPTA_RUNTIME_JOB_ID')=='job';fd=env.pop('HEPTA_RUNTIME_WORKER_ENTRY_FD');assert fd.isascii() and fd.isdigit() and int(fd)>2
    assert env==case['request'] and len(pairs)==len(env)+2<=64
    assert started_doc['invocation_id']==row['actual_owner_invocation']==case['inherited'].get('INVOCATION_ID')
    workload=[x for x in executed if x['argv0']=='/usr/bin/env'];assert len(workload)==1 and workload[0]['environment_count']==len(pairs)
   else:assert get(job+'stdout.log')==b''
  else:
   assert row['returncode']==65 and row['child_started'] is False and row['started'] is None and row['terminal'] is None and row['witness'] is None
   for leaf in ('started.json','child.json','exit.json','exit.witness.json'):assert PREFIX+job+leaf not in files
  result.append({'name':case['name'],'family':case['family'],'expected_started':case['expected_started'],'actual_returncode':row['returncode'],'trace_executions':executed,'all_original_case_files_bound':len(row['inventory']),'elapsed_ns':row['elapsed_ns']})
 assert sum(x['expected_started'] for x in result)==9 and sum(not x['expected_started'] for x in result)==21
 after=archive.stat();assert before==after and archive.read_bytes()==raw
 output={'schema':'hepta.hia.explicit-entry-native-full-readback.v1','passed':True,'artifact':{'id':15877768491,**pin(raw)},'source':'4de129ce3bb24b0c60b18fd2b972346d5e408558','workflow_run':47402629174,'job':145284789592,'members':len(files),'member_bytes':sum(map(len,files.values())),'full_crc_and_all_member_bytes_read':True,'native_calls':len(calls),'compiler_generations_complete_equal':True,'original_full_launcher_equal':True,'new_launcher':pin(launchers['explicit']),'cases':result,'completed':9,'refused':21,'owner_elapsed_ns':clean['started_ns']-req['started_ns'],'cleanup':clean,'qualification_seconds':120,'cleanup_seconds':3,'product_qualification':False,'new_native_execution_by_reader':0,'new_mcp_requests':0,'readback_elapsed_ns':time.monotonic_ns()-started}
 (ROOT/'NATIVE-LINKS-READBACK-v2.json').write_text(json.dumps(output,sort_keys=True,indent=2)+'\n')
 print(json.dumps({k:v for k,v in output.items() if k not in ('cases','cleanup')},sort_keys=True))
if __name__=='__main__':main()
