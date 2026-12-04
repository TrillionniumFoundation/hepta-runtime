"""Independently read the original V4 data; never import or execute archived programs."""
from __future__ import annotations
import gzip,hashlib,json,os,pathlib,re,signal,time,zipfile
BASE=pathlib.Path('/tmp/hia-r8-parallel-reader-a0c846c577cc-v1')
OUT=BASE/'actual-ab-v5'
START=time.monotonic()
DEADLINE=START+60
def expired(*args): raise TimeoutError('independent original AB analysis absolute 60 seconds')
signal.signal(signal.SIGALRM,expired);signal.setitimer(signal.ITIMER_REAL,60)
def remaining():
 if time.monotonic()>=DEADLINE: raise TimeoutError('independent original AB analysis absolute 60 seconds')
def require(value,message):
 if not value: raise ValueError(message)
def encoded(value):
 return (json.dumps(value,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def pin(raw):
 return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
def parse(raw):
 def pairs(rows):
  result={}
  for key,value in rows:
   require(key not in result,'duplicate original JSON key')
   result[key]=value
  return result
 return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda x:(_ for _ in ()).throw(ValueError(x)))
def save(name,raw):
 fd=os.open(OUT/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
 fd=os.open(OUT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
 try:os.fsync(fd)
 finally:os.close(fd)
readback=parse((OUT/'readback.json').read_bytes())
require(readback['status']=='COMPLETE_ORIGINAL_ZIP_AND_ALL_MEMBERS_READBACK','whole ZIP reader did not pass')
require(readback['member_count']==47 and readback['logical_bytes']==93326720,'actual ZIP domain differs')
rawzip=(OUT/'original.zip').read_bytes()
require(len(rawzip)==57483779 and pin(rawzip)['sha256']=='3279710d821518576be704de597d553251c401fb707752a3ac25371cdbcbc6bb','actual official ZIP differs')
zip_pin=pin(rawzip);del rawzip
jobs=parse((OUT/'jobs-api.json').read_bytes())
run=parse((OUT/'run-api.json').read_bytes())
require(run['id']==47303459504 and run['head_sha']=='1227a815d28b1d1cd82e73f4718567d8ac1f96d1'
        and run['event']=='push' and run['run_attempt']==1 and run['conclusion']=='success','actual unique run differs')
require(len(jobs['jobs'])==1 and jobs['jobs'][0]['id']==144940483660 and jobs['jobs'][0]['conclusion']=='success','actual full job differs')
require(all(s['conclusion']=='success' for s in jobs['jobs'][0]['steps']),'a step failed or skipped')
plan_raw=(BASE/'parent-overlap-ab-v5/plan.json').read_bytes()
require(pin(plan_raw)['git_blob']=='fe70609007ce198d24ba023a87e72f9f96fb04d8','final reviewed plan differs')
plan=parse(plan_raw)['check_input_pins']
groups=plan['groups']
require(sum(map(len,groups.values()))==144 and len(plan['dependencies'])==51,'plan domain differs')
manifest_raw=(BASE/'parent-overlap-ab-v5/ab-manifest.json').read_bytes()
manifest=parse(manifest_raw)
rows={r['path']:r for r in readback['members']}
profiles={};owners={};evidence={};semantic_expected=None;before_expected=None;seals_expected={}
FIXED={
 'original-native-report.json':{'bytes':41497696,'sha256':'24d1699fdb108aeead7154fa4bf4e6a6156ea258dbb49a27e7b0cdec6340b0cc'},
 'original-native.json':{'bytes':18365831,'sha256':'f40d452dadeb15deac6030f2c7dc912ecb4d058e9b82d2ed73446537b5a92fe1'}}
with zipfile.ZipFile(OUT/'original.zip') as z:
 names=z.namelist()
 require(len(names)==len(set(names))==47 and set(names)==set(rows),'exact all ZIP member namespace differs')
 def read(name):
  remaining();raw=z.read(name);expected=rows[name]
  require(len(raw)==expected['bytes'] and pin(raw)['sha256']==expected['sha256'],'actual member differs: '+name)
  return raw
 def unique(suffix):
  found=[n for n in names if n.endswith(suffix)]
  require(len(found)==1,'unique member missing: '+suffix)
  return found[0]
 control_name=unique('/controls-ci/report.json')
 controls_raw=read(control_name);controls=parse(controls_raw)
 stderr_raw=read(unique('/controls-ci/stderr'));stdout_raw=read(unique('/controls-ci/stdout'))
 require(controls['returncode']==0 and controls['budget_seconds']==60 and controls['cleanup_seconds']==3,'control terminal/budget differs')
 require(controls['actual_pass_methods']==controls['expected_test_methods'] and len(controls['actual_pass_methods'])==len(set(controls['actual_pass_methods']))==71,'71 complete control IDs differ')
 require(controls['source_before']==controls['source_after'] and len(controls['source_before'])==24,'control exact source before/after differs')
 require(all({k:pin(raw)[k] for k in ('bytes','sha256')}=={k:controls[name][k] for k in ('bytes','sha256')}
             and controls[name]['text'].encode()==raw for name,raw in [('stderr',stderr_raw),('stdout',stdout_raw)]) and not stdout_raw,'full control streams differ')
 actual_method_lines=re.findall(rb'^(test_[^ ]+) \([^\n]+\) \.\.\. ok$',stderr_raw,re.M)
 require(sorted(m.decode() for m in actual_method_lines)==controls['actual_pass_methods'],'complete actual unittest methods differ')
 require(b'Ran 71 tests' in stderr_raw and re.search(rb'\nOK\s*$',stderr_raw) is not None,'complete unittest terminal differs')
 controls_receipt={'raw':controls_raw.decode(),'pin':pin(controls_raw),'stderr':pin(stderr_raw),'stdout':pin(stdout_raw),'source_files':24,'tests':71}
 for mode in ('serial','parallel'):
  prefix='_temp/hia-r8-reader-'+mode+'/'
  pr=read(prefix+'profile.json');profile=parse(pr);profiles[mode]=profile
  require(profile['status']=='COMPLETE_FIXED_CORPUS_READER_ARM' and profile['mode']==mode and profile['selected_entry_returncode']==0,'actual arm did not pass')
  require(profile['diagnostic_seconds']==600 and profile['cleanup_seconds']==3 and profile['original_collector_whole_job_seconds']==900 and profile['original_collector_qualified'] is False,'arm budgets or scope differ')
  require(0<profile['elapsed_before_save']<600 and profile['native_programs_reexecuted'] is False,'actual bounded data-only arm differs')
  require(profile['observer_manifest']==pin(manifest_raw) and profile['observer_sources_before']==profile['observer_sources_after']==manifest['files'],'observer complete source binding differs')
  require(not any(n.startswith(prefix) and (n.endswith('terminal-hold.json') or n.endswith('worker-error.json')) for n in names),'failure evidence cannot grant success')
  op=prefix+'reader-execution/'
  owner_raw=read(op+'owner.json');owner=parse(owner_raw);owners[mode]=owner
  require(owner['status']=='COMPLETE_ORIGINAL_READER_STATEMENTS' and owner['mode']==mode,'actual owner not complete')
  require(owner['owner_binding']['all_method_code_equal'] is True and owner['owner_binding']['source']['git_blob']=='921f73913d8682f033e16c64faf5b6943b3b0c65','actual whole R8 owner differs')
  require(owner['owner_binding']['class_methods']==['__init__','cleanup','close','launch','observe','on_signal','reap','tick'],'all original owner methods required')
  cleanup=owner['cleanup']
  require(cleanup['complete'] is True and cleanup['observed_echild'] is True and cleanup['errors']==[] and cleanup['remaining_children']==[] and cleanup['cleanup_seconds']==3 and 0<=cleanup['elapsed_seconds']<=3,'original shared cleanup incomplete')
  workers=['readers_serial'] if mode=='serial' else ['readers_a','readers_b']
  ordered=['serial_admission','serial_materialization',*workers,'serial_final']
  require(set(owner['children'])==set(workers) and set(owner['exit_codes'])=={str(x['pid']) for x in owner['children'].values()} and all(type(x) is int and x==0 for x in owner['exit_codes'].values()),'actual direct child exit set differs')
  require(set(owner['group_files'])==set(owner['complete_results'])==set(ordered),'owner group namespace differs')
  require(set(n[len(op):].split('/')[0] for n in names if n.startswith(op))=={'owner.json',*ordered},'extra owner evidence namespace')
  values={};statements=[];retained_bytes=0;group_report={};child_lifetimes={}
  for group in ordered:
   gp=op+group+'/'
   required={'readers.jsonl','terminal.json'}|({'stdout','stderr'} if group in workers else set())
   require(set(n[len(gp):] for n in names if n.startswith(gp))==required and set(owner['group_files'][group])==required,'group file exact namespace differs')
   retained={}
   for name in sorted(required):
    raw=read(gp+name);retained_bytes+=len(raw)
    require(len(raw)<=64<<20 and retained_bytes<=128<<20 and pin(raw)==owner['group_files'][group][name],'complete group bytes/pin/cap differs')
    retained[name]=raw
   terminal=parse(retained['terminal.json']);stream=retained['readers.jsonl']
   require(terminal['status']=='COMPLETE_ORIGINAL_READER_GROUP' and terminal['group']==group,'group terminal differs')
   expected=sorted(groups['readers_a']+groups['readers_b']) if group=='readers_serial' else groups[group]
   require(terminal['completed_statements']==terminal['entered_statements']==expected,'all statement order/complete receipts differ')
   require(terminal['source']==owner['source'] and terminal['plan']==owner['plan']==pin(plan_raw) and terminal['input_report']==owner['input_report'],'group source/input/plan differs')
   require(pin(stream)==terminal['results']==owner['complete_results'][group]['readers'] and pin(retained['terminal.json'])==owner['complete_results'][group]['terminal'],'full group binding differs')
   parsed=[parse(line) for line in stream.splitlines()]
   require([r['index'] for r in parsed if r['event']=='statement_begin']==[r['index'] for r in parsed if r['event']=='statement_complete']==expected,'actual raw statements differ')
   begins=[(r['id'],r['occurrence']) for r in parsed if r['event']=='reader_begin']
   results=[r for r in parsed if r['event']=='reader_result']
   require(len(begins)==len(set(begins))==len(results)==terminal['completed_reader_results'] and set(begins)=={(r['id'],r['occurrence']) for r in results} and not any(r['event']=='reader_error' for r in parsed),'full raw reader return domain differs')
   for r in results:
    key=r['id']+':'+str(r['occurrence']);require(key not in values,'duplicate full semantic result');values[key]=r['value']
   statements.extend(expected)
   if group in workers:
    identity=owner['children'][group]
    require(terminal['identity']==identity and identity['parent_pid']==owner['identity']['pid'] and identity['pid']==identity['group']==identity['session'] and identity['start_ticks']>0,'PID/starttime/session/parent identity differs')
    admitted=[x for x in owner['events'] if x['kind']=='reader_fork_admitted' and x['pid']==identity['pid']]
    reaped=[x for x in owner['events'] if x['kind']=='reaped' and x['pid']==identity['pid']]
    require(len(admitted)==len(reaped)==1 and reaped[0]['returncode']==0 and reaped[0]['at_ns']>=admitted[0]['at_ns'],'full child reaping events differ')
    child_lifetimes[group]={'identity':identity,'admitted_ns':admitted[0]['at_ns'],'reaped_ns':reaped[0]['at_ns'],'observed_lifetime_seconds':(reaped[0]['at_ns']-admitted[0]['at_ns'])/1e9}
   group_report[group]={'statements':expected,'reader_returns':len(results),'files':owner['group_files'][group]}
   del retained,parsed,results,stream
  require(sorted(statements)==list(range(144)) and len(statements)==144 and len(values)==84,'complete 144 statements/84 returned values differ')
  semantic={'source':owner['source'],'plan':owner['plan'],'input_report':owner['input_report'],'completed_statements':sorted(statements),'complete_reader_values':values}
  semantic_raw=encoded(semantic)
  retained_semantic=gzip.decompress(read(prefix+'complete-semantic-values.json.gz'))
  require(semantic_raw==retained_semantic and pin(semantic_raw)==profile['complete_semantic_values'],'independent reconstruction differs from full retained semantics')
  if semantic_expected is None:semantic_expected=semantic_raw
  else:require(semantic_raw==semantic_expected,'serial versus parallel complete raw values differ')
  value_pins={k:pin(encoded(v)) for k,v in values.items()};del values,semantic,retained_semantic,semantic_raw
  before=gzip.decompress(read(prefix+'complete-before.json.gz'))
  after=gzip.decompress(read(prefix+'complete-after.json.gz'))
  require(before==after and pin(before)==profile['complete_before']==profile['complete_after'],'complete raw before/after identity differs')
  if before_expected is None:
   before_expected=before
   snapshot=parse(before)
   input_domain={'runtime':snapshot['runtime'],'runtime_inventory_count':len(snapshot['runtime_inventory']),'runtime_stamps':len(snapshot['runtime_stamps']),
                 'prepared_files':len(snapshot['source_namespace'][0]),'prepared_directories':len(snapshot['source_namespace'][1]),
                 'output_files':len(snapshot['output_namespace'][0]),'output_directories':len(snapshot['output_namespace'][1]),'full_snapshot':pin(before)}
   del snapshot
  else:require(before==before_expected,'same fixed full input corpus/identity across arms differs')
  del before,after
  seal_pins={}
  for name,expected in FIXED.items():
   raw=gzip.decompress(read(prefix+name+'.gz'))
   require({k:pin(raw)[k] for k in ('bytes','sha256')}==expected,'complete actual original seal differs')
   if name in seals_expected:require(raw==seals_expected[name],'serial/parallel complete seal bytes differ')
   else:seals_expected[name]=raw
   seal_pins[name]=pin(raw)
  require(profile['all_original_seals_equal_fixed_baseline'] is True,'full seal actual predicate differs')
  require(profile['parent_materialization_overlap'] is (mode=='parallel'), 'explicit overlap selection differs')
  parent_overlap = None
  if mode == 'parallel':
   require(owner['parent_schedule']=='after_reader_release_before_join', 'actual parent schedule differs')
   guard=owner['materialization_inputs']
   require(guard['schema']=='hepta.runtime.original-materialization-existing-inputs.v1'
           and guard['complete_before'] is True and guard['complete_after'] is True
           and set(guard['directories'])=={'','build','build/bootstrap'}
           and set(guard['files'])=={'bootstrap.json','B1.image.bin','B2.image.bin','B3.image.bin'},
           'complete before/after existing-constructor guard differs')
   native_input=parse(seals_expected['original-native-report.json'])
   for name,row in guard['files'].items():
    expected_key='compiler_bootstrap_sha256' if name=='bootstrap.json' else 'compiler_image_sha256'
    require(len(row['identity'])==8 and row['identity'][4]==1
            and row['pin']['sha256']==native_input[expected_key],
            'complete materialization input differs from the unchanged original native report')
   del native_input
   starts=[event for event in owner['events'] if event['kind']=='parent_materialization_started']
   ends=[event for event in owner['events'] if event['kind']=='parent_materialization_finished']
   require(len(starts)==len(ends)==1 and ends[0]['complete'] is True
           and max(value['admitted_ns'] for value in child_lifetimes.values())<=starts[0]['at_ns']
           <ends[0]['at_ns']<=min(value['reaped_ns'] for value in child_lifetimes.values()),
           'parent materialization event order differs from the two owned lifetimes')
   parent_overlap={'started_ns':starts[0]['at_ns'],'finished_ns':ends[0]['at_ns'],
     'elapsed_seconds':(ends[0]['at_ns']-starts[0]['at_ns'])/1e9,
     'within_both_admitted_until_reaped_lifetimes':True,
     'cpu_execution_overlap_claimed':False,'guards':guard}
  else:
   require('parent_schedule' not in owner and 'materialization_inputs' not in owner,
           'original serial baseline unexpectedly used overlap')
  evidence[mode]={'profile_raw':pr.decode(),'profile':pin(pr),'owner_raw':owner_raw.decode(),'owner':pin(owner_raw),
                  'group_results':group_report,'independent_full_value_pins':value_pins,'retained_transport_bytes':retained_bytes,
                  'child_observed_lifetimes':child_lifetimes,'parent_overlap':parent_overlap,'cleanup':cleanup,'complete_seals':seal_pins}
 require(profiles['parallel']['full_serial_parallel_values_equal'] is True and profiles['parallel']['comparison']['complete_reader_values']==84,'full comparison actual outcome differs')
 require(profiles['parallel']['exact_owned_seal_reset']['prior_profile']==evidence['serial']['profile'] and profiles['parallel']['exact_owned_seal_reset']['original_archive_or_input_file_removed'] is False,'exact owned seal reset binding differs')
 serial=profiles['serial'];parallel=profiles['parallel']
 report={'schema':'hepta.runtime.original-reader-ab.v5.independent-complete-readback.v1','status':'COMPLETE_FIXED_CORPUS_BOTH_ARMS_ALL_VALUES_AND_SEALS_EQUAL',
  'run':47303459504,'job':144940483660,'attempt':1,'head':run['head_sha'],'artifact_id':15825682990,'official_zip':zip_pin,
  'whole_zip_members':47,'whole_zip_decoded_bytes':93326720,'readonly_zip_report':pin((OUT/'readback.json').read_bytes()),
  'full_job_log':pin((OUT/'original-full-job.log').read_bytes()),'root_review':'c1fae48ff94dc524527dca93aed3a16654538a14',
  'source_publication_data_head':'bcd33bb512fb7873021e444b2ed48d861fbb5808','controls':controls_receipt,'input_domain':input_domain,
  'statements_per_arm':144,'full_semantic_returns_per_arm':84,'full_semantic_values':pin(semantic_expected),'raw_before_after_all_four_equal':True,
  'original_source_invocation':'47239181793-1','original_source_scope':'R8 current physical source; frozen native compiler d3e2 original artifact; no native program reexecution',
  'arms':evidence,'cost':{'serial_entry_seconds':serial['entry_seconds'],'parallel_entry_seconds':parallel['entry_seconds'],
  'entry_seconds_saved':serial['entry_seconds']-parallel['entry_seconds'],'entry_improvement_fraction':1-parallel['entry_seconds']/serial['entry_seconds'],
  'serial_outer_before_save_seconds':serial['elapsed_before_save'],'parallel_outer_before_save_seconds':parallel['elapsed_before_save'],
  'outer_before_save_seconds_saved':serial['elapsed_before_save']-parallel['elapsed_before_save'],'outer_before_save_improvement_fraction':1-parallel['elapsed_before_save']/serial['elapsed_before_save'],
  'single_serial_then_parallel_sample':True,'identical_cache_state_claimed':False,'causal_generalization_claimed':False},
  'original900_qualified':False,'R9_owner_qualified':False,'native_programs_executed_by_reader':False,
  'qualification_scope':'fixed complete original artifact diagnostic only; original whole-job 900 CANCELLED remains unchanged; future exact successor must bind actual whole Owner source and rerun original gate',
  'analysis_budget_seconds':60,'analysis_elapsed_before_save':time.monotonic()-START}
 remaining();raw=(json.dumps(report,sort_keys=True,indent=2,ensure_ascii=False,allow_nan=False)+'\n').encode();save('independent-analysis.json',raw);remaining()
 print(json.dumps({'status':report['status'],'report':pin(raw),'cost':report['cost'],'input_domain':input_domain,'cleanup':{m:evidence[m]['cleanup'] for m in evidence},'analysis_seconds':time.monotonic()-START}),flush=True);remaining()
signal.setitimer(signal.ITIMER_REAL,0)

