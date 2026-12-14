"""One separately approved ROG transport for the unchanged WSP31 label protocol.
The original Kaggle request is retired; this file never calls a cloud API.
"""
from pathlib import Path, PurePosixPath
from concurrent.futures import ThreadPoolExecutor, as_completed
import argparse
import datetime
import hashlib
import importlib.metadata
import json
import os
import platform
import resource
import signal
import stat
import subprocess
import sys
import time
import traceback
import urllib.request
import zipfile

CONFIG_SHA256="f67d86a4ab6083128b2105665f405205c8b9ef99698ca98938093672e9930bd7"
CONFIG=None

PARENTS=('trained_raw','trained_anchored_folded')
PUBLIC_RUN_FILES={'RUN_STARTED.json','NUMERIC_PROFILE.json','INPUT_BINDING.json',
                  'RESULTS.json','FAILURE.json','MANIFEST.json','COMPLETE.json'}
PUBLIC_RUN_FILES.update('CASE_'+p+'.json' for p in PARENTS)
PUBLIC_RUN_FILES.update(p+'__'+s+'.json' for p in PARENTS for s in
                       ('BEFORE_LP','BEFORE_QP','BEFORE_CANDIDATE','DEADLINE_PARTIAL'))
PRIVATE_FILES={'INPUT_AUDIT.json','RUNTIME_PROFILE.json'}
PRIVATE_FILES.update(p+'__'+s for p in PARENTS for s in
    ('lp.json','lp_upper.json','qp.json',
     'candidate.hcsnq','actual_delta.json','qp_bound.json','candidate.npz'))
TRANSPORT_FILES={'SOURCE_BINDING.json','ORIGINAL_INPUT_BINDING.json','DEPENDENCY_BINDING.json',
 'PYTHON_VERSION.json','TRANSPORT_RECEIPT.json','LAUNCH_CONFIGURATION.json',
 'RETAINED_INPUT_BINDING.json','RETIREMENT_BINDING.json',
 'python_version.stdout.log','python_version.stderr.log',
 'dependency_install.stdout.log','dependency_install.stderr.log',
 'science.stdout.log','science.stderr.log'}
GUARD = (
 "import os,resource,sys;"
 "os.sched_setaffinity(0,{int(sys.argv[1])});"
 "resource.setrlimit(resource.RLIMIT_AS,(int(sys.argv[2]),int(sys.argv[2])));"
 "os.execv(sys.argv[3],sys.argv[3:])"
)


class TransportDeadline(RuntimeError):
    pass


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def need(ok,message):
    if not ok:raise ValueError(message)


def save(path,value):
    with path.open('x') as stream:
        json.dump(value,stream,indent=2,sort_keys=True,allow_nan=False);stream.write('\n')


def identity(path):
    data=path.read_bytes()
    return dict(bytes=len(data),sha256=sha(data))


def safe_relative(name):
    value=PurePosixPath(name)
    need(bool(name) and not value.is_absolute() and '..' not in value.parts,'Unsafe relative path')
    return Path(*value.parts)


def fetch_one(item,destination,deadline):
    remaining=deadline-time.monotonic()
    need(remaining>0,'Setup time exhausted before download')
    need(item['url'].startswith('https://'),'Only public HTTPS inputs are allowed')
    bound=item.get('bytes',item.get('maximum_bytes'))
    need(type(bound) is int and 0<=bound<=67108864,'Download byte bound invalid')
    destination.parent.mkdir(parents=True,exist_ok=True)
    request=urllib.request.Request(item['url'],headers={'User-Agent':'Hepta-WSP31-frozen-public-fetch/1'})
    digest=hashlib.sha256();size=0
    with urllib.request.urlopen(request,timeout=min(30.,remaining)) as response, destination.open('xb') as stream:
        need(response.status==200,'Non-200 anonymous public fetch')
        while True:
            need(time.monotonic()<deadline,'Setup time exhausted during download')
            block=response.read(1048576)
            if not block:break
            size+=len(block);need(size<=bound,'Download exceeded declared size')
            stream.write(block);digest.update(block)
    need(digest.hexdigest()==item['sha256'],'Downloaded SHA256 differs')
    if 'bytes' in item:need(size==item['bytes'],'Downloaded byte count differs')
    return dict(path=item.get('path',item.get('filename')),url=item['url'],bytes=size,
                sha256=digest.hexdigest(),authorization_headers_used=False)


def fetch_many(items,root,deadline):
    names=[item['path'] for item in items];need(len(names)==len(set(names)),'Duplicate fetch path')
    results=[]
    with ThreadPoolExecutor(max_workers=4) as executor:
        futures=[executor.submit(fetch_one,item,root/safe_relative(item['path']),deadline) for item in items]
        try:
            for future in as_completed(futures):results.append(future.result())
        except BaseException:
            for future in futures:future.cancel()
            raise
    return sorted(results,key=lambda x:x['path'])


def stop_group(process,record):
    if process.poll() is not None:return
    record['termination_requested']=True
    record['forced_kill']=True
    record['termination_signal']='SIGKILL'
    try:os.killpg(process.pid,signal.SIGKILL)
    except ProcessLookupError:pass
    process.wait(timeout=5)


def run_child(interpreter,args,environment,evidence,label,timeout,cpu,receipt):
    need(timeout>0,'No child time budget remains')
    command=[str(interpreter),'-I','-B','-c',GUARD,str(cpu),
             str(CONFIG['request']['science_address_space_bytes']),str(interpreter)]+list(args)
    record=dict(label=label,started_utc=utc(),hard_timeout_seconds=timeout,
                cpu_affinity=[cpu],address_space_limit_bytes=CONFIG['request']['science_address_space_bytes'],
                termination_requested=False,forced_kill=False)
    receipt['subprocesses'].append(record)
    started=time.monotonic();process=None
    with (evidence/(label+'.stdout.log')).open('xb') as stdout, (evidence/(label+'.stderr.log')).open('xb') as stderr:
        try:
            process=subprocess.Popen(command,env=environment,stdout=stdout,stderr=stderr,start_new_session=True)
            if label=='science':receipt['scientific_child_started']=True
            try:record['returncode']=process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                record['hard_timeout']=True
                raise TransportDeadline(label+' exceeded its declared child deadline')
        finally:
            if process is not None:
                stop_group(process,record);record['returncode']=process.returncode
            record['elapsed_wall_seconds']=time.monotonic()-started
            record['completed_utc']=utc()
    return record['returncode']


def retained_files(directory,allowed,prefix,violations):
    retained=[]
    if not directory.exists():return retained
    if directory.is_symlink() or not directory.is_dir():
        violations.append(dict(scope=prefix,path='.',reason='output_root_not_regular_directory'));return retained
    for path in sorted(directory.rglob('*')):
        if path.is_dir() and not path.is_symlink():continue
        name=path.relative_to(directory).as_posix()
        if path.is_symlink() or not path.is_file() or name not in allowed:
            violations.append(dict(scope=prefix,path=name,reason='not_allowlisted_regular_file'));continue
        need(path.stat().st_size<=67108864,'Individual evidence file exceeds 64 MiB')
        retained.append((path,prefix+name))
    return retained


def write_zip(destination,entries,manifest):
    need(not destination.exists() and not destination.is_symlink(),'Create-only artifact already exists')
    with zipfile.ZipFile(destination,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=1) as archive:
        for path,name in entries:archive.write(path,name)
        archive.writestr('ARTIFACT_MANIFEST.json',json.dumps(manifest,indent=2,sort_keys=True)+'\n')


def atomic_update(path,value):
    need(not path.is_symlink(),'Receipt destination is a symlink')
    staging=path.with_name(path.name+'.next')
    save(staging,value)
    os.replace(staging,path)


def publish_zip(destination,entries,manifest,maximum_bytes):
    staging=destination.with_name(destination.name+'.prepared')
    write_zip(staging,entries,manifest)
    need(staging.stat().st_size<=maximum_bytes,'Prepared archive exceeds its byte limit')
    os.replace(staging,destination)


def finalize(evidence,private,public_artifact,private_artifact,receipt_artifact,receipt,started):
    errors=[]
    receipt['elapsed_wall_seconds']=time.monotonic()-started;receipt['utc_completed']=utc()
    receipt['attempt_directory_retained']=True
    receipt['temporary_directory_automatic_cleanup']=False
    # Preserve a minimal durable outcome before any potentially failing packaging.
    try:atomic_update(receipt_artifact,receipt)
    except Exception as error:errors.append(dict(stage='initial_receipt',type=type(error).__name__,message=str(error)))
    violations=[];private_entries=[]
    try:
        private_entries=retained_files(private,PRIVATE_FILES,'private_run/',violations)
        need(sum(p.stat().st_size for p,n in private_entries)<=268435456,'Private evidence exceeds 256 MiB')
        manifest=dict(schema='wsp31-label-rog-private-artifact-manifest-v1',
            files=[dict(name=n,**identity(p)) for p,n in private_entries],
            incomplete_possible=receipt['scientific_status']!='FIXED_CASES_OBSERVED',
            contains_private_parameters_and_per_sample_scores=True)
        publish_zip(private_artifact,private_entries,manifest,100663296)
        receipt['private_artifact']=dict(name=private_artifact.name,**identity(private_artifact))
    except Exception as error:
        errors.append(dict(stage='private_packaging',type=type(error).__name__,message=str(error)))
    public_entries=[]
    try:
        public_entries=retained_files(evidence,TRANSPORT_FILES,'',violations)
        violations=[v for v in violations if not v['path'].startswith('run/')]
        public_entries+=retained_files(evidence/'run',PUBLIC_RUN_FILES,'run/',violations)
    except Exception as error:
        errors.append(dict(stage='public_inventory',type=type(error).__name__,message=str(error)))
    receipt['output_boundary_violations']=violations
    receipt['packaging_errors']=errors
    if violations or errors:receipt['scientific_status']='EVIDENCE_PACKAGING_FAILED_OR_BOUNDARY_VIOLATION'
    try:
        save(evidence/'TRANSPORT_RECEIPT.json',receipt)
        public_entries.append((evidence/'TRANSPORT_RECEIPT.json','TRANSPORT_RECEIPT.json'))
        manifest=dict(schema='wsp31-label-rog-public-artifact-manifest-v1',
            files=[dict(name=n,**identity(p)) for p,n in public_entries],
            parameter_arrays_included=False)
        publish_zip(public_artifact,public_entries,manifest,16777216)
    except Exception as error:
        errors.append(dict(stage='public_packaging',type=type(error).__name__,message=str(error)))
        receipt['scientific_status']='EVIDENCE_PACKAGING_FAILED_OR_BOUNDARY_VIOLATION'
    receipt['packaging_errors']=errors
    try:atomic_update(receipt_artifact,receipt)
    except Exception as error:errors.append(dict(stage='final_receipt',type=type(error).__name__,message=str(error)))
    artifacts=[]
    for path in (public_artifact,private_artifact,receipt_artifact):
        try:artifacts.append(dict(name=path.name,**identity(path)))
        except Exception as error:errors.append(dict(stage='artifact_identity',name=path.name,type=type(error).__name__))
    print(json.dumps(dict(transport_status='ARTIFACTS_CREATED' if not errors else 'EVIDENCE_RETAINED_WITH_PACKAGING_ERRORS',
        scientific_status=receipt['scientific_status'],scientific_child_started=receipt['scientific_child_started'],
        attempt_directory_retained=True,artifacts=artifacts,packaging_errors=errors),sort_keys=True),flush=True)



def checked_regular_bytes(path, maximum):
    need(path.is_absolute() and path.resolve(strict=True)==path, 'Private path is not canonical')
    descriptor=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(descriptor,'rb') as stream:
        before=os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode),'Private input is not a regular file')
        need(0<=before.st_size<=maximum,'Private input byte bound differs')
        body=stream.read(maximum+1)
        after=os.fstat(stream.fileno())
        need(len(body)<=maximum and all(getattr(before,k)==getattr(after,k) for k in
            ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns')), 'Private input changed while reading')
    return body



def local_retained_inputs():
    declared=CONFIG['retained_inputs']
    manifest_path=Path(declared['original_manifest_path'])
    raw=checked_regular_bytes(manifest_path,131072)
    need(len(raw)==declared['original_manifest_bytes'] and
         sha(raw)==declared['original_manifest_sha256'],'Original private input manifest differs')
    manifest=json.loads(raw)
    need(set(manifest)=={'schema','owning_task','is_private','license_name','total_bytes','files'} and
         manifest['schema']=='hepta-private-input-manifest-v1' and
         manifest['owning_task']==declared['original_manifest_owning_task'] and
         manifest['is_private'] is True and manifest['total_bytes']==2604915,
         'Original private input declaration differs')
    root=Path(declared['directory'])
    need(root.is_dir() and root.resolve(strict=True)==root,'Existing input root differs')
    need(sorted(p.name for p in root.iterdir())==sorted(x['name'] for x in declared['files']),
         'Existing input directory contains an extra or missing file')
    rows=[]
    for actual,expected in zip(manifest['files'],declared['files']):
        need(set(actual)=={'name','path','bytes','sha256'} and
             {k:actual[k] for k in ('name','bytes','sha256')}==expected and
             Path(actual['path'])==root/expected['name'],'Existing private member binding differs')
        body=checked_regular_bytes(Path(actual['path']),expected['bytes'])
        need(len(body)==expected['bytes'] and sha(body)==expected['sha256'],'Existing private member bytes differ')
        rows.append(dict(expected))
    need(len(manifest['files'])==len(rows)==4 and sum(x['bytes'] for x in rows)==2604915,
         'Expected exactly four existing private members')
    return root,dict(schema='wsp31-label-rog-retained-input-binding-v1',
        original_manifest_sha256=sha(raw),original_manifest_owning_task=manifest['owning_task'],
        files=rows,total_bytes=2604915,array_deserializations=0,cloud_uploads=0,
        new_private_manifest_created=False,original_private_zip_read=False)


def verify_retirement(here):
    bound=CONFIG['retirement']
    raw=checked_regular_bytes(here/bound['file'],32768)
    need(len(raw)==bound['bytes'] and sha(raw)==bound['sha256'],'Kaggle research retirement declaration differs')
    declared=json.loads(raw)
    need(declared['request_id']==bound['original_kaggle_request'] and
         declared['intent_sha256']==bound['original_kaggle_intent_sha256'] and
         declared['status']=='RETIRED_FROM_THIS_RESEARCH_NO_FURTHER_ADVANCE_OR_EXECUTE' and
         declared['actual_scientific_process_starts']==0 and
         declared['outstanding_original_owner_data_mutations'] is False,
         'Original request is not retired for this research')
    owner_raw=checked_regular_bytes(Path(bound['owner_record_path']),65536)
    need(len(owner_raw)==bound['owner_record_bytes'] and sha(owner_raw)==bound['owner_record_sha256'],
         'Original input owner changed after retirement observation')
    owner=json.loads(owner_raw)
    need(owner['task_id']==bound['original_kaggle_request'] and
         owner['task_intent_sha256']==bound['original_kaggle_intent_sha256'] and
         owner['create_state']=='NOT_STARTED' and owner['remote_effect_unknown'] is False and
         len(owner['files'])==4 and all(x['start']=='NOT_STARTED' and x['acknowledged']==0
                                     and not x.get('complete') for x in owner['files']),
         'Original input owner has a pending or completed mutation')
    notebook=Path(bound['original_notebook_owner_directory'])
    need(not notebook.exists() and not notebook.is_symlink(),'Original notebook owner unexpectedly exists')
    return dict(schema='wsp31-label-rog-retirement-binding-v1',
        retirement_sha256=sha(raw),original_kaggle_request=bound['original_kaggle_request'],
        original_kaggle_intent_sha256=bound['original_kaggle_intent_sha256'],
        owner_record_sha256=sha(owner_raw),all_original_mutations_not_started=True,
        original_notebook_owner_exists=False,original_request_resumed=False,
        cloud_calls=0,router_journal_writes=0)


def verify_existing_runtime():
    runtime=CONFIG['runtime']
    executable=Path(sys.executable)
    expected=Path(runtime['interpreter'])
    need(executable==expected and executable.resolve(strict=True)==expected,'Existing interpreter path differs')
    need(list(sys.version_info[:3])==runtime['python_version'],'Existing interpreter version differs')
    need(sha(executable.read_bytes())==runtime['python_executable_sha256'],'Existing interpreter ELF differs')
    deps=Path(runtime['deps_root'])
    need(deps.is_dir() and deps.resolve(strict=True)==deps,'Existing dependency directory differs')
    wanted={'numpy':runtime['numpy_version'],'scipy':runtime['scipy_version']}
    rows=[(d.metadata['Name'].lower(),d.version) for d in
          importlib.metadata.distributions(path=[str(deps)])
          if d.metadata['Name'].lower() in wanted]
    need(len(rows)==2 and dict(rows)==wanted,'Existing NumPy/SciPy metadata differs')
    core=deps/safe_relative(runtime['scipy_core']['path'])
    need(core.resolve(strict=True)==core and
         identity(core)=={k:runtime['scipy_core'][k] for k in ('bytes','sha256')},
         'Existing qualified HiGHS extension differs')
    return executable,deps,dict(schema='wsp31-label-existing-rog-runtime-binding-v1',
        interpreter=dict(path=str(executable),version=list(sys.version_info[:3]),**identity(executable)),
        distributions=dict(rows),scipy_core=dict(path=str(core),**identity(core)),
        pinned_highs_version=runtime['highs_version'],pinned_highs_githash=runtime['highs_githash'],
        frozen_scientific_entry_rechecks_numeric_profile=True,new_installs=0,
        dependency_downloads=0,model_calls=0,solver_calls=0)


def verify_science_sources(code):
    label_code=code/'label_retention_v1'
    raw=(label_code/'PROTOCOL_FROZEN.json').read_bytes()
    need(sha(raw)==CONFIG['scientific_protocol_sha256'],'Scientific protocol differs')
    protocol=json.loads(raw)
    prior_raw=(code/'PROTOCOL_FROZEN.json').read_bytes()
    need(sha(prior_raw)==CONFIG['upstream_scientific_protocol_sha256']
         ==protocol['prior_protocol_sha256'],'Original protocol differs')
    prior=json.loads(prior_raw)
    need(prior['public_original_source_bindings']==CONFIG['original_public_inputs'],
         'Original public input identities differ')
    need(protocol['inner_deadline_seconds']==1800 and protocol['maximum_original_oracle_batch_calls']==236
         and protocol['maximum_full_baselines']==0 and protocol['maximum_highs_run_calls']==4
         and protocol['maximum_conditional_full_candidates']==2
         and protocol['maximum_backpropagation_calls']==0 and protocol['maximum_test_examples']==0,
         'Scientific budget changed')
    need(protocol['retained_private_archive_sha256']==CONFIG['retained_inputs']['original_private_zip_sha256'],
         'Retained private archive identity changed')
    wanted=[protocol['retained_inputs'][p][k] for p in protocol['parents'] for k in ('baseline','selection')]
    need(wanted==CONFIG['retained_inputs']['files'],'Four retained scientific inputs differ')
    for current,base in ((protocol,label_code),(prior,code)):
        for group in ('source_sha256','qualification_evidence_sha256'):
            for name,digest in current[group].items():
                need(sha((base/safe_relative(name)).read_bytes())==digest,'Scientific source/evidence differs')
    for name,digest in protocol['upstream_sha256'].items():
        need(sha((code/safe_relative(name)).read_bytes())==digest,'Upstream source differs')
    return label_code


def main():
    global CONFIG
    ap=argparse.ArgumentParser()
    ap.add_argument('--launcher-sha256',required=True)
    args=ap.parse_args()
    os.umask(0o077)
    source=Path(__file__).absolute()
    need(source.resolve(strict=True)==source and sha(source.read_bytes())==args.launcher_sha256,
         'ROG launcher identity differs')
    here=source.parent
    config_raw=(here/'ROG_TRANSPORT_PINS.json').read_bytes()
    need(sha(config_raw)==CONFIG_SHA256,'Frozen ROG transport pins differ')
    CONFIG=json.loads(config_raw)
    need(here==Path(CONFIG['request']['source_directory']),'ROG transport directory differs')
    started=time.monotonic();setup_deadline=started+400;work_deadline=started+2280
    destinations=[here/name for name in CONFIG['request']['artifacts']]
    need(len(destinations)==3,'Expected three ROG evidence artifacts')
    for path in destinations:need(not path.exists() and not path.is_symlink(),'Evidence artifact already exists')
    attempt=here/'attempt_v1'
    attempt.mkdir(mode=0o700,exist_ok=False)
    evidence=attempt/'public_evidence';evidence.mkdir()
    private=attempt/'private_run'
    setup=attempt/'verified_setup';setup.mkdir()
    code=setup/'source';code.mkdir()
    inputs=setup/'source_cache';inputs.mkdir()
    public_artifact,private_artifact,receipt_artifact=destinations
    original_affinity=set(os.sched_getaffinity(0));need(bool(original_affinity),'No available CPU')
    cpu=min(original_affinity)
    receipt=dict(schema='wsp31-label-rog-single-attempt-transport-v1',
        utc_started=utc(),request_id=CONFIG['request']['request_id'],host='rog',
        source_commit=CONFIG['source_commit'],protocol_sha256=CONFIG['scientific_protocol_sha256'],
        launcher_sha256=args.launcher_sha256,transport_pins_sha256=CONFIG_SHA256,
        source_files_expected=67,original_public_inputs_expected=14,existing_private_input_files=4,
        science_child_hard_seconds=1880,inner_science_deadline_seconds=1800,
        outer_host_job_hard_seconds=2400,maximum_setup_seconds=400,work_deadline_seconds=2280,
        finalization_reserve_seconds=120,cpu_affinity=[cpu],science_address_space_limit_bytes=4294967296,
        scientific_protocol_unchanged=True,baseline_recomputation=False,new_dependency_installs=0,
        predecessor_scientific_process_starts=0,original_kaggle_request_permanently_not_resumed=True,
        scientific_child_started=False,scientific_status='NOT_STARTED',subprocesses=[],stage='retirement_and_runtime')
    def deadline(signum,frame):raise TransportDeadline('Declared ROG transport phase deadline reached')
    previous_handler=signal.signal(signal.SIGALRM,deadline)
    signal.setitimer(signal.ITIMER_REAL,400)
    try:
        save(receipt_artifact,dict(receipt,attempt_claimed=True,launch_attempted=False))
        placeholder=dict(schema='wsp31-label-rog-attempt-placeholder-v1',
            status='NONFINAL_PLACEHOLDER_READ_ATTEMPT_RECEIPT',request_id=receipt['request_id'],
            evidence_retained_in=attempt.name)
        for destination in (public_artifact,private_artifact):write_zip(destination,[],placeholder)
        save(evidence/'LAUNCH_CONFIGURATION.json',CONFIG)
        os.sched_setaffinity(0,{cpu})
        need(platform.system()=='Linux' and platform.machine()=='x86_64','Pinned numeric profile requires Linux x86_64')
        retirement=verify_retirement(here);save(evidence/'RETIREMENT_BINDING.json',retirement)
        interpreter,deps,runtime=verify_existing_runtime();save(evidence/'DEPENDENCY_BINDING.json',runtime)
        save(evidence/'PYTHON_VERSION.json',dict(version=list(sys.version_info[:3]),full=sys.version))
        retained_root,retained=local_retained_inputs();save(evidence/'RETAINED_INPUT_BINDING.json',retained)
        receipt['stage']='public_frozen_source_fetch'
        prefix=('https://raw.githubusercontent.com/'+CONFIG['source_repository']+'/'+
                CONFIG['source_commit']+'/'+CONFIG['source_git_prefix']+'/')
        source_items=[dict(item,url=prefix+item['path']) for item in CONFIG['source_files']]
        need(len(source_items)==67,'Source allowlist count differs')
        source_binding=fetch_many(source_items,code,setup_deadline)
        save(evidence/'SOURCE_BINDING.json',dict(source_commit=CONFIG['source_commit'],files=source_binding))
        label_code=verify_science_sources(code)
        receipt['stage']='public_original_input_fetch'
        need(len(CONFIG['original_public_inputs'])==14,'Original public input count differs')
        input_binding=fetch_many(CONFIG['original_public_inputs'],inputs,setup_deadline)
        save(evidence/'ORIGINAL_INPUT_BINDING.json',dict(files=input_binding,
             model_arrays_deserialized_during_fetch=0,official_test_arrays_read=0,
             private_old_archive_required=False))
        # Recheck retirement and four immutable inputs immediately before the sole science child.
        need(verify_retirement(here)==retirement,'Retirement binding changed during setup')
        check_root,check_retained=local_retained_inputs()
        need(check_root==retained_root and check_retained==retained,'Private input binding changed during setup')
        receipt['setup_elapsed_seconds']=time.monotonic()-started
        need(time.monotonic()<=setup_deadline,'Setup exceeded 400 seconds; science will not start')
        need(work_deadline-time.monotonic()>=1880.,'Full science child time is unavailable')
        environment=dict(os.environ);environment.pop('PYTHONHOME',None);environment.pop('PYTHONPATH',None)
        environment['PYTHONPATH']=str(deps)
        environment['PYTHONNOUSERSITE']='1';environment['PYTHONDONTWRITEBYTECODE']='1'
        for name in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS'):environment[name]='1'
        arguments=['-B',str(label_code/'run_label_repair.py'),'--source-cache',str(inputs),
            '--retained-inputs',str(retained_root),'--protocol-sha256',CONFIG['scientific_protocol_sha256'],
            '--output',str(evidence/'run'),'--private-output',str(private)]
        signal.setitimer(signal.ITIMER_REAL,work_deadline-time.monotonic())
        receipt['stage']='single_unchanged_scientific_invocation';receipt['launch_attempted']=True
        receipt['scientific_status']='STARTED_INCOMPLETE';atomic_update(receipt_artifact,receipt)
        code_status=run_child(interpreter,arguments,environment,evidence,'science',1880.,cpu,receipt)
        receipt['scientific_child_returncode']=code_status
        result_path=evidence/'run/RESULTS.json';complete_path=evidence/'run/COMPLETE.json'
        if result_path.is_file() and complete_path.is_file():
            result=json.loads(result_path.read_bytes());complete=json.loads(complete_path.read_bytes())
            need(result['protocol_sha256']==CONFIG['scientific_protocol_sha256'],'Result protocol differs')
            need(complete['results_sha256']==sha(result_path.read_bytes()),'Completion result digest differs')
            need(result['actual_new_baseline_forward_calls']==0,'Unexpected baseline recomputation')
            receipt.update(scientific_status=result['status'],accepted_cases=result['accepted_cases'],
                scientific_budget=result['budget'],actual_highs_run_calls=result['actual_highs_run_calls'],
                actual_new_baseline_forward_calls=0,controller_completion_is_candidate_acceptance=False)
        else:receipt['scientific_status']='INCOMPLETE_MISSING_RESULT_OR_COMPLETION'
        receipt['stage']='science_finished'
    except BaseException as error:
        receipt['error']=dict(type=type(error).__name__,message=str(error),traceback=traceback.format_exc())
        receipt['scientific_status']=('INCOMPLETE_AFTER_CHILD_START' if receipt['scientific_child_started']
                                      else 'NOT_STARTED_PREPARATION_FAILED')
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        try:finalize(evidence,private,public_artifact,private_artifact,receipt_artifact,receipt,started)
        finally:
            signal.signal(signal.SIGALRM,previous_handler)
            os.sched_setaffinity(0,original_affinity)


if __name__=='__main__':
    main()
