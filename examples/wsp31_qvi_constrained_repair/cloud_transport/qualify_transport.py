"""Four bounded transport checks; no model, data, or solver is loaded."""
from pathlib import Path
import datetime
import hashlib
import importlib.util
import json
import os
import sys
import time
import zipfile
ROOT=Path(__file__).resolve().parent
EXPECTED_PAYLOAD='a704ed1c324623295844c904d23ef30d858d43429bfed42d4e5cea39fc4d138b'


def sha(body):
    return hashlib.sha256(body).hexdigest()


def save(path,value):
    with path.open('x') as f:json.dump(value,f,indent=2,sort_keys=True);f.write('\n')


def main():
    output=ROOT/'transport_qualification_v1';output.mkdir(exist_ok=False)
    body=(ROOT/'cloud_payload.py').read_bytes();assert sha(body)==EXPECTED_PAYLOAD
    compile(body,'cloud_payload.py','exec')
    seal=dict(schema='wsp31-transport-qualification-seal-v1',
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        payload_sha256=sha(body),qualification_source_sha256=sha(Path(__file__).read_bytes()),
        maximum_top_level_children=2,maximum_descendants=1,maximum_test_cases=4,
        maximum_runtime_seconds=20,maximum_original_model_loads=0,maximum_original_forward_calls=0,
        maximum_solver_calls=0,source_downloads=0,scientific_protocol_modified=False,no_retry=True,
        cases=['actual_affinity_and_address_space_limit','hard_deadline_stops_process_group',
               'output_array_and_symlink_boundary','packaging_failure_retains_receipt_and_original_logs'])
    save(output/'SEAL.json',seal)
    spec=importlib.util.spec_from_file_location('_wsp31_transport_under_test',ROOT/'cloud_payload.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    cpu=min(os.sched_getaffinity(0));receipt={'subprocesses':[]};checks=[];start=time.monotonic()
    probe="import json,os,resource,sys;print(json.dumps({'affinity':sorted(os.sched_getaffinity(0)),'as':list(resource.getrlimit(resource.RLIMIT_AS)),'version':list(sys.version_info[:3])}))"
    rc=module.run_child(sys.executable,['-I','-B','-c',probe],dict(os.environ),output,'guard_probe',5.,cpu,receipt)
    got=json.loads((output/'guard_probe.stdout.log').read_bytes())
    checks.append(dict(name=seal['cases'][0],passed=rc==0 and got['affinity']==[cpu] and
        got['as']==[4294967296,4294967296],observed=got))
    marker=output/'descendant.json'
    sleeper=("import json,os,pathlib,subprocess,sys,time;"
             "p=subprocess.Popen([sys.executable,'-I','-B','-c','import time;time.sleep(30)']);"
             "pathlib.Path(sys.argv[1]).write_text(json.dumps({'pid':p.pid,'group':os.getpgrp()}));time.sleep(30)")
    timed_out=False
    try:module.run_child(sys.executable,['-I','-B','-c',sleeper,str(marker)],dict(os.environ),output,
                         'deadline_probe',.7,cpu,receipt)
    except module.TransportDeadline:timed_out=True
    descendant=json.loads(marker.read_bytes());status=Path('/proc')/str(descendant['pid'])/'stat'
    if status.exists():state=status.read_text().rpartition(') ')[2].split()[0];running=state not in ('Z','X')
    else:state='absent';running=False
    terminated=receipt['subprocesses'][-1]
    checks.append(dict(name=seal['cases'][1],passed=bool(timed_out and not running and
        terminated.get('termination_signal')=='SIGKILL' and terminated['returncode']==-9),
        descendant_after_kill_state=state,deadline_record=terminated))
    toy=output/'toy';toy.mkdir();(toy/'safe.json').write_text('{}');(toy/'private.npy').write_bytes(b'toy')
    violations=[];retained=module.retained_files(toy,{'safe.json'},'',violations)
    link=output/'linked_root';link.symlink_to(toy,target_is_directory=True)
    link_violations=[];linked=module.retained_files(link,{'safe.json'},'',link_violations)
    checks.append(dict(name=seal['cases'][2],passed=len(retained)==1 and retained[0][1]=='safe.json'
        and len(violations)==1 and violations[0]['path']=='private.npy' and not linked and
        len(link_violations)==1,violations=violations,symlink_violations=link_violations))
    fixture=output/'packaging_fixture';fixture.mkdir()
    public=fixture/'public';public.mkdir();private=fixture/'private';private.mkdir()
    (public/'science.stdout.log').write_text('synthetic retained log\n')
    (private/'INPUT_AUDIT.json').write_text('{"synthetic":true}\n')
    pubzip=fixture/'public.zip';privzip=fixture/'private.zip';record_path=fixture/'attempt.json'
    module.write_zip(pubzip,[],{'status':'NONFINAL_PLACEHOLDER'})
    module.write_zip(privzip,[],{'status':'NONFINAL_PLACEHOLDER'})
    pack_receipt=dict(scientific_status='NOT_STARTED',scientific_child_started=False)
    save(record_path,pack_receipt)
    def refuse_pack(*args,**kwargs):raise OSError('declared synthetic archive publication failure')
    original=module.publish_zip;module.publish_zip=refuse_pack
    try:module.finalize(public,private,pubzip,privzip,record_path,pack_receipt,time.monotonic())
    finally:module.publish_zip=original
    saved=json.loads(record_path.read_bytes())
    checks.append(dict(name=seal['cases'][3],passed=bool(
        saved['scientific_status']=='EVIDENCE_PACKAGING_FAILED_OR_BOUNDARY_VIOLATION' and
        len(saved['packaging_errors'])==2 and (public/'science.stdout.log').read_text()=='synthetic retained log\n'
        and (private/'INPUT_AUDIT.json').is_file() and zipfile.is_zipfile(pubzip) and zipfile.is_zipfile(privzip)),
        original_logs_retained=(public/'science.stdout.log').is_file(),
        private_toy_audit_retained=(private/'INPUT_AUDIT.json').is_file(),
        fallback_archives_valid=zipfile.is_zipfile(pubzip) and zipfile.is_zipfile(privzip)))
    result=dict(schema='wsp31-transport-qualification-v1',
        status='PASS' if all(c['passed'] for c in checks) else 'FAIL',
        cases=checks,top_level_children=len(receipt['subprocesses']),descendants=1,
        elapsed_seconds=time.monotonic()-start,payload_sha256=sha(body),
        seal_sha256=sha((output/'SEAL.json').read_bytes()),python=sys.version,
        original_model_loads=0,original_forward_calls=0,solver_calls=0,source_downloads=0,
        production_parameter_writes=0,utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    save(output/'RESULT.json',result);print(json.dumps(result,sort_keys=True),flush=True)
    return 0 if result['status']=='PASS' else 1


if __name__=='__main__':
    raise SystemExit(main())
