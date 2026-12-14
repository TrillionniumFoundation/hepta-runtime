"""One separately frozen host diagnosis; existing environment, no installation.

The collected archive is private. This never invokes WSP28, WSP29, an LP,
a native verifier, candidate optimization or a checkpoint write.
"""
from pathlib import Path
import argparse
import datetime
import hashlib
import json
import os
import subprocess
import time
import traceback
import zipfile

HERE=Path(__file__).resolve().parent
PROTOCOL_SHA256='12aa39a621928438c40abeb2fc80698ce3d6dd5276572993baad063b5f22a231'
PYTHON_SHA256='869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff'
PUBLIC_NAMES={'RUN_STARTED.json','BEFORE_PREPARE_0.json','BEFORE_PREPARE_1.json',
    'WORLD_0.json','WORLD_1.json','NUMERIC_PROFILE.json','FAILURE.json',
    'RESULTS.json','MANIFEST.json','COMPLETE.json','HOST_TRANSPORT_DECISION.json',
    'HOST_TRANSPORT_RECEIPT.json','science.stdout.log','science.stderr.log'}

def sha(body):return hashlib.sha256(body).hexdigest()
def write(path,value):
    with path.open('x') as f:json.dump(value,f,indent=2,sort_keys=True,allow_nan=False);f.write('\n')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('python','deps','research-root','work-root'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();os.umask(0o077);started=time.perf_counter()
    raw=(HERE/'PROTOCOL_FROZEN.json').read_bytes()
    if sha(raw)!=PROTOCOL_SHA256:raise ValueError('diagnostic protocol differs')
    protocol=json.loads(raw)
    for name,expected in protocol['source_sha256'].items():
        if sha((HERE/name).read_bytes())!=expected:raise ValueError('diagnostic source differs: '+name)
    if not a.python.is_absolute() or not a.python.is_file() or sha(a.python.read_bytes())!=PYTHON_SHA256:
        raise ValueError('original standalone Python executable differs')
    for path in (a.deps,a.research_root):
        if not path.is_absolute() or path.is_symlink() or not path.is_dir():
            raise ValueError('absolute existing task directory required')
    if not a.work_root.is_absolute() or a.work_root.exists():raise ValueError('create-only absolute work root required')
    a.work_root.mkdir(mode=0o700)
    evidence=a.work_root/'evidence';evidence.mkdir();private=a.work_root/'private'
    cpu=min(os.sched_getaffinity(0))
    receipt=dict(schema='wsp30-one-host-diagnostic-transport-v1',
        utc_started=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        host_runner_sha256=sha(Path(__file__).read_bytes()),protocol_sha256=PROTOCOL_SHA256,
        python_executable_sha256=PYTHON_SHA256,execution_provider='rog_operator_isolated_cpu',
        cloud_execution=False,prior_wsp28_environment_reused=True,dependencies_installed=0,
        private_checkpoint_upload=False,scientific_calls_started=False,scientific_cpu_affinity=[cpu],
        max_original_prepare_world_calls=2,candidate_edits=0,lp_calls=0,native_calls=0,
        wsp28_or_wsp29_protocol_changed=False,original_failed_integration_retried=False,
        preferred_cloud_observation='Colab CPU at 07:50 UTC: three AUTH_KEYRING_LOCKED; separate WSP27 Kaggle submit429/get403',
        scientific_status='incomplete_fail_closed')
    write(evidence/'HOST_TRANSPORT_DECISION.json',receipt)
    try:
        env=dict(os.environ);env.pop('PYTHONHOME',None);env['PYTHONPATH']=str(a.deps)
        for key in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS'):env[key]='1'
        cmd=[str(a.python),'-B',str(HERE/'run_diagnostic.py'),'--research-root',str(a.research_root),
             '--output',str(evidence/'run'),'--private-output',str(private)]
        receipt['scientific_calls_started']=True
        with (evidence/'science.stdout.log').open('x') as out,(evidence/'science.stderr.log').open('x') as err:
            result=subprocess.run(cmd,env=env,stdout=out,stderr=err,timeout=600,
                preexec_fn=lambda:os.sched_setaffinity(0,{cpu}))
        receipt['child_return_code']=result.returncode
        complete=evidence/'run/COMPLETE.json'
        if complete.is_file():receipt['scientific_status']=json.loads(complete.read_text())['status']
        receipt['diagnostic_completed']=result.returncode==0 and receipt['scientific_status']=='observations_complete'
    except BaseException as error:
        receipt.update(error_type=type(error).__name__,message=str(error),traceback=traceback.format_exc())
    finally:
        receipt['utc_completed']=datetime.datetime.now(datetime.timezone.utc).isoformat()
        receipt['elapsed_wall_seconds']=time.perf_counter()-started
        private_files={}
        if private.exists():
            for path in sorted(private.iterdir()):
                if path.is_symlink() or not path.is_file() or path.name not in protocol['private_output_allowlist']:
                    raise ValueError('unexpected private diagnostic artifact')
                body=path.read_bytes();private_files[path.name]=dict(bytes=len(body),sha256=sha(body))
        receipt.update(private_result_manifest=private_files,collected_zip_is_private=True,public_publication_requires_review=True)
        write(evidence/'HOST_TRANSPORT_RECEIPT.json',receipt)
        artifact=a.work_root/'wsp30_platform_identity_evidence.zip'
        with zipfile.ZipFile(artifact,'x',compression=zipfile.ZIP_DEFLATED) as z:
            for path in sorted(evidence.rglob('*')):
                if path.is_symlink():raise ValueError('symlink in diagnostic evidence')
                if path.is_dir():continue
                name=path.relative_to(evidence).as_posix()
                if not path.is_file() or path.name not in PUBLIC_NAMES or name not in (path.name,'run/'+path.name):
                    raise ValueError('unexpected public review artifact')
                z.write(path,name)
            for name in sorted(private_files):z.write(private/name,'private/'+name)
        print(json.dumps(dict(status='private_diagnostic_artifact_created',scientific_status=receipt['scientific_status'],
            artifact=artifact.name,bytes=artifact.stat().st_size,sha256=sha(artifact.read_bytes()))),flush=True)

if __name__=='__main__':main()
