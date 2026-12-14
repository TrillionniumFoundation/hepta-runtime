"""Public-source-only Kaggle transport; collected evidence ZIP contains private candidate artifacts."""
from pathlib import Path
import base64
import datetime
import hashlib
import importlib.util
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
import traceback
import zipfile
import zlib

BUNDLE_BASE64 = __BUNDLE_BASE64__
BUNDLE_SHA256 = __BUNDLE_SHA256__
ARTIFACT = 'wsp26_fixed_policy_margin_evidence.zip'


def load_module(name, path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    start=time.perf_counter();artifact=Path.cwd()/ARTIFACT
    if artifact.exists():
        raise ValueError('create-only evidence artifact')
    with tempfile.TemporaryDirectory(prefix='wsp26_fixedmargin_',dir='/tmp') as temporary:
        root=Path(temporary);code=root/'code';code.mkdir()
        evidence=root/'evidence';evidence.mkdir()
        receipt=dict(schema='wsp26-cloud-transport-v1',
            utc_started=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            platform=platform.platform(),host_python=sys.version,source_bundle_sha256=BUNDLE_SHA256,
            payload_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            child_started=False,full_checkpoint_upload=False,credentials_in_payload=False,
            new_holdout=False,scientific_status='incomplete_fail_closed')
        try:
            source=zlib.decompress(base64.b64decode(BUNDLE_BASE64,validate=True))
            if len(source)>1048576 or hashlib.sha256(source).hexdigest()!=BUNDLE_SHA256:
                raise ValueError('source bundle identity or extent mismatch')
            files=json.loads(source)
            expected={'certificate.py','run_margin.py','PROTOCOL_FROZEN.json',
                      'freeze_protocol.py','test_certificate.py','fetch_source_bundle.py',
                      'CERTIFICATE_QUALIFICATION.json','python_bootstrap.py'}
            if set(files)!=expected:
                raise ValueError('source bundle allowlist mismatch')
            for name,item in files.items():
                data=base64.b64decode(item['base64'],validate=True)
                if hashlib.sha256(data).hexdigest()!=item['sha256']:
                    raise ValueError('bundled source identity mismatch')
                (code/name).write_bytes(data)
            receipt['stage']='install_pinned_python312'
            bootstrap=load_module('wsp26_python_bootstrap',code/'python_bootstrap.py')
            interpreter=bootstrap.pinned_python(root,evidence,receipt)
            protocol=json.loads((code/'PROTOCOL_FROZEN.json').read_text())
            receipt['protocol_sha256']=hashlib.sha256((code/'PROTOCOL_FROZEN.json').read_bytes()).hexdigest()
            receipt['stage']='fetch_fixed_public_sources'
            fetcher=load_module('wsp26_public_fetcher',code/'fetch_source_bundle.py')
            binding=fetcher.materialize(protocol,protocol['source_binding']['frozen_research_commit'],root/'research')
            (evidence/'PUBLIC_SOURCE_BINDING.json').write_text(json.dumps(binding,indent=2,sort_keys=True)+'\n')
            receipt['stage']='install_fixed_numeric_dependencies'
            deps=root/'deps'
            with (evidence/'dependency_install.log').open('x') as log:
                subprocess.run([interpreter,'-m','pip','install','--disable-pip-version-check','--no-cache-dir',
                    '--target',str(deps),'numpy=='+protocol['numpy'],'scipy=='+protocol['scipy']],
                    check=True,stdout=log,stderr=subprocess.STDOUT,timeout=300)
            environment=dict(os.environ);environment.pop('PYTHONHOME',None)
            environment['PYTHONPATH']=str(deps)
            for name in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS'):
                environment[name]='1'
            cpu=sorted(os.sched_getaffinity(0))[0]
            receipt['science_cpu_affinity']=[cpu]
            command=[interpreter,str(code/'run_margin.py'),'--research-root',str(root/'research'),
                     '--output',str(evidence/'run'),'--private-output',str(root/'private_run')]
            receipt['stage']='single_fixed_policy_margin_lp_and_exact_certificate';receipt['child_started']=True
            with (evidence/'science.stdout.log').open('x') as stdout,(evidence/'science.stderr.log').open('x') as stderr:
                result=subprocess.run(command,env=environment,stdout=stdout,stderr=stderr,timeout=900,
                    preexec_fn=lambda:os.sched_setaffinity(0,{cpu}))
            receipt['child_return_code']=result.returncode
            if result.returncode==0 and (evidence/'run/RESULTS.json').is_file():
                receipt['scientific_status']='completed_check_result_receipt'
        except BaseException as error:
            receipt['error_type']=type(error).__name__;receipt['message']=str(error)
            receipt['traceback']=traceback.format_exc()
        finally:
            receipt['utc_completed']=datetime.datetime.now(datetime.timezone.utc).isoformat()
            receipt['elapsed_wall_seconds']=time.perf_counter()-start
            private=root/'private_run'
            private_manifest={}
            if private.exists():
                for path in sorted(private.iterdir()):
                    if path.is_symlink() or not path.is_file() or path.name not in {'CANDIDATE.json.gz','EXACT_WITNESS.json'}:
                        raise ValueError('unexpected private evidence artifact')
                    private_manifest[path.name]=dict(bytes=path.stat().st_size,
                        sha256=hashlib.sha256(path.read_bytes()).hexdigest())
            receipt['collected_zip_is_private']=True
            receipt['private_result_manifest']=private_manifest
            receipt['private_models_uploaded_as_inputs']=False
            (evidence/'TRANSPORT_RECEIPT.json').write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
            with zipfile.ZipFile(artifact,'x',compression=zipfile.ZIP_DEFLATED) as archive:
                for path in sorted(evidence.rglob('*')):
                    if path.is_symlink():
                        raise ValueError('symlink in evidence')
                    if path.is_file():
                        if path.suffix in ('.npz','.npy','.pkl','.pickle','.pt','.pth','.gz'):
                            raise ValueError('full array or model artifact outside public output contract')
                        archive.write(path,path.relative_to(evidence).as_posix())
                for name in sorted(private_manifest):
                    archive.write(private/name,'private_run/'+name)
            print(json.dumps(dict(status='evidence_artifact_created',scientific_status=receipt['scientific_status'],
                artifact=ARTIFACT,bytes=artifact.stat().st_size,sha256=hashlib.sha256(artifact.read_bytes()).hexdigest())),flush=True)


if __name__=='__main__':
    main()
