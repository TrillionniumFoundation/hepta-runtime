"""Transport-only recovery after scratch loss: embeds sealed generic source.
No model arrays or private data are uploaded. Original source/checkpoint Git
refs and SHA identities remain in the unchanged scientific protocol.
"""
import base64
import io
from pathlib import Path

import datetime

import hashlib

import json

import os

import platform

import subprocess

import sys

import tempfile

import tarfile

import time

import traceback

import urllib.request

import zipfile

PYTHON_RELEASE = '20261211'

PYTHON_ASSET = 'cpython-3.12.16+20261211-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz'

PYTHON_ARCHIVE_SHA256 = 'cd332a11067f6b347839bc5f88a350b0bc00437a1e1db7629d66e03a7d4fba56'

PYTHON_URL = 'https://github.com/astral-sh/python-build-standalone/releases/download/' + PYTHON_RELEASE + '/' + PYTHON_ASSET

def pinned_python(root, evidence, receipt):
    receipt['stage'] = 'verified_python312_install'
    receipt['python_distribution'] = dict(source='astral-sh/python-build-standalone',
        release=PYTHON_RELEASE, asset=PYTHON_ASSET, archive_sha256=PYTHON_ARCHIVE_SHA256,
        release_page='https://github.com/astral-sh/python-build-standalone/releases/tag/20261211',
        checksum_page='https://github.com/astral-sh/python-build-standalone/releases/expanded_assets/20261211')
    archive_path = root / PYTHON_ASSET
    digest = hashlib.sha256(); size = 0
    request = urllib.request.Request(PYTHON_URL, headers={'User-Agent':'Hepta-fit53-python312/1'})
    with urllib.request.urlopen(request, timeout=60) as response, archive_path.open('xb') as output:
        while True:
            chunk = response.read(1048576)
            if not chunk: break
            size += len(chunk)
            if size > 67108864: raise RuntimeError('Python distribution size bound exceeded')
            output.write(chunk); digest.update(chunk)
    if digest.hexdigest() != PYTHON_ARCHIVE_SHA256:
        raise RuntimeError('Python distribution SHA256 mismatch')
    receipt['python_distribution']['downloaded_bytes'] = size
    install = root / 'python_install'; install.mkdir()
    with tarfile.open(archive_path, 'r:gz') as archive:
        archive.extractall(install, filter='data')
    interpreter = install / 'python' / 'bin' / 'python3.12'
    code = "import json,sys;print(json.dumps({'version':list(sys.version_info[:3]),'full':sys.version}))"
    result = subprocess.run([str(interpreter), '-I', '-c', code], check=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
    observed = json.loads(result.stdout)
    if observed['version'] != [3,12,16]: raise RuntimeError('Python distribution version mismatch')
    receipt['python_distribution']['observed'] = observed
    receipt['python_distribution']['executable_sha256'] = hashlib.sha256(interpreter.read_bytes()).hexdigest()
    (evidence/'PYTHON312_RECEIPT.json').write_text(json.dumps(receipt['python_distribution'], indent=2, sort_keys=True)+'\n')
    return str(interpreter)

SCIENCE_BUNDLE='__SCIENCE_SOURCE_BUNDLE__'
SEAL_SHA256='__SCIENCE_SEAL_SHA256__'
PROTOCOL_SHA256='a5d1048606acb94f099cc7f75e8d853eaff53c77e5489773a417454a4f239d23'
INTERPRETER_SHA256='869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff'
ARTIFACT='qvi90_readout_evidence.zip'

def write_json(path,value):
    with path.open('x') as stream:json.dump(value,stream,sort_keys=True,indent=2,allow_nan=False)

def verified_science(root,evidence,receipt):
    raw=base64.b64decode(SCIENCE_BUNDLE,validate=True)
    receipt['embedded_generic_source_zip_sha256']=hashlib.sha256(raw).hexdigest()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        seal_raw=archive.read('SOURCE_SEALED.json')
        if hashlib.sha256(seal_raw).hexdigest()!=SEAL_SHA256:raise ValueError('science source seal SHA256')
        seal=json.loads(seal_raw)
        names=archive.namelist()
        if set(names)!=set(seal['files'])|{'SOURCE_SEALED.json'} or len(names)!=len(set(names)):
            raise ValueError('source bundle membership')
        source=root/'science';source.mkdir()
        (source/'SOURCE_SEALED.json').write_bytes(seal_raw)
        for name,spec in seal['files'].items():
            if Path(name).name!=name:raise ValueError('unexpected source path')
            data=archive.read(name)
            if len(data)!=spec['bytes'] or hashlib.sha256(data).hexdigest()!=spec['sha256']:
                raise ValueError('science file identity: '+name)
            (source/name).write_bytes(data)
        if hashlib.sha256((source/'PROTOCOL_FROZEN.json').read_bytes()).hexdigest()!=PROTOCOL_SHA256:
            raise ValueError('protocol identity')
        (evidence/'SOURCE_SEALED.json').write_bytes(seal_raw)
    return source

def main():
    started=time.perf_counter()
    artifact=Path.cwd()/ARTIFACT
    if artifact.exists() or artifact.is_symlink():raise ValueError('create-only artifact already exists')
    with tempfile.TemporaryDirectory(prefix='hepta_qvi90_',dir='/tmp') as temporary:
        root=Path(temporary);evidence=root/'evidence';evidence.mkdir()
        receipt=dict(schema='qvi90-kaggle-transport-recovered-v1',started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            source_seal_sha256=SEAL_SHA256,protocol_sha256=PROTOCOL_SHA256,python=sys.version,
            platform=platform.platform(),payload_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            uploaded_model_arrays=False,source='embedded sealed generic code; model/data sources remain public pinned Git',
            local_scientific_scoring=False,child_started=False,scientific_status='incomplete_fail_closed')
        try:
            source=verified_science(root,evidence,receipt)
            interpreter=pinned_python(root,evidence,receipt)
            if hashlib.sha256(Path(interpreter).read_bytes()).hexdigest()!=INTERPRETER_SHA256:
                raise ValueError('Python executable SHA256')
            environment=dict(os.environ)
            environment.pop('PYTHONPATH',None);environment.pop('PYTHONHOME',None)
            for key in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS','NUMEXPR_NUM_THREADS'):
                environment[key]='1'
            receipt['stage']='pinned_numpy_install'
            command=[interpreter,'-I','-m','pip','install','--disable-pip-version-check','--only-binary=:all:',
                '--no-deps','--report',str(evidence/'DEPENDENCY_REPORT.json'),'numpy==2.3.5']
            with (evidence/'dependency.stdout.log').open('x') as stdout,(evidence/'dependency.stderr.log').open('x') as stderr:
                subprocess.run(command,check=True,env=environment,stdout=stdout,stderr=stderr,timeout=180)
            receipt['stage']='frozen_scientific_runner'
            command=[interpreter,'-s',str(source/'run_qvi.py'),'--cache',str(root/'source_cache'),'--output',str(evidence/'run')]
            receipt['child_started']=True
            with (evidence/'runner.stdout.log').open('x') as stdout,(evidence/'runner.stderr.log').open('x') as stderr:
                result=subprocess.run(command,env=environment,stdout=stdout,stderr=stderr,
                    timeout=max(1,1740-(time.perf_counter()-started)))
            receipt['child_return_code']=result.returncode
            complete=evidence/'run'/'COMPLETE.json'
            receipt['complete_receipt_present']=complete.is_file()
            if result.returncode==0 and complete.is_file():
                receipt['scientific_status']='completed_check_results'
                receipt['complete_sha256']=hashlib.sha256(complete.read_bytes()).hexdigest()
        except BaseException as error:
            receipt.update(error_type=type(error).__name__,error=str(error),traceback=traceback.format_exc())
        finally:
            receipt.update(completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),seconds=time.perf_counter()-started,
                scientific_timeout_seconds=1740,private_artifact_contains_derived_parameters_and_arrays=True)
            files=[]
            for path in sorted(evidence.rglob('*')):
                if path.is_symlink():raise ValueError('unexpected artifact symlink')
                if path.is_file():files.append(path)
            receipt['collected_files']={str(p.relative_to(evidence)):dict(bytes=p.stat().st_size,
                sha256=hashlib.sha256(p.read_bytes()).hexdigest()) for p in files}
            write_json(evidence/'TRANSPORT_RECEIPT.json',receipt)
            files.append(evidence/'TRANSPORT_RECEIPT.json')
            with zipfile.ZipFile(artifact,'x',compression=zipfile.ZIP_DEFLATED) as archive:
                for path in files:archive.write(path,path.relative_to(evidence).as_posix())
            print(json.dumps(dict(transport_status='artifact_created',scientific_status=receipt['scientific_status'],
                artifact=ARTIFACT,bytes=artifact.stat().st_size,sha256=hashlib.sha256(artifact.read_bytes()).hexdigest())),flush=True)

if __name__=='__main__':main()
