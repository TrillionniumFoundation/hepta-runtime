"""Kaggle transport with a declared, existing private kernel-output input.

The public payload embeds source only. The complete derived fit53 checkpoint
is read from a previously collected, same-account kernel output declared in the compute intent.
"""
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
REQUEST_ID = 'wsp27-kernelinput-20261214-5177-v1'
ARTIFACT = 'wsp27_incumbent_value_planning_kernel_evidence.zip'
INCUMBENT_BYTES = 162369
INCUMBENT_SHA256 = 'ebbf0dab626ac7d44b75618e49f6df297dc3327fd9ac32286a9c9bd59e527385'
PRIVATE_OUTPUTS = {
    'INITIAL_X.f64le', 'INCUMBENT_SEMANTIC_VECTOR.json.gz',
    'INITIAL_ENCODING_DETAILS.json.gz', 'seed_roundtrip/CANDIDATE.json.gz',
    'FINAL_X.f64le', 'FINAL_ENCODING_DETAILS.json.gz',
    'solver_candidate/CANDIDATE.json.gz', 'solver_candidate/CANDIDATE_PATCH.json',
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def mounted_incumbent(receipt, work_root):
    mount = Path('/kaggle/input')
    if not mount.is_dir() or mount.is_symlink():
        raise ValueError('declared kernel input mount unavailable')
    matches = list(mount.rglob('wsp26_fixed_policy_margin_evidence.zip'))
    if len(matches) != 1:
        raise ValueError('expected exactly one declared WSP26 kernel output archive')
    archive_path = matches[0]
    if archive_path.is_symlink() or not archive_path.is_file() or not archive_path.resolve().is_relative_to(mount.resolve()):
        raise ValueError('kernel output archive is not a regular mounted input')
    body = archive_path.read_bytes()
    expected_zip_sha = 'c8dc5c5c3951b2a3be3eb15b27ef69a2dfbf85e21c607c378973a4eef2e33884'
    if len(body) != 178302 or sha(body) != expected_zip_sha:
        raise ValueError('complete original WSP26 output archive identity mismatch')
    with zipfile.ZipFile(archive_path) as archive:
        name = 'private_run/CANDIDATE.json.gz'
        if archive.namelist().count(name) != 1:
            raise ValueError('candidate member is absent or duplicated')
        info = archive.getinfo(name)
        if info.file_size != INCUMBENT_BYTES or info.flag_bits & 1:
            raise ValueError('candidate member extent or encryption mismatch')
        candidate_bytes = archive.read(name)
    if len(candidate_bytes) != INCUMBENT_BYTES or sha(candidate_bytes) != INCUMBENT_SHA256:
        raise ValueError('complete private incumbent bytes differ')
    private_input = work_root/'private_input'
    private_input.mkdir(mode=0o700)
    candidate = private_input/'CANDIDATE.json.gz'
    with candidate.open('xb') as stream:
        stream.write(candidate_bytes)
    receipt['input_transport'] = 'existing_private_same_account_kernel_output'
    receipt['original_wsp26_output_archive'] = dict(bytes=178302, sha256=expected_zip_sha)
    receipt['declared_private_input_files'] = [dict(name='CANDIDATE.json.gz', bytes=INCUMBENT_BYTES, sha256=INCUMBENT_SHA256)]
    receipt['private_input_verified_before_science'] = True
    receipt['input_identity_binding'] = 'Complete archive SHA256 plus complete gzip SHA256; scientific code independently verifies canonical checkpoint, support and all original identities.'
    receipt['new_private_dataset_upload'] = False
    receipt['cloud_dataset_input_attestation_created'] = False
    return candidate, archive_path


def main():
    os.umask(0o077)
    start = time.perf_counter()
    artifact = Path.cwd()/ARTIFACT
    if artifact.exists():
        raise ValueError('create-only evidence artifact')
    with tempfile.TemporaryDirectory(prefix='wsp27_warmstart_', dir='/tmp') as temporary:
        root = Path(temporary)
        code = root/'code'; code.mkdir()
        evidence = root/'evidence'; evidence.mkdir()
        receipt = dict(schema='wsp27-cloud-kernel-output-input-transport-v1',
            utc_started=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            platform=platform.platform(), host_python=sys.version,
            source_bundle_sha256=BUNDLE_SHA256,
            payload_sha256=sha(Path(__file__).read_bytes()),
            request_id=REQUEST_ID, child_started=False,
            public_payload_embeds_source_only=True, credentials_in_payload=False,
            private_complete_fit53_checkpoint_input=True,
            private_model_input_from_existing_kernel_output=True, new_private_model_upload=False,
            resident_laya_checkpoint_upload=False, new_holdout=False,
            scientific_status='incomplete_fail_closed')
        incumbent = None
        source_archive = None
        try:
            receipt['stage'] = 'verify_declared_private_incumbent'
            incumbent, source_archive = mounted_incumbent(receipt, root)
            source = zlib.decompress(base64.b64decode(BUNDLE_BASE64, validate=True))
            if len(source) > 1048576 or sha(source) != BUNDLE_SHA256:
                raise ValueError('source bundle identity or extent mismatch')
            files = json.loads(source)
            expected = {'bridge.py', 'run_incumbent.py', 'freeze_protocol.py',
                'test_qualification.py', 'fetch_source_bundle.py',
                'vendor/wsp25/planner.py', 'vendor/wsp25/run_planner.py',
                'vendor/wsp26/certificate.py', 'vendor/wsp26/run_margin.py',
                'PROTOCOL_FROZEN.json', 'QUALIFICATION.json', 'python_bootstrap.py'}
            if set(files) != expected:
                raise ValueError('source bundle allowlist mismatch')
            for name, item in files.items():
                data = base64.b64decode(item['base64'], validate=True)
                if sha(data) != item['sha256']:
                    raise ValueError('bundled source identity mismatch')
                path = code/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            receipt['stage'] = 'install_pinned_python312'
            bootstrap = load_module('wsp27_python_bootstrap', code/'python_bootstrap.py')
            interpreter = bootstrap.pinned_python(root, evidence, receipt)
            protocol = json.loads((code/'PROTOCOL_FROZEN.json').read_text())
            receipt['protocol_sha256'] = sha((code/'PROTOCOL_FROZEN.json').read_bytes())
            receipt['stage'] = 'fetch_fixed_public_sources'
            fetcher = load_module('wsp27_public_fetcher', code/'fetch_source_bundle.py')
            binding = fetcher.materialize(protocol,
                protocol['source_binding']['frozen_research_commit'], root/'research')
            (evidence/'PUBLIC_SOURCE_BINDING.json').write_text(
                json.dumps(binding, indent=2, sort_keys=True)+'\n')
            receipt['stage'] = 'install_fixed_numeric_dependencies'
            deps = root/'deps'
            with (evidence/'dependency_install.log').open('x') as log:
                subprocess.run([interpreter, '-m', 'pip', 'install',
                    '--disable-pip-version-check', '--no-cache-dir', '--target', str(deps),
                    'numpy=='+protocol['numpy'], 'scipy=='+protocol['scipy']],
                    check=True, stdout=log, stderr=subprocess.STDOUT, timeout=300)
            environment = dict(os.environ)
            environment.pop('PYTHONHOME', None)
            environment['PYTHONPATH'] = str(deps)
            for name in ('OMP_NUM_THREADS', 'OPENBLAS_NUM_THREADS', 'MKL_NUM_THREADS'):
                environment[name] = '1'
            cpu = sorted(os.sched_getaffinity(0))[0]
            receipt['science_cpu_affinity'] = [cpu]
            command = [interpreter, '-B', str(code/'run_incumbent.py'),
                '--research-root', str(root/'research'), '--incumbent', str(incumbent),
                '--output', str(evidence/'run'), '--private-output', str(root/'private_run')]
            receipt['stage'] = 'original_matrix_preflight_and_single_warmstart_milp'
            receipt['child_started'] = True
            with (evidence/'science.stdout.log').open('x') as stdout, \
                    (evidence/'science.stderr.log').open('x') as stderr:
                result = subprocess.run(command, env=environment, stdout=stdout, stderr=stderr,
                    timeout=900, preexec_fn=lambda: os.sched_setaffinity(0, {cpu}))
            receipt['child_return_code'] = result.returncode
            if result.returncode == 0 and (evidence/'run/RESULTS.json').is_file():
                receipt['scientific_status'] = 'completed_check_result_receipt'
        except BaseException as error:
            receipt['error_type'] = type(error).__name__
            receipt['message'] = str(error)
            receipt['traceback'] = traceback.format_exc()
        finally:
            receipt['utc_completed'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
            receipt['elapsed_wall_seconds'] = time.perf_counter()-start
            if incumbent is not None:
                body = incumbent.read_bytes()
                receipt['mounted_incumbent_unchanged_after_task'] = (
                    len(body) == INCUMBENT_BYTES and sha(body) == INCUMBENT_SHA256)
            if source_archive is not None:
                body = source_archive.read_bytes()
                receipt['source_archive_unchanged_after_task'] = (len(body) == 178302 and sha(body) == 'c8dc5c5c3951b2a3be3eb15b27ef69a2dfbf85e21c607c378973a4eef2e33884')
            private = root/'private_run'
            private_manifest = {}
            if private.exists():
                for path in sorted(private.rglob('*')):
                    if path.is_symlink():
                        raise ValueError('symlink in private evidence')
                    if path.is_dir():
                        continue
                    name = path.relative_to(private).as_posix()
                    if not path.is_file() or name not in PRIVATE_OUTPUTS:
                        raise ValueError('unexpected private evidence artifact')
                    body = path.read_bytes()
                    private_manifest[name] = dict(bytes=len(body), sha256=sha(body))
            receipt['collected_zip_is_private'] = True
            receipt['private_result_manifest'] = private_manifest
            (evidence/'TRANSPORT_RECEIPT.json').write_text(
                json.dumps(receipt, indent=2, sort_keys=True)+'\n')
            with zipfile.ZipFile(artifact, 'x', compression=zipfile.ZIP_DEFLATED) as archive:
                for path in sorted(evidence.rglob('*')):
                    if path.is_symlink():
                        raise ValueError('symlink in public evidence')
                    if path.is_file():
                        if path.suffix in ('.npz', '.npy', '.pkl', '.pickle', '.pt', '.pth', '.gz', '.f64le'):
                            raise ValueError('array or checkpoint outside the public output contract')
                        archive.write(path, path.relative_to(evidence).as_posix())
                for name in sorted(private_manifest):
                    archive.write(private/name, 'private_run/'+name)
            print(json.dumps(dict(status='evidence_artifact_created',
                scientific_status=receipt['scientific_status'], artifact=ARTIFACT,
                bytes=artifact.stat().st_size, sha256=sha(artifact.read_bytes()))), flush=True)


if __name__ == '__main__':
    main()
