"""Kaggle transport with a declared, existing private kernel-output input.

The public payload embeds source and qualified native program code only. The complete derived fit53 checkpoint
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
REQUEST_ID = 'wsp28-native-margin-20261214-5177-v1'
ARTIFACT = 'wsp28_native_margin_integration_evidence.zip'
INCUMBENT_BYTES = 162369
INCUMBENT_SHA256 = 'ebbf0dab626ac7d44b75618e49f6df297dc3327fd9ac32286a9c9bd59e527385'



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
    with tempfile.TemporaryDirectory(prefix='wsp28_native_margin_', dir='/tmp') as temporary:
        root = Path(temporary)
        code = root/'code'; code.mkdir()
        evidence = root/'evidence'; evidence.mkdir()
        receipt = dict(schema='wsp28-cloud-native-margin-kernel-input-transport-v1',
            utc_started=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            platform=platform.platform(), host_python=sys.version,
            source_bundle_sha256=BUNDLE_SHA256,
            payload_sha256=sha(Path(__file__).read_bytes()),
            request_id=REQUEST_ID, child_started=False,
            public_payload_embeds_source_and_native_program_only=True, credentials_in_payload=False,
            model_arrays_in_payload=False, scientific_lp_calls=0, no_parameter_edit=True,
            private_complete_fit53_checkpoint_input=True,
            private_model_input_from_existing_kernel_output=True, new_private_model_upload=False,
            resident_laya_checkpoint_upload=False, new_holdout=False,
            scientific_status='incomplete_fail_closed')
        incumbent = None
        source_archive = None
        try:
            if platform.system() != 'Linux' or platform.machine() != 'x86_64':
                raise ValueError('qualified native image requires Linux x86_64')
            receipt['stage'] = 'verify_declared_private_incumbent'
            incumbent, source_archive = mounted_incumbent(receipt, root)
            source = zlib.decompress(base64.b64decode(BUNDLE_BASE64, validate=True))
            if len(source) > 1048576 or sha(source) != BUNDLE_SHA256:
                raise ValueError('source bundle identity or extent mismatch')
            files = json.loads(source)
            expected = {'target/build.json', 'affine_margin.pseudo', 'freeze_integration.py', 'run_checkpoint.py', 'vendor/certificate.py', 'PROTOCOL_FROZEN.json', 'api.py', 'python_bootstrap.py', 'target/affine_margin.so', 'vendor/run_margin.py', 'evidence/qualification.json', 'affine_margin.hepta', 'INTEGRATION_PROTOCOL_FROZEN.json', 'fetch_source_bundle.py', 'qualify.py', 'freeze_protocol.py', 'contract.py', 'build.py', 'reference.py', 'target/affine_margin.o'}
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
            bootstrap = load_module('wsp28_python_bootstrap', code/'python_bootstrap.py')
            interpreter = bootstrap.pinned_python(root, evidence, receipt)
            protocol = json.loads((code/'INTEGRATION_PROTOCOL_FROZEN.json').read_text())
            receipt['protocol_sha256'] = sha((code/'INTEGRATION_PROTOCOL_FROZEN.json').read_bytes())
            receipt['stage'] = 'fetch_fixed_public_sources'
            fetcher = load_module('wsp28_public_fetcher', code/'fetch_source_bundle.py')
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
            command = [interpreter, '-B', str(code/'run_checkpoint.py'),
                '--research-root', str(root/'research'), '--incumbent', str(incumbent),
                '--target', str(code/'target'), '--output', str(evidence/'run')]
            receipt['stage'] = 'frozen_candidate_1500_native_rows_and_complete_forward'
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
            receipt['collected_zip_requires_review_before_publication'] = True
            receipt['private_weight_arrays_in_evidence'] = False
            (evidence/'TRANSPORT_RECEIPT.json').write_text(
                json.dumps(receipt, indent=2, sort_keys=True)+'\n')
            allowed = {'PUBLIC_SOURCE_BINDING.json', 'PYTHON312_RECEIPT.json',
                'dependency_install.log', 'science.stdout.log', 'science.stderr.log',
                'TRANSPORT_RECEIPT.json', 'run/RUN_STARTED.json', 'run/NATIVE_ROWS.json',
                'run/RESULTS.json', 'run/FAILURE.json', 'run/MANIFEST.json', 'run/COMPLETE.json'}
            with zipfile.ZipFile(artifact, 'x', compression=zipfile.ZIP_DEFLATED) as archive:
                for path in sorted(evidence.rglob('*')):
                    if path.is_symlink():
                        raise ValueError('symlink in evidence')
                    if path.is_dir():
                        continue
                    name = path.relative_to(evidence).as_posix()
                    if not path.is_file() or name not in allowed:
                        raise ValueError('artifact outside explicit public review allowlist')
                    archive.write(path, name)
            print(json.dumps(dict(status='evidence_artifact_created',
                scientific_status=receipt['scientific_status'], artifact=ARTIFACT,
                bytes=artifact.stat().st_size, sha256=sha(artifact.read_bytes()))), flush=True)


if __name__ == '__main__':
    main()
