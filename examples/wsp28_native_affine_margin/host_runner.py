"""One isolated host execution of the unchanged frozen WSP28 native integration.

This is a separate transport for an existing, locally verified private input.
It does not emulate a Kaggle mount or create a cloud input attestation.
"""
from pathlib import Path
import argparse
import ast
import base64
import datetime
import hashlib
import importlib.util
import json
import os
import platform
import subprocess
import sys
import time
import traceback
import zipfile
import zlib

PAYLOAD_SHA256 = '8964e85fe7c2bfd89eca6dbf6e5a814466dc5cc3ca8699f973b8e08894e1e3ac'
BUNDLE_SHA256 = '0975ce5d8361a87568f0ec6bbd68c7ac50af7b05b31b525ede3b1f6d00bd4c2f'
PROTOCOL_SHA256 = '21035769491d0ef7ad8c9710abd98f1056c4a6c2f0c8752ab0af5dde66ecd80f'
INCUMBENT_SHA256 = 'ebbf0dab626ac7d44b75618e49f6df297dc3327fd9ac32286a9c9bd59e527385'
SOURCE_ALLOWLIST = {'contract.py', 'PROTOCOL_FROZEN.json', 'qualify.py', 'reference.py', 'build.py', 'freeze_protocol.py', 'affine_margin.pseudo', 'fetch_source_bundle.py', 'target/affine_margin.o', 'target/affine_margin.so', 'evidence/qualification.json', 'target/build.json', 'freeze_integration.py', 'vendor/certificate.py', 'python_bootstrap.py', 'affine_margin.hepta', 'vendor/run_margin.py', 'INTEGRATION_PROTOCOL_FROZEN.json', 'run_checkpoint.py', 'api.py'}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_json(path, value):
    with path.open('x') as stream:
        stream.write(json.dumps(value, indent=2, sort_keys=True) + '\n')


def existing_regular(path):
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise ValueError('input must be an absolute regular file')
    return path.read_bytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--public-payload', type=Path, required=True)
    parser.add_argument('--incumbent', type=Path, required=True)
    parser.add_argument('--work-root', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    started = time.perf_counter()
    payload = existing_regular(args.public_payload)
    incumbent = existing_regular(args.incumbent)
    if len(payload) != 127512 or sha(payload) != PAYLOAD_SHA256:
        raise ValueError('frozen source payload identity mismatch')
    if len(incumbent) != 162369 or sha(incumbent) != INCUMBENT_SHA256:
        raise ValueError('actual private incumbent identity mismatch')
    if not args.work_root.is_absolute() or args.work_root.exists():
        raise ValueError('absolute create-only work directory required')
    args.work_root.mkdir(mode=0o700)
    root = args.work_root
    code = root / 'code'; code.mkdir()
    evidence = root / 'evidence'; evidence.mkdir()
    receipt = dict(schema='wsp28-isolated-host-native-integration-v1',
        utc_started=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        platform=platform.platform(), host_python=sys.version,
        host_runner_sha256=sha(Path(__file__).read_bytes()),
        public_payload_sha256=PAYLOAD_SHA256, source_bundle_sha256=BUNDLE_SHA256,
        protocol_sha256=PROTOCOL_SHA256, execution_provider='rog_operator_isolated_cpu',
        cloud_execution=False, cloud_input_attestation_created=False,
        input_source='existing task-owned local private checkpoint',
        private_complete_fit53_checkpoint_input=True, private_input_uploaded=False,
        declared_private_input=dict(bytes=162369, sha256=INCUMBENT_SHA256),
        private_input_verified_before_science=True, child_started=False,
        original_wsp27_science_is_separate=True,
        preferred_resource_observations=dict(
            kaggle='original WSP27 submit returned HTTP 429 RESOURCE_EXHAUSTED; original identity observation denied kernels.get HTTP 403; no WSP28 cloud submission',
            colab='fresh CPU accounts ready, but current router rejects explicit private input manifests'),
        scientific_code_or_protocol_changed=False, scientific_integration_run_budget=1,
        scientific_lp_calls=0, no_parameter_edit=True, synthetic_qualification_repeated=False,
        new_holdout=False, production_adoption=False,
        scientific_status='incomplete_fail_closed')
    write_json(evidence / 'TRANSPORT_DECISION_FROZEN.json', receipt)
    try:
        if platform.system() != 'Linux' or platform.machine() != 'x86_64':
            raise ValueError('qualified image requires Linux x86_64')
        constants = {}
        for node in ast.parse(payload).body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                if isinstance(target, ast.Name) and target.id in {'BUNDLE_BASE64', 'BUNDLE_SHA256'}:
                    constants[target.id] = ast.literal_eval(node.value)
        source = zlib.decompress(base64.b64decode(constants['BUNDLE_BASE64'], validate=True))
        if len(source) > 1048576 or sha(source) != BUNDLE_SHA256 or constants['BUNDLE_SHA256'] != BUNDLE_SHA256:
            raise ValueError('frozen source bundle identity mismatch')
        files = json.loads(source)
        if set(files) != SOURCE_ALLOWLIST:
            raise ValueError('frozen source allowlist mismatch')
        for name, entry in files.items():
            body = base64.b64decode(entry['base64'], validate=True)
            if sha(body) != entry['sha256']:
                raise ValueError('source member identity mismatch')
            path = code / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as stream: stream.write(body)
        if sha((code / 'INTEGRATION_PROTOCOL_FROZEN.json').read_bytes()) != PROTOCOL_SHA256:
            raise ValueError('scientific protocol changed')
        receipt['stage'] = 'install_pinned_python312'
        bootstrap = load_module('wsp28_host_python_bootstrap', code / 'python_bootstrap.py')
        interpreter = bootstrap.pinned_python(root, evidence, receipt)
        protocol = json.loads((code / 'INTEGRATION_PROTOCOL_FROZEN.json').read_text())
        receipt['stage'] = 'fetch_fixed_public_sources'
        fetcher = load_module('wsp28_host_public_fetcher', code / 'fetch_source_bundle.py')
        binding = fetcher.materialize(protocol, protocol['source_binding']['frozen_research_commit'], root / 'research')
        write_json(evidence / 'PUBLIC_SOURCE_BINDING.json', binding)
        receipt['stage'] = 'install_fixed_numeric_dependencies'
        deps = root / 'deps'
        with (evidence / 'dependency_install.log').open('x') as log:
            subprocess.run([interpreter, '-m', 'pip', 'install', '--disable-pip-version-check',
                '--no-cache-dir', '--target', str(deps), 'numpy==' + protocol['numpy'],
                'scipy==' + protocol['scipy']], check=True, stdout=log, stderr=subprocess.STDOUT, timeout=300)
        environment = dict(os.environ)
        environment.pop('PYTHONHOME', None)
        environment['PYTHONPATH'] = str(deps)
        for name in ('OMP_NUM_THREADS', 'OPENBLAS_NUM_THREADS', 'MKL_NUM_THREADS'):
            environment[name] = '1'
        cpu = min(os.sched_getaffinity(0))
        receipt['science_cpu_affinity'] = [cpu]
        command = [interpreter, '-B', str(code / 'run_checkpoint.py'),
            '--research-root', str(root / 'research'), '--incumbent', str(args.incumbent),
            '--target', str(code / 'target'), '--output', str(evidence / 'run')]
        receipt['stage'] = 'frozen_candidate_1500_native_rows_and_complete_forward'
        receipt['child_started'] = True
        with (evidence / 'science.stdout.log').open('x') as stdout, (evidence / 'science.stderr.log').open('x') as stderr:
            result = subprocess.run(command, env=environment, stdout=stdout, stderr=stderr,
                timeout=900, preexec_fn=lambda: os.sched_setaffinity(0, {cpu}))
        receipt['child_return_code'] = result.returncode
        if result.returncode == 0 and (evidence / 'run/RESULTS.json').is_file():
            receipt['scientific_status'] = 'completed_check_result_receipt'
    except BaseException as error:
        receipt.update(error_type=type(error).__name__, message=str(error), traceback=traceback.format_exc())
    finally:
        receipt['utc_completed'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        receipt['elapsed_wall_seconds'] = time.perf_counter() - started
        receipt['incumbent_unchanged_after_task'] = sha(existing_regular(args.incumbent)) == INCUMBENT_SHA256
        receipt['collected_zip_requires_review_before_publication'] = True
        receipt['private_weight_arrays_in_evidence'] = False
        write_json(evidence / 'TRANSPORT_RECEIPT.json', receipt)
        artifact = root / 'wsp28_native_margin_integration_host_evidence.zip'
        allowed = {'TRANSPORT_DECISION_FROZEN.json', 'PUBLIC_SOURCE_BINDING.json',
            'PYTHON312_RECEIPT.json', 'dependency_install.log', 'science.stdout.log',
            'science.stderr.log', 'TRANSPORT_RECEIPT.json', 'run/RUN_STARTED.json',
            'run/NATIVE_ROWS.json', 'run/RESULTS.json', 'run/FAILURE.json',
            'run/MANIFEST.json', 'run/COMPLETE.json'}
        with zipfile.ZipFile(artifact, 'x', compression=zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(evidence.rglob('*')):
                if path.is_symlink(): raise ValueError('symlink in evidence')
                if path.is_dir(): continue
                name = path.relative_to(evidence).as_posix()
                if not path.is_file() or name not in allowed:
                    raise ValueError('artifact outside explicit public review allowlist')
                archive.write(path, name)
        print(json.dumps(dict(status='host_evidence_artifact_created', scientific_status=receipt['scientific_status'],
            artifact=artifact.name, bytes=artifact.stat().st_size, sha256=sha(artifact.read_bytes()))), flush=True)


if __name__ == '__main__':
    main()
