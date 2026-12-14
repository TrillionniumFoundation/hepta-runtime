"""One isolated host execution of the unchanged frozen WSP27 science.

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

PAYLOAD_SHA256 = '154fb07d96c8eee95f5254aefa743b07c9dc9f16ed90dba126eece226f86ce65'
BUNDLE_SHA256 = 'ed23b5129d65f91e7723cff02c79791a25701f4b3341047a4fe4f95d59d821e9'
PROTOCOL_SHA256 = '98b161072641fb0d6fd6a245a57f2f9ca971862a0a01fb67907ab5c89b1ef375'
INCUMBENT_SHA256 = 'ebbf0dab626ac7d44b75618e49f6df297dc3327fd9ac32286a9c9bd59e527385'
PRIVATE_OUTPUTS = {
    'INITIAL_X.f64le', 'INCUMBENT_SEMANTIC_VECTOR.json.gz',
    'INITIAL_ENCODING_DETAILS.json.gz', 'seed_roundtrip/CANDIDATE.json.gz',
    'FINAL_X.f64le', 'FINAL_ENCODING_DETAILS.json.gz',
    'solver_candidate/CANDIDATE.json.gz', 'solver_candidate/CANDIDATE_PATCH.json',
}
SOURCE_ALLOWLIST = {
    'bridge.py', 'run_incumbent.py', 'freeze_protocol.py', 'test_qualification.py',
    'fetch_source_bundle.py', 'vendor/wsp25/planner.py', 'vendor/wsp25/run_planner.py',
    'vendor/wsp26/certificate.py', 'vendor/wsp26/run_margin.py',
    'PROTOCOL_FROZEN.json', 'QUALIFICATION.json', 'python_bootstrap.py',
}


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
    if len(payload) != 98238 or sha(payload) != PAYLOAD_SHA256:
        raise ValueError('frozen source payload identity mismatch')
    if len(incumbent) != 162369 or sha(incumbent) != INCUMBENT_SHA256:
        raise ValueError('actual private incumbent identity mismatch')
    if not args.work_root.is_absolute() or args.work_root.exists():
        raise ValueError('absolute create-only work directory required')
    args.work_root.mkdir(mode=0o700)
    root = args.work_root
    code = root / 'code'; code.mkdir()
    evidence = root / 'evidence'; evidence.mkdir()
    receipt = dict(schema='wsp27-isolated-host-transport-v1',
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
        original_kaggle_request='wsp27-warmstart-20261214-5177-v1',
        preferred_resource_observations=dict(
            kaggle='existing input_get denied datasets.get: HTTP 403; no compute submission',
            colab='fresh evaluation has ready CPU accounts, but current router rejects explicit private input manifests'),
        scientific_code_or_protocol_changed=False, scientific_backend_run_budget=1,
        no_extra_cold_control=True, synthetic_qualification_repeated=False,
        historical_cold_vs_warm_is_not_same_hardware_timing_comparison=True,
        new_holdout=False, production_adoption=False,
        scientific_status='incomplete_fail_closed')
    write_json(evidence / 'TRANSPORT_DECISION_FROZEN.json', receipt)
    try:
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
        if sha((code / 'PROTOCOL_FROZEN.json').read_bytes()) != PROTOCOL_SHA256:
            raise ValueError('scientific protocol changed')
        receipt['stage'] = 'install_pinned_python312'
        bootstrap = load_module('wsp27_host_python_bootstrap', code / 'python_bootstrap.py')
        interpreter = bootstrap.pinned_python(root, evidence, receipt)
        protocol = json.loads((code / 'PROTOCOL_FROZEN.json').read_text())
        receipt['stage'] = 'fetch_fixed_public_sources'
        fetcher = load_module('wsp27_host_public_fetcher', code / 'fetch_source_bundle.py')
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
        command = [interpreter, '-B', str(code / 'run_incumbent.py'),
            '--research-root', str(root / 'research'), '--incumbent', str(args.incumbent),
            '--output', str(evidence / 'run'), '--private-output', str(root / 'private_run')]
        receipt['stage'] = 'original_preflight_then_single_warmstart_milp'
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
        private = root / 'private_run'
        private_manifest = {}
        if private.exists():
            for path in sorted(private.rglob('*')):
                if path.is_symlink(): raise ValueError('symlink in private evidence')
                if path.is_dir(): continue
                name = path.relative_to(private).as_posix()
                if not path.is_file() or name not in PRIVATE_OUTPUTS:
                    raise ValueError('unexpected private result')
                body = path.read_bytes()
                private_manifest[name] = dict(bytes=len(body), sha256=sha(body))
        receipt['private_result_manifest'] = private_manifest
        receipt['collected_zip_is_private'] = True
        write_json(evidence / 'TRANSPORT_RECEIPT.json', receipt)
        artifact = root / 'wsp27_incumbent_value_planning_host_evidence.zip'
        with zipfile.ZipFile(artifact, 'x', compression=zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(evidence.rglob('*')):
                if path.is_symlink(): raise ValueError('symlink in evidence')
                if path.is_file():
                    if path.suffix in {'.npz', '.npy', '.pkl', '.pickle', '.pt', '.pth', '.gz', '.f64le'}:
                        raise ValueError('private array outside declared private result')
                    archive.write(path, path.relative_to(evidence).as_posix())
            for name in sorted(private_manifest): archive.write(private / name, 'private_run/' + name)
        print(json.dumps(dict(status='host_evidence_artifact_created', scientific_status=receipt['scientific_status'],
            artifact=artifact.name, bytes=artifact.stat().st_size, sha256=sha(artifact.read_bytes()))), flush=True)


if __name__ == '__main__':
    main()
