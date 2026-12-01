#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare real public MCP REA responses with the fresh original Rust oracle."""
from pathlib import Path
import argparse
import gzip
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SHA = lambda raw: hashlib.sha256(raw).hexdigest()


def require(value, message):
    if not value:
        raise AssertionError(message)


def process_resources(pid):
    children = []
    for entry in Path('/proc').iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            fields = (entry / 'stat').read_text().rsplit(')', 1)[1].split()
        except (FileNotFoundError, ProcessLookupError):
            continue
        if int(fields[1]) == pid:
            children.append(entry.name)
    prefix = Path('/proc') / str(pid)
    return {**{kind: sorted(os.listdir(prefix / kind)) for kind in ('fd', 'task')},
            'children': sorted(children)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('elf', 'oracle_requests', 'oracle_results', 'output'):
        parser.add_argument('--' + name.replace('_', '-'), type=Path, required=True)
    for name in ('elf', 'oracle_requests', 'oracle_results'):
        parser.add_argument('--' + name.replace('_', '-') + '-sha256', required=True)
    parser.add_argument('--oracle-manifest', type=Path)
    parser.add_argument('--oracle-manifest-sha256')
    args = parser.parse_args()
    for name in ('elf', 'oracle_requests', 'oracle_results'):
        require(SHA(getattr(args, name).read_bytes()) == getattr(args, name + '_sha256'), 'complete input identity: ' + name)
    def rows(path):
        raw = path.read_bytes()
        if path.suffix == '.gz':
            raw = gzip.decompress(raw)
        return [json.loads(line) for line in raw.split(b'\n') if line]
    requests, references = rows(args.oracle_requests), rows(args.oracle_results)
    require(len(requests) == len(references), 'complete original request/result extent')
    session_source = ROOT / 'tests/hia_native/combined259_retained_routes/run.py'
    spec = importlib.util.spec_from_file_location('rea_original_public_session', session_source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    out = args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    host = dict(ssh_target='unused-rea-verifier-fixture', platform='linux', remote_state_dir='/remote',
                execution_mode='isolated', allow_execute=False, allow_write=False,
                allowed_read_path_prefixes=[], allowed_write_path_prefixes=[])
    configuration = dict(state_dir=str(out / 'state'), controller_workspace_roots=[str(out)], hosts={'fixture': host})
    config = out / 'config.json'
    config.write_text(json.dumps(configuration, separators=(',', ':')))
    path = out / 'evidence.json'
    accepted = {}
    if args.oracle_manifest is not None:
        raw = args.oracle_manifest.read_bytes()
        require(SHA(raw) == args.oracle_manifest_sha256, 'fresh original build manifest identity')
        original = json.loads(raw)
        require(original['passed'] and original['four_original_source_files_byte_identical']
                and original['all_original_dependency_versions_and_checksums'], 'complete original construction')
        require(all({'bytes': (ROOT / name).stat().st_size, 'sha256': SHA((ROOT / name).read_bytes())} == expected
                    for name, expected in original['source_inputs'].items()), 'original source closure changed')
        executable = Path(original['executable']['path'])
        require(SHA(executable.read_bytes()) == original['executable']['sha256']
                and executable.stat().st_size == original['executable']['bytes'], 'fresh original executable')
        queries = [dict(operation='path', ordinal=index, label=query['label'], roots=[str(out)],
                        path=bytes.fromhex(reference['result']['path_hex']).decode())
                   for index, (query, reference) in enumerate(zip(requests, references, strict=True))
                   if query['operation'] == 'params' and reference['result']['ok']]
        wire = b''.join(json.dumps(query, ensure_ascii=False, separators=(',', ':')).encode() + b'\n' for query in queries)
        completed = subprocess.run([str(executable), str(out)], input=wire,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        (out / 'accepted-params-original-requests.jsonl').write_bytes(wire)
        (out / 'accepted-params-original-results.jsonl').write_bytes(completed.stdout)
        (out / 'accepted-params-original.stderr').write_bytes(completed.stderr)
        require(completed.returncode == 0, 'actual original accepted-path verification failed')
        answers = [json.loads(line) for line in completed.stdout.split(b'\n') if line]
        require(len(answers) == len(queries) and all(answer['ordinal'] == query['ordinal']
                for query, answer in zip(queries, answers, strict=True)), 'accepted path original correspondence')
        accepted = {answer['ordinal']: answer['result'] for answer in answers}
    session = module.Session(args.elf.resolve(strict=True), config, out / 'session', {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    records = []
    started = time.monotonic()
    first_resources = None
    report = dict(schema='hepta.runtime.public-rea-verify.original-differential.v1', status='RUNNING',
                  elf_sha256=args.elf_sha256, oracle_requests_sha256=args.oracle_requests_sha256,
                  oracle_results_sha256=args.oracle_results_sha256,
                  actual_public_initialize_and_tools_call=True, public_selectors_used=False,
                  current_test_proves_complete_fresh_build=False, whole_runtime_replaced=False,
                  old_path_removed=False, session_source_sha256=SHA(session_source.read_bytes()))
    try:
        for index, (query, reference) in enumerate(zip(requests, references, strict=True)):
            require(query['operation'] == reference['operation'] and query['ordinal'] == reference['ordinal'],
                    'original correspondence')
            expected = reference['result']
            if query['operation'] == 'verify':
                path.write_bytes(query['record_json'].encode())
                parameters = {'path': str(path)}
            elif query['operation'] == 'raw_hex':
                path.write_bytes(bytes.fromhex(query['bytes_hex']))
                parameters = {'path': str(path)}
            elif query['operation'] == 'params' and not expected['ok']:
                parameters = query['input']
            elif query['operation'] == 'params':
                if index not in accepted:
                    continue
                parameters, expected = query['input'], accepted[index]
            else:
                raise AssertionError('unknown original operation')
            response = session.call(index + 2, 'rea_verify_evidence', parameters)
            if query['operation'] in ('verify', 'raw_hex') or index in accepted:
                text = bytes.fromhex(expected['text_hex']).decode()
                wanted = {'content': [{'type': 'text', 'text': text}], 'isError': not expected['ok']}
                require(response.get('result') == wanted and 'error' not in response,
                        (query['ordinal'], query['label'], response, wanted))
            else:
                wanted = {'code': -32602, 'message': 'failed to deserialize parameters: ' + expected['error']}
                require(response.get('error') == wanted and 'result' not in response,
                        (query['ordinal'], query['label'], response, wanted))
            resources = process_resources(session.process.pid)
            if first_resources is None:
                first_resources = resources
            require(resources == first_resources and not resources['children'],
                    ('public descriptor/thread/child lifetime', query['ordinal'], resources, first_resources))
            records.append(dict(ordinal=query['ordinal'], operation=query['operation'], label=query['label'],
                                response_sha256=SHA(json.dumps(response, sort_keys=True).encode())))
            if len(records) % 100 == 0:
                print(json.dumps({'public_cases': len(records), 'last_original_ordinal': query['ordinal']}), flush=True)
        session.finish()
        report.update(status='PASS', public_cases=len(records), records=records, normal_eof_exit=0,
                      descriptors_and_threads_stable=True, exact_original_response_bytes_equal=True,
                      child_processes_retired_after_every_public_response=True,
                      accepted_parameter_paths_verified=len(accepted), original_mcp_service_executed=False)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        session.close()
        report['seconds'] = time.monotonic() - started
        (out / 'result.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'public_cases', 'normal_eof_exit', 'seconds')}), flush=True)


if __name__ == '__main__':
    main()
