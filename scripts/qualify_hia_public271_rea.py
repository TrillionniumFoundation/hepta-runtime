"""Run complete public REA, real lifecycle and filesystem gates on one fresh graph.

This observer consumes the same invocation's full normal build, constructs the
unchanged original Rust verifier as an explicit oracle, and checks the exact
public executable and source before and after all three real observations.
"""
from pathlib import Path
import argparse
import gzip
import hashlib
import importlib.util
import json
import os
import platform
import re
import subprocess
import sys
import time
import traceback

SUPPORT_PATH = 'scripts/qualify_hia_public271_business.py'
SUPPORT_BYTES = 16995
SUPPORT_SHA256 = '7ae354e05bbb380377ef9e3673df18d19eeadbc878bb85b4c6c89227bae2ae70'


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def replay_original_oracle(executable, executable_pin, requests_gzip, results_gzip, output):
    """Execute all fixed requests using the freshly constructed original code."""
    executable, output = Path(executable), Path(output)
    require(pin(executable.read_bytes()) == executable_pin, 'fresh original executable changed before full replay')
    require(not os.path.lexists(output), 'original full replay requires a fresh output')
    output.mkdir(parents=True, exist_ok=False)
    files = output / 'files'
    files.mkdir(mode=0o700)
    request_raw = gzip.decompress(requests_gzip)
    baseline_raw = gzip.decompress(results_gzip)
    # Byte newlines preserve valid U+2028/U+2029 JSON string data.
    requests = [json.loads(line) for line in request_raw.split(b'\n') if line]
    baselines = [json.loads(line) for line in baseline_raw.split(b'\n') if line]
    require(len(requests) == len(baselines) == 1673 and
            {role: sum(row['operation'] == role for row in requests) for role in ('verify', 'raw_hex', 'params')}
            == {'verify': 1583, 'raw_hex': 41, 'params': 49}, 'complete original request operation domain differs')
    request_path, result_path = output / 'requests.jsonl', output / 'results.jsonl'
    with request_path.open('xb') as stream:
        stream.write(request_raw)
    command = [str(executable), str(files)]
    started = time.monotonic()
    completed = subprocess.run(command, input=request_raw, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, check=False, timeout=120)
    with result_path.open('xb') as stream:
        stream.write(completed.stdout)
    with (output / 'stderr').open('xb') as stream:
        stream.write(completed.stderr)
    require(completed.returncode == 0, 'fresh original verifier full replay failed; complete bytes retained')
    references = [json.loads(line) for line in completed.stdout.split(b'\n') if line]
    require(len(references) == 1673, 'fresh original verifier omitted complete result records')
    for index, (request, reference, baseline) in enumerate(zip(requests, references, baselines, strict=True)):
        require(reference['sequence'] == baseline['sequence'] == index
                and all(reference[key] == baseline[key] == request[key] for key in ('operation', 'ordinal', 'label')),
                'fresh original verifier request correspondence differs')
        # Canonical JSON comparison distinguishes bool/int/float value kinds;
        # embedded original response and canonical-input strings stay exact.
        require(json.dumps(reference, sort_keys=True, ensure_ascii=False, separators=(',', ':'))
                == json.dumps(baseline, sort_keys=True, ensure_ascii=False, separators=(',', ':')),
                'complete fresh original result or canonical_input differs from the fixed baseline: ' + str(index))
    require(pin(executable.read_bytes()) == executable_pin and request_path.read_bytes() == request_raw
            and result_path.read_bytes() == completed.stdout, 'complete original replay inputs or results changed')
    receipt = dict(schema='hepta.runtime.public271.fresh-original-full-replay.v1', status='PASS',
        command=command, returncode=completed.returncode, original_process_timeout_seconds=120,
        elapsed_seconds=time.monotonic() - started, requests=dict(path=str(request_path), **pin(request_raw)),
        results=dict(path=str(result_path), **pin(completed.stdout)), stderr=pin(completed.stderr),
        fixed_requests_gzip=pin(requests_gzip), fixed_baseline_gzip=pin(results_gzip),
        fresh_original_executable=executable_pin, complete_cases=1673,
        original_verify_cases=1583, original_binary_parser_cases=41, original_typed_parameter_cases=49,
        complete_result_and_canonical_input_equal=True, historical_results_used_as_current_reference=False,
        original_full_mcp_service_executed=False)
    (output / 'result.json').write_text(json.dumps(receipt, sort_keys=True, indent=2) + '\n')
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'build', 'output', 'reference-python', 'cargo', 'rustc'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('subject-sha', 'observer-sha', 'event-sha', 'invocation'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args()
    require(all(re.fullmatch('[0-9a-f]{40}', v) for v in
                (args.subject_sha, args.observer_sha, args.event_sha))
            and re.fullmatch(r'[0-9]+-[0-9]+', args.invocation), 'exact current source and invocation identities required')
    require(sys.flags.isolated == 1 and sys.flags.dont_write_bytecode == 1 and sys.flags.optimize == 0
            and sys.implementation.name == 'cpython' and tuple(sys.version_info) == (3, 14, 4, 'final', 0)
            and platform.system() == 'Linux' and platform.machine() == 'x86_64' and os.geteuid() != 0,
            'original exact CPython 3.14.4 and unprivileged Linux x86-64 required')
    source, build = args.source.resolve(strict=True), args.build.resolve(strict=True)
    support_path = source / SUPPORT_PATH
    require(support_path.resolve(strict=True) == support_path and support_path.is_file()
            and support_path.stat().st_nlink == 1, 'redirected current observation support')
    support_raw = support_path.read_bytes()
    require(pin(support_raw) == dict(bytes=SUPPORT_BYTES, sha256=SUPPORT_SHA256),
            'complete current observation support differs')
    spec = importlib.util.spec_from_file_location('public271_rea_observation_support', support_path)
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    require(support.read(support_path) == support_raw, 'observation support changed during load')
    reference = args.reference_python.absolute()
    require(reference == support.CANONICAL_PYTHON and Path(sys.executable).absolute() == reference
            and reference.resolve(strict=True) == reference, 'canonical original interpreter required')
    output = args.output.absolute()
    require(not os.path.lexists(output) and not any(p.is_symlink() for p in output.parents)
            and not any(a.is_relative_to(b) or b.is_relative_to(a) for a, b in ((output, source), (output, build))),
            'fresh REA evidence must be independent of immutable source and build')
    output.mkdir(parents=True, exist_ok=False)
    (output / 'admissions').mkdir()
    os.environ['HIA_PUBLIC271_ADMISSION_DIR'] = str(output / 'admissions')
    started = time.monotonic()
    report = dict(schema='hepta.runtime.public271.rea-public-observation.v1', status='RUNNING',
                  subject_commit=args.subject_sha, observer_commit=args.observer_sha, event_commit=args.event_sha,
                  invocation=args.invocation, phase='source_identity', processes=[],
                  whole_runtime_replaced=False, old_path_removed=False, historical_pass_transferred=False,
                  original_mcp_service_executed=False, aggregate_process_timeout_added=False,
                  original_inner_deadlines_changed=False, private_selectors_used=False)

    def save():
        report['elapsed_seconds'] = time.monotonic() - started
        support.write(output / 'RESULT.json', report)

    def execute(label, command, result_path):
        process = dict(name=label, argv=command, status='RUNNING', process_timeout_added=False)
        report['processes'].append(process)
        report['phase'] = label
        save()
        began = time.monotonic()
        with (output / (label + '.stdout')).open('xb') as stdout, (output / (label + '.stderr')).open('xb') as stderr:
            completed = subprocess.run(command, cwd=source, stdin=subprocess.DEVNULL,
                                       stdout=stdout, stderr=stderr, check=False)
        process.update(returncode=completed.returncode, elapsed_seconds=time.monotonic() - began,
                       stdout=pin(support.read(output / (label + '.stdout'))),
                       stderr=pin(support.read(output / (label + '.stderr'))))
        save()
        require(completed.returncode == 0, 'complete real REA observation failed: ' + label)
        if result_path is None:
            process['status'] = 'PASS'
            save()
            return None, None
        raw = support.read(result_path)
        process.update(status='PASS', result=pin(raw))
        save()
        return json.loads(raw), raw

    save()
    try:
        require(support.git(source, 'HEAD') == args.subject_sha, 'actual REA source checkout differs')
        report['subject_tree'] = support.git(source, 'HEAD^{tree}')
        binding_raw = support.read(source / support.BINDING_PATH)
        producer_raw = support.read(build / 'RESULT.json')
        producer = json.loads(producer_raw)
        support.require_build_identity(producer, args.subject_sha, args.observer_sha, args.event_sha, args.invocation)
        require(producer['subject_tree'] == report['subject_tree'] and producer['source_binding'] == pin(binding_raw),
                'complete current producer source differs')
        normal_raw = support.read(build / 'native-build/BUILD.json')
        producer_admission_raw = support.read(build / 'ADMISSION.json')
        require(pin(normal_raw) == producer['normal_build_report']
                and pin(producer_admission_raw) == producer['actual_build_admission'], 'complete producer receipts differ')
        normal = json.loads(normal_raw)
        manifest = Path(normal['manifest']).absolute()
        require(manifest.is_relative_to(build) and manifest.resolve(strict=True) == manifest,
                'current public manifest escaped the original build')
        manifest_raw = support.read(manifest)
        require(pin(manifest_raw)['sha256'] == normal['manifest_sha256'], 'complete current public manifest differs')
        admission_raw = support.read(source / support.ADMISSION_PATH)
        require(pin(admission_raw) == dict(bytes=support.ADMISSION_BYTES, sha256=support.ADMISSION_SHA256),
                'fixed complete public271 graph admission differs')
        sys.path.insert(0, str(source / 'scripts'))
        admission = support.module('public271_rea_graph_admission', source / support.ADMISSION_PATH)
        before = admission.admit_build(source, manifest)
        require(before['elf'] == producer['actual_public_binary_pin']
                and before['elf_path'] == producer['actual_public_binary']
                and before['source_binding_sha256'] == producer['source_binding']['sha256'],
                'actual REA executable is not this invocation fresh public build')
        core_manifest = manifest.parent / 'REA_VERIFY_CORE.json'
        core_raw = support.read(core_manifest)
        require(pin(core_raw) == before['actual_build_inputs'][str(core_manifest)]
                and json.loads(core_raw) == json.loads(manifest_raw)['rea_verify_dependency'],
                'filesystem observer must receive this actual fresh core construction')
        profile_raw = admission.read(source / admission.PROFILE)
        require(pin(profile_raw) == dict(bytes=admission.PROFILE_BYTES, sha256=admission.PROFILE_SHA256),
                'fixed complete current graph authority differs')
        profile = json.loads(profile_raw)
        gates = profile['rea']['public_gates']
        require(set(gates) == {'oracle', 'public', 'lifecycle', 'filesystem'}, 'complete new public gate domain differs')
        prior_root = manifest.parent / 'rea-prior-author-source'
        require(prior_root.resolve(strict=True) == prior_root and prior_root.is_relative_to(build),
                'complete original restore view escaped the actual fresh construction')
        prior_binding_path = profile['rea']['integration']['original_binding_path']
        prior_binding_raw = admission.pinned(source / prior_binding_path,
                                            profile['rea']['integration']['original_binding'])
        prior_binding = json.loads(prior_binding_raw)
        require(len(prior_binding['sources']) == 1742, 'complete original restore source domain differs')

        def original_view_snapshot():
            observed = {}
            entries = {**prior_binding['sources'], 'native/runtime_mcp_sources.json': pin(prior_binding_raw)}
            modes = {**prior_binding['configured_filebytes_composition']['source_modes'],
                     'native/runtime_mcp_sources.json': '100644'}
            for name, expected in sorted(entries.items()):
                path = prior_root / name
                require(path.resolve(strict=True) == path and path.is_relative_to(prior_root),
                        'complete original restore source redirected')
                first = path.stat(follow_symlinks=False)
                raw = support.read(path)
                last = path.stat(follow_symlinks=False)
                fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid',
                          'st_size', 'st_mtime_ns', 'st_ctime_ns')
                require(all(getattr(first, key) == getattr(last, key) for key in fields)
                        and pin(raw) == expected and last.st_mode & 0o7777 == int(modes[name][-3:], 8),
                        'complete original restore source bytes, mode or identity differs: ' + name)
                observed[name] = dict(identity={key: getattr(last, key) for key in fields}, **pin(raw))
            return observed

        prior_snapshot = original_view_snapshot()
        sources = {support.BINDING_PATH: binding_raw, SUPPORT_PATH: support_raw,
                   support.ADMISSION_PATH: admission_raw, admission.PROFILE: profile_raw}
        for name in (support.AUTHOR_PATH, 'scripts/qualify_hia_public271_rea.py'):
            sources[name] = support.read(source / name)
        for gate in gates.values():
            sources[gate['path']] = admission.pinned(source / gate['path'], gate['identity'])
        for role in ('requests', 'results'):
            row = gates['public'][role]
            sources[row['path']] = admission.pinned(source / row['path'], row)
        tool_inputs = {name: dict(path=str(path.resolve(strict=True)), **pin(support.read(path.resolve(strict=True))))
                       for name, path in (('cargo', args.cargo), ('rustc', args.rustc))}
        interpreter_raw = support.read(reference)
        author = support.module('public271_rea_source_author', source / support.AUTHOR_PATH)
        products_before, source_reproduction_before = author.produce(source, compare=True)
        report.update(source_binding=pin(binding_raw), producer=pin(producer_raw), producer_invocation=producer['invocation'],
                      exact_public_binary=before['elf'], actual_public_binary=before['elf_path'], toolchain=tool_inputs,
                      admission_before=support.write(output / 'ADMISSION_BEFORE.json', before),
                      source_reproduction_before=support.write(output / 'SOURCE_REPRODUCTION_BEFORE.json', source_reproduction_before))
        (output / 'PRODUCER.json').write_bytes(producer_raw)
        (output / 'driver.py').write_bytes(sources['scripts/qualify_hia_public271_rea.py'])
        base = [str(reference), '-I', '-B']
        old_restore = prior_root / 'tests/hia_native/test_read_fallback_restore.py'
        require(pin(support.read(old_restore)) == profile['observer_source_domain']['original_restore_identity'],
                'complete old restore observer is not the original fixed source')
        execute('original-restore-abi-controls', base + [str(old_restore)], None)
        restore_stderr = support.read(output / 'original-restore-abi-controls.stderr')
        require(re.search(rb'Ran 31 tests in [0-9.]+s\s+OK\s*\Z', restore_stderr) is not None,
                'complete original native restore control population did not execute')
        require(original_view_snapshot() == prior_snapshot,
                'complete original restore source changed during its actual controls')
        report['original_restore_controls'] = dict(cases=31, source_files=1742,
            original_bitmap_offsets=[14912, 14920], source_view=str(prior_root),
            original_source_before_after_equal=True, current_graph_native_result_transferred=False)
        oracle_output = output / 'original-oracle'
        oracle_manifest = oracle_output / 'manifest.json'
        oracle, oracle_raw = execute('fresh-original-oracle', base + [str(source / gates['oracle']['path']),
            '--runtime', str(source), '--output', str(oracle_output), '--cargo', tool_inputs['cargo']['path'],
            '--rustc', tool_inputs['rustc']['path']], oracle_manifest)
        require(oracle['schema'] == 'hepta.runtime.rea-verify-original-oracle-build.v1' and oracle['passed'] is True
                and oracle['four_original_source_files_byte_identical'] is True
                and oracle['all_original_dependency_versions_and_checksums'] is True
                and len(oracle['dependencies']) == 39 and oracle['original_mcp_service_executed'] is False
                and oracle['native_runtime_dependency'] is False, 'complete fresh original verifier construction differs')
        for name in ('cargo', 'rustc'):
            require({k: oracle['toolchain'][name][k] for k in ('path', 'bytes', 'sha256')} == tool_inputs[name]
                    and oracle['toolchain'][name]['version'].split()[:2] == [name, '1.95.0'],
                    'actual original verifier toolchain differs')
        oracle_elf = Path(oracle['executable']['path'])
        require(oracle_elf.is_relative_to(oracle_output), 'original verifier executable escaped this fresh construction')
        oracle_elf_raw = admission.pinned(oracle_elf, oracle['executable'])
        for name, expected in oracle['source_inputs'].items():
            sources[name] = admission.pinned(source / name, expected)
        public = gates['public']
        report['phase'] = 'fresh_original_full_1673_replay'
        save()
        replay = replay_original_oracle(oracle_elf, pin(oracle_elf_raw), sources[public['requests']['path']],
                                        sources[public['results']['path']], output / 'original-replay')
        report['fresh_original_full_replay'] = replay
        fresh_requests = Path(replay['requests']['path'])
        fresh_results = Path(replay['results']['path'])
        save()
        public_result, public_raw = execute('public', base + [str(source / public['path']),
            '--elf', before['elf_path'], '--elf-sha256', before['elf']['sha256'],
            '--oracle-requests', str(fresh_requests),
            '--oracle-requests-sha256', replay['requests']['sha256'],
            '--oracle-results', str(fresh_results),
            '--oracle-results-sha256', replay['results']['sha256'],
            '--oracle-manifest', str(oracle_manifest), '--oracle-manifest-sha256', pin(oracle_raw)['sha256'],
            '--output', str(output / 'public')], output / 'public/result.json')
        require(public_result['schema'] == public['schema'] and public_result['status'] == 'PASS'
                and public_result['elf_sha256'] == before['elf']['sha256']
                and public_result['oracle_requests_sha256'] == replay['requests']['sha256']
                and public_result['oracle_results_sha256'] == replay['results']['sha256']
                and public_result['public_cases'] == public['cases'] == 1673
                and len(public_result['records']) == 1673
                and public_result['accepted_parameter_paths_verified'] == 12
                and public_result['normal_eof_exit'] == 0 and public_result['descriptors_and_threads_stable'] is True
                and public_result['child_processes_retired_after_every_public_response'] is True
                and public_result['exact_original_response_bytes_equal'] is True
                and public_result['public_selectors_used'] is False,
                'complete actual public response domain differs')
        for label in ('lifecycle', 'filesystem'):
            gate = gates[label]
            command = base + [str(source / gate['path']), '--elf', before['elf_path'],
                             '--elf-sha256', before['elf']['sha256'], '--output', str(output / label)]
            if label == 'filesystem':
                command += ['--oracle-manifest', str(oracle_manifest), '--oracle-manifest-sha256', pin(oracle_raw)['sha256'],
                            '--core-manifest', str(core_manifest), '--core-manifest-sha256', pin(core_raw)['sha256']]
            result, unused = execute(label, command, output / label / 'result.json')
            require(result['schema'] == gate['schema'] and result['status'] == 'PASS'
                    and [row[gate['case_key']] for row in result['cases']] == gate['case_labels'],
                    'complete real ' + label + ' case sequence differs')
            if label == 'lifecycle':
                require(result['elf_sha256'] == before['elf']['sha256']
                        and result['private_input_selectors'] is False and result['clock_or_budget_modified'] is False
                        and result['actual_blocking_workers'] is True
                        and result['cpu_parser_verifier_not_cooperatively_yielded'] is True
                        and all(row['passed'] is True for row in result['cases']), 'real lifecycle identity or observations differ')
            else:
                require(result['case_count'] == gate['case_count'] == 66
                        and result['file_core_case_count'] == gate['file_core_cases']
                        and result['public_case_count'] == gate['public_cases']
                        and result['configuration_refusal_groups'] == gate['configuration_refusal_groups']
                        and [r['label'] for r in result['file_core_cases']] == gate['file_core_labels']
                        and [r['group'] for r in result['configuration_refusals']] == gate['configuration_refusal_labels']
                        and result['group_count'] == gate['group_count'] == 19
                        and all(r['exit_code'] == 78 and r['handler_reached'] is False
                                and r['original_config_process_executed'] is False and r['passed'] is True
                                for r in result['configuration_refusals'])
                        and result['elf'] == before['elf']
                        and result['core_manifest_sha256'] == pin(core_raw)['sha256']
                        and result['oracle_manifest_sha256'] == pin(oracle_raw)['sha256']
                        and result['exact_original_response_bytes_equal'] is True
                        and result['descriptors_and_threads_stable'] is True and result['normal_eof_exit'] == 0
                        and result['fixture_bytes_modes_and_identities_unchanged'] is True
                        and result['source_and_executable_bookends_equal'] is True
                        and result['child_processes_retired_after_every_public_response'] is True
                        and result['private_selectors_used'] is False
                        and result['original_full_mcp_service_executed'] is False
                        and result['complete_fresh_build_proven'] is False,
                        'complete original filesystem differential scope differs')
        report['phase'] = 'complete_source_and_product_bookends'
        save()
        products_after, source_reproduction_after = author.produce(source, compare=True)
        after = admission.admit_build(source, manifest)
        require(after == before and products_after == products_before
                and source_reproduction_after == source_reproduction_before,
                'complete current graph or original observer source changed during real public gates')
        require(original_view_snapshot() == prior_snapshot,
                'complete retained old source view changed during new real public gates')
        require(all(support.read(source / name) == raw for name, raw in sources.items())
                and support.read(reference) == interpreter_raw
                and all(pin(support.read(row['path'])) == {k: row[k] for k in ('bytes', 'sha256')} for row in tool_inputs.values())
                and support.read(manifest) == manifest_raw and support.read(build / 'RESULT.json') == producer_raw
                and support.read(build / 'native-build/BUILD.json') == normal_raw
                and support.read(build / 'ADMISSION.json') == producer_admission_raw
                and support.read(core_manifest) == core_raw
                and support.read(oracle_manifest) == oracle_raw and support.read(oracle_elf) == oracle_elf_raw
                and pin(support.read(fresh_requests)) == {k: replay['requests'][k] for k in ('bytes', 'sha256')}
                and pin(support.read(fresh_results)) == {k: replay['results'][k] for k in ('bytes', 'sha256')}
                and support.git(source, 'HEAD') == args.subject_sha, 'complete actual qualification inputs changed')
        report.update(status='PUBLIC271_REA_PUBLIC_PASS', phase='complete',
                      complete_same_invocation_fresh_graph_admitted=True,
                      public_cases=1673, original_typed_parameter_cases=49, original_binary_parser_cases=41,
                      original_value_cases=1583, complete_public_lifecycle_executed=True,
                      complete_filesystem_original_differential_executed=True,
                      admission_after=support.write(output / 'ADMISSION_AFTER.json', after),
                      source_reproduction_after=support.write(output / 'SOURCE_REPRODUCTION_AFTER.json', source_reproduction_after))
        save()
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        support.write(output / 'FAILURE.json', dict(error=repr(error), traceback=traceback.format_exc()))
        save()
        raise
    print(json.dumps({k: report[k] for k in ('status', 'subject_commit', 'producer_invocation', 'public_cases')}, sort_keys=True))


if __name__ == '__main__':
    main()
