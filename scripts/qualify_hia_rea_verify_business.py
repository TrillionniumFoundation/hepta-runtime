"""Execute independently named combined259 public business observations.

The complete original bodies are regenerated and inverted before and after
execution. Only generation admission/report identities differ. No historical
PASS, fresh graph construction, health capture or generic SSH result is implied.
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import os
import platform
import re
import stat
import subprocess
import sys
import time
import traceback

CANONICAL_PYTHON = Path('/opt/hostedtoolcache/Python/3.14.4/x64/bin/python3.14')
ADMISSION_PATH = 'scripts/hia_rea_verify_admission.py'
ADMISSION_BYTES = 44092
ADMISSION_SHA256 = '33c9247ddb531c07f5e8836651c43798fff004d2136f3094ede48f4eee02f2d0'
AUTHOR_PATH = 'authoring/runtime_rea_verify_qualification_v1/author.py'
BINDING_PATH = 'native/runtime_mcp_sources.json'


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def read(path):
    path = Path(path).absolute()
    require(not any(item.is_symlink() for item in (path, *path.parents)), 'redirected observation input')
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, 'unique regular observation input required')
        value = stream.read()
        after = os.fstat(stream.fileno())
        require(len(value) == after.st_size and
                all(getattr(before, key) == getattr(after, key) for key in
                    ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')),
                'observation input changed during complete read')
        return value


def write(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
    temporary = path.with_name(path.name + '.new')
    with temporary.open('xb') as stream:
        os.fchmod(stream.fileno(), 0o644)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    return pin(raw)


def git(source, expression):
    return subprocess.check_output(['/usr/bin/git', '-C', str(source), 'rev-parse', '--verify', expression],
                                   stdin=subprocess.DEVNULL).decode('ascii').strip()


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None, 'observation source is not importable')
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def require_build_identity(result, subject, observer, event, invocation):
    require(result['schema'] == 'hepta.runtime.rea-verify.fresh-native-build-observation.v1'
            and result['status'] == 'REA_VERIFY_NATIVE_BUILD_PASS',
            'producer must have completed its actual fresh graph admission')
    require(result['subject_commit'] == subject and result['observer_commit'] == observer
            and result['event_commit'] == event, 'producer source, observer or event identity differs')
    current = re.fullmatch(r'([0-9]+)-([0-9]+)', invocation)
    producer = re.fullmatch(r'([0-9]+)-([0-9]+)', result['invocation'])
    require(current is not None and producer is not None and producer[1] == current[1]
            and 1 <= int(producer[2]) <= int(current[2]),
            'build archive belongs to a different workflow invocation or later attempt')
    require(result['direct_members'] == 165 and result['physical_images'] == 173
            and result['runtime_hia_images'] == 271 and result['runtime_mechanical_images'] == 3
            and result['runtime_total_images'] == 274 and result['public_mcp_qualified'] is False
            and result['historical_native_pass_transferred'] is False,
            'fresh construction identity or scope differs')


def lane_commands(source, manifest, reference, output, lane):
    base = [str(reference), '-I', '-B']
    if lane == 'read':
        folder = source / 'tests/hia_native/rea_verify_public_read'
        return [('business', base + [str(folder / 'run.py'), '--manifest', str(manifest),
                                    '--output', str(output / 'business')], 'result.json')]
    if lane == 'write':
        folder = source / 'tests/hia_native/rea_verify_retained_routes'
        return [('business', base + [str(folder / 'run.py'), '--manifest', str(manifest),
                                     '--source', str(source), '--reference-python', str(reference),
                                     '--transport', 'loopback', '--output', str(output / 'business')], 'EVIDENCE.json'),
                ('lifecycle', base + [str(folder / 'lifecycle.py'), '--manifest', str(manifest),
                                      '--source', str(source), '--business-evidence', str(output / 'business'),
                                      '--transport', 'loopback', '--output', str(output / 'lifecycle')], 'EVIDENCE.json')]
    require(lane == 'upload', 'unknown public business lane')
    folder = source / 'tests/hia_native/rea_verify_public_upload'
    return [('business', base + [str(folder / 'public_business.py'), '--source', str(source),
                                 '--manifest', str(manifest), '--original', str(source / 'src/mcp/runtime'),
                                 '--reference-python', str(reference), '--transport', 'loopback',
                                 '--output', str(output / 'business')], 'EVIDENCE.json'),
            ('lifecycle', base + [str(folder / 'public_lifecycle.py'), '--manifest', str(manifest),
                                  '--source', str(source), '--business-evidence', str(output / 'business'),
                                  '--transport', 'loopback', '--output', str(output / 'lifecycle')], 'EVIDENCE.json')]


def admit_result(lane, label, value):
    require(value.get('status') == 'PASS', 'original complete business body did not pass')
    if lane == 'read':
        require(value['schema'] == 'hepta.runtime.rea-verify.public-read.default-qualification.v2'
                and value['network_business_cases'] == 21 and value['network_responses'] == 23
                and value['original_ssh_invocations'] == 18 and value['default_catalog_wire_cases'] == 18
                and value['lifecycle_cases'] == 3 and value['full_catalog_methods'] == 6,
                'complete read/catalog/lifecycle case domain differs')
        require(all(value[key] == 0 for key in
                    ('failures', 'errors', 'skipped', 'expected_failures', 'unexpected_successes')),
                'original read controls failed or were skipped')
        return
    expected = 'hepta.runtime.rea-verify.public-binary-' + ('write' if lane == 'write' else 'upload')
    expected += '.' + label + '.v2'
    require(value['schema'] == expected and value['actual_network_ssh'] is True,
            'new public qualification identity or real OpenSSH transport differs')
    cases = value['cases']
    require(len(cases) == value['cases_count'] and all(row['passed'] is True for row in cases),
            'complete original business cases did not pass')
    if label == 'lifecycle':
        require(value['cases_count'] == 3 and value['full_network_lifecycle_qualified'] is True,
                'complete original cancellation, EOF and deadline cases required')
    else:
        require(value['cases_count'] == (26 if lane == 'write' else 120)
                and value['full_network_route_qualified'] is True,
                'complete original public route case domain differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'build', 'output', 'reference-python'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('subject-sha', 'observer-sha', 'event-sha', 'invocation'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--lane', choices=('read', 'write', 'upload'), required=True)
    args = parser.parse_args()
    require(all(re.fullmatch('[0-9a-f]{40}', value) for value in
                (args.subject_sha, args.observer_sha, args.event_sha)), 'exact source commit identities required')
    require(re.fullmatch(r'[0-9]+-[0-9]+', args.invocation), 'actual workflow invocation is malformed')
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.flags.dont_write_bytecode == 1,
            'use isolated Python with assertions enabled and bytecode writes disabled')
    require(sys.implementation.name == 'cpython' and tuple(sys.version_info) == (3, 14, 4, 'final', 0),
            'every business process uses exact original CPython 3.14.4')
    require(platform.system() == 'Linux' and platform.machine() == 'x86_64' and os.geteuid() != 0,
            'public native observation requires an unprivileged Linux x86-64 runner')
    source, build = args.source.resolve(strict=True), args.build.resolve(strict=True)
    reference = args.reference_python.absolute()
    require(reference == CANONICAL_PYTHON and Path(sys.executable).absolute() == reference
            and reference.resolve(strict=True) == reference, 'business reference must be the canonical original interpreter')
    output = args.output.absolute()
    require(not os.path.lexists(output) and not output.is_relative_to(source)
            and not output.is_relative_to(build) and not source.is_relative_to(output)
            and not build.is_relative_to(output) and not any(p.is_symlink() for p in output.parents),
            'business evidence must be fresh and separate from both inputs')
    output.mkdir(parents=True, exist_ok=False)
    (output / 'admissions').mkdir()
    os.environ['HIA_REA_VERIFY_ADMISSION_DIR'] = str(output / 'admissions')
    started = time.monotonic()
    report = dict(schema='hepta.runtime.rea-verify.retained-public-business-observation.v2', status='RUNNING',
                  lane=args.lane, subject_commit=args.subject_sha, observer_commit=args.observer_sha,
                  event_commit=args.event_sha, invocation=args.invocation, phase='source_identity',
                  whole_runtime_replaced=False, old_path_removed=False, historical_pass_transferred=False,
                  historical_original_gate_executed=False, health_capture_qualified=False,
                  native_files_generic_ssh_qualified=False, original_inner_deadlines_changed=False,
                  original_business_bodies_changed=False, aggregate_process_timeout_added=False, processes=[])

    def save():
        report['elapsed_seconds'] = time.monotonic() - started
        write(output / 'RESULT.json', report)

    save()
    try:
        require(git(source, 'HEAD') == args.subject_sha, 'actual business checkout head differs')
        report['subject_tree'] = git(source, 'HEAD^{tree}')
        binding_raw = read(source / BINDING_PATH)
        interpreter_raw = read(reference)
        producer_raw = read(build / 'RESULT.json')
        producer = json.loads(producer_raw)
        require_build_identity(producer, args.subject_sha, args.observer_sha, args.event_sha, args.invocation)
        require(producer['subject_tree'] == report['subject_tree']
                and producer['source_binding'] == pin(binding_raw), 'producer source tree or full binding differs')
        normal_raw, admission_raw = read(build / 'native-build/BUILD.json'), read(build / 'ADMISSION.json')
        require(pin(normal_raw) == producer['normal_build_report']
                and pin(admission_raw) == producer['actual_build_admission'], 'complete producer receipts differ')
        normal = json.loads(normal_raw)
        manifest = Path(normal['manifest']).absolute()
        require(manifest.is_relative_to(build) and manifest.resolve(strict=True) == manifest,
                'public manifest escaped the admitted construction root')
        manifest_raw = read(manifest)
        require(pin(manifest_raw)['sha256'] == normal['manifest_sha256'], 'normal producer manifest differs')
        report.update(source_binding=pin(binding_raw), source_count=len(json.loads(binding_raw)['sources']),
                      producer=pin(producer_raw), producer_invocation=producer['invocation'],
                      normal_build=pin(normal_raw), producer_admission=pin(admission_raw),
                      manifest=pin(manifest_raw), interpreter=dict(path=str(reference), version=sys.version, **pin(interpreter_raw)))
        (output / 'PRODUCER.json').write_bytes(producer_raw)
        (output / 'SOURCE_BINDING.json').write_bytes(binding_raw)
        (output / 'driver.py').write_bytes(read(Path(__file__)))
        admission_source = read(source / ADMISSION_PATH)
        require(pin(admission_source) == dict(bytes=ADMISSION_BYTES, sha256=ADMISSION_SHA256),
                'complete qualified combined259 admission source differs')
        sys.path.insert(0, str(source / 'scripts'))
        admission = module('combined259_business_admission_v2', source / ADMISSION_PATH)
        author = module('combined259_business_author_v2', source / AUTHOR_PATH)
        author_raw = read(source / AUTHOR_PATH)
        outputs, reproduction = author.produce(source, compare=True)
        report['source_reproduction_before'] = write(output / 'SOURCE_REPRODUCTION_BEFORE.json', reproduction)
        before = admission.admit_build(source, manifest)
        require(before['elf'] == producer['actual_public_binary_pin']
                and before['elf_path'] == producer['actual_public_binary']
                and before['source_binding_sha256'] == report['source_binding']['sha256'],
                'actual public executable differs from this invocation construction')
        report['admission_before'] = write(output / 'ADMISSION_BEFORE.json', before)
        report['phase'] = 'original_complete_business_bodies'
        save()
        for label, command, result_name in lane_commands(source, manifest, reference, output, args.lane):
            row = dict(name=label, argv=command, process_timeout_added=False, status='RUNNING')
            report['processes'].append(row)
            save()
            began = time.monotonic()
            with (output / (label + '.stdout')).open('xb') as stdout, (output / (label + '.stderr')).open('xb') as stderr:
                done = subprocess.run(command, cwd=source, stdin=subprocess.DEVNULL,
                                      stdout=stdout, stderr=stderr, check=False)
            row.update(returncode=done.returncode, elapsed_seconds=time.monotonic() - began,
                       stdout=pin(read(output / (label + '.stdout'))), stderr=pin(read(output / (label + '.stderr'))))
            save()
            require(done.returncode == 0, 'complete original ' + label + ' process failed; full streams retained')
            result_raw = read(output / label / result_name)
            result = json.loads(result_raw)
            admit_result(args.lane, label, result)
            row.update(status='PASS', result=pin(result_raw), cases=result.get('cases_count'))
            save()
        report['phase'] = 'source_and_actual_binary_bookends'
        outputs_after, reproduction_after = author.produce(source, compare=True)
        after = admission.admit_build(source, manifest)
        require(outputs_after == outputs and reproduction_after == reproduction and after == before,
                'original source reproduction or complete public graph changed during execution')
        require(read(source / BINDING_PATH) == binding_raw and read(source / AUTHOR_PATH) == author_raw
                and read(source / ADMISSION_PATH) == admission_source and read(reference) == interpreter_raw
                and read(manifest) == manifest_raw and read(build / 'RESULT.json') == producer_raw
                and read(build / 'native-build/BUILD.json') == normal_raw and read(build / 'ADMISSION.json') == admission_raw
                and git(source, 'HEAD') == args.subject_sha, 'complete business observation inputs changed')
        report['source_reproduction_after'] = write(output / 'SOURCE_REPRODUCTION_AFTER.json', reproduction_after)
        report['admission_after'] = write(output / 'ADMISSION_AFTER.json', after)
        report.update(status='REA_VERIFY_RETAINED_PUBLIC_BUSINESS_PASS', phase='complete',
                      original_complete_lane_executed=True, exact_public_binary=before['elf'],
                      complete_business_source_inverse=True, complete_business_ast_equal=True)
        save()
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        write(output / 'FAILURE.json', dict(error=repr(error), traceback=traceback.format_exc()))
        save()
        raise
    print(json.dumps({key: report[key] for key in ('status', 'lane', 'subject_commit', 'producer_invocation',
                                                  'historical_pass_transferred')}, sort_keys=True))


if __name__ == '__main__':
    main()
