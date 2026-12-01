"""Observe both original public health transports on this invocation's fresh graph.

The preserved 1,029 parameter records and all value records are recovered by
their original complete hashes. The original health body, Session class,
subprocess arguments and inner deadlines remain in the v2 source recipe.
"""
from pathlib import Path
import argparse
import base64
import hashlib
import json
import os
import platform
import re
import stat
import subprocess
import sys
import time
import traceback
import types
import zlib

DRIVER = 'scripts/qualify_hia_combined259_business_v2.py'
DRIVER_PIN = dict(bytes=17041, sha256='0fd22745e874e3871682a79b48bdc1aec262073ca85b06beecdaaf96608daee7')
CAPTURES = 'authoring/runtime_combined259_health_v1/CAPTURES.json'
BODY = 'tests/hia_native/combined259_retained_routes/health.py'
SESSION = 'tests/hia_native/combined259_retained_routes/run.py'
EXPECTED = {
    'qualification/params/reference.stdin.jsonl': (1417931, '3f3cbaef4e9ad9da0b2a10bf69e6073c30b35afe38fbf24d366356008ae52ea4'),
    'qualification/params/reference.stdout.jsonl': (2741786, '7d48b6a742a4a6fa6ed3cbbeb0db1ed80a488d47d719f8d044e03d88f34d240a'),
    'qualification/value/reference.stdin.jsonl': (400037, '7b2242027187277f856e63d13c721a2e842a9aa6aaeb79df706be4d3d30ae957'),
    'qualification/value/reference.stdout.jsonl': (1623660, '575928a114d34ae87aae8fe9bb5bfd5e09238f1315740a66eee27e898726ec28'),
}


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def unique(raw):
    def pairs(rows):
        out = {}
        for key, value in rows:
            require(key not in out, 'duplicate health source key')
            out[key] = value
        return out
    return json.loads(raw, object_pairs_hook=pairs)


def read(path):
    path = Path(path).absolute()
    require(not any(p.is_symlink() for p in (path, *path.parents)), 'redirected health observation source')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, 'unique regular health input required')
        raw = stream.read()
        after = os.fstat(stream.fileno())
        now = path.stat(follow_symlinks=False)
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        require(len(raw) == after.st_size and all(getattr(before, k) == getattr(after, k) == getattr(now, k)
                for k in fields), 'health input changed during complete read')
        return raw


def captures(raw):
    data = unique(raw)
    require(data['schema'] == 'hepta.runtime.combined259.original-health-captures.v1',
            'health capture container schema differs')
    require(data['source_index_sha256'] == '1e251b9e02aa8ee56e7cc5fbaea63582e70cb02c775377eda7740051cf5c9891'
            and data['original_bytes_synthesized'] is False, 'original capture provenance differs')
    rows = data['files']
    require(type(rows) is list and len(rows) == 4 and all(type(r) is dict for r in rows),
            'four complete original captures required')
    require([r['name'] for r in rows] == sorted(EXPECTED), 'original capture path domain differs')
    out = {}
    for row in rows:
        count, digest = EXPECTED[row['name']]
        require(row['bytes'] == count and row['sha256'] == digest, 'original capture identity differs')
        require(type(row['gzip_base64']) is str and len(row['gzip_base64']) <= 4 * (count + 1024),
                'compressed original capture exceeds its complete bound')
        packed = base64.b64decode(row['gzip_base64'], validate=True)
        require(pin(packed) == dict(bytes=row['gzip_bytes'], sha256=row['gzip_sha256']),
                'complete compressed capture identity differs')
        decoder = zlib.decompressobj(31)
        value = decoder.decompress(packed, count + 1)
        require(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail
                and pin(value) == dict(bytes=count, sha256=digest), 'complete original capture bytes differ')
        out[row['name']] = value
    parameters = [unique(line) for line in out['qualification/params/reference.stdin.jsonl'].splitlines()]
    replies = [unique(line) for line in out['qualification/params/reference.stdout.jsonl'].splitlines()]
    require(len(parameters) == len(replies) == 1029, 'complete original parameter capture domain differs')
    values_in = [unique(line) for line in out['qualification/value/reference.stdin.jsonl'].splitlines()]
    values_out = [unique(line) for line in out['qualification/value/reference.stdout.jsonl'].splitlines()]
    require(len(values_in) == len(values_out) == 3064, 'complete original value capture domain differs')
    templates = {(q['platform'], q['status']) for q in values_in if q['host'] == ''}
    require(len(templates) == 10, 'ten complete original platform/status templates required')
    return out


def expected_cases(transport):
    require(transport in ('controlled', 'openssh'), 'unknown original health transport')
    probes = ['healthy', 'stderr', 'empty', 'banner', 'long', 'binary', 'nonzero', 'signal', 'infinite', 'timeout']
    if transport == 'openssh':
        probes = ['healthy']
    names = ['probe-' + n for n in probes]
    names += ['configured-macos-without-execution-or-path-permission', 'only-configured-name-is-authority',
              'installed-config-retained-after-disk-change']
    if transport == 'controlled':
        names += ['all1029-original-parameter-captures',
                  'two-independent-futures-ping-and-notification-retains-work-discards-response']
    names += ['normal-eof-releases-both-installed-locks']
    if transport == 'controlled':
        names += ['real-exec-path-failure-redacted', 'caller-eof-drops-live-health-future']
    return names


def admit_result(value, transport):
    require(value['schema'] == 'hepta.runtime.combined259.public-host-health.business.v2'
            and value['status'] == 'PASS' and value['transport'] == transport,
            'original complete health body did not pass')
    require(value['actual_default_public_entrypoint'] is True and value['original_full_runtime_rerun'] is False
            and value['whole_runtime_replaced'] is False and value['old_path_removed'] is False,
            'original health evidence scope differs')
    require(value['original_captures'] == {name: p[1] for name, p in EXPECTED.items()},
            'actual original health captures differ')
    rows = value['cases']
    require([r['name'] for r in rows] == expected_cases(transport)
            and all(r['passed'] is True for r in rows), 'complete original health case sequence differs')
    controlled = transport == 'controlled'
    require(value['controlled_public_qualified'] is controlled
            and value['actual_openssh_qualified'] is (not controlled)
            and value['public_route_qualified'] is (not controlled),
            'original controlled/OpenSSH qualification scope differs')
    require(value['actual_public_processes'] == (3 if controlled else 1)
            and value['actual_ssh_attempts'] == (15 if controlled else 3),
            'complete original public process/SSH domain differs')
    if controlled:
        row = next(r for r in rows if r['name'] == 'all1029-original-parameter-captures')
        require(row['actual_public_requests'] == 1029 and row['ssh_attempts'] == 0
                and row['typed_refusals'] + row['accepted_then_unknown_host'] == 1029,
                'all original typed/unknown parameter cases must execute without SSH')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'build', 'output', 'reference-python'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('subject-sha', 'observer-sha', 'event-sha', 'invocation'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--transport', choices=('controlled', 'openssh'), required=True)
    args = parser.parse_args()
    require(all(re.fullmatch('[0-9a-f]{40}', s) for s in (args.subject_sha, args.observer_sha, args.event_sha))
            and re.fullmatch('[0-9]+-[0-9]+', args.invocation), 'exact actual source/invocation identities required')
    require(sys.flags.isolated == 1 and sys.flags.dont_write_bytecode == 1 and sys.flags.optimize == 0,
            'isolated original interpreter with assertions required')
    require(sys.implementation.name == 'cpython' and tuple(sys.version_info) == (3, 14, 4, 'final', 0)
            and platform.system() == 'Linux' and platform.machine() == 'x86_64' and os.geteuid() != 0,
            'original CPython 3.14.4 and unprivileged Linux x86-64 required')
    source, build = args.source.resolve(strict=True), args.build.resolve(strict=True)
    driver_raw = read(source / DRIVER)
    require(pin(driver_raw) == DRIVER_PIN, 'complete admitted business observation support differs')
    support = types.ModuleType('combined259_health_observation_support_v1')
    support.__file__ = str(source / DRIVER)
    exec(compile(driver_raw, support.__file__, 'exec'), support.__dict__)
    reference = args.reference_python.absolute()
    require(reference == support.CANONICAL_PYTHON and Path(sys.executable).absolute() == reference
            and reference.resolve(strict=True) == reference, 'canonical original interpreter required')
    output = args.output.absolute()
    require(not os.path.lexists(output) and not any(p.is_symlink() for p in output.parents)
            and not any(a.is_relative_to(b) or b.is_relative_to(a)
                        for a, b in ((output, source), (output, build))),
            'fresh health output must be independent of both immutable inputs')
    output.mkdir(parents=True, exist_ok=False)
    (output / 'admissions').mkdir()
    os.environ['HIA_COMBINED259_ADMISSION_DIR'] = str(output / 'admissions')
    started = time.monotonic()
    report = dict(schema='hepta.runtime.combined259.original-health-observation.v1', status='RUNNING',
                  transport=args.transport, subject_commit=args.subject_sha, observer_commit=args.observer_sha,
                  event_commit=args.event_sha, invocation=args.invocation, phase='source_identity',
                  whole_runtime_replaced=False, old_path_removed=False, historical_pass_transferred=False,
                  original_business_bodies_changed=False, original_inner_deadlines_changed=False,
                  aggregate_process_timeout_added=False, generic_ssh_lifecycle_qualified=False)

    def save():
        report['elapsed_seconds'] = time.monotonic() - started
        support.write(output / 'RESULT.json', report)

    save()
    try:
        require(support.git(source, 'HEAD') == args.subject_sha, 'actual subject checkout differs')
        report['subject_tree'] = support.git(source, 'HEAD^{tree}')
        source_names = [support.BINDING_PATH, support.AUTHOR_PATH, support.ADMISSION_PATH, DRIVER, CAPTURES, BODY, SESSION]
        sources_before = {name: read(source / name) for name in source_names}
        original_files = captures(sources_before[CAPTURES])
        for name, raw in original_files.items():
            path = output / 'original-captures' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as stream:
                os.fchmod(stream.fileno(), 0o644)
                stream.write(raw)
        producer_raw = read(build / 'RESULT.json')
        producer = unique(producer_raw)
        support.require_build_identity(producer, args.subject_sha, args.observer_sha, args.event_sha, args.invocation)
        require(producer['subject_tree'] == report['subject_tree']
                and producer['source_binding'] == pin(sources_before[support.BINDING_PATH]),
                'complete actual producer source identity differs')
        normal_raw, admission_raw = read(build / 'native-build/BUILD.json'), read(build / 'ADMISSION.json')
        require(pin(normal_raw) == producer['normal_build_report']
                and pin(admission_raw) == producer['actual_build_admission'], 'complete producer reports differ')
        normal = unique(normal_raw)
        manifest = Path(normal['manifest']).absolute()
        require(manifest.is_relative_to(build) and manifest.resolve(strict=True) == manifest,
                'actual manifest escaped the original construction')
        manifest_raw = read(manifest)
        interpreter_raw = read(reference)
        require(pin(manifest_raw)['sha256'] == normal['manifest_sha256'], 'complete actual manifest differs')
        require(pin(sources_before[support.ADMISSION_PATH]) == dict(bytes=support.ADMISSION_BYTES,
                sha256=support.ADMISSION_SHA256), 'complete admitted graph reader differs')
        sys.path.insert(0, str(source / 'scripts'))
        admission = support.module('combined259_health_admission_v1', source / support.ADMISSION_PATH)
        author = support.module('combined259_health_business_author_v2', source / support.AUTHOR_PATH)
        outputs, reproduction = author.produce(source, compare=True)
        before = admission.admit_build(source, manifest)
        require(before['elf'] == producer['actual_public_binary_pin']
                and before['elf_path'] == producer['actual_public_binary']
                and before['source_binding_sha256'] == producer['source_binding']['sha256'],
                'public executable differs from this invocation fresh construction')
        report.update(source_binding=producer['source_binding'], producer=pin(producer_raw),
                      producer_invocation=producer['invocation'], manifest=pin(manifest_raw),
                      exact_public_binary=before['elf'], original_captures={n: pin(v) for n, v in original_files.items()},
                      original_parameters=1029, original_value_records=3064, original_templates=10,
                      interpreter=dict(path=str(reference), version=sys.version, **pin(interpreter_raw)))
        report['source_reproduction_before'] = support.write(output / 'SOURCE_REPRODUCTION_BEFORE.json', reproduction)
        report['admission_before'] = support.write(output / 'ADMISSION_BEFORE.json', before)
        (output / 'PRODUCER.json').write_bytes(producer_raw)
        (output / 'driver.py').write_bytes(read(Path(__file__)))
        command = [str(reference), '-I', '-B', str(source / BODY), '--source', str(source),
                   '--manifest', str(manifest), '--original-package', str(output / 'original-captures'),
                   '--session-source', str(source / SESSION), '--transport', args.transport,
                   '--output', str(output / 'business')]
        report.update(phase='original_complete_health_body', process=dict(argv=command, status='RUNNING',
                                                                         process_timeout_added=False))
        save()
        began = time.monotonic()
        with (output / 'business.stdout').open('xb') as stdout, (output / 'business.stderr').open('xb') as stderr:
            done = subprocess.run(command, cwd=source, stdin=subprocess.DEVNULL,
                                  stdout=stdout, stderr=stderr, check=False)
        report['process'].update(returncode=done.returncode, elapsed_seconds=time.monotonic() - began,
                                 stdout=pin(read(output / 'business.stdout')),
                                 stderr=pin(read(output / 'business.stderr')))
        save()
        require(done.returncode == 0, 'original complete health process failed; full streams retained')
        result_raw = read(output / 'business/EVIDENCE.json')
        result = unique(result_raw)
        admit_result(result, args.transport)
        require(result['elf'] == before['elf'] and result['manifest'] == pin(manifest_raw)
                and result['source_binding'] == producer['source_binding']['sha256'],
                'actual health body admitted a different graph')
        report['process'].update(status='PASS', evidence=pin(result_raw), cases=len(result['cases']))
        outputs_after, reproduction_after = author.produce(source, compare=True)
        after = admission.admit_build(source, manifest)
        require(outputs_after == outputs and reproduction_after == reproduction and after == before,
                'complete original source inverse or public native graph changed')
        require(all(read(source / n) == v for n, v in sources_before.items())
                and read(source / DRIVER) == driver_raw
                and read(build / 'RESULT.json') == producer_raw and read(build / 'native-build/BUILD.json') == normal_raw
                and read(build / 'ADMISSION.json') == admission_raw and read(manifest) == manifest_raw
                and read(reference) == interpreter_raw and support.git(source, 'HEAD') == args.subject_sha,
                'complete original observation input changed during execution')
        require(all(read(output / 'original-captures' / n) == v for n, v in original_files.items()),
                'restored original health capture changed during execution')
        report['source_reproduction_after'] = support.write(output / 'SOURCE_REPRODUCTION_AFTER.json', reproduction_after)
        report['admission_after'] = support.write(output / 'ADMISSION_AFTER.json', after)
        report.update(status='COMBINED259_ORIGINAL_HEALTH_PASS', phase='complete',
                      complete_business_source_inverse=True, complete_business_ast_equal=True,
                      complete_original_health_transport_executed=True)
        save()
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        support.write(output / 'FAILURE.json', dict(error=repr(error), traceback=traceback.format_exc()))
        save()
        raise
    print(json.dumps({k: report[k] for k in ('status', 'transport', 'subject_commit', 'producer_invocation')},
                     sort_keys=True))


if __name__ == '__main__':
    main()
