"""Replay the complete cd85 Read authors without selecting a native profile.

Both modes execute the captured request and business authors, then partition
both complete schemas with the existing explicit four-part implementation.
--write freezes only outputs actually reproduced by these authors. --check
reproduces them again and never changes a checked-in source or pin file.
The implementation baseline, retained extensions and this author are separate
source domains; no a9 native receipt is admitted by this program.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time
ROOT = _package_context.current().core_root
if __package__ in (None, ''):
    sys.path.insert(0, str(ROOT))
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
from experiments.hia_native_worker_read_declared_v1 import current_profile as profile
HERE = Path(__file__).resolve().parent
SCHEMA = 'hepta.hia.declared-native-read-generated-sources.v1'
UNION_TREE = 'faeef7be357e82266abcccf92058d463ad46eb5e'
UNION_FILES = 4765
RETAINED_COMMITS = ()
SOURCE_NAMES = ('__init__.py', 'current_profile.py', 'CURRENT_CORE_PINS.json', 'CURRENT_REQUEST_SOURCE_PINS.json', 'RETAINED_SOURCE_PINS.json', 'current_request_author.py', 'current_business_author.py', 'refresh_sources.py')
SOURCE_TIMEOUT = 180.0
STREAM_LIMIT = 1 << 20
require, canonical = (profile.require, profile.canonical)

def read_json(path):
    raw = admission.read_regular(path)
    value = json.loads(raw, object_pairs_hook=admission.unique_object)
    require(canonical(value) == raw, 'source JSON is not canonical')
    return (value, raw)

def admit_union(baseline, retained):
    profile.admit_manifest(baseline)
    require(type(retained) is dict and set(retained) == {'schema', 'core', 'retained_commits', 'union_tree', 'source_files', 'retained_files', 'native_qualification_inherited', 'historical_full_worker_authority_selected'}, 'closed retained source fields required')
    require(retained['schema'] == 'hepta.hia.declared-native-read-retained-source-union.v1' and retained['core'] == profile.CORE and (retained['union_tree'] == UNION_TREE) and (retained['retained_commits'] == list(RETAINED_COMMITS)) and (type(retained['source_files']) is int) and (retained['source_files'] == UNION_FILES) and (type(retained['retained_files']) is dict) and (len(retained['retained_files']) == 0) and (retained['native_qualification_inherited'] is False) and (retained['historical_full_worker_authority_selected'] is False), 'not the exact retained source union')
    require(not set(baseline['core_files']).intersection(retained['retained_files']), 'retained sources override current Core')
    rows = dict(sorted({**baseline['core_files'], **retained['retained_files']}.items()))
    require(len(rows) == UNION_FILES and profile.git_tree(rows) == UNION_TREE, 'complete current and retained union differs')
    return rows

def input_snapshot():
    baseline, baseline_raw = profile.load_manifest()
    retained, retained_raw = read_json(HERE / 'RETAINED_SOURCE_PINS.json')
    rows = admit_union(baseline, retained)
    captured = {name: admission.pin(admission.capture(ROOT, name, pin)) for name, pin in rows.items()}
    drivers = {name: admission.pin(admission.read_regular(HERE / name)) for name in SOURCE_NAMES}
    return {'union': captured, 'drivers': drivers, 'core_manifest': admission.pin(baseline_raw), 'retained_manifest': admission.pin(retained_raw)}

def retain_streams(folder, name, out, err, observation):
    failures = []
    for suffix, raw in (('stdout', out), ('stderr', err), ('json', canonical(observation))):
        try:
            with (folder / (name + '.' + suffix)).open('xb') as stream:
                stream.write(raw)
        except BaseException as exc:
            failures.append(exc)
    return failures

def author_child(folder, family, expected=None):
    require(family in ('request', 'business'), 'closed source-author family required')
    script = HERE / ('current_' + family + '_author.py')
    target = folder / family
    argv = _package_context.current().forward_python([sys.executable, '-I', '-B', str(script), '--core-source-root', str(ROOT), '--output', str(target)])
    if expected is not None:
        expected_path = folder / 'expected-business.json'
        with expected_path.open('xb') as stream:
            stream.write(canonical(expected))
        argv += ['--expected-programs', str(expected_path)]
    started = time.monotonic()
    out = err = b''
    primary = None
    temporary_root = folder / (family + '-temporary')
    observation = {'argv': argv, 'timeout_seconds': SOURCE_TIMEOUT, 'source_author_only': True, 'native_target_entries': 0, 'temporary_root': str(temporary_root), 'returncode': None, 'timed_out': False}
    try:
        temporary_root.mkdir(mode=448)
        result = subprocess.run(argv, cwd=folder, env={'PATH': '', 'LC_ALL': 'C.UTF-8', 'PYTHONDONTWRITEBYTECODE': '1', 'TMPDIR': str(temporary_root)}, capture_output=True, timeout=SOURCE_TIMEOUT)
        out, err = (result.stdout, result.stderr)
        observation['returncode'] = result.returncode
        require(len(out) <= STREAM_LIMIT and len(err) <= STREAM_LIMIT, 'source author output exceeded its recorded bound')
        require(result.returncode == 0 and (not err), 'source author failed: ' + family)
        report, _raw = read_json(target / 'REPORT.json')
        require(report.get('core') == profile.CORE and report.get('catalog') == profile.CATALOG and (report.get('complete_core_source_files') == profile.FILES) and (report.get('native_target_entries') == 0) and all((report.get(key) is False for key in profile.FALSE_BOUNDARIES)), 'source author claimed a different domain or qualification')
        return report
    except BaseException as exc:
        primary = exc
        if isinstance(exc, subprocess.TimeoutExpired):
            out, err = (exc.stdout or b'', exc.stderr or b'')
            observation['timed_out'] = True
        raise
    finally:
        observation.update(elapsed_seconds=time.monotonic() - started, stdout=admission.pin(out), stderr=admission.pin(err))
        failures = retain_streams(folder, family + '-author', out, err, observation)
        if failures:
            if primary is not None:
                for failure in failures:
                    primary.add_note('source-author evidence failed: ' + repr(failure))
            else:
                raise admission.SourceRefused('source-author evidence could not be retained') from failures[0]

def generated_files(folder):
    result = {}
    for path in sorted(folder.rglob('*')):
        if path.is_dir():
            require(not path.is_symlink(), 'generated directory is a symbolic link')
            continue
        name = path.relative_to(folder).as_posix()
        if name == 'REPORT.json':
            continue
        admission.relative_parts(name)
        require(name.endswith(('.hepta', '.bin')), 'unexpected generated source output')
        result[name] = admission.pin(admission.read_regular(path))
    return result

def schema_partition(folder, name):
    from hepta.hia_agent_assembly import assemble_program
    from experiments.hia_word64_consumers.word64_partition_binding import partition
    from experiments.hia_native_worker_read_recovery_v1.schema_modules import bind_bodies
    source = admission.read_regular(folder / 'request' / (name + '.hepta'))
    workspace, facts = partition(source, name, 4)
    bound = bind_bodies(assemble_program(source).as_dict(), workspace, facts, name)
    for suffix, raw in (('workspace.json', workspace), ('partition.json', facts)):
        with (folder / (name + '.' + suffix)).open('xb') as stream:
            stream.write(raw)
    return {'source': admission.pin(source), 'parts': 4, 'workspace': admission.pin(workspace), 'partition': admission.pin(facts), 'counts': bound['counts'], 'budgets': bound['budgets'], 'original_function_bodies_changed': False, 'native_graph_executed': False, 'unreachable_functions_removed': False}

def checked_generation(value):
    require(type(value) is dict and value.get('schema') == SCHEMA and (value.get('profile') == profile.PROFILE) and (value.get('core') == profile.CORE) and (value.get('catalog') == profile.CATALOG) and (value.get('union_tree') == UNION_TREE) and (type(value.get('native_target_entries')) is int) and (value['native_target_entries'] == 0) and (value.get('native_qualification_inherited') is False) and all((value.get(key) is False for key in profile.FALSE_BOUNDARIES)), 'not the explicit cd85 source-only generation')
    return value

def refresh(evidence, *, write, expected_generated=None, expected_generated_sha256=None):
    require(type(write) is bool, 'explicit write/check mode required')
    require(sys.flags.isolated and ROOT.resolve(strict=True) == ROOT, 'run the source refresher in its isolated current interpreter')
    evidence = Path(evidence).absolute()
    require(evidence.resolve(strict=False) == evidence and evidence.parent.resolve(strict=True) == evidence.parent and (not _package_context.overlaps_sources(evidence, ROOT)) and (not evidence.exists()) and (not evidence.is_symlink()), 'new evidence directory must be outside source')
    before = input_snapshot()
    require((expected_generated is None) == (expected_generated_sha256 is None) and (not write or expected_generated is None), 'external generated pin is accepted only as independent --check input')
    pins_path = HERE / 'GENERATED_PROGRAMS.json' if expected_generated is None else _package_context.current().output_path(Path(expected_generated).absolute())
    require(not pins_path.is_symlink(), 'generated program pins cannot be a symbolic link')
    old = admission.read_regular(pins_path) if pins_path.exists() else None
    external_custody = None
    if expected_generated is not None:
        external_raw, external_custody = _package_context.regular(pins_path)
        require(type(expected_generated_sha256) is str and len(expected_generated_sha256) == 64 and all((c in '0123456789abcdef' for c in expected_generated_sha256)) and (old is not None) and (external_raw == old) and (admission.pin(old)['sha256'] == expected_generated_sha256), 'external generated pin differs from its independent expected SHA256')
    expected = None
    if not write:
        require(old is not None, 'generated cd85 pins are missing; replay --write first')
        expected = checked_generation(json.loads(old, object_pairs_hook=admission.unique_object))
        require(canonical(expected) == old, 'generated program pins are not canonical')
    evidence.mkdir(mode=448)
    started = time.monotonic()
    request = author_child(evidence, 'request')
    business = author_child(evidence, 'business', None if expected is None else expected['business_programs'])
    partitions = {name: schema_partition(evidence, name) for name in ('agent_schema', 'agent_response_schema')}
    result = {'schema': SCHEMA, 'profile': profile.PROFILE, 'core': profile.CORE, 'catalog': profile.CATALOG, 'union_tree': UNION_TREE, 'complete_core_source_files': profile.FILES, 'retained_source_files': 0, 'source_inputs': before, 'request_programs': request['programs'], 'business_programs': business['programs'], 'schema_partitions': partitions, 'request_outputs': generated_files(evidence / 'request'), 'business_outputs': generated_files(evidence / 'business'), 'request_adaptation': request['request_adaptation'], 'journal_compatibility': business['journal_compatibility'], 'native_target_entries': 0, 'native_qualification_inherited': False, **{key: False for key in profile.FALSE_BOUNDARIES}}
    checked_generation(result)
    require(input_snapshot() == before, 'current or retained sources changed during generation')
    require((admission.read_regular(pins_path) if pins_path.exists() else None) == old, 'generated source pins changed during replay')
    generated = canonical(result)
    with (evidence / 'GENERATED_PROGRAMS.json').open('xb') as stream:
        stream.write(generated)
    if not write:
        require(generated == old, 'actual complete cd85 author outputs differ from frozen pins')
        if expected_generated is not None:
            final_raw, final_custody = _package_context.regular(pins_path)
            require(final_raw == old and final_custody == external_custody, 'independent generated-input custody changed during replay')
    report = {'schema': 'hepta.hia.declared-native-read-source-replay.v1', 'passed': True, 'mode': 'write' if write else 'check', 'core': profile.CORE, 'catalog': profile.CATALOG, 'programs': len(request['programs']) + len(business['programs']), 'schema_partitions': len(partitions), 'generated_pins': admission.pin(generated), 'source_after': True, 'elapsed_seconds': time.monotonic() - started, 'native_target_entries': 0, **{key: False for key in profile.FALSE_BOUNDARIES}}
    with (evidence / 'REPORT.json').open('xb') as stream:
        stream.write(canonical(report))
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--write', action='store_true')
    modes.add_argument('--check', action='store_true')
    parser.add_argument('--evidence', required=True, type=Path)
    parser.add_argument('--expected-generated', type=Path)
    parser.add_argument('--expected-generated-sha256')
    args = parser.parse_args()
    report = refresh(args.evidence, write=args.write, expected_generated=args.expected_generated, expected_generated_sha256=args.expected_generated_sha256)
    print(json.dumps(report, sort_keys=True))
if __name__ == '__main__':
    main()
