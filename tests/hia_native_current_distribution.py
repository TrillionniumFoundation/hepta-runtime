#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Admit the explicit current thirteen-file F/D delivery without historical fallback.

The historical add-only distribution reader remains a separate default domain.
This profile binds the reviewed Runtime tuple, complete F/D bytes and both current
manifests before staging the original eight bootstrap entries and native sources.
Transport admission does not qualify a frontend, compiler, Worker or installation.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess


SPEC = importlib.util.spec_from_file_location(
    'current_profile_legacy_distribution', Path(__file__).with_name('hia_native_bootstrap_distribution.py'))
legacy = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(legacy)
custody = legacy.custody
PREFIX, ROOT_NAMES, ENTRY, MIB = legacy.PREFIX, legacy.ROOT_NAMES, legacy.ENTRY, legacy.MIB
checked_file = legacy.checked_file
PROFILE = 'current-pinned13-v1'
LEGACY_PROFILE = 'historical-add-only-v1'
FRONTEND = 'native/frontend/linux-x86_64'
DRIVER_SOURCE = 'examples/hia_bootstrap/cold_qualification_driver.hepta'
COMMON_TUPLE = '.github/hia-common-source-tuple.json'


def pin(raw):
    return {'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}


def git_bytes(root, *args):
    return subprocess.check_output(['git', '--no-replace-objects', '-C', str(root), *args],
        stderr=subprocess.PIPE, timeout=30,
        env={'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C',
             'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null'})


def committed_module(runtime, expected, name, label):
    raw = custody.ordinary_bytes(runtime / name, MIB)
    custody.require(raw == git_bytes(runtime, 'show', expected + ':' + name),
                    'current admission code differs from the selected Runtime: ' + name)
    namespace = {'__name__': label, '__file__': str(runtime / name)}
    exec(compile(raw, str(runtime / name), 'exec'), namespace)
    return namespace, pin(raw)


def current_tuple(runtime, expected_runtime, *, allow_hold=False):
    runtime = Path(runtime).absolute()
    custody.require(runtime.resolve(strict=True) == runtime
        and runtime == Path(__file__).resolve().parents[1],
        'current distribution observer must belong to its selected ordinary Runtime root')
    identity = custody.source_identity(runtime, expected_runtime)
    current, current_code = committed_module(runtime, expected_runtime,
        '.github/scripts/hia_current_native_ci.py', 'bound_current_native_tuple')
    common, common_code = committed_module(runtime, expected_runtime,
        '.github/scripts/hia_common_candidate.py', 'bound_common_native_tuple')
    files = {}
    def committed(name, maximum):
        actual, raw = current['read_file'](runtime / name, maximum)
        custody.require(actual['mode'] == 0o644
            and raw == git_bytes(runtime, 'show', expected_runtime + ':' + name),
            'current Runtime binding differs from its actual commit: ' + name)
        files[name] = actual
        return raw
    own_name = 'tests/hia_native_current_distribution.py'
    committed(own_name, MIB)
    value = current['resolve_tuple'](current['strict_json'](
        committed(current['TUPLE_PATH'], 65536)), expected_runtime)
    current['validate_tuple'](value, allow_hold=allow_hold)
    common_value = common['contract'](committed(COMMON_TUPLE, 65536))
    custody.require(common_value['current'] == {
        'hepta_source': {'commit': value['hepta_source'], 'tree': value['hepta_source_tree'],
                         'catalog_sha256': value['hepta_catalog']['sha256']},
        'bootstrap_distribution': None if value['hepta_distribution'] is None else {
                                  'commit': value['hepta_distribution'],
                                  'tree': value['hepta_distribution_tree'],
                                  'parent': value['hepta_source']}},
        'common and current native tuples must name the identical reviewed F/D/catalog')
    catalog = committed('src/mcp/hia_tool_catalog.json', MIB)
    custody.require(pin(catalog) == value['runtime_catalog'], 'current Runtime catalog differs')
    custody.require(custody.source_identity(runtime, expected_runtime) == identity,
                    'Runtime identity changed during current tuple admission')
    return current, common, value, common_value, identity, files, {
        'current_reader': current_code, 'common_selector': common_code}, catalog


def source_manifest(rows):
    result = bytearray(b'HIASXM01' + struct.pack('<3Q', len(rows), 1, 0))
    for name, row in sorted(rows.items()):
        legacy.relative_name(name)
        raw_name = name.encode('ascii')
        result += struct.pack('<2Q', len(raw_name), row['bytes'])
        result += bytes.fromhex(row['sha256']) + raw_name
    return bytes(result)


def exact_directory(root, names):
    files, directories = set(), set()
    for path in root.rglob('*'):
        custody.require(not path.is_symlink(), 'current distribution contains a symbolic link')
        name = path.relative_to(root).as_posix()
        (directories if path.is_dir() else files).add(name)
    expected_directories = {p.as_posix() for name in names for p in Path(name).parents if p != Path('.')}
    custody.require(files == set(names) and directories == expected_directories,
                    'current distribution has missing or undeclared physical paths')


def admit_current_distribution(hepta, distribution, expected_source, expected_distribution,
                               *, runtime, expected_runtime):
    hepta, distribution = Path(hepta).absolute(), Path(distribution).absolute()
    runtime = Path(runtime).absolute()
    current, _, value, common_value, runtime_identity, runtime_files, readers, runtime_catalog = current_tuple(
        runtime, expected_runtime)
    custody.require((expected_source, expected_distribution) == (value['hepta_source'], value['hepta_distribution']),
                    'current profile requires its exact reviewed F/D pair')
    source, source_files = current['complete_source'](hepta, expected_source)
    published, published_files = current['complete_source'](distribution, expected_distribution)
    custody.require(source['tree'] == value['hepta_source_tree']
        and published['tree'] == value['hepta_distribution_tree'], 'current F/D trees differ')
    changes = current['validate_distribution_delta'](distribution, expected_source, expected_distribution)
    outside = lambda files: {name: row for name, row in files.items() if name not in current['DELIVERY']}
    custody.require(outside(source_files) == outside(published_files),
                    'current D changed complete source bytes outside the thirteen derived inputs')
    for row in value['delivery']:
        actual = published_files[row['path']]
        custody.require(all(actual[k] == row[k] for k in ('bytes', 'sha256', 'git_blob'))
            and actual['mode'] == int(row['git_mode'], 8) & 0o777,
            'current delivery bytes or mode differ: ' + row['path'])
    for root, files in ((hepta, source_files), (distribution, published_files)):
        actual, catalog = current['read_file'](root / 'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json', MIB)
        custody.require(actual == files['docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json']
            and catalog == runtime_catalog and pin(catalog) == value['hepta_catalog'],
            'current F/D/Runtime catalogs are not the same complete bytes')

    contract, sources = custody.admit_hepta_source_contract(hepta)
    authority = custody.native_json(custody.ordinary_bytes(hepta / 'docs/HIA_NATIVE_SOURCE_AUTHORITY.json', MIB))
    custody.require(type(authority) is dict and set(authority) == {'schema', 'paths'}
        and authority['schema'] == 'hepta.hia.native-source-authority.v1'
        and type(authority['paths']) is list and 1 <= len(authority['paths']) <= 4096
        and authority['paths'] == sorted(sources) and legacy.REQUIRED_SOURCES <= set(sources)
        and DRIVER_SOURCE in sources, 'current native authority differs from its complete source contract')
    custody.require(type(contract.get('native_cold_qualification')) is dict
        and contract['native_cold_qualification'].get('schema') == 'hepta.hia.selfhost-cold-replay.v2',
        'current distribution requires the exact native cold source contract')
    native_rows = {name: {key: source_files[name][key] for key in ('bytes', 'sha256')} for name in sources}
    custody.require(all(native_rows[name]['sha256'] == digest for name, digest in sources.items()),
                    'native contract does not bind the physical current F bytes')
    total = sum(row['bytes'] for row in native_rows.values())
    custody.require(total <= 2 * 1024 * MIB, 'native source exceeds its original two-GiB staging bound')
    native_manifest = source_manifest(native_rows)
    custody.require(custody.native_file_manifest(native_manifest) == native_rows,
                    'complete native source manifest did not round trip')

    root = distribution / PREFIX
    bootstrap_raw = custody.ordinary_bytes(root / 'manifest.json', MIB)
    bootstrap = custody.native_json(bootstrap_raw)
    custody.require(type(bootstrap) is dict and set(bootstrap) == {
        'construction', 'current_root_derivation', 'executables', 'historical_initial_root_inputs',
        'historical_initial_root_source', 'schema', 'source', 'source_manifest', 'target'}
        and bootstrap['schema'] == 'hepta.hia.native-bootstrap-distribution.v1'
        and bootstrap['target'] == 'linux-x86_64'
        and bootstrap['source'] == {'repository': 'TrillionniumFoundation/Hepta',
                                   'commit': expected_source, 'tree': source['tree']},
        'current bootstrap manifest does not bind its exact F/source schema')
    custody.require(bootstrap['source_manifest'] == pin(native_manifest),
                    'current bootstrap manifest differs from the entire physical native source')
    executables = bootstrap['executables']
    custody.require(type(executables) is dict and set(executables) == {*ROOT_NAMES, ENTRY},
                    'current bootstrap must bind exactly the original seven roots and entry')
    for name, row in executables.items():
        custody.require(row.get('path') == 'bin/' + name, 'current bootstrap executable path differs')
        raw = checked_file(root, row['path'], row, MIB if name == ENTRY else 64 * MIB, executable=True)
        custody.require(pin(raw) == {key: published_files[PREFIX + '/' + row['path']][key] for key in ('bytes', 'sha256')},
                        'current bootstrap bytes changed after complete Git admission')
    derivation = bootstrap['current_root_derivation']
    custody.require(type(derivation) is dict and derivation.get('name') == 'hia-cold-qualification-driver'
        and derivation.get('source_path') == DRIVER_SOURCE and derivation.get('source') == native_rows[DRIVER_SOURCE]
        and derivation.get('product') == {k: executables['hia-cold-qualification-driver'][k] for k in ('bytes', 'sha256')}
        and derivation.get('whole_cold_qualification_claimed') is False,
        'current driver derivation names different source or product bytes')

    front_root = distribution / FRONTEND
    front_raw = custody.ordinary_bytes(front_root / 'manifest.json', MIB)
    front = custody.native_json(front_raw)
    custody.require(type(front) is dict and front.get('schema') == 'hepta.hia.native-distribution-frontend.v1'
        and front.get('target') == 'linux-x86_64'
        and front.get('whole_cold_qualified') is False and front.get('whole_native_distribution_qualified') is False,
        'current frontend metadata belongs to a different qualification domain')
    custody.require(front.get('bootstrap') == {'manifest': pin(bootstrap_raw),
        'executables': {name: {key: row[key] for key in ('bytes', 'sha256')} for name, row in executables.items()}},
        'frontend does not bind the complete actual bootstrap manifest and all eight entries')
    front_tools = front.get('executables')
    custody.require(type(front_tools) is dict and set(front_tools) == {'hia-native-distribution', 'hia-subprocess-wheel'},
                    'current frontend executable inventory differs')
    front_bytes = {}
    for name, row in front_tools.items():
        custody.require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256', 'mode'}
            and row['path'] == 'bin/' + name and type(row['mode']) is int and row['mode'] == 0o500,
            'current frontend executable path or private installed mode differs')
        front_bytes[name] = checked_file(front_root, row['path'], {k: row[k] for k in ('path', 'bytes', 'sha256')},
                                         64 * MIB, executable=True)
    manifest_row = front.get('source_manifest')
    custody.require(type(manifest_row) is dict and set(manifest_row) == {'path', 'bytes', 'sha256'}
        and manifest_row['path'] == 'sources.hiasxm', 'current frontend source table path differs')
    front_source_raw = checked_file(front_root, 'sources.hiasxm',
        {k: manifest_row[k] for k in ('bytes', 'sha256')}, MIB)
    front_sources = custody.native_file_manifest(front_source_raw)
    custody.require(front_sources == front.get('native_sources') and set(front_sources) <= set(native_rows)
        and all(row == native_rows[name] for name, row in front_sources.items()),
        'current frontend source table differs from complete F native source bytes')
    order = [*ROOT_NAMES, ENTRY, 'hia-subprocess-wheel']
    hashes = [executables[name]['sha256'] for name in order[:-1]] + [front_tools[order[-1]]['sha256']]
    custody.require(front.get('entry_binding') == {'order': order, 'sha256': hashes, 'table_offset': 832}
        and front_bytes['hia-native-distribution'][832:832 + 32 * len(order)] == b''.join(bytes.fromhex(x) for x in hashes),
        'actual frontend image does not contain the exact reviewed nine-entry binding table')
    for prefix in (PREFIX, FRONTEND):
        exact_directory(distribution / prefix,
            {name[len(prefix)+1:] for name in published_files if name.startswith(prefix + '/')})
    source_after, source_files_after = current['complete_source'](hepta, expected_source)
    distribution_after, distribution_files_after = current['complete_source'](distribution, expected_distribution)
    custody.require((source_after, source_files_after, distribution_after, distribution_files_after)
        == (source, source_files, published, published_files), 'current complete F/D sources changed during admission')
    following = current_tuple(runtime, expected_runtime)
    custody.require(following[2:6] == (value, common_value, runtime_identity, runtime_files)
        and following[6] == readers and following[7] == runtime_catalog, 'current Runtime tuple changed during admission')
    historical = sorted(name[len(PREFIX)+1:] for name in published_files if name.startswith(PREFIX + '/')
        and name != PREFIX + '/manifest.json' and not name.startswith(PREFIX + '/bin/'))
    binding = {'source': {'commit': expected_source, 'tree': source['tree']},
        'distribution': {'commit': expected_distribution, 'tree': published['tree']},
        'manifest_sha256': sha256(bootstrap_raw).hexdigest(), 'manifest_bytes': len(bootstrap_raw),
        'native_source_count': len(sources), 'native_source_bytes': total,
        'source_manifest_sha256': sha256(custody.encoded(sources)).hexdigest(),
        'executables': executables, 'evidence': {}, 'admission_profile': PROFILE,
        'current_custody': {'runtime': runtime_identity, 'runtime_binding_files': runtime_files,
            'readers': readers, 'tuple': value, 'source_complete': source, 'distribution_complete': published,
            'changes': changes, 'native_source_manifest': pin(native_manifest),
            'frontend_manifest': pin(front_raw), 'frontend_source_manifest': pin(front_source_raw),
            'retained_historical_bootstrap_members': historical,
            'historical_qualification_inherited': False, 'frontend_executed': False,
            'whole_cold_qualified': False, 'installed_qualified': False}}
    return binding, sources

def stage_current_distribution(hepta, distribution, expected_source, expected_distribution, output, *, runtime, expected_runtime):
    binding, sources = admit_current_distribution(hepta, distribution, expected_source, expected_distribution, runtime=runtime, expected_runtime=expected_runtime)
    custody.require(not output.exists() and not any(path.is_symlink() for path in (output, *output.parents)),
                    "bootstrap staging requires a fresh ordinary output path")
    output.mkdir(mode=0o700)
    (output / "bootstrap").mkdir(mode=0o700)
    (output / "source").mkdir(mode=0o700)
    for name, row in binding["executables"].items():
        maximum = MIB if name == ENTRY else 64 * MIB
        raw = checked_file(distribution / PREFIX, row["path"], row, maximum, executable=True)
        target = output / ENTRY if name == ENTRY else output / "bootstrap" / name
        target.write_bytes(raw)
        target.chmod(0o500)
        custody.require(sha256(custody.ordinary_bytes(target, maximum)).hexdigest() == row["sha256"],
                        "staged bootstrap executable differs from its captured bytes")
    for name, pin in sources.items():
        raw = custody.ordinary_bytes(hepta / name, 64 * MIB, allow_empty=True)
        custody.require(sha256(raw).hexdigest() == pin, "native source changed while staging: " + name)
        target = output / "source" / name
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        target.write_bytes(raw)
        target.chmod(0o400)
        custody.require(sha256(custody.ordinary_bytes(target, 64 * MIB, allow_empty=True)).hexdigest() == pin,
                        "staged native source differs from its captured bytes")
    following, following_sources = admit_current_distribution(hepta, distribution, expected_source, expected_distribution, runtime=runtime, expected_runtime=expected_runtime)
    custody.require(following == binding and following_sources == sources,
                    "bootstrap distribution or frozen source changed while staging")
    return {**binding, "staged": {"source": str(output / "source"), "bootstrap": str(output / "bootstrap"),
                                 "entry": str(output / ENTRY)}}


def admit_staged_current_distribution(hepta, distribution, expected_source, expected_distribution, output, *, runtime, expected_runtime):
    """Re-admit actual staged bytes from F/D, never from a self-reported receipt."""
    binding, sources = admit_current_distribution(hepta, distribution, expected_source, expected_distribution, runtime=runtime, expected_runtime=expected_runtime)
    output = Path(output).absolute()
    custody.require(not any(path.is_symlink() for path in (output, *output.parents)) and output.is_dir(),
                    "native bootstrap staging must remain an ordinary directory")
    expected = {ENTRY, *("bootstrap/" + name for name in ROOT_NAMES),
                *("source/" + name for name in sources)}
    actual_files, actual_directories = set(), set()
    for path in output.rglob("*"):
        custody.require(not path.is_symlink(), "native bootstrap staging contains a symbolic link")
        relative = path.relative_to(output).as_posix()
        (actual_directories if path.is_dir() else actual_files).add(relative)
    directories = {parent.as_posix() for name in expected for parent in Path(name).parents
                   if parent != Path(".")}
    custody.require(actual_files == expected and actual_directories == directories,
                    "native bootstrap staging has missing or undeclared paths")
    for name, row in binding["executables"].items():
        path = output / ENTRY if name == ENTRY else output / "bootstrap" / name
        raw = custody.ordinary_bytes(path, MIB if name == ENTRY else 64 * MIB)
        custody.require(len(raw) == row["bytes"] and sha256(raw).hexdigest() == row["sha256"]
                        and path.stat().st_mode & 0o7777 == 0o500,
                        "staged native executable differs from its admitted distribution: " + name)
    for name, pin in sources.items():
        path = output / "source" / name
        raw = custody.ordinary_bytes(path, 64 * MIB, allow_empty=True)
        custody.require(sha256(raw).hexdigest() == pin and path.stat().st_mode & 0o7777 == 0o400,
                        "staged native source differs from its frozen source: " + name)
    return {**binding, "staged": {"source": str(output / "source"), "bootstrap": str(output / "bootstrap"),
                                 "entry": str(output / ENTRY)}}, sources


def select_profile(args):
    current, common, value, common_value, identity, files, readers, _ = current_tuple(
        args.runtime_source, args.expected_runtime_source, allow_hold=True)
    _, admission_raw = current['read_file'](Path(args.selection).absolute(), MIB)
    admission = current['strict_json'](admission_raw)
    custody.require(admission.get('status') == 'ADMITTED' and admission.get('runtime_source') == identity
        and admission.get('tuple_contract_sha256') == files[COMMON_TUPLE]['sha256']
        and admission.get('runtime_catalog_sha256') == value['runtime_catalog']['sha256']
        and admission.get('qualification_executed') is False, 'profile requires this Runtime original tuple admission')
    selection = admission['selection']
    source, distribution = selection['hepta_source'], selection['bootstrap_distribution']
    custody.require(type(distribution) is dict and selection == common['select_tuple'](common_value,
        admission['trigger_event'], source['commit'], distribution['commit']),
        'selected profile differs from the original trigger and exact F/D selection')
    pair = source['commit'], distribution['commit']
    profile = PROFILE if pair == (value['hepta_source'], value['hepta_distribution']) else LEGACY_PROFILE
    custody.require(profile == PROFILE or (admission['trigger_event'] == 'workflow_dispatch'
        and selection['classification'] in {'historical_reference', 'explicit_manual_tuple'}),
        'automatic current qualification cannot fall back to a historical profile')
    report = {'schema': 'hepta.runtime.common-distribution-profile.v1', 'status': 'PROFILE_SELECTED_NOT_QUALIFIED',
        'profile': profile, 'runtime_source': identity, 'source_tuple_admission': pin(admission_raw),
        'selection': selection, 'current_tuple': value, 'binding_files': files, 'readers': readers,
        'qualification_executed': False, 'installed_qualified': False}
    path = Path(args.output).absolute()
    custody.require(not path.exists() and path.parent.is_dir()
        and not any(p.is_symlink() for p in (path, *path.parents)), 'new ordinary profile report required')
    raw = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode()
    with path.open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    custody.require(custody.ordinary_bytes(path, MIB) == raw, 'profile report readback differs')
    with Path(args.github_env).open('a', encoding='utf-8') as stream:
        stream.write('HIA_BOOTSTRAP_DISTRIBUTION_PROFILE=' + profile + '\n')
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='operation', required=True)
    selected = sub.add_parser('select')
    for name in ('runtime-source', 'expected-runtime-source', 'selection', 'output', 'github-env'):
        selected.add_argument('--' + name, required=True)
    args = parser.parse_args(argv)
    return select_profile(args)


if __name__ == '__main__':
    raise SystemExit(main())
