#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Capture actual authority evidence after independent complete live admissions.

This preparation does not replace the four original read-only execution gates.
Each of two independent CurrentPublicCompiler contexts generates its ordinary
six-call source packer. No authority business target or Rust oracle is replayed.
The output explicitly records preparation only until separate readers complete.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time
import traceback
import types

HERE = 'authoring/current_authority_g3'
ORIGINAL = 'authoring/current_authority'
REF = 'tests/hia_native/public_authority_ci/owner-reference'
CASE = 'tests/hia_native/caller_owner_export'
CAPSULE_PIN = {'bytes': 20472, 'sha256': 'ec86d3854ed49ff1ac0a81ee66a1c2e8c81cfdbdf0b1b7af4b2ee181a251c293'}


def require(ok, why):
    if not ok: raise ValueError(why)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def module(name, path, raw):
    require(name not in sys.modules, 'captured collector module already loaded: ' + name)
    result = types.ModuleType(name); result.__file__ = str(path)
    sys.modules[name] = result
    try: exec(compile(raw, str(path), 'exec', dont_inherit=True), result.__dict__)
    except BaseException:
        if sys.modules.get(name) is result: del sys.modules[name]
        raise
    return result


def git(root, *args):
    return subprocess.check_output(['/usr/bin/git', '--no-replace-objects', '-C', str(root), *args],
        env=dict(os.environ, GIT_NO_LAZY_FETCH='1', GIT_OPTIONAL_LOCKS='0', GIT_TERMINAL_PROMPT='0'), timeout=30)


def git_capture(root, expected, names, read):
    require(names and all(type(name) is str and name and not Path(name).is_absolute()
        and '..' not in Path(name).parts and Path(name).as_posix() == name for name in names),
        'canonical complete source names required before Git access')
    actual = {'commit': git(root, 'rev-parse', 'HEAD').decode().strip(),
              'tree': git(root, 'rev-parse', 'HEAD^{tree}').decode().strip()}
    require(actual == expected and not git(root, 'status', '--porcelain=v1', '--untracked-files=all'),
            'complete live source identity or clean state differs')
    table = git(root, 'ls-tree', '-rz', 'HEAD', '--', *(':(literal)' + n for n in sorted(names)))
    rows = {}
    for raw in table.split(b'\0'):
        if not raw: continue
        header, name = raw.split(b'\t', 1); mode, kind, blob = header.decode().split(); name = name.decode()
        require(name in names and kind == 'blob' and mode in ('100644', '100755'),
                'captured source Git member differs')
        body = read(root / name)
        info = (root / name).lstat()
        require(stat.S_IMODE(info.st_mode) == (0o755 if mode == '100755' else 0o644)
                and hashlib.sha1(b'blob ' + str(len(body)).encode() + b'\0' + body).hexdigest() == blob,
                'complete live source bytes or mode differ from Git')
        rows[name] = {**pin(body), 'mode': mode, 'git_blob': blob}
    require(set(rows) == set(names), 'complete captured source Git domain differs')
    return {**actual, 'status_porcelain': '', 'files': rows,
            'complete_live_git_source_checked_by_collector': True}


def registered_products(value):
    result = {}
    def visit(value):
        if isinstance(value, dict):
            if 'original_native_manifest' in value:
                row = value['original_native_manifest']
                require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'},
                        'one complete original manifest record required')
                require(row['path'] not in result or result[row['path']] == row,
                        'inconsistent repeated original product registration')
                result[row['path']] = row
            for child in value.values(): visit(child)
        elif isinstance(value, list):
            for child in value: visit(child)
    visit(value)
    return result


def phase_identity(name, report, runtime):
    """Keep the original independent report schemas, including reference."""
    require(name in {'serial', 'packing', 'os', 'clear', 'cache', 'controller', 'reference'},
            'one of the seven actual phase identities is required')
    require(type(report) is dict and 'error' not in report,
            'an independent actual qualification did not complete')
    if name == 'reference':
        require((report['schema'], report['status']) ==
                ('hepta.runtime.current-authority-original-reference.v2',
                 'COMPLETE_ORIGINAL_RUST_DIFFERENTIAL_PASS')
                and report['source_clean_after'] is True
                and report['source']['runtime_source'] == runtime
                and report['source']['input_profile_relation']['current_runtime_source'] == runtime,
                'the historical reference has another actual current source binding')
    else:
        require(report['runtime_source'] == runtime,
                'an actual phase belongs to another Runtime')
    return report


def run(args):
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            'isolated nonoptimized captured collector process required')
    out = args.output.absolute()
    require(out.parent.resolve(strict=True) == out.parent, 'canonical fresh collector parent required')
    out.mkdir(mode=0o700, exist_ok=False)
    report = {'schema': 'hia.current-authority-readonly-preparation.v1', 'status': 'INCOMPLETE',
        'authority_target_calls': 0, 'rust_replays': 0, 'readonly_gates_executed': False,
        'whole_runtime_qualified': False, 'production_activated': False}
    sessions, values = {}, {}
    source_files = {}
    started = time.monotonic()
    try:
        local = Path(__file__).absolute().parent
        capsule_raw = (local / 'readonly_capsule.py').read_bytes()
        require(pin(capsule_raw) == CAPSULE_PIN, 'complete captured capsule implementation differs before execution')
        capsule = module('_current_complete_capture', local / 'readonly_capsule.py', capsule_raw)
        read = lambda path: capsule.regular(path)[0]
        source_files[str(local / 'readonly_capsule.py')] = capsule_raw
        config_raw = read(args.config); config = json.loads(config_raw, object_pairs_hook=capsule.unique)
        require(pin(config_raw)['sha256'] == args.config_sha256, 'complete explicit collection configuration differs')
        require(config['schema'] == 'hia.current-authority-readonly-collection-inputs.v1',
                'explicit current read-only collection profile required')
        source_files[str(Path(__file__).absolute())] = read(Path(__file__).absolute())
        for name, expected in config['collector_sources'].items():
            raw = read(local / name); require(pin(raw) == expected, 'actual complete collector source differs: ' + name)
            source_files[str(local / name)] = raw
        author = Path(config['reader_author']['root'])
        author_expected = {key: config['reader_author'][key] for key in ('commit', 'tree')}
        author_names = set(config['reader_author']['files'])
        author_observation = git_capture(author, author_expected, author_names, read)
        if type(config['reader_author']['files']) is dict:
            require(author_observation['files'] == config['reader_author']['files'], 'selected complete reader author differs')
        else:
            require(config['reader_author']['files'] == sorted(author_names), 'canonical exact reader author file selection required')
        captured_author = {**config['reader_author'], 'files': author_observation['files']}
        author_bytes = {name: read(author / name) for name in author_names}
        session_path = author / HERE / 'reader_session.py'
        session_api = module('_collector_complete_reader_sessions', session_path, author_bytes[HERE + '/reader_session.py'])
        phases = {name: Path(row['directory']) for name, row in config['phases'].items()}
        require(set(phases) == {'serial', 'packing', 'os', 'clear', 'cache', 'controller', 'reference'},
                'all seven independently executed phases required')
        reports = {}
        for name, folder in phases.items():
            raw = read(folder / 'QUALIFICATION.json')
            require(pin(raw) == config['phases'][name]['qualification'], 'complete actual phase report differs: ' + name)
            reports[name] = phase_identity(name, json.loads(raw, object_pairs_hook=capsule.unique),
                                           config['runtime_source'])
        def recheck_sources():
            for path, raw in source_files.items(): require(read(path) == raw, 'actual collector source changed')
            require(read(args.config) == config_raw, 'explicit collector configuration changed')
            require(git_capture(author, author_expected, author_names, read) == author_observation,
                    'complete reader author changed during collection')
        def make_reader(label):
            runtime = Path(config['runtime_roots'][label])
            def factory():
                recheck_sources()
                for short in ('qualify_images', 'qualify_packing', 'qualify_os', 'qualify_clear', 'qualify_cache'):
                    name = ORIGINAL + '/' + short + '.py'
                    module(short, author / name, author_bytes[name])
                support = sys.modules['qualify_images']
                io = module('_collector_io', author / HERE / 'run_os.py', author_bytes[HERE + '/run_os.py'])
                selected = {}
                for short in ('packing_readback', 'packing_semantics', 'serial_readback', 'run_cache', 'cache_cold_members', 'cache_readback'):
                    name = HERE + '/' + short + '.py'
                    selected[short] = module('_collector_' + short, author / name, author_bytes[name])
                public_path = runtime / 'scripts/public_current_member_compiler.py'
                sys.path.insert(0, str(runtime / 'scripts'))
                api = module('public_current_member_compiler', public_path, read(public_path))
                owner = api.CurrentPublicCompiler(runtime, Path(config['hepta_root']), Path(config['cold']),
                    out / (label + '-compiler'),
                    expected_runtime_commit=config['runtime_source']['commit'], expected_runtime_tree=config['runtime_source']['tree'],
                    expected_hepta_commit=config['hepta_source']['commit'], expected_hepta_tree=config['hepta_source']['tree'],
                    compiler_profile=config['compiler_profile'], g3_baseline=Path(config['g3_baseline']),
                    g3_generations=Path(config['g3_generations']))
                require(owner.runtime_tuple == config['runtime_source'] and owner.expected_hepta == config['hepta_source'],
                        'actual independent complete compiler differs')
                require(owner._core.authority['slot_packer']['native_compile_calls'] == 6,
                        'actual original six-entry slot packer source compilation required')
                packing_args = config['phases']['packing']; serial_args = config['phases']['serial']
                states, pairs, selections = [], [], []
                if label == 'serial':
                    evidence = selected['serial_readback'].SerialEvidence(owner, phases['serial'],
                        serial_args['qualification']['sha256'], Path(serial_args['driver']), serial_args['driver_pin']['sha256'],
                        serial_args['producer_commit'], api, selected['packing_readback'])
                    states.append(evidence)
                    labels = ('serial',)
                else:
                    ca = config['phases']['cache']
                    inputs = types.SimpleNamespace(cache=phases['cache'], cache_report_sha256=ca['qualification']['sha256'],
                        cache_driver_report=Path(ca['driver']), cache_driver_report_sha256=ca['driver_pin']['sha256'],
                        cache_producer_commit=ca['producer_commit'], packing=phases['packing'],
                        packing_report_sha256=packing_args['qualification']['sha256'], packing_driver_report=Path(packing_args['driver']),
                        packing_driver_report_sha256=packing_args['driver_pin']['sha256'], packing_producer_commit=packing_args['producer_commit'])
                    evidence = selected['cache_readback'].CacheEvidence(owner, inputs, api, io, support,
                        selected['packing_readback'], selected['packing_semantics'], selected['run_cache'], selected['cache_cold_members'])
                    states.extend((evidence, evidence.packing))
                    labels = ('packing', 'cache', 'os', 'clear', 'controller')
                paired_path = runtime / 'scripts/public_current_paired_audit.py'
                paired = module('_collector_cold_pairs', paired_path, read(paired_path))
                for name in labels:
                    phase = reports[name]; descriptor = phase['compiler_custody']
                    custody_raw = read(descriptor['record']); require(pin(custody_raw) == descriptor['pin'], 'actual custody record differs')
                    custody = json.loads(custody_raw, object_pairs_hook=api.unique)
                    pair = paired.CompilerPair(owner, {'compiler_custody': descriptor, 'compiler_dependency': phase['compiler']},
                        owner._core.profile, owner._core.profile_raw, Path(descriptor['record']).parent,
                        Path(custody['cold_compiler']['report']['path']), types.SimpleNamespace(require=require, identity=pin, unique=api.unique))
                    pairs.append(pair)
                    registrations = registered_products(phase) if name != 'controller' else {}
                    require(len(registrations) == {'serial': 10, 'packing': 10, 'cache': 12, 'os': 2, 'clear': 4, 'controller': 0}[name],
                            'complete original product count differs: ' + name)
                    directories, actual = {}, {}
                    for path, expected in registrations.items():
                        path = Path(path)
                        require(path.name == 'manifest.json' and path.is_relative_to(phases[name] / 'compiler/modules-build'),
                                'registered original product escapes its actual phase')
                        raw = read(path); require(pin(raw) == {k: expected[k] for k in ('bytes','sha256')}, 'registered producer changed')
                        manifest = json.loads(raw, object_pairs_hook=api.unique)
                        require(manifest['producer_path'] == 'cold-b3', 'this complete captured cohort is not cold B3')
                        image = read(path.parent / manifest['image'])
                        actual[str(path)] = pair.admit_inner(manifest, image)
                        rows = {}
                        for member in sorted(path.parent.rglob('*')):
                            if member.is_dir(): require(not member.is_symlink(), 'linked actual product directory')
                            else: rows[member.relative_to(path.parent).as_posix()] = pin(read(member))
                        directories[str(path.parent)] = rows
                    selection = {'schema': 'hia.readonly-captured-cold-products.v1',
                        'runtime_root': str(runtime), 'runtime_source': owner.runtime_tuple,
                        'hepta_root': str(owner.hepta), 'hepta_source': owner.expected_hepta,
                        'runtime_binding': {'path': str(runtime / 'native/runtime_mcp_sources.json'), **pin(owner.binding_raw)},
                        'compiler_profile': {'path': str(runtime / config['compiler_profile']), **pin(owner._core.profile_raw)},
                        'compiler_custody': descriptor, 'complete_producer_directories': directories,
                        'live_complete_lineage_admitted_by_collector': True, 'offline_execution_authority': False,
                        'actual_original_product_readback': actual, 'phase': name}
                    selections.append(selection)
                def snapshot():
                    recheck_sources(); owner._recheck()
                    for state in states: state.recheck()
                    for pair in pairs: pair.recheck()
                    result = {'selections': selections, 'complete_live_current_cold_and_160_source_admission': True,
                        'actual_collector_slot_packer_compile_calls': 6, 'authority_target_calls': 0,
                        'source_binding': pin(owner.binding_raw), 'runtime_root': str(runtime),
                        'runtime_source': owner.runtime_tuple, 'hepta_source': owner.expected_hepta,
                        'actual_admission_descriptor': owner.bootstrap()}
                    if label == 'serial': result['serial_loaded'] = evidence.loaded
                    else:
                        result['cache_composition_manifest'] = str(evidence.composition_manifest)
                        result['cache_modules'] = {name: str(row['manifest']) for name,row in evidence.by_source.items()}
                    return result
                return snapshot
            request = {'schema': 'hia.current-readonly-live-reader-request.v1', 'role': label,
                'runtime_root': str(runtime), 'runtime_source': config['runtime_source'],
                'hepta_source': config['hepta_source'], 'configuration': pin(config_raw),
                'complete_reader_author': author_observation, 'collector_source': pin(source_files[str(Path(__file__).absolute())])}
            session = session_api.ReaderSession(factory, out / (label + '-reader'), request, other_sessions=tuple(sessions.values()))
            sessions[label] = session
            value = session.recheck(); values[label] = value
            return value
        make_reader('serial'); make_reader('packing')
        report['actual_collector_slot_packer_compile_calls'] = 12
        require(shutil.disk_usage(out).free >= 3 << 30, 'three GiB for independent complete readonly copies required')
        collector = capsule.Collector(out / 'capture')
        directories, origin_targets = {}, {}
        def add(path, name):
            path = Path(path).absolute()
            if str(path) in origin_targets:
                require(origin_targets[str(path)] == name, 'one unambiguous copied path per original required')
                return collector.files[name]
            result = collector.add(path, name); origin_targets[str(path)] = name
            return result
        def tree(folder, mapper):
            folder = Path(folder).absolute(); names = []
            require(folder.resolve(strict=True) == folder, 'canonical complete original directory required')
            for path in sorted(folder.rglob('*')):
                require(not path.is_symlink(), 'linked original capture member')
                if path.is_dir(): continue
                name = path.relative_to(folder).as_posix(); add(path, mapper(name)); names.append(name)
            directories[str(folder)] = names
            for name in names:
                parent = (folder / name).parent
                while parent != folder:
                    directories.setdefault(str(parent), []).append((folder / name).relative_to(parent).as_posix())
                    parent = parent.parent
        def map_phase(label, name):
            if name == 'QUALIFICATION.json': return 'reports/' + label + '.json'
            split = name.split('/', 1); top = split[0]; rest = split[1] if len(split) == 2 else ''
            maps = {'serial': {'candidate-source-view': 'source', 'native': 'native', 'legacy': 'legacy'},
                'packing': {'kernel': 'kernel', 'pack': 'packing-buffers'},
                'cache': {'cache': 'build', 'source-view': 'cache-source', 'scope-fixture': 'scope-fixture'},
                'controller': {'controller': 'controller', 'source-view': 'controller-source'},
                'os': {'source-view': 'os-source', 'kernel': 'os/kernel', 'transport': 'os/transport', 'loader-probe': 'os/loader-probe'},
                'clear': {'source': 'clear/source', 'capture': 'clear/capture', 'reader-controls': 'clear/reader-controls'}}
            if top in maps.get(label, {}): return maps[label][top] + ('/' + rest if rest else '')
            for short in ('native','legacy') if label == 'serial' else ('kernel',) if label == 'packing' else ():
                for suffix in ('process.json','stdout','stderr'):
                    if name == short + '.' + suffix: return 'processes/' + short + '-replay.' + ('json' if suffix == 'process.json' else suffix)
            if label == 'cache' and name == 'packer.json': return 'packer.json'
            if label == 'clear' and name == 'READONLY.json': return 'clear/READONLY.json'
            return 'stages/' + label + '/' + name
        for label in ('serial','packing','cache','controller','os','clear'):
            tree(phases[label], lambda name, label=label: map_phase(label, name))
        reference_capture = phases['reference'] / 'capture'
        def reference_name(name):
            if name == 'CAPTURE.json': return 'reference-stage/CAPTURE.original.json'
            if name.startswith('source/'):
                relative = name.removeprefix('source/').removeprefix(REF + '/')
                target = 'source/' + relative
                if target in collector.files and pin(read(reference_capture / name)) != {k:collector.files[target][k] for k in ('bytes','sha256')}:
                    require(relative == CASE + '/native_support.py', 'unreviewed complete reference source collision')
                    return 'retained-reference-source/' + relative
                return target
            return name
        tree(reference_capture, reference_name)
        add(phases['reference']/'QUALIFICATION.json', 'reports/reference.json')
        for label, folder in phases.items():
            for path in sorted(folder.parent.iterdir()):
                if path.is_file(): add(path, 'stage-drivers/' + label + '/' + path.name)
        git_observations = {str(author): author_observation}
        for name in sorted(author_names): add(author / name, 'reader-author/' + name)
        for label, value in values.items():
            runtime = Path(value['runtime_root'])
            binding = json.loads(read(runtime/'native/runtime_mcp_sources.json'), object_pairs_hook=capsule.unique)
            names = set(binding['sources']) | {'native/runtime_mcp_sources.json'}
            git_observations[str(runtime)] = git_capture(runtime, config['runtime_source'], names, read)
            for name in sorted(names): add(runtime / name, 'runtime-source/' + name)
        selections = values['serial']['selections'] + values['packing']['selections']
        for selection in selections:
            custody = json.loads(read(selection['compiler_custody']['record']), object_pairs_hook=capsule.unique)
            hepta = Path(selection['hepta_root'])
            for name in custody['source_manifest']: add(hepta / name, 'compiler-source/' + name)
            row = custody['cold_compiler']['image']
            require(pin(read(row['path'])) == {k:row[k] for k in ('bytes','sha256')}, 'actual selected cold image changed')
            add(Path(row['path']), 'compiler/compiler.image.bin')
        for label in values:
            tree(out / (label + '-compiler'), lambda name, label=label: 'live-admission/' + label + '/' + name)
        for path in sorted(source_files): add(Path(path), 'collector-source/' + Path(path).name)
        add(args.config, 'collector-source/collection-inputs.json')
        # These new records describe existing observations and paths; they are
        # deliberately not represented as a historical execution receipt.
        derived = out / 'derived-indexes'; derived.mkdir(mode=0o700)
        native_modules = dict(values['packing']['cache_modules'])
        native_modules['native/caller_owner_export_packer.hepta'] = native_modules.pop('native/authority_packer.hepta')
        native_index = {'schema':'hia.current-readonly-physical-native-index.v2','execution_receipt':False,
            'manifest': origin_targets[values['packing']['cache_composition_manifest']],
            'modules':{name:origin_targets[path] for name,path in native_modules.items()},
            'actual_kernel_manifest':str(phases['packing']/'candidate-graph.json')}
        original = reports['reference']['original_source']; binary = reports['reference']['actual_original_executable']
        prefix = CASE + '/reference/'
        source_rows = {n[len(prefix):]:r for n,r in original['source_inputs']['files'].items() if n.startswith(prefix)}
        workspace = reference_capture/'original/workspace'
        original_index = {'schema':'hia.current-readonly-physical-original-index.v2','execution_receipt':False,
            'fresh_build':True,'locked':True,'binary_sha256':binary['sha256'],'binary_after_replay_sha256':binary['sha256'],
            'binary_bytes':binary['bytes'],'workspace_sources':{p.relative_to(workspace).as_posix():pin(read(p)) for p in sorted(workspace.rglob('*')) if p.is_file()},
            'reference_sources':source_rows,'original_function_substitution':False,'actual_request_context':True,'observed_stdio_fallback_input':True}
        for name, value in (('native-build.json',native_index),('original-build.json',original_index)):
            path=derived/name; path.write_bytes(encoded(value));path.chmod(0o600);add(path,name)
        metadata = {'schema':'hia.current-authority-offline-source.v1','runtime_source':config['runtime_source'],
            'hepta_source':config['hepta_source'],'phases':config['phases'],'reader_author':captured_author,
            'semantic_reader_author':captured_author,'collector_sources':config['collector_sources'],
            'cold_product_selections':selections,'complete_captured_directories':directories,
            'live_git_checkout_observations':git_observations,'actual_independent_admissions':values,
            'original_source':original,'captured_preparation_only':True,'readonly_gate_qualified':False,
            'native_or_rust_executions_inside_readonly_guards':0,'collector_slot_packer_compile_calls':12}
        seal = collector.seal(metadata)
        for label, session in sessions.items(): require(session.recheck()==values[label], 'complete live reader changed after capture')
        collector.recheck(); recheck_sources()
        for label, session in sessions.items():
            final = session.finish(); report.setdefault('live_reader_terminal',{})[label]=final
        collector.finish()
        report.update(status='COMPLETE_PHYSICAL_CAPTURE_PREPARED', elapsed_seconds=time.monotonic()-started,
            capture=seal, actual_runtime_source=config['runtime_source'], actual_compiler_source=config['hepta_source'],
            original_physical_files=len(collector.origins), copied_files=len(collector.files),
            copied_bytes=sum(row['bytes'] for row in collector.files.values()), whole_origin_bytes_rechecked=True,
            compiler_original_20_10_3_budgets_unchanged=True)
        return report
    except BaseException:
        report['error']=traceback.format_exc();raise
    finally:
        for session in sessions.values():
            if not session.closed:
                try: session.abort()
                except BaseException:
                    report.setdefault('reader_cleanup_errors', []).append(traceback.format_exc())
                    report['status'] = 'INCOMPLETE'
        (out/'PREPARATION.json').write_bytes(encoded(report))


if __name__=='__main__':
    os.umask(0o022);sys.dont_write_bytecode=True
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,required=True)
    parser.add_argument('--config-sha256',required=True)
    parser.add_argument('--output',type=Path,required=True)
    result=run(parser.parse_args())
    print(json.dumps({key:result[key] for key in ('status','elapsed_seconds','capture','copied_files','copied_bytes')}),flush=True)
