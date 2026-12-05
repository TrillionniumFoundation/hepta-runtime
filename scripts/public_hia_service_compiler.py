# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile the complete v9 HIA service with its admitted current native compiler.

The public graph keeps its separate, unchanged d3e compiler contract. This
constructor admits the current compiler through the original complete cold
reader and every physical phase archive/journal. An isolated interpreter then
invokes its original native compile_stage for all 64 service images. Neither
an old service ELF nor a schema substitution can supply a component.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import traceback
import types

PROFILE = 'native/public_hia_service_compiler.json'
BUILDER = 'scripts/public_hia_service_external.py'
SELF = 'scripts/public_hia_service_compiler.py'


def require(value, reason):
    if not value:
        raise ValueError(reason)


def unique(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, 'duplicate JSON key: ' + name)
        result[name] = value
    return result


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def read_regular(path):
    path = Path(path)
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1, 'ordinary single-link input required: ' + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    require(all(getattr(before, name) == getattr(after, name) for name in fields),
            'input changed during read: ' + str(path))
    return raw


def write_json(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write('\n')


def load_module(name, path):
    raw = read_regular(path)
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    return module


class CurrentServiceCompiler:
    """A source-bound cold compiler adapter, separate from legacy NativeBuild."""

    def __init__(self, runtime, source, cold, area):
        self.runtime = Path(runtime).absolute()
        self.hepta = Path(source).absolute()
        self.cold = Path(cold).absolute()
        self.area = Path(area).absolute()
        self.root = self.area / 'modules-build'
        require(self.runtime.resolve(strict=True) == self.runtime
                and self.hepta.resolve(strict=True) == self.hepta,
                'canonical runtime and compiler source directories required')
        self.profile_raw = read_regular(self.runtime / PROFILE)
        self.profile = json.loads(self.profile_raw, object_pairs_hook=unique)
        require(self.profile['schema'] == 'hepta.runtime.public-hia-service-compiler.v1'
                and self.profile['compile_entry'] == 'tools.qualify_hia_selfhost.compile_stage'
                and [self.profile[k] for k in ('source_capacity', 'output_capacity', 'workspace_capacity')]
                    == [1 << 20] * 3,
                'current compiler source or original capacity profile differs')
        self.source_identity = self.git_identity()
        self.sources = self.read_source_tree()
        for name, module in tuple(sys.modules.items()):
            if name == 'hepta' or name.startswith('hepta.') or name == 'tools' or name.startswith('tools.'):
                location = getattr(module, '__file__', None)
                require(not location or Path(location).resolve().is_relative_to(self.hepta),
                        'another compiler package was already loaded')
        sys.dont_write_bytecode = True
        sys.path.insert(0, str(self.hepta))
        from tools.hia_cold_compiler import read_cold_build_inputs
        from tools.hia_native_cold_chain import retained_evidence_pin
        from tools.qualify_hia_selfhost import compile_stage
        from hepta.hia_agent_assembly import assemble_program
        self.compile_stage = compile_stage
        self.assemble_program = assemble_program
        self.inputs = read_cold_build_inputs(self.cold)
        limits = self.profile['native_cold']
        require(self.inputs.native and self.inputs.source_head == self.profile['source_commit']
                and len(self.inputs.sources) == limits['source_count'],
                'complete original native cold source admission differs')
        contract = json.loads(read_regular(self.hepta / 'docs/HIA_SELFHOST_CORE_SUPPORT.json'),
                              object_pairs_hook=unique)
        cold_contract = contract['native_cold_qualification']
        report = self.inputs.report
        require(all(cold_contract[key] == report[key] == limits[key]
                    for key in ('qualification_wall_limit_seconds', 'cleanup_wall_limit_seconds')),
                'original cold deadline or cleanup bound differs')
        catalog = {row['id']: row for row in cold_contract['phase_plan_catalog']}
        require(len(catalog) == len(report['phases']) == limits['phase_count']
                and sum(row['node_count'] for row in report['phases']) == limits['node_count'],
                'complete original cold phase or node domain differs')
        location = self.inputs.compiler.parent.parent.parent
        phases, seen = [], set()
        for row in report['phases']:
            name = row['id']
            require(name in catalog and name not in seen, 'duplicate or unknown cold phase')
            seen.add(name)
            require(all(row[key] == catalog[name][key]
                        for key in ('kind', 'family', 'label', 'plan_sha256', 'node_count'))
                    and row['returncode'] == 0 and row['nodes_retained'] == row['node_count']
                    and row['sealed'] is True and row['cleanup_complete'] is True,
                    'original complete cold phase admission differs: ' + name)
            archive = location / 'qualification' / (name + '.hiaqar')
            journal = location / 'qualification' / name / 'evidence.hiaqj'
            archive_pin, journal_pin = retained_evidence_pin(archive), retained_evidence_pin(journal)
            require(archive_pin['sha256'] == row['archive_sha256']
                    and journal_pin['sha256'] == row['journal_sha256'],
                    'complete physical cold archive or journal differs: ' + name)
            phases.append({'id': name, 'archive': {'path': str(archive), **archive_pin},
                           'journal': {'path': str(journal), **journal_pin}})
        require(seen == set(catalog), 'complete cold phase coverage differs')
        self.compiler = self.inputs.compiler
        self.compiler_sha256 = self.profile['compiler']['sha256']
        require(identity(read_regular(self.compiler)) == self.profile['compiler'],
                'current cold compiler image differs')
        self.inputs.unchanged()
        self.authority = {'schema': 'hepta.runtime.current-service-compiler-admission.v1',
            'source_identity': self.source_identity, 'source_inputs': self.sources,
            'profile': identity(self.profile_raw), 'cold_receipt': identity(read_regular(self.cold)),
            'compiler': self.profile['compiler'], 'original_complete_admission_executed': True,
            'original_physical_phase_readback': phases, 'cold_limits': limits,
            'loaded_compiler_sources': self.loaded_sources(),
            'legacy_runtime_compiler_changed': False, 'whole_public_runtime_qualified': False}
        write_json(self.area / 'COMPILER_ADMISSION.json', self.authority)
        self.identity = {'commit': self.profile['source_commit'], 'tree': self.profile['source_tree'],
            'admission': identity(read_regular(self.area / 'COMPILER_ADMISSION.json')),
            'native_cold_source_count': limits['source_count']}
        self.root.mkdir(mode=0o700)

    def git(self, *arguments):
        return subprocess.check_output(['/usr/bin/git', '--no-replace-objects', '-C', str(self.hepta),
            *arguments], env=dict(os.environ, GIT_NO_LAZY_FETCH='1', GIT_OPTIONAL_LOCKS='0'), timeout=30)

    def git_identity(self):
        result = {'commit': self.git('rev-parse', 'HEAD').strip().decode(),
                  'tree': self.git('rev-parse', 'HEAD^{tree}').strip().decode(),
                  'tracked_status': self.git('status', '--porcelain=v1', '--untracked-files=no').strip().decode()}
        require(result == {'commit': self.profile['source_commit'], 'tree': self.profile['source_tree'],
                           'tracked_status': ''}, 'current compiler checkout identity differs')
        return result

    def read_source_tree(self):
        contract_path = 'docs/HIA_SELFHOST_CORE_SUPPORT.json'
        contract = json.loads(read_regular(self.hepta / contract_path), object_pairs_hook=unique)
        closure = contract['source_identity']['files']
        require(isinstance(closure, dict) and all(isinstance(name, str)
                and not Path(name).is_absolute() and '..' not in Path(name).parts for name in closure),
                'invalid complete compiler source closure')
        tree = self.git('ls-tree', '-rz', 'HEAD', '--', 'hepta', 'tools', 'examples/hia_bootstrap',
                        contract_path, *(':(literal)' + name for name in closure))
        result = {}
        for row in tree.split(b'\0'):
            if not row:
                continue
            metadata, raw_name = row.split(b'\t', 1)
            mode, kind, blob = metadata.split()
            require(kind == b'blob' and mode in (b'100644', b'100755'), 'compiler source tree kind differs')
            name = raw_name.decode('utf-8')
            raw = read_regular(self.hepta / name)
            require(hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == blob.decode()
                    and bool((self.hepta / name).stat().st_mode & 0o111) == (mode == b'100755'),
                    'compiler physical source or mode differs from Git: ' + name)
            result[name] = {**identity(raw), 'mode': mode.decode(), 'git_blob': blob.decode()}
        require(result and all(result.get(name, {}).get('sha256') == expected
                               for name, expected in closure.items()),
                'complete current compiler contract source closure differs')
        return result

    def loaded_sources(self):
        result = {}
        for name, module in sorted(sys.modules.items()):
            if name == 'hepta' or name.startswith('hepta.') or name == 'tools' or name.startswith('tools.'):
                filename = getattr(module, '__file__', None)
                if not filename:
                    continue
                path = Path(filename).resolve(strict=True)
                require(path.is_relative_to(self.hepta), 'loaded compiler module escaped its source root')
                relative = str(path.relative_to(self.hepta))
                raw = read_regular(path)
                require(relative in self.sources and identity(raw) ==
                        {key: self.sources[relative][key] for key in ('bytes', 'sha256')},
                        'loaded compiler module differs from complete admitted source')
                result[relative] = self.sources[relative]
        return result

    def bootstrap(self):
        require(identity(read_regular(self.compiler)) == self.profile['compiler'],
                'admitted compiler changed')
        return self.compiler

    def _recheck(self):
        self.inputs.unchanged()
        require(self.git_identity() == self.source_identity and self.read_source_tree() == self.sources
                and read_regular(self.runtime / PROFILE) == self.profile_raw,
                'complete current compiler source changed during construction')
        self.bootstrap()
        self.loaded_sources()

    def compile(self, name, source_path, standalone=None, buffer_profile='history.v1'):
        require(type(name) is str and re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,63}', name)
                and standalone is None and buffer_profile == 'history.v1',
                'unsupported current service compiler invocation')
        path = Path(source_path).resolve(strict=True)
        source = read_regular(path)
        require(path.suffix == '.hepta' and 0 < len(source) <= self.profile['source_capacity'],
                'source exceeds original native compiler capacity')
        document = self.assemble_program(source).as_dict()
        entry = document['functions'][0]
        require([p['type'] for p in entry['params']] == ['readbuf', 'mutbuf', 'mutbuf']
                and entry['returns'] == ['u32'] and not document.get('exports'),
                'complete service component entry ABI differs')
        folder = self.root / name
        folder.mkdir(mode=0o700)
        (folder / (name + '.hepta')).write_bytes(source)
        compiler_raw = read_regular(self.bootstrap())
        image, receipt = self.compile_stage(folder, 'module', self.compiler, source)
        raw = read_regular(image)
        require(0 < len(raw) <= self.profile['output_capacity'] and not raw.startswith(b'\x7fELF')
                and read_regular(path) == source and read_regular(self.compiler) == compiler_raw,
                'complete native compiler result or input custody differs')
        manifest = {'schema': 'hepta.runtime.native-module.v1', 'name': name,
            'abi': 'hepta.runtime.borrowed-bytes.linux-x86_64.v1', 'target': 'linux-x86_64',
            'compiler_commit': self.profile['source_commit'], 'compiler_sha256': self.compiler_sha256,
            'source': name + '.hepta', 'source_sha256': identity(source)['sha256'],
            'image': image.name, 'image_sha256': identity(raw)['sha256'],
            'input_capacity': 128 << 20, 'output_capacity': 128 << 20, 'workspace_capacity': 256 << 20,
            'buffer_profile': 'history.v1', 'qualification': 'original_native_cold_admission', 'standalone': None}
        write_json(folder / 'build.json', {'compile_receipt': receipt,
                   'compiler_dependency': self.identity, 'whole_runtime_replaced': False})
        write_json(folder / 'manifest.json', manifest)
        return folder / 'manifest.json'


def construct(runtime, source, cold, output):
    output = Path(output).absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists(),
            'fresh canonical current compiler construction directory required')
    output.mkdir(mode=0o700)
    started = time.monotonic_ns()
    outcome = {'schema': 'hepta.runtime.current-service-construction.v1', 'status': 'INCOMPLETE',
               'legacy_runtime_compiler_changed': False, 'whole_public_runtime_qualified': False}
    try:
        compiler = CurrentServiceCompiler(runtime, source, cold, output)
        builder = load_module('hia_current_complete_service_builder', compiler.runtime / BUILDER)
        target, report = builder.build_service(compiler.runtime, compiler, output)
        compiler._recheck()
        write_json(output / 'LOADED_COMPILER_SOURCES.json', compiler.loaded_sources())
        outcome.update(status='ACTUAL_COMPLETE_SOURCE_NATIVE_PASS', executable=str(target),
            executable_pin=identity(read_regular(target)), compiler=compiler.profile['compiler'],
            compiler_dependency=compiler.identity, fresh_compile_count=report['fresh_compile_count'],
            fresh_role_count=report['fresh_role_count'], runtime_hia_image_instances=report['runtime_hia_image_instances'],
            service_report='public-hia-service-fresh/build.json',
            service_report_pin=identity(read_regular(output / 'public-hia-service-fresh/build.json')))
        return outcome
    except BaseException:
        outcome['error'] = traceback.format_exc()
        raise
    finally:
        outcome['elapsed_ns'] = time.monotonic_ns() - started
        write_json(output / 'RESULT.json', outcome)


def build_fresh_service(root, current_hepta, cold_receipt, folder):
    """Isolate current compiler modules from the public graph's old compiler."""
    root, source, cold = (Path(value).absolute() for value in (root, current_hepta, cold_receipt))
    area = Path(folder).absolute() / 'public-hia-current-compiler'
    require(area.parent.resolve(strict=True) == area.parent and not area.exists(),
            'fresh current service compiler dependency output required')
    area.mkdir(mode=0o700)
    source_inputs = {name: identity(read_regular(root / name)) for name in (SELF, BUILDER, PROFILE)}
    command = [sys.executable, '-I', '-B', str(root / SELF), '--runtime', str(root),
               '--hepta', str(source), '--cold', str(cold), '--output', str(area / 'construction')]
    process = {'command': command, 'status': 'RUNNING', 'isolated_compiler_interpreter': True,
               'parent_compiler_package_reused': False, 'source_inputs': source_inputs}
    started = time.monotonic_ns()
    try:
        # Preserve original compiler/observer ownership and per-call deadlines.
        # The enclosing public build retains its own original CI job deadline.
        with (area / 'construction.stdout').open('xb') as stdout, (area / 'construction.stderr').open('xb') as stderr:
            result = subprocess.run(command, cwd=root, stdin=subprocess.DEVNULL,
                                    stdout=stdout, stderr=stderr, check=False)
        process.update(returncode=result.returncode, status='PASS' if result.returncode == 0 else 'FAIL')
        require(result.returncode == 0, 'current native service construction failed; see complete receipt')
        require(all(identity(read_regular(root / name)) == expected for name, expected in source_inputs.items()),
                'current compiler adapter sources changed during construction')
        outcome = json.loads(read_regular(area / 'construction/RESULT.json'), object_pairs_hook=unique)
        require(outcome['status'] == 'ACTUAL_COMPLETE_SOURCE_NATIVE_PASS'
                and outcome['fresh_compile_count'] == 64 and outcome['fresh_role_count'] == 24
                and outcome['runtime_hia_image_instances'] == 61,
                'complete service construction domain differs')
        target = Path(outcome['executable'])
        require(target.is_relative_to(area / 'construction') and identity(read_regular(target)) == outcome['executable_pin'],
                'complete current service executable differs')
        report_path = area / 'construction' / outcome['service_report']
        raw = read_regular(report_path)
        require(identity(raw) == outcome['service_report_pin'], 'current service report differs')
        report = json.loads(raw, object_pairs_hook=unique)
        require(report['executable'] == outcome['executable_pin'], 'current service output binding differs')
        report['current_compiler_construction'] = outcome
        return target, report
    except BaseException:
        process['error'] = traceback.format_exc()
        raise
    finally:
        process['elapsed_ns'] = time.monotonic_ns() - started
        for name in ('stdout', 'stderr'):
            path = area / ('construction.' + name)
            if path.exists():
                process[name] = identity(read_regular(path))
        write_json(area / 'PROCESS.json', process)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'cold', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(construct(args.runtime, args.hepta, args.cold, args.output), sort_keys=True), flush=True)
