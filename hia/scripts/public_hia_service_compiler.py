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
import weakref

PROFILE = 'native/public_hia_service_compiler.json'
BUILDER = 'scripts/public_hia_service_external.py'
SELF = 'scripts/public_hia_service_compiler.py'
CURRENT_1419_EXTERNAL = 'native/public_hia_service_current_1419_sources.json'
CURRENT_1419_BUILDER = 'scripts/public_hia_service_external_1419.py'
CURRENT_1419_SOURCE = {
    'reviewed_source': '1419c7764ec2dbcb469ed55aa0055104289b3b2a',
    'reviewed_source_tree': '85021805cc3e41da710240f8bab73e0318441852',
    'retained_prefix': 'authoring/public_hia_service_current_1419',
    'schema': 'hepta.runtime.public-hia-service-external-sources.v2',
    'profile': 'current-core-twelve-tool-v1',
}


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


class SourceByteWitness:
    """Opaque capability for bytes actually hashed by this reader's issuer."""
    __slots__ = ('__weakref__',)

    def __new__(cls, raw):
        require(cls is SourceByteWitness, 'exact source byte witness type required')
        return source_byte_witness(raw)


def _source_byte_witness_helpers():
    witness_type = SourceByteWitness
    issued = weakref.WeakKeyDictionary()

    def source_byte_witness(raw):
        require(type(raw) is bytes, 'immutable source bytes required for digest retention')
        record = (os.getpid(), raw,
            hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest(),
            hashlib.sha256(raw).hexdigest())
        item = object.__new__(witness_type)
        issued[item] = record
        return item

    def source_byte_match(item, raw):
        require(type(item) is witness_type and type(raw) is bytes,
                'original process-owned immutable source byte witness changed')
        record = issued.get(item)
        require(record is not None and record[0] == os.getpid(),
                'original process-owned immutable source byte witness changed')
        return record[2:] if raw == record[1] else None

    return source_byte_witness, source_byte_match


source_byte_witness, source_byte_match = _source_byte_witness_helpers()


def read_regular(path):
    path = Path(path)
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1, 'ordinary single-link input required: ' + str(path))
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    stamp = lambda info: tuple(getattr(info, name) for name in fields)
    # The checked path may be replaced before open. Pin the descriptor and
    # refuse a replacement FIFO without waiting for a writer.
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stamp(os.fstat(descriptor)) == stamp(before),
                'input changed before read: ' + str(path))
        remaining, chunks = before.st_size + 1, []
        while remaining:
            chunk = os.read(descriptor, min(remaining, 1024 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b''.join(chunks)
        require(len(raw) == before.st_size
                and stamp(os.fstat(descriptor)) == stamp(before)
                and stamp(path.lstat()) == stamp(before),
                'input changed during read: ' + str(path))
        return raw
    finally:
        os.close(descriptor)


def read_source_member(root, row, kind_reason, source_reason, *, _byte_witness=None, _retain_raw=False):
    metadata, raw_name = row.split(b'\t', 1)
    mode, kind, blob = metadata.split()
    require(kind == b'blob' and mode in (b'100644', b'100755'), kind_reason)
    name = raw_name.decode('utf-8')
    raw = read_regular(root / name)
    digests = source_byte_match(_byte_witness, raw) if _byte_witness is not None else None
    actual_blob = (digests[0] if digests is not None else
        hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())
    require(actual_blob == blob.decode()
            and bool((root / name).stat().st_mode & 0o111) == (mode == b'100755'),
            source_reason + name)
    member = ({'bytes': len(raw), 'sha256': digests[1]} if digests is not None else identity(raw))
    result = name, {**member, 'mode': mode.decode(), 'git_blob': blob.decode()}
    return (*result, raw) if _retain_raw else result


def source_reader_binding():
    return tuple((name, globals()[name], globals()[name].__code__)
                 for name in ('read_source_member', 'read_regular', 'require', 'identity',
                              'source_byte_witness', 'source_byte_match'))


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


class SourceBoundCompilerModules:
    """Execute admitted compiler modules directly from their bound source bytes."""

    def __init__(self, root, sources):
        self.root, self.sources = root, sources
        self.module_paths, self.executed = {}, {}

    @staticmethod
    def owns(name):
        return name in ('hepta', 'tools') or name.startswith(('hepta.', 'tools.'))

    def find_spec(self, fullname, path=None, target=None):
        if not self.owns(fullname):
            return None
        from importlib.util import spec_from_loader
        relative = fullname.replace('.', '/')
        package = relative + '/__init__.py'
        if package in self.sources:
            relative, is_package = package, True
        elif relative + '.py' in self.sources:
            relative, is_package = relative + '.py', False
        elif fullname == 'tools':
            spec = spec_from_loader(fullname, loader=None, is_package=True)
            spec.submodule_search_locations = [str(self.root / 'tools')]
            return spec
        else:
            raise ModuleNotFoundError('unbound current compiler import: ' + fullname)
        require(target is None, 'current compiler module reload is not admitted')
        self.module_paths[fullname] = relative
        return spec_from_loader(fullname, self, origin=str(self.root / relative),
                                is_package=is_package)

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        relative = self.module_paths[module.__name__]
        path = self.root / relative
        raw = read_regular(path)
        require(identity(raw) == {key: self.sources[relative][key]
                                  for key in ('bytes', 'sha256')},
                'compiler module changed before source execution: ' + relative)
        module.__file__ = str(path)
        self.executed[module.__name__] = (relative, module)
        exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)

    def install(self):
        require(not any(self.owns(name) for name in sys.modules),
                'current compiler package was loaded before source admission')
        sys.meta_path.insert(0, self)


def selected_profile_path(runtime, name):
    """Select one explicit named profile inside the Runtime source tree."""
    require(type(name) is str
            and re.fullmatch(r'native/[a-z][a-z0-9_]{0,127}\.json', name) is not None,
            'compiler profile must be a named native source file')
    return Path(runtime) / name


def selected_service_builder(runtime, external_sources):
    """Select the separately named 1419 domain before any native construction."""
    selected_profile_path(runtime, external_sources)
    if external_sources != CURRENT_1419_EXTERNAL:
        return BUILDER
    path = selected_profile_path(runtime, external_sources)
    raw = read_regular(path)
    manifest = json.loads(raw, object_pairs_hook=unique)
    require(type(manifest) is dict
            and all(manifest.get(key) == value for key, value in CURRENT_1419_SOURCE.items()),
            'explicit 1419 service source domain differs')
    require(read_regular(path) == raw, 'selected service source changed during selection')
    return CURRENT_1419_BUILDER


class CurrentServiceCompiler:
    """A source-bound cold compiler adapter, separate from legacy NativeBuild."""

    def __init__(self, runtime, source, cold, area, *, compiler_profile=PROFILE):
        self.runtime = Path(runtime).absolute()
        self.hepta = Path(source).absolute()
        self.cold = Path(cold).absolute()
        self.area = Path(area).absolute()
        self.root = self.area / 'modules-build'
        require(self.runtime.resolve(strict=True) == self.runtime
                and self.hepta.resolve(strict=True) == self.hepta,
                'canonical runtime and compiler source directories required')
        self.profile_path = selected_profile_path(self.runtime, compiler_profile)
        self.profile_raw = read_regular(self.profile_path)
        self.profile = json.loads(self.profile_raw, object_pairs_hook=unique)
        require(self.profile['schema'] == 'hepta.runtime.public-hia-service-compiler.v1'
                and self.profile['compile_entry'] == 'tools.qualify_hia_selfhost.compile_stage'
                and [self.profile[k] for k in ('source_capacity', 'output_capacity', 'workspace_capacity')]
                    == [1 << 20] * 3,
                'current compiler source or original capacity profile differs')
        self.source_identity = self.git_identity()
        self.sources = self.read_source_tree()
        self.source_loader = SourceBoundCompilerModules(self.hepta, self.sources)
        self.source_loader.install()
        sys.dont_write_bytecode = True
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
            'source_bytes_executed_directly': True,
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
                        contract_path, 'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json',
                        *(':(literal)' + name for name in closure))
        result = {}
        for name, member in self.read_source_rows(tree, 'compiler source tree kind differs',
                'compiler physical source or mode differs from Git: '):
            result[name] = member
        require(result and all(result.get(name, {}).get('sha256') == expected
                               for name, expected in closure.items()),
                'complete current compiler contract source closure differs')
        return result

    def read_source_rows(self, tree, kind_reason, source_reason):
        rows = tuple(row for row in tree.split(b'\0') if row)
        if hasattr(self, '_source_read_pool'):
            require(self._source_read_pool is self._source_read_pool_bound,
                    'compiler source read owner changed')
            return self._source_read_pool.read_sources(self.hepta, rows, kind_reason, source_reason)
        return tuple(read_source_member(self.hepta, row, kind_reason, source_reason) for row in rows)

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
                require(self.source_loader.executed.get(name) == (relative, module),
                        'compiler package did not execute its admitted source bytes')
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
                and read_regular(self.profile_path) == self.profile_raw,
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


def current_g3_module(runtime):
    """Load the explicit service adapter without changing the legacy constructor."""
    return load_module('hia_complete_current_service_g3', Path(runtime).absolute() / 'scripts/public_hia_service_g3.py')


def compiler_api():
    return types.SimpleNamespace(CurrentServiceCompiler=CurrentServiceCompiler,
        SourceBoundCompilerModules=SourceBoundCompilerModules, PROFILE=PROFILE,
        selected_profile_path=selected_profile_path, read_regular=read_regular, write_json=write_json,
        read_source_member=read_source_member, source_reader_binding=source_reader_binding,
        source_byte_witness=source_byte_witness, source_byte_match=source_byte_match)


def author_profile(runtime, source, cold, output, *, expected_commit, expected_tree,
                   g3_baseline=None, g3_generations=None):
    """Derive the service profile only after the complete original cold gate."""
    require((g3_baseline is None) == (g3_generations is None), 'both complete G3 lineage directories are required')
    if g3_baseline is not None:
        return current_g3_module(runtime).author_profile(compiler_api(), runtime, source, cold, output,
            expected_commit=expected_commit, expected_tree=expected_tree,
            g3_baseline=g3_baseline, g3_generations=g3_generations)
    runtime, source, cold, output = (Path(value).absolute()
                                    for value in (runtime, source, cold, output))
    require(source.resolve(strict=True) == source
            and runtime.resolve(strict=True) == runtime
            and output.parent.resolve(strict=True) == output.parent
            and not output.exists(), 'fresh canonical profile authoring inputs required')
    require(not output.is_relative_to(runtime) and not output.is_relative_to(source),
            'profile authoring output must be outside both source trees')
    require(re.fullmatch(r'[0-9a-f]{40}', expected_commit) is not None
            and re.fullmatch(r'[0-9a-f]{40}', expected_tree) is not None,
            'profile author requires an explicitly locked source commit/tree')
    output.mkdir(mode=0o700)
    author_path = runtime / SELF
    author_raw = read_regular(author_path)
    cold_raw = read_regular(cold)
    index_path = cold.with_suffix('.generations.json')
    index_raw = read_regular(index_path)
    contract_path = source / 'docs/HIA_SELFHOST_CORE_SUPPORT.json'
    contract_raw = read_regular(contract_path)
    contract = json.loads(contract_raw, object_pairs_hook=unique)
    expected_sources = dict(contract['source_identity']['files'])
    require('docs/HIA_SELFHOST_CORE_SUPPORT.json' not in expected_sources,
            'the source contract cannot contain its own recursive digest')
    expected_sources['docs/HIA_SELFHOST_CORE_SUPPORT.json'] = identity(contract_raw)['sha256']
    index = json.loads(index_raw, object_pairs_hook=unique)
    outcome = {'schema': 'hepta.runtime.current-service-compiler-profile-author.v1',
        'status': 'INCOMPLETE', 'profile_author': identity(author_raw),
        'cold_receipt': identity(cold_raw), 'generation_index': identity(index_raw),
        'source_contract': identity(contract_raw),
        'whole_public_runtime_qualified': False, 'production_activated': False}
    try:
        require(index.get('schema') == 'hepta.hia.native-cold-generation-index.v1'
                and index.get('source_head') == expected_commit
                and len(index.get('generations', [])) == 3,
                'original native generation location index required for profile authoring')
        # This candidate grants no admission. The original reader below must
        # validate all generations, all sources, every phase and both journals.
        image = Path(index['generations'][-1]['produced_image'])
        require(image.is_absolute(), 'original cold compiler path must be absolute')
        native = contract['native_cold_qualification']
        catalog = native['phase_plan_catalog']
        require(type(catalog) is list and catalog, 'complete original cold phase catalog required')
        profile = {'schema': 'hepta.runtime.public-hia-service-compiler.v1',
            'source_commit': expected_commit, 'source_tree': expected_tree,
            'compiler': identity(read_regular(image)),
            'native_cold': {
                'source_count': len(expected_sources),
                'phase_count': len(catalog),
                'node_count': sum(row['node_count'] for row in catalog),
                'qualification_wall_limit_seconds': native['qualification_wall_limit_seconds'],
                'cleanup_wall_limit_seconds': native['cleanup_wall_limit_seconds']},
            'compile_entry': 'tools.qualify_hia_selfhost.compile_stage',
            'source_capacity': 1 << 20, 'output_capacity': 1 << 20,
            'workspace_capacity': 1 << 20, 'legacy_runtime_compiler_changed': False,
            'service_runtime_python_required': False}
        private = output / 'candidate-runtime'
        (private / 'native').mkdir(mode=0o700, parents=True)
        write_json(private / PROFILE, profile)
        area = output / 'complete-cold-admission'
        area.mkdir(mode=0o700)
        admitted = CurrentServiceCompiler(private, source, cold, area)
        admitted._recheck()
        require(admitted.inputs.sources == expected_sources,
                'complete native exported source map differs from contract plus contract document')
        require(read_regular(author_path) == author_raw and read_regular(cold) == cold_raw
                and read_regular(index_path) == index_raw and read_regular(contract_path) == contract_raw,
                'profile authoring inputs changed during complete cold admission')
        target = output / 'public_hia_service_compiler.json'
        write_json(target, profile)
        outcome.update(status='COMPLETE_ORIGINAL_COLD_PROFILE_ADMITTED',
            source_identity=admitted.source_identity, profile=identity(read_regular(target)),
            profile_path=str(target), compiler=profile['compiler'],
            native_cold=profile['native_cold'],
            complete_original_cold_admission_executed=True,
            complete_physical_phase_readback=admitted.authority['original_physical_phase_readback'],
            admission=identity(read_regular(area / 'COMPILER_ADMISSION.json')),
            source_bytes_executed_directly=True)
        return outcome
    except BaseException:
        outcome['error'] = traceback.format_exc()
        raise
    finally:
        write_json(output / 'PROFILE_AUTHOR.json', outcome)


def construct(runtime, source, cold, output, *, compiler_profile=PROFILE,
              external_sources='native/public_hia_service_external_sources.json',
              g3_baseline=None, g3_generations=None):
    output = Path(output).absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists(),
            'fresh canonical current compiler construction directory required')
    output.mkdir(mode=0o700)
    started = time.monotonic_ns()
    outcome = {'schema': 'hepta.runtime.current-service-construction.v1', 'status': 'INCOMPLETE',
               'legacy_runtime_compiler_changed': False, 'whole_public_runtime_qualified': False}
    compiler = None
    try:
        builder_name = selected_service_builder(Path(runtime).absolute(), external_sources)
        builder_path = Path(runtime).absolute() / builder_name
        builder_raw = read_regular(builder_path)
        selected = json.loads(read_regular(selected_profile_path(Path(runtime).absolute(), compiler_profile)),
                              object_pairs_hook=unique)
        if selected['schema'] == 'hepta.runtime.public-hia-service-compiler.v2':
            require(g3_baseline is not None and g3_generations is not None,
                    'explicit current G3 profile requires its complete baseline and generations')
            compiler = current_g3_module(runtime).compiler_type(compiler_api())(
                runtime, source, cold, output, compiler_profile=compiler_profile,
                g3_baseline=g3_baseline, g3_generations=g3_generations)
        else:
            require(g3_baseline is None and g3_generations is None,
                    'legacy single-compiler profile cannot consume G3 lineage')
            compiler = CurrentServiceCompiler(
                runtime, source, cold, output, compiler_profile=compiler_profile)
        require(compiler.runtime / builder_name == builder_path, 'selected service builder root differs')
        builder = load_module('hia_current_complete_service_builder', builder_path)
        require(read_regular(builder_path) == builder_raw, 'selected service builder changed during loading')
        target, report = builder.build_service(compiler.runtime, compiler, output,
                                              external_sources=external_sources)
        require(read_regular(builder_path) == builder_raw, 'selected service builder changed during construction')
        compiler._recheck()
        write_json(output / 'LOADED_COMPILER_SOURCES.json', compiler.loaded_sources())
        outcome.update(status='ACTUAL_COMPLETE_SOURCE_NATIVE_PASS', executable=str(target),
            executable_pin=identity(read_regular(target)), compiler=(compiler.bootstrap()
                if selected['schema'] == 'hepta.runtime.public-hia-service-compiler.v2' else compiler.profile['compiler']),
            compiler_dependency=compiler.identity, fresh_compile_count=report['fresh_compile_count'],
            fresh_role_count=report['fresh_role_count'], runtime_hia_image_instances=report['runtime_hia_image_instances'],
            service_report='public-hia-service-fresh/build.json',
            service_report_pin=identity(read_regular(output / 'public-hia-service-fresh/build.json')))
        return outcome
    except BaseException:
        outcome['error'] = traceback.format_exc()
        raise
    finally:
        if compiler is not None and selected['schema'] == 'hepta.runtime.public-hia-service-compiler.v2':
            compiler.close_session()
        outcome['elapsed_ns'] = time.monotonic_ns() - started
        write_json(output / 'RESULT.json', outcome)


def build_fresh_service(root, current_hepta, cold_receipt, folder, *, compiler_profile=PROFILE,
                        external_sources='native/public_hia_service_external_sources.json',
                        g3_baseline=None, g3_generations=None):
    """Isolate current compiler modules from the public graph's old compiler."""
    root, source, cold = (Path(value).absolute() for value in (root, current_hepta, cold_receipt))
    selected_profile_path(root, compiler_profile)
    selected_profile_path(root, external_sources)
    require((g3_baseline is None) == (g3_generations is None), 'both complete G3 lineage directories are required')
    area = Path(folder).absolute() / 'public-hia-current-compiler'
    require(area.parent.resolve(strict=True) == area.parent and not area.exists(),
            'fresh current service compiler dependency output required')
    area.mkdir(mode=0o700)
    names = (SELF, BUILDER, compiler_profile)
    builder_name = selected_service_builder(root, external_sources)
    if builder_name != BUILDER:
        names += (builder_name,)
    if external_sources != 'native/public_hia_service_external_sources.json':
        names += (external_sources,)
    if g3_baseline is not None:
        names += ('scripts/public_hia_service_g3.py',
            'scripts/service_current_g3/current_consumer_admission.py',
            'scripts/service_current_g3/run_current_consumer.py',
            'scripts/service_current_g3/run_current_source_slot_bridge.py',
            'scripts/service_current_g3/test_current_consumer_bindings.py',
            'scripts/service_word64/project_word64_workspace.py',
            'scripts/service_word64/project_word64_v1.py',
            'scripts/service_bulk/project_buffer_fill_range.py')
    source_inputs = {name: identity(read_regular(root / name)) for name in names}
    command = [sys.executable, '-I', '-B', str(root / SELF), '--runtime', str(root),
               '--hepta', str(source), '--cold', str(cold), '--output', str(area / 'construction')]
    if compiler_profile != PROFILE:
        command += ['--compiler-profile', compiler_profile]
    if external_sources != 'native/public_hia_service_external_sources.json':
        command += ['--external-sources', external_sources]
    if g3_baseline is not None:
        command += ['--g3-baseline', str(Path(g3_baseline).absolute()),
                    '--g3-generations', str(Path(g3_generations).absolute())]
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
    parser.add_argument('--author-profile', action='store_true')
    parser.add_argument('--expected-hepta-commit')
    parser.add_argument('--expected-hepta-tree')
    parser.add_argument('--compiler-profile', default=PROFILE,
                        help='explicit named profile under Runtime native/')
    parser.add_argument('--external-sources', default='native/public_hia_service_external_sources.json',
                        help='explicit same-compiler service source manifest under Runtime native/')
    parser.add_argument('--g3-baseline', type=Path)
    parser.add_argument('--g3-generations', type=Path)
    args = parser.parse_args()
    if args.author_profile:
        if (args.compiler_profile != PROFILE
                or args.external_sources != 'native/public_hia_service_external_sources.json'):
            parser.error('profile authoring derives a new profile from the complete cold receipt')
        if args.expected_hepta_commit is None or args.expected_hepta_tree is None:
            parser.error('profile authoring requires an explicit current Hepta commit and tree')
        result = author_profile(args.runtime, args.hepta, args.cold, args.output,
            expected_commit=args.expected_hepta_commit, expected_tree=args.expected_hepta_tree,
            g3_baseline=args.g3_baseline, g3_generations=args.g3_generations)
    else:
        result = construct(args.runtime, args.hepta, args.cold, args.output,
            compiler_profile=args.compiler_profile, external_sources=args.external_sources,
            g3_baseline=args.g3_baseline, g3_generations=args.g3_generations)
    print(json.dumps(result, sort_keys=True), flush=True)
