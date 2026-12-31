"""Build the finite retained HIASET01 component in the exact current declared Core domain.

The old 22 inputs, 13 HIA programs, four complete ELF comparisons and 17 test
bodies remain unchanged. The original Core7f and 1888-file Worker authority
are not selected. This explicit development component grants no installation,
cold, public provider, Worker release or recovery authority.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import argparse
import ast
import ctypes as C
import importlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import stat
import struct
import subprocess
import sys
import time
import traceback
import types
import unittest
ROOT, HERE = (_package_context.current().core_root, Path(__file__).resolve().parent)
if __package__ in (None, ''):
    sys.path.insert(0, str(ROOT))
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
from experiments.hia_native_worker_release_recovery_v1 import collection_contract as contract
from hia_native_worker_read_declared_v1 import current_profile as current
from experiments.hia_native_worker_read_recovery_v1.build_store import NativeStages, save, LIMITS, CAPACITY
from experiments.hia_native_worker_read_recovery_v1.compile_programs import B3_BYTES, B3_SHA256, B3_SOURCE, B3_SOURCE_PIN
RECOVERY = _package_context.mapped_input(ROOT, 'experiments/hia_native_worker_release_recovery_v1')
HISTORICAL = RECOVERY / 'historical'
PROFILE = 'declared-native-hiaset01-development-v1'
SCHEMA = 'hepta.hia.declared-hiaset01-component.v1'
ORIGINAL_MANIFEST = {'bytes': 1099739, 'sha256': '81b58dbbbe14458ba77ef1a8839709818f440c2f88e9bd6b7641f330706197ee'}
TOOLS = ('as', 'objcopy', 'nm', 'objdump')
TESTS = ('test_hia_release_collection', 'test_hia_release_collection_transport')
TEST_CLASSES = ('CollectionNativeTests', 'CollectionTransportTests')
PACK_CAPACITY = 2 << 20
V8_PROGRAMS = ('release_install_policy.hepta', 'release_finalize_packer.hepta', 'subprocess_packer.hepta')
FALSE_BOUNDARIES = (*current.FALSE_BOUNDARIES, 'native_collection_qualified', 'production_activated')
READ_DRIVERS = ('__init__.py', 'build_current_collection.py', 'build_store.py', 'current_author.py', 'compile_programs.py', 'current_profile.py', 'CURRENT_CORE_PINS.json', 'schema_modules.py')
RELEASE_DRIVERS = ('__init__.py', 'source_admission.py', 'collection_contract.py', 'qualify_collection.py', 'SOURCE_PINS.json')
EXTENSIONS = tuple(('experiments/hia_native_worker_read_recovery_v1/' + p for p in READ_DRIVERS)) + tuple(('experiments/hia_native_worker_release_recovery_v1/' + p for p in RELEASE_DRIVERS))
EXTENSIONS = tuple(sorted(set(EXTENSIONS) | {'experiments/hia_native_worker_read_declared_v1/' + name for name in ('__init__.py', 'build_current_collection.py', 'current_profile.py', 'CURRENT_CORE_PINS.json', 'schema_modules.py', 'schema_contract.py', 'GENERATED_PROGRAMS.json')}))
ORIGINAL_DRIVER = {'bytes': 43458, 'sha256': '52c7ebdf6ea529b709f405b0d337d4d7325ef96a0723a62e977cce488ca9f3ee'}
ENTRY_MODULES = ('hia_native_worker_read_declared_v1.build_current_collection', 'hia_native_worker_read_declared_v1.schema_modules', 'tools.qualify_hia_selfhost', 'tools.hia_selfhost_process_owner', 'tools.run_hia_unittest_gate', 'hepta.hia_agent_assembly', 'hepta.hia_module_compiler_v9_producer')
require, canonical = (current.require, current.canonical)

def read(path, maximum=2 << 20):
    return admission.read_regular(path, max_bytes=maximum)

def retained_inputs():
    manifest, raw = admission.load_manifest(RECOVERY / 'SOURCE_PINS.json')
    require(admission.pin(raw) == ORIGINAL_MANIFEST and len(manifest['component_files']) == 22, 'the original finite collection inventory changed')
    sources = admission.capture_component(HISTORICAL, manifest)
    expected = {'docs/HIA_NATIVE_SOURCE_AUTHORITY.json', 'tools/generate_hia_release_collection_release.py', 'tools/qualify_hia_release_collection.py', *('tests/' + name + '.py' for name in TESTS), *('examples/hia_bootstrap/' + name for name, _ in contract.PARTS.values()), *(row[4] for row in contract.SPECS)}
    require(set(sources) == expected and len(contract.PARTS) == 13 and (len(contract.SPECS) == 4), 'the complete original collection component was not selected')
    inventory = []
    for stem, classname, count in zip(TESTS, TEST_CLASSES, (7, 10)):
        tree = ast.parse(sources['tests/' + stem + '.py'])
        classes = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == classname]
        require(len(classes) == 1, 'original collection test class differs')
        names = sorted((node.name for node in classes[0].body if isinstance(node, ast.FunctionDef) and node.name.startswith('test_')))
        require(len(names) == count, 'original collection test inventory differs')
        inventory.extend((stem + '.' + classname + '.' + name for name in names))
    return (manifest, raw, sources, inventory)

def source_state():
    baseline, baseline_raw = current.load_manifest()
    original = _package_context.mapped_input(ROOT, 'experiments/hia_native_worker_read_recovery_v1/build_current_collection.py')
    require(admission.pin(read(original)) == ORIGINAL_DRIVER, 'retained collection driver changed before current source selection')
    before = current.capture_core(ROOT, baseline)
    retained = retained_inputs()
    frozen = {name: admission.pin(read(_package_context.mapped_input(ROOT, name))) for name in EXTENSIONS}
    return (baseline, baseline_raw, before, retained, frozen)

def recheck_state(state):
    baseline, baseline_raw, before, retained, frozen = state
    require(current.load_manifest()[1] == baseline_raw and current.capture_core(ROOT, baseline) == before and (retained_inputs() == retained), 'current or retained collection source changed')
    require({name: admission.pin(read(_package_context.mapped_input(ROOT, name))) for name in EXTENSIONS} == frozen, 'collection author extension changed')

def entry_modules():
    modules = {name: importlib.import_module(name) for name in ENTRY_MODULES}
    for name, module in modules.items():
        require(getattr(module, '__file__', None) == str(_package_context.mapped_input(ROOT, (_package_context.current().module_source(name) if name == _package_context.current().module_prefix or name.startswith(_package_context.current().module_prefix + '.') else name.replace('.', '/') + '.py'))), 'collection entry came from a different source: ' + name)
    require(modules['tools.qualify_hia_selfhost'].NATIVE_OBSERVER is None, 'collection uses the original fixed native observer')
    return modules

def imports(state):
    from hia_native_worker_read_declared_v1.schema_modules import current_imports
    entry_modules()
    return current_imports(state[0], state[4])

def preflight():
    from hepta.hia_agent_assembly import assemble_program
    state = source_state()
    programs = {}
    for filename, _ in contract.PARTS.values():
        name = 'examples/hia_bootstrap/' + filename
        checked = assemble_program(state[3][2][name])
        data = checked.as_dict()
        shape = {'schema': data['schema'], 'functions': len(data['functions']), 'blocks': sum((len(fn['blocks']) for fn in data['functions'])), 'canonical_core_sha256': checked.sha256}
        expected_schema = 'hepta.hia.program.v8' if filename in V8_PROGRAMS else 'hepta.hia.program.v9'
        require(shape['schema'] == expected_schema and 0 < shape['functions'] <= 128 and (0 < shape['blocks'] <= 1536), 'original collection exceeds the unchanged Core bounds')
        programs[name] = shape
    loaded = imports(state)
    recheck_state(state)
    return {'schema': SCHEMA + '.source', 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'historical': state[3][0]['historical'], 'complete_core_source_files': len(state[2]), 'complete_core_snapshot': admission.pin(canonical(state[2])), 'retained_source_manifest': admission.pin(state[3][1]), 'retained_source_files': 22, 'programs': programs, 'original_tests': state[3][3], 'entry_modules': list(ENTRY_MODULES), 'loaded_repository_sources': loaded, 'native_target_entries': 0, 'historical_full_worker_authority_selected': False, 'passed': True, 'source_after': True, 'original_driver': ORIGINAL_DRIVER, 'historical_results_transferred': False, **{key: False for key in FALSE_BOUNDARIES}}

def retain(path, report, primary, failures):
    errors = list(failures)
    try:
        save(path, canonical(report))
    except BaseException as exc:
        errors.append(('report-retention', exc))
    if errors:
        detail = '; '.join((stage + ': ' + repr(exc) for stage, exc in errors))
        if primary is not None:
            primary.add_note('Collection source/cleanup/evidence: ' + detail)
        else:
            raise admission.SourceRefused(detail) from errors[0][1]

def system_tool_snapshot(path):
    """Read an installed tool while preserving its actual stable hard-link count.

    Only tool_identity calls this in the build. Source and fixture readers keep
    their original single-link rule; no system object or link is modified.
    """
    path, descriptors, primary = (Path(path), [], None)
    try:
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        descriptors.append(directory)
        named = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        require(stat.S_ISREG(named.st_mode) and named.st_nlink > 0 and (0 < named.st_size <= 16 << 20), 'installed tool is not a bounded regular object')
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
        descriptors.append(fd)
        before = os.fstat(fd)
        require(admission.identity(before) == admission.identity(named) and stat.S_ISREG(before.st_mode), 'installed tool changed before its descriptor was bound')
        chunks, remaining = ([], before.st_size + 1)
        while remaining:
            chunk = os.read(fd, min(remaining, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b''.join(chunks)
        # Filesystem timestamp ticks can repeat while same-inode bytes change.
        # Verify the complete bounded content again through this descriptor.
        verified = 0
        while verified <= before.st_size:
            chunk = os.pread(fd, min(before.st_size + 1 - verified, 1 << 20), verified)
            if not chunk:
                break
            require(chunk == raw[verified:verified + len(chunk)], 'installed tool content changed while reading')
            verified += len(chunk)
        after = os.fstat(fd)
        named_after = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        require(admission.identity(before) == admission.identity(after) == admission.identity(named_after) and verified == len(raw) == before.st_size, 'installed tool changed while reading')
        identity = {'device': before.st_dev, 'inode': before.st_ino, 'mode': before.st_mode, 'uid': before.st_uid, 'gid': before.st_gid, 'links': before.st_nlink, 'bytes': before.st_size, 'mtime_ns': before.st_mtime_ns, 'ctime_ns': before.st_ctime_ns}
        return (raw, identity)
    except OSError as exc:
        primary = admission.SourceRefused('installed tool snapshot failed: ' + str(exc))
        raise primary from exc
    except BaseException as exc:
        primary = exc
        raise
    finally:
        failures = []
        for fd in reversed(descriptors):
            try:
                os.close(fd)
            except BaseException as exc:
                failures.append(exc)
        if failures:
            detail = 'installed tool descriptor cleanup: ' + '; '.join(map(repr, failures))
            if primary is not None:
                primary.add_note(detail)
            else:
                raise admission.SourceRefused(detail) from failures[0]

def tool_identity(name):
    require(name in (*TOOLS, 'strace'), 'unselected collection host tool')
    selected = Path('/usr/bin') / name
    resolved = selected.resolve(strict=True)
    raw, identity = system_tool_snapshot(resolved)
    require(raw.startswith(b'\x7fELF') and os.access(resolved, os.X_OK), 'host tool is not an executable ELF')
    require(selected.resolve(strict=True) == resolved, 'installed tool selection changed')
    return ({'selected': str(selected), 'resolved': str(resolved), 'stat': identity, **admission.pin(raw)}, raw)

def capture_tools(folder):
    (folder / 'tools').mkdir(mode=448)
    rows = {}
    for name in TOOLS:
        row, raw = tool_identity(name)
        save(folder / 'tools' / name, raw, 320)
        rows[name] = {**row, 'captured': str(folder / 'tools' / name)}
    recheck_tools(folder, rows)
    return rows

def recheck_tools(folder, rows):
    require(type(rows) is dict and set(rows) == set(TOOLS), 'complete collection host-tool set required')
    for name in TOOLS:
        row = rows[name]
        actual, raw = tool_identity(name)
        require(row == {**actual, 'captured': str(folder / 'tools' / name)} and read(row['captured'], 16 << 20) == raw and (Path(row['captured']).stat().st_mode & 511 == 320), 'collection host-tool identity or private copy changed')

class ProcessRecorder:
    """Observe original subprocess calls without changing their budgets or results."""

    def __init__(self, folder):
        self.folder, self.records = (folder, [])
        folder.mkdir(mode=448)

    def invoke(self, command, options, *, execute=None):
        label = 'call-' + str(len(self.records)).zfill(3)
        body = options.get('input', b'')
        require(type(body) is bytes, 'original process input must be bytes')
        save(self.folder / (label + '.input.bin'), body)
        row = {'args': list(map(str, command)), 'input': admission.pin(body), 'timeout_seconds': options['timeout'], 'completed': False, 'timed_out': False, 'pass_fds': list(options.get('pass_fds', ())), 'environment': options.get('env')}
        self.records.append(row)
        primary, streams, started = (None, None, time.monotonic_ns())
        try:
            result = (execute or subprocess.run)(command, **options)
            streams = (result.stdout, result.stderr)
            require(all((type(raw) is bytes for raw in streams)), 'original process streams must be bytes')
            row.update(completed=True, returncode=result.returncode)
            return result
        except subprocess.TimeoutExpired as exc:
            primary, streams = (exc, (exc.stdout or b'', exc.stderr or b''))
            row.update(timed_out=True, error=repr(exc))
            raise
        except BaseException as exc:
            primary = exc
            row['error'] = repr(exc)
            raise
        finally:
            errors = []
            row['elapsed_ns'] = time.monotonic_ns() - started
            if streams is not None:
                for stream, raw in zip(('stdout', 'stderr'), streams):
                    row[stream] = admission.pin(raw)
                    row[stream + '_file'] = label + '.' + stream + '.bin'
                    try:
                        save(self.folder / row[stream + '_file'], raw)
                    except BaseException as exc:
                        errors.append((stream + '-retention', exc))
            row['retention_complete'] = not errors
            row['retention_errors'] = [{'stage': key, 'error': repr(exc)} for key, exc in errors]
            retain(self.folder / (label + '.json'), row, primary, errors)

class PinnedCommands:

    def __init__(self, folder, tools):
        self.folder, self.tools = (folder, tools)
        self.recorder = ProcessRecorder(folder / 'tool-calls')

    def invoke(self, command, *, text=False):
        require(type(command) is list and command and (command[0] in TOOLS) and all((type(part) is str and part and ('\x00' not in part) for part in command)), 'unbound collection template command')
        recheck_tools(self.folder, self.tools)
        result = self.recorder.invoke([self.tools[command[0]]['captured'], *command[1:]], {'stdin': subprocess.DEVNULL, 'capture_output': True, 'check': False, 'timeout': 30, 'env': {'PATH': '', 'LC_ALL': 'C'}})
        result.check_returncode()
        require(len(result.stdout) <= 1 << 20 and len(result.stderr) <= 1 << 20, 'collection template output exceeds its bound')
        recheck_tools(self.folder, self.tools)
        return result.stdout.decode('utf-8') if text else result

    def run(self, command, **options):
        require(options == {'check': True, 'capture_output': True, 'timeout': 30}, 'original collection assembler options changed')
        return self.invoke(command)

    def check_output(self, command, **options):
        require(options == {'text': True, 'timeout': 30}, 'original inspection options changed')
        return self.invoke(command, text=True)

def recheck_records(folder, rows):
    require(type(rows) is list and rows, 'nonempty original process evidence required')
    for index, row in enumerate(rows):
        label = 'call-' + str(index).zfill(3)
        require(type(row) is dict and row.get('completed') is True and (row.get('timed_out') is False) and (type(row.get('returncode')) is int) and (row.get('timeout_seconds') == 30) and (row.get('retention_complete') is True) and (row.get('retention_errors') == []) and (json.loads(read(folder / (label + '.json')), object_pairs_hook=admission.unique_object) == row) and (admission.pin(read(folder / (label + '.input.bin'), 16 << 20)) == row.get('input')), 'original process result or complete input record differs')
        for stream in ('stdout', 'stderr'):
            require(row.get(stream + '_file') == label + '.' + stream + '.bin' and admission.pin(read(folder / row[stream + '_file'], 16 << 20)) == row.get(stream), 'original process stream differs')

def template_child(folder, request, state):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_STACK, (8 << 20, 8 << 20))
    filename = RECOVERY / 'collection_contract.py'
    raw = read(filename)
    require(admission.pin(raw) == state[4][_package_context.mapped_name(filename, ROOT)], 'contract source changed')
    selected = types.ModuleType('_original_collection_contract')
    selected.__file__ = str(filename)
    exec(compile(raw, str(filename), 'exec'), selected.__dict__)
    commands = PinnedCommands(folder, request['tools'])
    selected.subprocess = commands
    adapters = folder / 'adapter-inputs'
    adapters.mkdir(mode=448)
    products = {}
    for name, _packer, _magic, _components, adapter, calls in selected.SPECS:
        path = adapters / adapter
        path.parent.mkdir(parents=True, exist_ok=True)
        save(path, state[3][2][adapter])
        prefix, holes, pin = selected.template(adapters, adapter, calls)
        require(pin.hex() == admission.pin(state[3][2][adapter])['sha256'], 'original adapter source differs')
        save(folder / (name + '.template.bin'), prefix)
        products[name] = {'template': admission.pin(prefix), 'holes': holes, 'adapter_sha256': pin.hex()}
    recheck_tools(folder, request['tools'])
    require([Path(row['args'][0]).name for row in commands.recorder.records] == list(TOOLS) * 4, 'all sixteen original template commands required')
    return {'products': products, 'host_tool_calls': commands.recorder.records, 'original_template_unchanged': True, 'native_hia_executed': False}

def test_child(folder, request, state):
    from tools.run_hia_unittest_gate import complete_result
    output = Path(request['outputs'])
    require(output.is_absolute() and output == folder.parent, 'original fixture output root differs')
    for name, pin in request['images'].items():
        admission.relative_parts(name)
        require(admission.pin(read(output / name)) == pin, 'original collection fixture image differs')
    os.environ['HIA_COLLECTION_CORE_ARTIFACTS'] = str(output / 'core')
    os.environ['HIA_COLLECTION_ARTIFACTS'] = str(output / 'transport')
    modules, suite = ([], unittest.TestSuite())
    for stem in TESTS:
        path = HISTORICAL / 'tests' / (stem + '.py')
        require(read(path) == state[3][2]['tests/' + stem + '.py'], 'original test source changed')
        spec = importlib.util.spec_from_file_location(stem, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        modules.append(module)
        suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(module))
    actual = [item.id() for group in suite for item in group]
    require(actual == state[3][3] and len(actual) == 17, 'complete original test bodies required')
    recorder = ProcessRecorder(folder / 'processes')
    strace, _ = tool_identity('strace')
    require(strace == request['strace'], 'original tracing tool changed')

    def run(command, **options):
        require(set(options) == {'input', 'capture_output', 'timeout', 'env', 'pass_fds'} and options['capture_output'] is True and (options['timeout'] == 30) and (options['env'] == {'PATH': '', 'LANG': 'C', 'LC_ALL': 'C', 'TZ': 'UTC'}), 'original collection process options changed')
        require(tool_identity('strace')[0] == strace, 'original tracing tool changed')
        return recorder.invoke(command, options)
    modules[1].subprocess = types.SimpleNamespace(run=run)
    result, primary, failures, closed = (None, None, [], [])
    try:
        with (folder / 'tests.log').open('x', encoding='utf-8') as stream:
            result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
        require(complete_result(result, 17), 'all original seventeen collection controls must pass')
    except BaseException as exc:
        primary = exc
        raise
    finally:
        for module, classname, names in ((modules[0], TEST_CLASSES[0], ('make', 'admit', 'plan', 'legacy')), (modules[1], TEST_CLASSES[1], ('make', 'admit', 'policy'))):
            cls = getattr(module, classname)
            for name in names:
                image = getattr(cls, name, None)
                if image is None:
                    continue
                try:
                    require(image.memory[:] == image.raw, 'original mapped collection bytes changed')
                except BaseException as exc:
                    failures.append(('mapped-source-' + classname + '.' + name, exc))
                try:
                    image.memory.close()
                    closed.append(classname + '.' + name)
                except BaseException as exc:
                    failures.append(('mapping-close-' + classname + '.' + name, exc))
        try:
            require(tool_identity('strace')[0] == strace, 'original tracing tool changed')
            for name, pin in request['images'].items():
                require(admission.pin(read(output / name)) == pin, 'original fixture image changed')
        except BaseException as exc:
            failures.append(('original-input-after', exc))
        report = {'tests': None if result is None else {'run': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped), 'expected_failures': len(result.expectedFailures), 'unexpected_successes': len(result.unexpectedSuccesses)}, 'original_tests': actual, 'observations': [row for module in modules for row in module.ROWS], 'process_records': recorder.records, 'mappings_closed': closed, 'cleanup_errors': [{'stage': stage, 'error': repr(exc)} for stage, exc in failures]}
        retain(folder / 'original-tests.json', report, primary, failures)
    require(len(closed) == 7, 'all original collection maps must close')
    return report

def pack_child(folder, request):
    """The original collection native ABI, with a separate bounded owner."""
    program, frame = (read(folder / 'program.bin', CAPACITY), read(folder / 'input.bin', CAPACITY))
    require(admission.pin(program) == request['program'] and admission.pin(frame) == request['source'] and program and frame, 'collection pack child image or frame changed')
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_STACK, (8 << 20, 8 << 20))
    image, primary, buffers = (None, None, {})
    report = {'program': admission.pin(program), 'source': admission.pin(frame), 'passed': False, 'output_capacity': PACK_CAPACITY, 'workspace_size': CAPACITY, 'output_initial': 'zero', 'workspace_initial': 'zero', 'return_abi': 'original-c-uint32', 'native_target_entries': 0, 'mapping_closed': False}
    try:
        image = contract.Native(program)
        source = C.create_string_buffer(frame, max(1, len(frame)))
        output = C.create_string_buffer(PACK_CAPACITY)
        workspace = C.create_string_buffer(CAPACITY)
        report['native_target_entries'] = 1
        code = image.call(source, len(frame), output, len(output), workspace, len(workspace))
        buffers = {'input-after.bin': source.raw[:len(frame)], 'output.bin': output.raw, 'workspace.bin': workspace.raw}
        report['core_u32'] = code
        require(type(code) is int and 0 < code <= PACK_CAPACITY and (buffers['input-after.bin'] == frame) and (image.memory[:] == program) and (buffers['output.bin'][code:] == bytes(PACK_CAPACITY - code)), 'original collection pack result/source/full buffer relation differs')
        report.update(passed=True, source_unchanged=True, mapped_image_unchanged=True)
    except BaseException as exc:
        primary = exc
        report['error'] = traceback.format_exc()
        raise
    finally:
        failures = []
        if image is not None:
            try:
                require(image.memory[:] == program, 'collection pack mapped image changed')
            except BaseException as exc:
                failures.append(('mapped-image-after', exc))
            try:
                image.memory.close()
                report['mapping_closed'] = True
            except BaseException as exc:
                failures.append(('mapping-close', exc))
        report['buffers'] = {name: admission.pin(raw) for name, raw in buffers.items()}
        for name, raw in buffers.items():
            try:
                save(folder / name, raw)
            except BaseException as exc:
                failures.append((name + '-retention', exc))
        try:
            require(read(folder / 'program.bin', CAPACITY) == program and read(folder / 'input.bin', CAPACITY) == frame, 'collection pack inputs changed')
        except BaseException as exc:
            failures.append(('pack-inputs-after', exc))
        if failures:
            report['passed'] = False
        report['cleanup_errors'] = [{'stage': stage, 'error': repr(exc)} for stage, exc in failures]
        retain(folder / 'original-pack.json', report, primary, failures)
    return report

def child(folder, expected):
    require(folder.is_absolute() and folder == Path.cwd() and (folder.resolve(strict=True) == folder), 'private collection child directory required')
    raw = read(folder / 'request.json')
    require(admission.pin(raw)['sha256'] == expected, 'collection child request changed')
    request = json.loads(raw, object_pairs_hook=admission.unique_object)
    state = source_state()
    python = Path(sys.executable).resolve(strict=True)
    common = {'schema', 'mode', 'root', 'core', 'catalog', 'core_manifest', 'retained_manifest', 'extensions', 'python'}
    extras = {'templates': {'tools'}, 'tests': {'outputs', 'images', 'strace'}, 'pack': {'program', 'source'}}
    require(type(request) is dict and request.get('mode') in extras and (set(request) == common | extras[request['mode']]) and (request['schema'] == SCHEMA + '.request') and (request['root'] == str(ROOT)) and (request['core'] == current.CORE) and (request['catalog'] == current.CATALOG) and (request['core_manifest'] == admission.pin(state[1])) and (request['retained_manifest'] == admission.pin(state[3][1])) and (request['extensions'] == state[4]) and (canonical(request) == raw) and (request['python'] == {'path': str(python), **admission.pin(read(python, 32 << 20))}), 'closed collection child request or source differs')
    report = {'schema': SCHEMA + '.child', 'mode': request['mode'], 'profile': PROFILE, 'request_sha256': expected, 'passed': False, **{key: False for key in FALSE_BOUNDARIES}}
    primary = None
    try:
        report['loaded_sources'] = imports(state)
        if request['mode'] == 'templates':
            result = template_child(folder, request, state)
        elif request['mode'] == 'pack':
            result = pack_child(folder, request)
        else:
            result = test_child(folder, request, state)
        report.update(result)
        report['passed'] = True
    except BaseException as exc:
        primary = exc
        report['error'] = traceback.format_exc()
        raise
    finally:
        errors = []
        try:
            recheck_state(state)
            report.update(source_after=True, loaded_sources=imports(state))
        except BaseException as exc:
            report.update(source_after=False, passed=False)
            errors.append(('source-recheck', exc))
        report['cleanup_errors'] = [{'stage': stage, 'error': repr(exc)} for stage, exc in errors]
        retain(folder / 'child-result.json', report, primary, errors)

def owned_child(folder, mode, state, **extra):
    from tools.hia_selfhost_process_owner import run_owned
    from hepta.hia_module_compiler_v9_producer import completed_owner
    folder.mkdir(mode=448)
    require(folder.resolve(strict=True) == folder, 'collection child path traverses a symlink')
    if mode == 'templates':
        extra = {'tools': capture_tools(folder)}
    elif mode == 'pack':
        require(set(extra) == {'program_raw', 'source_raw'} and all((type(raw) is bytes and 0 < len(raw) <= CAPACITY for raw in extra.values())), 'bounded complete collection pack inputs required')
        save(folder / 'program.bin', extra['program_raw'])
        save(folder / 'input.bin', extra['source_raw'])
        extra = {'program': admission.pin(extra['program_raw']), 'source': admission.pin(extra['source_raw'])}
    python = Path(sys.executable).resolve(strict=True)
    request = {'schema': SCHEMA + '.request', 'mode': mode, 'root': str(ROOT), 'core': current.CORE, 'catalog': current.CATALOG, 'core_manifest': admission.pin(state[1]), 'retained_manifest': admission.pin(state[3][1]), 'extensions': state[4], 'python': {'path': str(python), **admission.pin(read(python, 32 << 20))}, **extra}
    raw = canonical(request)
    save(folder / 'request.json', raw)
    owner = run_owned(_package_context.current().forward_python([sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--child', str(folder), '--request-sha256', admission.pin(raw)['sha256']]), cwd=folder, env={'PATH': '', 'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1'}, stdout_path=folder / 'child.stdout', stderr_path=folder / 'child.stderr', receipt_path=folder / 'owner.json', qualification_seconds=20, cleanup_seconds=3)
    require(completed_owner(owner), 'collection child did not complete under its original 20/3 owner')
    saved = read(folder / 'owner.json', 4 << 20)
    data = json.loads(saved, object_pairs_hook=admission.unique_object)
    require(admission.pin(saved)['sha256'] == owner.get('receipt_sha256') and {k: v for k, v in owner.items() if k not in ('receipt_sha256', 'supervisor_returncode')} == data, 'original collection owner receipt differs')
    result_raw = read(folder / 'child-result.json', 4 << 20)
    result = json.loads(result_raw, object_pairs_hook=admission.unique_object)
    require(result.get('schema') == SCHEMA + '.child' and result.get('mode') == mode and (result.get('profile') == PROFILE) and (result.get('passed') is True) and (result.get('source_after') is True) and (result.get('cleanup_errors') == []) and (result.get('request_sha256') == admission.pin(raw)['sha256']) and all((result.get(key) is False for key in FALSE_BOUNDARIES)) and (read(folder / 'request.json') == raw) and (read(folder / 'child.stdout') == b'') and (read(folder / 'child.stderr') == b''), 'collection child source/result/streams differ')
    require({'path': str(python), **admission.pin(read(python, 32 << 20))} == request['python'], 'collection child interpreter changed')
    recheck_state(state)
    if mode == 'templates':
        recheck_tools(folder, request['tools'])
        recheck_records(folder / 'tool-calls', result.get('host_tool_calls'))
    elif mode == 'tests':
        recheck_records(folder / 'processes', result.get('process_records'))
        require(tool_identity('strace')[0] == request['strace'], 'original tracing tool changed')
        raw_tests = read(folder / 'original-tests.json', 4 << 20)
        original = json.loads(raw_tests, object_pairs_hook=admission.unique_object)
        require(all((result.get(key) == value for key, value in original.items())), 'original seventeen-test record differs from its child observation')
    return (result, {'owner': owner, 'result': admission.pin(result_raw), 'request': admission.pin(raw), 'source_after': True, 'after_ECHILD': True})

def packed_output(stages, folder, label, program, source, state):
    """Keep the original packer ABI without changing the 1 MiB legacy child."""
    require(program in stages.images and read(program) == stages.images[program], 'collection packer changed')
    folder = folder / label
    result, owner = owned_child(folder, 'pack', state, program_raw=stages.images[program], source_raw=source)
    size = result.get('core_u32')
    require(type(size) is int and 0 < size <= PACK_CAPACITY and (result.get('program') == admission.pin(stages.images[program])) and (result.get('source') == admission.pin(source)) and (result.get('output_capacity') == PACK_CAPACITY) and (result.get('workspace_size') == CAPACITY) and (result.get('output_initial') == result.get('workspace_initial') == 'zero') and (result.get('return_abi') == 'original-c-uint32') and (type(result.get('native_target_entries')) is int) and (result['native_target_entries'] == 1) and (result.get('source_unchanged') is True) and (result.get('mapped_image_unchanged') is True) and (result.get('mapping_closed') is True) and (set(result.get('buffers', {})) == {'input-after.bin', 'output.bin', 'workspace.bin'}), 'original collection packer observation differs')
    retained = {name: read(folder / name, PACK_CAPACITY) for name in result['buffers']}
    require({name: admission.pin(raw) for name, raw in retained.items()} == result['buffers'] and retained['input-after.bin'] == source and (len(retained['output.bin']) == PACK_CAPACITY) and (len(retained['workspace.bin']) == CAPACITY) and (retained['output.bin'][size:] == bytes(PACK_CAPACITY - size)) and (read(folder / 'program.bin') == stages.images[program]) and (read(folder / 'input.bin') == source), 'complete collection packer buffers differ')
    original = json.loads(read(folder / 'original-pack.json'), object_pairs_hook=admission.unique_object)
    require(all((result.get(key) == value for key, value in original.items())), 'original pack record differs from its child observation')
    stages.retained.update({folder / name: raw for name, raw in retained.items()})
    return (retained['output.bin'][:size], {'case': label, 'owner': owner, 'observation': result, 'development_owner_seconds': 20, 'cleanup_seconds': 3})

def build(core_root, compiler, output):
    core_root, compiler, output = (Path(p).absolute() for p in (core_root, compiler, output))
    require(core_root == ROOT, 'collection requires its own complete current source tree')
    state = source_state()
    compiler_raw = read(compiler, B3_BYTES)
    require(admission.pin(compiler_raw) == {'bytes': B3_BYTES, 'sha256': B3_SHA256} and state[2][B3_SOURCE] == B3_SOURCE_PIN, 'retained B3 or current compiler source differs')
    source_preflight = preflight()
    output.mkdir(mode=448)
    for name in ('core', 'transport', 'native-stages', 'pack-calls'):
        (output / name).mkdir(mode=448)
    stages = NativeStages(compiler, compiler_raw, state[2]['tools/hia_selfhost_child.py']['sha256'])
    report = {'schema': SCHEMA, 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'historical': state[3][0]['historical'], 'retained_source_manifest': admission.pin(state[3][1]), 'retained_source_files': {name: admission.pin(raw) for name, raw in state[3][2].items()}, 'complete_core_source_files': len(state[2]), 'complete_core_snapshot': admission.pin(canonical(state[2])), 'source_preflight': source_preflight, 'driver_sources': state[4], 'retained_B3': admission.pin(compiler_raw), 'fresh_cold_campaign': None, 'historical_full_worker_authority_selected': False, 'original_driver': ORIGINAL_DRIVER, 'historical_results_transferred': False, 'original_tests_changed': False, 'compilations': {}, 'products': {}, 'pack_calls': [], 'passed': False, 'phase': 'source', **{key: False for key in FALSE_BOUNDARIES}}
    primary, started, images, fixtures = (None, time.monotonic(), {}, {})
    try:
        report['phase'] = 'native-compilation'
        for label, (filename, destination) in contract.PARTS.items():
            raw = state[3][2]['examples/hia_bootstrap/' + filename]
            path, receipt = stages.compile(output / 'native-stages', label, compiler, raw)
            image = stages.images[path]
            fixture = output / destination / (label + '.flat')
            save(fixture, image)
            stages.retained[fixture] = image
            fixtures[fixture.relative_to(output).as_posix()] = admission.pin(image)
            images[filename] = path
            report['compilations'][filename] = {'path': str(fixture), 'source': admission.pin(raw), 'image': admission.pin(image), 'receipt': receipt}
        report['phase'] = 'original-host-templates'
        templates, owner = owned_child(output / 'templates', 'templates', state)
        report['templates_owner'] = owner
        require(set(templates['products']) == {row[0] for row in contract.SPECS} and len(templates['host_tool_calls']) == 16, 'four original ELF template comparisons required')
        report['phase'] = 'native-pack-and-complete-ELF'
        for name, packer, magic, components, adapter, calls in contract.SPECS:
            parts = [stages.images[images[filename]] for filename in components]
            frame = magic + struct.pack('<' + 'Q' * len(parts), *map(len, parts)) + b''.join(parts)
            actual, observation = packed_output(stages, output / 'pack-calls', name, images[packer], frame, state)
            report['pack_calls'].append(observation)
            selected = templates['products'][name]
            prefix = read(output / 'templates' / (name + '.template.bin'))
            require(admission.pin(prefix) == selected['template'] and selected['adapter_sha256'] == admission.pin(state[3][2][adapter])['sha256'], 'original assembled template relation differs')
            expected = bytearray(prefix + b''.join(parts))
            struct.pack_into('<2Q', expected, 96, len(expected), len(expected))
            for label, index in calls:
                at = selected['holes'][label]
                struct.pack_into('<i', expected, at, len(prefix) + sum(map(len, parts[:index])) - at - 4)
            require(actual == expected, 'complete collection ELF differs: ' + name)
            path = output / 'transport' / name
            save(path, actual, 320)
            stages.retained[path] = actual
            fixtures[path.relative_to(output).as_posix()] = admission.pin(actual)
            report['products'][name] = {'path': str(path), **admission.pin(actual), 'complete_elf_comparison': True, 'packer': packer, 'adapter': adapter, 'adapter_sha256': selected['adapter_sha256']}
        report['phase'] = 'original-seventeen-tests'
        tests, owner = owned_child(output / 'original-tests', 'tests', state, outputs=str(output), images=fixtures, strace=tool_identity('strace')[0])
        require(tests.get('original_tests') == state[3][3] and tests.get('tests') == {'run': 17, 'failures': 0, 'errors': 0, 'skipped': 0, 'expected_failures': 0, 'unexpected_successes': 0} and (len(tests.get('mappings_closed', [])) == 7), 'complete original controls and closure required')
        report.update(original_tests=tests, tests_owner=owner, passed=True, phase='completed')
    except BaseException as exc:
        primary = exc
        report.update(passed=False, error=traceback.format_exc())
        raise
    finally:
        failures = []
        try:
            stages.recheck()
            recheck_state(state)
            report.update(source_after=True, loaded_sources=imports(state))
        except BaseException as exc:
            report.update(source_after=False, passed=False)
            failures.append(('source-recheck', exc))
        try:
            stages.close()
            report['mappings_closed'] = True
        except BaseException as exc:
            report.update(mappings_closed=False, passed=False)
            failures.append(('mapping-close', exc))
        report.update(native_compile_calls=len(stages.calls), native_calls=stages.calls, native_stage_attempts=stages.attempts, elapsed_seconds=time.monotonic() - started, cleanup_errors=[{'stage': stage, 'error': repr(exc)} for stage, exc in failures])
        retain(output / 'BUILD.json', report, primary, failures)
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-import-preflight', action='store_true')
    parser.add_argument('--child', type=Path)
    parser.add_argument('--request-sha256')
    for name in ('core-source-root', 'compiler', 'output'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    if args.source_import_preflight:
        require(all((value is None for value in (args.child, args.request_sha256, args.core_source_root, args.compiler, args.output))), 'source preflight has no native inputs')
        print(canonical(preflight()).decode(), end='')
    elif args.child is not None:
        require(type(args.request_sha256) is str and len(args.request_sha256) == 64 and all((ch in '0123456789abcdef' for ch in args.request_sha256)) and (args.core_source_root is args.compiler is args.output is None), 'closed child request required')
        child(args.child, args.request_sha256)
    else:
        require(args.request_sha256 is None and args.core_source_root is not None and (args.compiler is not None) and (args.output is not None), 'complete collection inputs required')
        result = build(args.core_source_root, args.compiler, args.output)
        print(json.dumps({key: result[key] for key in ('passed', 'phase', 'native_compile_calls', 'source_after', 'mappings_closed')}, sort_keys=True))
if __name__ == '__main__':
    main()
