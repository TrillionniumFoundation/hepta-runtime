# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete-source service compilation through cold B3 and current G3.

The producer is selected before compilation. Its failure is terminal. Original
cold admission, all 160 G3 calls, module limits and process budgets are retained.
Generated images do not qualify or activate the whole service.
"""
from __future__ import annotations
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import types

SCHEMA = 'hepta.runtime.public-hia-service-compiler.v2'
MODE = 'cold-b3-and-recursive-bool-g3.v1'
LIMIT = 1 << 20
LEGACY_MODULE_PATHS = {
    'workspace': 'experiments/hia_compiler_modules_v4/workspace.py',
    'workspace_v5': 'experiments/hia_compiler_modules_v5/workspace_v5.py',
    'native_transport_v5': 'experiments/hia_compiler_modules_v5/native_transport_v5.py',
    'generate_compiler_module_v4': 'experiments/hia_compiler_modules_v4/generate_compiler_module_v4.py',
    'generate_compiler_module_v4_transport': 'experiments/hia_compiler_modules_v4/generate_compiler_module_v4_transport.py',
    'generate_compiler_module_v5': 'experiments/hia_compiler_modules_v5/generate_compiler_module_v5.py',
    'generate_compiler_module_v5_transport': 'experiments/hia_compiler_modules_v5/generate_compiler_module_v5_transport.py',
}
DRIVER_PINS = {
    'current_consumer_admission.py': '2b80967736cf8f33433e36754840382d1b317d1a8fd09bdb9801475e8c948591',
    'run_current_consumer.py': 'a95d2ab00c24c91778c3329732405c6b42ebb6cec46c0f02f4baf0e73d0ec81c',
    'run_current_source_slot_bridge.py': 'd6e9f66e3bba5c142b2e3067b5d8292d8bed23a79cd5bbac3a53c71da14d9e6f',
    'test_current_consumer_bindings.py': 'ee17060ebf3b1dea0ace0ccf3b2f426f627b0899123ec78db4117bdd4160a9d9',
}
LOWERING_PINS = {
    'project_word64_workspace.py': '0fb3fb0f9b8731a4b2f7fc4dbf4469f625980d3134f5079daa1f32b0ef605cbd',
    'project_word64_v1.py': '7a9e704796688ed148b8f5c300a7c093e57d8a8424e5b7ec050120f8a26858c4',
}
BULK_PINS = {
    'project_buffer_fill_range.py': '2942b8781e2e605d65d9cdbe1a4a06af48fc95d9abc3de339620ef52d848f42f',
}
WORD64 = frozenset('buffer.' + op + '.u64.' + order
                   for op in ('load', 'store') for order in ('le', 'be'))
SCALAR = frozenset(('const', 'call', 'int.add.wrap', 'int.sub.wrap', 'int.mul.wrap',
    'int.add.checked', 'int.sub.checked', 'int.mul.checked', 'int.div.checked',
    'int.rem.checked', 'int.neg.checked', 'bit.not', 'bit.and', 'bit.or', 'bit.xor',
    'int.shl.checked', 'int.shr.checked', 'int.cast', 'compare.eq', 'compare.ne',
    'compare.lt', 'compare.le', 'compare.gt', 'compare.ge', 'bool.and', 'bool.or',
    'bool.not', 'select', 'buffer.len', 'buffer.load', 'buffer.store'))
BORROWED = SCALAR | WORD64 | frozenset(('buffer.swap', 'buffer.fill', 'buffer.fill_range',
    'buffer.copy', 'buffer.copy_range', 'buffer.move_within', 'borrow.read', 'borrow.mut', 'loan.end'))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def read_json(raw):
    def unique(items):
        result = {}
        for name, value in items:
            require(name not in result, 'duplicate current-service JSON member')
            result[name] = value
        return result
    def constant(value):
        raise ValueError('nonfinite current-service JSON number: ' + value)
    return json.loads(raw, object_pairs_hook=unique, parse_constant=constant)


def execute_captured(name, path, raw):
    """Execute precisely the checked bytes, without a second pathname read."""
    require(name not in sys.modules, 'duplicate current compiler adapter module')
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    except BaseException:
        if sys.modules.get(name) is module:
            del sys.modules[name]
        raise
    return module


class PhysicalFile:
    def __init__(self, path, read):
        self.path, self.read = Path(path).absolute(), read
        before = self.stamp()
        raw = read(self.path)
        self.identity, self.pin, self.raw = before, pin(raw), raw
        require(self.stamp() == before, 'file changed during capture')
        _retain_physical_byte_pin(self, raw)

    def stamp(self):
        value = self.path.lstat()
        return tuple(getattr(value, key) for key in
            ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))

    def recheck(self):
        require(self.stamp() == self.identity
                and _complete_physical_byte_pin(pin, self, self.read(self.path)) == self.pin
                and self.stamp() == self.identity, 'retained producer file changed: ' + str(self.path))

    def record(self):
        self.recheck()
        return {'path': str(self.path), **self.pin}


def source_plan(document, limits, *, public_b3_contract=None):
    """Conservative capability/capacity routing, with no native call or fallback."""
    require(document.get('schema') in ('hepta.hia.program.v8', 'hepta.hia.program.v9')
            and not document.get('exports'), 'closed v8/v9 service program required')
    functions = document['functions']
    public = public_b3_contract is not None
    if public:
        contract = public_b3_contract
        recursion = [row for row in contract.get('support', []) if row.get('area') == 'recursion']
        require(contract.get('limits') == limits
                and contract.get('abi', {}).get('source_entry') ==
                    'first defined function; emitted public symbol stays f0'
                and contract['abi'].get('core_types') == ['readbuf', 'mutbuf', 'mutbuf']
                and contract['abi'].get('core_return') == 'u32'
                and len(recursion) == 1 and recursion[0].get('status') == 'bounded_subset'
                and recursion[0].get('items') == [
                    'direct self call immediately returning its exact zero-to-three scalar/owner/loan result tuple in order',
                    'parallel argument staging and same-frame entry jump',
                    'non-tail self calls and mutual recursion rejected',
                    'non-tail cycles in non-entry-reachable functions rejected']
                and recursion[0].get('limits', {}).get('additional_frames_per_self_tail_call') == 0,
                'admitted original B3 public entry/self-tail source contract differs')
    require(functions and (public or functions[0]['name'] == 'f0')
            and [row['type'] for row in functions[0]['params']] == ['readbuf', 'mutbuf', 'mutbuf']
            and functions[0]['returns'] == ['u32'], 'complete service entry ABI differs')
    all_ops = [op for function in functions for block in function['blocks'] for op in block['ops']]
    ops = {op['op'] for op in all_ops}
    require(ops <= BORROWED, 'service opcode outside explicit borrowed producer profile: '
            + ','.join(sorted(ops - BORROWED)))
    expected = {'functions': 128, 'blocks_total': 1536, 'instructions': 8192,
        'source_bytes': LIMIT, 'output_capacity_bytes': LIMIT, 'workspace_required_bytes': LIMIT,
        'blocks_per_function': 256, 'parameters_or_arguments': 16, 'ssa_names_per_function': 2048,
        'function_results': 3, 'instruction_results': 3}
    require(all(type(limits.get(key)) is int and limits[key] == value for key, value in expected.items()),
            'original standalone source/capacity contract differs')
    names = {function['name'] for function in functions}
    require(len(names) == len(functions), 'duplicate complete-source function')
    graph, self_tail = {}, {}
    for function in functions:
        blocks = function['blocks']
        require(len(function['params']) <= 16 and len(function['returns']) <= 3
                and len(blocks) <= 256, 'function exceeds original signature or block capacity')
        variables = {row['name'] for row in function['params']}
        targets, tail_blocks, all_self_tail = set(), [], True
        for block in blocks:
            require(len(block.get('params', [])) <= 16, 'block parameter capacity differs')
            variables.update(row['name'] for row in block.get('params', []))
            for index, operation in enumerate(block['ops']):
                require(len(operation['args']) <= 16 and len(operation['out']) <= 3,
                        'operation exceeds original argument/result capacity')
                variables.update(row['name'] for row in operation['out'])
                if operation['op'] == 'call':
                    targets.add(operation['attrs']['function'])
                    if public and operation['attrs']['function'] == function['name']:
                        exact = (index == len(block['ops']) - 1
                            and len(operation['args']) == len(function['params'])
                            and [row['type'] for row in operation['out']] == function['returns']
                            and block.get('term') == {'op': 'ret',
                                'values': [row['name'] for row in operation['out']]})
                        all_self_tail = all_self_tail and exact
                        if exact:
                            tail_blocks.append(block['id'])
        require(len(variables) <= 2048 and targets <= names,
                'source exceeds original SSA capacity or has an external callee')
        if public and tail_blocks and all_self_tail:
            targets.remove(function['name'])
            self_tail[function['name']] = tail_blocks
        graph[function['name']] = targets
    active, done, recursive = set(), set(), set()
    def visit(name):
        if name in active:
            recursive.add(name)
            return
        if name in done:
            return
        active.add(name)
        for target in sorted(graph[name]):
            visit(target)
        active.remove(name)
        done.add(name)
    for name in sorted(graph):
        visit(name)
    counts = {'functions': len(functions), 'blocks_total': sum(len(f['blocks']) for f in functions),
              'instructions': len(all_ops)}
    reasons = [key for key, value in counts.items() if value > limits[key]]
    if recursive:
        reasons.append('explicit_recursive_SCC')
    if ops & WORD64:
        reasons.append('explicit_word64_lowering')
    route = 'recursive-bool-g3' if reasons else 'cold-b3'
    if route == 'recursive-bool-g3':
        require(functions[0]['name'] == 'f0', 'current G3 entry must remain the complete original f0')
        allowed = SCALAR | WORD64 | {'buffer.fill_range'}
        require(ops <= allowed, 'G3 bulk/loan opcode not admitted: '
                + ','.join(sorted(ops - allowed)))
        if 'buffer.fill_range' in ops:
            reasons.append('explicit_fill_range_lowering')
    result = {'schema': 'hepta.runtime.current-service-source-route.v2', 'producer_path': route,
        'reasons': reasons, 'original_counts': counts, 'opcodes': sorted(ops),
        'recursive_functions': sorted(recursive), 'producer_selected_before_native_execution': True,
        'failure_fallback_allowed': False, 'limits': expected}
    if public:
        result['public_b3_source_contract'] = {
            'profile': 'original-B3-first-defined-entry-and-exact-self-tail.v1',
            'entry_source_name': functions[0]['name'], 'emitted_public_symbol': 'f0',
            'exact_self_tail_blocks': self_tail,
            'original_contract': pin(canonical({'abi': contract['abi'], 'recursion': recursion[0]})),
            'source_rewritten': False, 'native_budget_changed': False}
    return result


def execution_value(value):
    """Exact immutable code/constant representation, without marshal ref flags."""
    from types import CodeType
    import struct
    kind = type(value)
    if kind is CodeType:
        fields = ('co_argcount', 'co_posonlyargcount', 'co_kwonlyargcount', 'co_nlocals',
            'co_stacksize', 'co_flags', 'co_code', 'co_names', 'co_varnames', 'co_filename',
            'co_name', 'co_qualname', 'co_firstlineno', 'co_linetable', 'co_exceptiontable',
            'co_freevars', 'co_cellvars')
        return ('code', tuple((name, getattr(value, name)) for name in fields),
                tuple(execution_value(item) for item in value.co_consts))
    if kind in (type(None), bool, int, str, bytes, type(Ellipsis)):
        return (kind.__name__, value)
    if kind is float:
        return ('float', struct.pack('>d', value))
    if kind is complex:
        return ('complex', struct.pack('>dd', value.real, value.imag))
    if kind is tuple:
        return ('tuple', tuple(execution_value(item) for item in value))
    if kind is frozenset:
        return ('frozenset', frozenset(execution_value(item) for item in value))
    if kind is slice:
        return ('slice', execution_value(value.start), execution_value(value.stop),
                execution_value(value.step))
    raise ValueError('unsupported captured code constant: ' + kind.__name__)


def source_module_type(base):
    class AllSourceModules(base.SourceBoundCompilerModules):
        """Keep the repository's actual SourceFileLoader admission contract.

        The original compiler checks the exact loader type.  A process-local
        execution audit compares the code about to execute with code compiled
        from the complete captured source, before its first instruction. This
        also checks cached bytecode without changing the compiler's importer.
        """

        def __init__(self, root, sources):
            super().__init__(root, sources)
            self.pending = {}

        @staticmethod
        def owns(name):
            return (name in LEGACY_MODULE_PATHS or name in ('hepta', 'tools', 'experiments')
                    or name.startswith(('hepta.', 'tools.', 'experiments.')))

        def find_spec(self, fullname, path=None, target=None):
            if not self.owns(fullname):
                return None
            from importlib.machinery import PathFinder, SourceFileLoader
            from importlib.util import spec_from_file_location, spec_from_loader
            require(target is None, 'current compiler module reload is not admitted')
            if fullname in LEGACY_MODULE_PATHS:
                relative = LEGACY_MODULE_PATHS[fullname]
                location = str(self.root / relative)
                original = PathFinder.find_spec(fullname, path)
                require(relative in self.sources and original is not None
                        and original.origin == location and type(original.loader) is SourceFileLoader
                        and original.loader.path == location,
                        'legacy compiler alias did not resolve to its exact captured source: ' + fullname)
                return self.bind_source(fullname, relative, original)
            relative = fullname.replace('.', '/')
            if relative + '/__init__.py' not in self.sources and relative + '.py' not in self.sources:
                require(any(name.startswith(relative + '/') for name in self.sources),
                        'unbound current compiler namespace: ' + fullname)
                spec = spec_from_loader(fullname, loader=None, is_package=True)
                spec.submodule_search_locations = [str(self.root / relative)]
                return spec
            package = relative + '/__init__.py'
            relative = package if package in self.sources else relative + '.py'
            location = str(self.root / relative)
            loader = SourceFileLoader(fullname, location)
            spec = spec_from_file_location(fullname, location, loader=loader,
                submodule_search_locations=[str(Path(location).parent)] if relative == package else None)
            return self.bind_source(fullname, relative, spec)

        def bind_source(self, fullname, relative, spec):
            location = str(self.root / relative)
            raw = base.read_regular(Path(location))
            require(pin(raw) == {key: self.sources[relative][key] for key in ('bytes', 'sha256')},
                    'compiler module changed before source capture: ' + relative)
            expected = execution_value(compile(raw, location, 'exec', dont_inherit=True, optimize=0))
            self.pending[fullname] = (location, relative, expected, spec.loader)
            self.module_paths[fullname] = relative
            return spec

        def audit_execution(self, event, arguments):
            if event != 'exec':
                return
            code = arguments[0]
            location = code.co_filename
            if not Path(location).is_relative_to(self.root):
                return
            from types import ModuleType
            candidates = [(name, row, sys.modules.get(name)) for name, row in self.pending.items()
                          if row[0] == location and name not in self.executed
                          and type(sys.modules.get(name)) is ModuleType]
            require(len(candidates) == 1, 'unbound or ambiguous repository code execution: ' + location)
            name, (_location, relative, expected, loader), module = candidates[0]
            require(module.__file__ == location and module.__spec__.loader is loader
                    and module.__spec__.origin == location and execution_value(code) == expected,
                    'actual repository code differs from captured source before execution: ' + relative)
            self.executed[name] = (relative, module)

        def recheck_executed(self):
            for name, (relative, module) in self.executed.items():
                location = str(self.root / relative)
                require(sys.modules.get(name) is module and module.__file__ == location
                        and module.__spec__.origin == location
                        and module.__spec__.loader is self.pending[name][3]
                        and not getattr(module.__spec__, '_initializing', False),
                        'captured source execution did not retain a completed module: ' + name)

        def install(self):
            super().install()
            sys.addaudithook(self.audit_execution)

    return AllSourceModules


FRESH_PROFILE_FIELD = 'external_profile_author'
FRESH_PROFILE_BASE = {
    'path': 'native/public_hia_service_compiler_1419_v1.json',
    'bytes': 1496,
    'sha256': 'd443780115bdbd8888b572b1aa925418a9e31bdcafac28d52888c09ab271167e',
    'git_blob': '723a60db3923291937ce9215a2a3931934526d0a',
}
FRESH_PROFILE_DOMAIN = {
    'schema': 'hepta.runtime.current-g3-external-profile-domain.v1',
    'original_profile': FRESH_PROFILE_BASE,
    'author_entry': 'scripts/public_hia_service_compiler.py --author-profile',
    'relative_output_from_cold_parent': 'current-service-profile-author',
    'candidate_file': 'candidate-profile.json',
    'profile_file': 'public_hia_service_compiler.json',
    'report_file': 'PROFILE_AUTHOR.json',
    'rebound_records': ['baseline', 'generations', 'cold.report', 'cold.qualification'],
    'native_qualification_transferred': False,
}
FRESH_PROFILE_NAMES = {
    4: 'native/public_hia_service_compiler_1419_fresh_v1.json',
    1: 'native/public_hia_service_compiler_1419_fresh_serial_v1.json',
}


def encoded_profile(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def fresh_profile_recipe(original, workers=4):
    require(type(original) is bytes and pin(original) == {
        key: FRESH_PROFILE_BASE[key] for key in ('bytes', 'sha256')}
        and hashlib.sha1(b'blob ' + str(len(original)).encode() + b'\0' + original).hexdigest()
            == FRESH_PROFILE_BASE['git_blob'], 'complete reviewed fresh-profile predecessor differs')
    require(type(workers) is int and workers in (1, 4), 'exact one or four complete readers required')
    value = read_json(original)
    require(type(value) is dict and encoded_profile(value) == original
            and FRESH_PROFILE_FIELD not in value and 'evidence_read_workers' not in value,
            'canonical original compiler profile required')
    value[FRESH_PROFILE_FIELD] = read_json(encoded_profile(FRESH_PROFILE_DOMAIN))
    if workers == 1:
        value['evidence_read_workers'] = 1
    return encoded_profile(value)


def restore_fresh_profile_recipe(raw):
    require(type(raw) is bytes, 'immutable complete profile recipe required')
    value = read_json(raw)
    require(type(value) is dict and encoded_profile(value) == raw
            and encoded_profile(value.get(FRESH_PROFILE_FIELD)) == encoded_profile(FRESH_PROFILE_DOMAIN),
            'explicit complete fresh-profile author domain differs')
    workers = selected_read_workers(value)
    del value[FRESH_PROFILE_FIELD]
    value.pop('evidence_read_workers', None)
    original = encoded_profile(value)
    require(fresh_profile_recipe(original, workers) == raw,
            'whole original fresh-profile recipe inverse differs')
    return original, workers


class FreshProfileFile(PhysicalFile):
    """Bind all nine physical fields for new external author inputs."""
    def stamp(self):
        value = self.path.lstat()
        return tuple(getattr(value, key) for key in
            ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink',
             'st_size', 'st_mtime_ns', 'st_ctime_ns'))


def _physical_byte_pin_issuer(*, maximum_bytes=256 << 20, maximum_records=8192):
    """Retain bounded full bytes, never a file-validity or read result cache.

    Every recheck still obtains fresh complete bytes at its original position.
    Only an exact complete match may reuse a privately computed original pin.
    Unknown owners, changed hashing dependencies and capacity misses execute
    the original pin call. No exception is caught and retried as a fallback.
    """
    import weakref
    from threading import RLock

    kind, length, identity, total = type, len, id, sum
    body_type, integer_type = bytes, int
    getpid, weak = os.getpid, weakref.ref
    original_pin, code = pin, pin.__code__
    namespace, builtin_namespace = pin.__globals__, pin.__builtins__
    hash_module, hash_fields = hashlib, hashlib.__dict__
    sha256, module_type = hashlib.sha256, types.ModuleType
    builtin_function_type = types.BuiltinFunctionType
    original_types = (PhysicalFile, FreshProfileFile)
    require(kind(maximum_bytes) is integer_type and 0 <= maximum_bytes <= 256 << 20
            and kind(maximum_records) is integer_type and 0 <= maximum_records <= 8192,
            'bounded physical byte witness limits required')
    issued, owner_pid, lock = {}, getpid(), RLock()

    def owner_process():
        if getpid() == owner_pid:
            return True
        # An inherited lock may belong to a vanished thread. Never acquire it.
        # The child has its own dictionary copy and may discard these witnesses.
        issued.clear()
        return False

    def original_call(call):
        return (call is original_pin and call.__code__ is code
                and namespace.get('len', builtin_namespace.get('len')) is length
                and namespace.get('hashlib') is hash_module
                and kind(hash_module) is module_type
                and hash_fields.get('sha256') is sha256)

    def retain(owner, raw):
        if (not owner_process()
                or not (kind(owner) is original_types[0] or kind(owner) is original_types[1])
                or kind(raw) is not body_type or kind(sha256) is not builtin_function_type):
            return
        key, size = identity(owner), length(raw)
        def release(reference):
            if not owner_process():
                return
            with lock:
                row = issued.get(key)
                if row is not None and row[0] is reference:
                    del issued[key]
        reference = weak(owner, release)
        reservation = (reference, raw, size, None)
        committed = False
        try:
            with lock:
                if (key in issued or length(issued) >= maximum_records
                        or size > maximum_bytes - total(row[2] for row in issued.values())):
                    return
                # A pending record already occupies both quotas before SHA can
                # release the GIL. There is no separately drifting byte counter.
                issued[key] = reservation
            digest = sha256(raw).hexdigest()
            if not owner_process():
                return
            with lock:
                if issued.get(key) is reservation:
                    issued[key] = (reference, raw, size, digest)
                    committed = True
        finally:
            if not committed and owner_process():
                with lock:
                    if issued.get(key) is reservation:
                        del issued[key]

    def complete(call, owner, raw):
        if (owner_process()
                and (kind(owner) is original_types[0] or kind(owner) is original_types[1])
                and kind(raw) is body_type and original_call(call)):
            with lock:
                row = issued.get(identity(owner))
            if (row is not None and row[0]() is owner and row[3] is not None
                    and raw == row[1]):
                return {'bytes': length(raw), 'sha256': row[3].encode('ascii').decode('ascii')}
        return call(raw)

    return retain, complete


_retain_physical_byte_pin, _complete_physical_byte_pin = _physical_byte_pin_issuer()


class AuthoredProfile:
    """Admit one fresh original-author output without rewriting Runtime source.

The four producer records are the only dynamic fields. The real constructor
still performs every original cold and 160-call lineage admission afterward.
The entire external author directory remains in physical custody.
    """
    def __init__(self, base, runtime, source, cold, area, named, raw,
                 baseline, generations, evidence_type, selection):
        runtime, source, cold, area, named, baseline, generations = (
            Path(value).absolute() for value in
            (runtime, source, cold, area, named, baseline, generations))
        original, workers = restore_fresh_profile_recipe(raw)
        require(named == runtime / FRESH_PROFILE_NAMES[workers],
                'fresh external profile requires its explicit named source domain')
        self.named = FreshProfileFile(named, base.read_regular)
        self.original = FreshProfileFile(runtime / FRESH_PROFILE_BASE['path'], base.read_regular)
        require(self.named.raw == raw and self.original.raw == original,
                'named fresh recipe or complete predecessor changed')
        self.root = cold.parent / FRESH_PROFILE_DOMAIN['relative_output_from_cold_parent']
        require(self.root.resolve(strict=True) == self.root
                and all(not self.root.is_relative_to(path) and not path.is_relative_to(self.root)
                        for path in (runtime, source, area, baseline, generations)),
                'fresh author directory must be canonical and separate from sources and producers')
        self.tree = evidence_type(self.root, selection)
        self.candidate_file = FreshProfileFile(self.root / FRESH_PROFILE_DOMAIN['candidate_file'], base.read_regular)
        self.profile_file = FreshProfileFile(self.root / FRESH_PROFILE_DOMAIN['profile_file'], base.read_regular)
        self.report_file = FreshProfileFile(self.root / FRESH_PROFILE_DOMAIN['report_file'], base.read_regular)
        require(self.profile_file.raw == self.candidate_file.raw,
                'fresh profile differs from the original author admitted candidate')
        self.profile = read_json(self.profile_file.raw)
        retained = read_json(original)
        require(type(self.profile) is dict and set(self.profile) == set(retained)
                and encoded_profile(self.profile) == self.profile_file.raw,
                'complete canonical original-author profile required')

        def immutable_fields(value):
            result = read_json(encoded_profile(value))
            for key in ('baseline', 'generations'):
                result[key] = None
            for key in ('report', 'qualification'):
                result['cold'][key] = None
            return encoded_profile(result)

        require(immutable_fields(self.profile) == immutable_fields(retained),
                'fresh author changed an immutable compiler profile field')
        records = [self.profile['baseline'], self.profile['generations'],
                   self.profile['cold']['report'], self.profile['cold']['qualification']]
        for record in records:
            require(type(record) is dict and set(record) == {'path', 'bytes', 'sha256'}
                    and type(record['path']) is str and Path(record['path']).is_absolute()
                    and type(record['bytes']) is int and record['bytes'] > 0
                    and type(record['sha256']) is str
                    and re.fullmatch('[0-9a-f]{64}', record['sha256']),
                    'complete original-author producer record required')
        require([row['path'] for row in records[:3]] ==
                [str(baseline / 'chain.json'), str(generations / 'chain.json'), str(cold)],
                'fresh author selected another cold or complete G3 lineage')
        self.report = read_json(self.report_file.raw)
        require(type(self.report) is dict and set(self.report) == {
            'schema', 'status', 'profile', 'source_identity', 'compiler_custody_inputs',
            'target_executed', 'whole_public_runtime_qualified', 'production_activated'}
            and self.report['schema'] == 'hepta.runtime.current-service-compiler-profile-author.v2'
            and self.report['status'] == 'COMPLETE_CURRENT_COLD_AND_G3_PROFILE_ADMITTED'
            and encoded_profile(self.report['profile']) == encoded_profile(self.profile_file.record())
            and self.report['target_executed'] is False
            and self.report['whole_public_runtime_qualified'] is False
            and self.report['production_activated'] is False,
            'complete original profile author receipt required')
        for captured in (self.candidate_file, self.profile_file, self.report_file):
            relative = captured.path.relative_to(self.root).as_posix()
            item = self.tree.files[relative]
            require(item == (captured.identity, captured.pin['bytes'], captured.pin['sha256']),
                    'author file was not read from its initial complete physical inventory')
        self._profile_raw = self.profile_file.raw
        self._report_raw = self.report_file.raw
        self._bound_files = tuple(sorted(self.tree.files.items()))
        self._bound_readers = (self.named, self.original, self.tree,
            self.candidate_file, self.profile_file, self.report_file, self.tree.selection)
        self._bound_file_fields = tuple(
            (captured, captured.path, captured.read, captured.identity, captured.raw,
             captured.pin, tuple(sorted(captured.pin.items())))
            for captured in (self.named, self.original, self.candidate_file,
                             self.profile_file, self.report_file))
        self._bound_root = self.root
        self.recheck()

    def recheck(self):
        require(all(current is original for current, original in zip(
            (self.named, self.original, self.tree, self.candidate_file,
             self.profile_file, self.report_file, self.tree.selection), self._bound_readers))
            and self.root == self._bound_root == self.tree.root
            and tuple(sorted(self.tree.files.items())) == self._bound_files
            and all(type(row[0]) is tuple and len(row[0]) == 9
                    and all(type(value) is int for value in row[0])
                    and type(row[1]) is int and type(row[2]) is str
                    for row in self.tree.files.values()),
            'original external-author physical readers or inventory were rebound')
        for captured, path, read, identity, raw, digest, digest_items in self._bound_file_fields:
            require(type(captured) is FreshProfileFile
                    and captured.path is path and captured.read is read
                    and captured.identity is identity and captured.raw is raw
                    and captured.pin is digest
                    and type(identity) is tuple and len(identity) == 9
                    and all(type(value) is int for value in identity)
                    and type(raw) is bytes and type(digest) is dict
                    and set(digest) == {'bytes', 'sha256'}
                    and type(digest['bytes']) is int and type(digest['sha256']) is str
                    and tuple(sorted(digest.items())) == digest_items,
                    'original external-author file reader fields were rebound')
        self.named.recheck()
        self.original.recheck()
        self.tree.recheck()
        for captured in (self.candidate_file, self.profile_file, self.report_file):
            captured.recheck()
            relative = captured.path.relative_to(self.root).as_posix()
            require(self.tree.files[relative] ==
                    (captured.identity, captured.pin['bytes'], captured.pin['sha256']),
                    'author file no longer matches its initial complete physical inventory')
        require(encoded_profile(self.profile) == self._profile_raw
                and encoded_profile(self.report) == self._report_raw,
                'admitted external profile or author metadata changed')

    def admit_authority(self, authority, context):
        self.recheck()
        require(self.tree.selection is context.selection,
                'fresh profile inventory used another original physical reader')
        require(type(authority) is dict
                and encoded_profile(authority.get('profile')) == encoded_profile(self.named.record()),
                'actual compiler authority did not retain the named source recipe')
        expected = read_json(encoded_profile(authority))
        expected['profile'] = self.candidate_file.record()
        require(encoded_profile(self.report['source_identity']) == encoded_profile(authority['source_identity'])
                and encoded_profile(self.report['compiler_custody_inputs']) == encoded_profile(expected),
                'original profile author did not admit this complete current compiler authority')
        return {
            'schema': 'hepta.runtime.current-g3-authored-profile-custody.v1',
            'named_source': self.named.record(), 'complete_original_profile': self.original.record(),
            'candidate': self.candidate_file.record(), 'profile': self.profile_file.record(),
            'author_report': self.report_file.record(), 'author_root': str(self.root),
            'author_files': {name: {'physical': list(row[0]), 'bytes': row[1], 'sha256': row[2]}
                             for name, row in sorted(self.tree.files.items())},
            'native_qualification_transferred': False,
        }


def selected_read_workers(profile):
    """Select the complete read strategy from an explicit source-bound profile."""
    require(type(profile) is dict, 'complete compiler profile object required')
    workers = profile.get('evidence_read_workers', 4)
    require(type(workers) is int and workers in (1, 4),
            'explicit one or four complete evidence readers required')
    return workers


def compiler_type(base):
    AllSourceModules = source_module_type(base)

    class CurrentServiceCompilerV2(base.CurrentServiceCompiler):
        def __init__(self, runtime, source, cold, area, *, compiler_profile=base.PROFILE,
                     g3_baseline, g3_generations, _profile_input=None, _author_only=False):
            require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
                    'isolated, nonoptimized compiler process required')
            self.runtime, self.hepta, self.cold, self.area = (
                Path(value).absolute() for value in (runtime, source, cold, area))
            require(all(path.resolve(strict=True) == path for path in
                        (self.runtime, self.hepta, self.cold, self.area)), 'canonical current inputs required')
            require(not self.area.is_relative_to(self.runtime) and not self.area.is_relative_to(self.hepta),
                    'compiler evidence must be outside source trees')
            self.root = self.area / 'modules-build'
            self.profile_path = (base.selected_profile_path(self.runtime, compiler_profile)
                                 if _profile_input is None else Path(_profile_input))
            self.profile_raw = base.read_regular(self.profile_path)
            self.profile = read_json(self.profile_raw)
            require(self.profile.get('schema') == SCHEMA and self.profile.get('mode') == MODE
                    and self.profile['compile_entry'] == 'tools.qualify_hia_selfhost.compile_stage'
                    and [self.profile[key] for key in ('source_capacity', 'output_capacity', 'workspace_capacity')]
                        == [LIMIT] * 3, 'explicit complete current compiler profile required')
            read_workers = selected_read_workers(self.profile)
            self.source_identity = self.git_identity()
            self.sources = self.read_source_tree()
            self.source_loader = AllSourceModules(self.hepta, self.sources)
            self.source_loader.install()
            self.retained, self.products = [], []
            self.profile_capture = self.capture(self.profile_path)
            self.adapters = {}
            scripts = self.runtime / 'scripts'
            for relative in ('public_hia_service_compiler.py', 'public_hia_service_g3.py'):
                self.adapters[relative] = self.capture(scripts / relative)
            for folder, wanted in (('service_current_g3', DRIVER_PINS), ('service_word64', LOWERING_PINS)):
                path = scripts / folder
                require({p.name for p in path.iterdir() if p.suffix == '.py'} == set(wanted),
                        'closed compiler adapter directory required')
                for name, expected in wanted.items():
                    capture = self.capture(path / name)
                    require(capture.pin['sha256'] == expected, 'retained source adapter pin differs: ' + name)
                    self.adapters[folder + '/' + name] = capture
            # Only this explicitly executed module belongs to the transform.
            # Source tests and standalone native qualifiers are not imported.
            for name, expected in BULK_PINS.items():
                capture = self.capture(scripts / 'service_bulk' / name)
                require(capture.pin['sha256'] == expected, 'retained bulk adapter pin differs: ' + name)
                self.adapters['service_bulk/' + name] = capture
            self.driver_root = scripts / 'service_current_g3'
            driver = self.driver_root / 'current_consumer_admission.py'
            self.admission = execute_captured('_hia_current_g3_consumer_admission', driver,
                self.adapters['service_current_g3/current_consumer_admission.py'].raw)
            self._product_byte_witnesses = self._product_byte_witnesses_bound = \
                self.admission.CompleteSourceByteWitnesses()
            self.baseline, self.generations = (Path(value).absolute() for value in (g3_baseline, g3_generations))
            if FRESH_PROFILE_FIELD in self.profile:
                from experiments.hia_compiler_modules_v5_workspace import owner_selection as profile_selection
                self.profile_author = AuthoredProfile(base, self.runtime, self.hepta, self.cold, self.area,
                    self.profile_path, self.profile_raw, self.baseline, self.generations,
                    self.admission.EvidenceTree, profile_selection)
                self.retained.append(self.profile_author)
                self.profile = self.profile_author.profile
            for name, folder in (('baseline', self.baseline), ('generations', self.generations)):
                require(folder.resolve(strict=True) == folder, 'canonical generation directory required')
                require(self.record(folder / 'chain.json') == self.profile[name],
                        'explicit ' + name + ' record differs')
            self.context = self.admission.CurrentG3(self.hepta, self.baseline, self.profile['baseline']['sha256'],
                self.generations, self.profile['generations']['sha256'], self.area)
            from experiments.hia_compiler_owners_modular import cold_chain_inputs
            cold_files, frozen, captures = cold_chain_inputs.capture(
                self.cold, self.context.observer, self.context.selection)
            self.retained.extend(captures)
            for name, raw in cold_files.items():
                require(base.read_regular(self.baseline / 'seed' / name) == raw,
                        'selected cold and actual baseline seed differ: ' + name)
            cold_report = read_json(cold_files['cold-report.json'])
            nested = read_json(cold_files['cold-qualification.json'])
            self.compiler = Path(nested['generations'][-1]['produced_image'])
            require(self.compiler.is_absolute() and pin(base.read_regular(self.compiler)) == self.profile['compiler']
                    and self.record(self.cold) == self.profile['cold']['report']
                    and self.record(Path(cold_report['nested_report'])) == self.profile['cold']['qualification']
                    and self.profile['cold']['budgets'] == {'wall_seconds': 180, 'cleanup_seconds': 3},
                    'same-source actual cold B3 or original deadline differs')
            from tools.build_hia_json_preflight import admit_cold_build
            require(admit_cold_build(cold_files['compiler.image.bin'], cold_files['cold-report.json'])
                    == cold_report['source_manifest'], 'complete current cold source admission differs')
            self.contract = read_json(base.read_regular(self.hepta / 'docs/HIA_SELFHOST_CORE_SUPPORT.json'))
            from tools.qualify_hia_selfhost import compile_stage
            from hepta.hia_agent_assembly import assemble_program, render_assembly
            self.compile_stage, self.assemble_program, self.render_assembly = compile_stage, assemble_program, render_assembly
            self.root.mkdir(mode=0o700)
            self.authority = {'schema': 'hepta.runtime.current-service-compiler-custody.v2', 'mode': MODE,
                'source_identity': {key: self.source_identity[key] for key in ('commit', 'tree')},
                'source_manifest': self.sources, 'profile': self.profile_capture.record(),
                'cold_compiler': {'image': self.record(self.compiler),
                    'admission': read_json(frozen), **self.profile['cold']},
                'baseline': self.profile['baseline'], 'generations': self.profile['generations'],
                'source_map': pin(self.context.pins), 'driver_source_map': pin(self.context.driver_pins),
                'owners': self.owner_records(),
                'adapters': {name: item.record() for name, item in self.adapters.items()},
                'original_owned_process_budgets': dict(self.admission.BUDGETS),
                'owner_memory_bytes': 256 << 20, 'owner_stack_bytes': 8 << 20,
                'all_original_16_stages_160_calls_admitted': True,
                'whole_public_runtime_qualified': False, 'production_activated': False}
            if hasattr(self, 'profile_author'):
                self.authority['external_profile_author'] = self.profile_author.admit_authority(
                    self.authority, self.context)
            if _author_only:
                self._check_inputs()
                return
            self.driver_session = self.admission.CurrentG3Session(self.context, self.area)
            self.driver_modules = {}
            packer_source = self.hepta / 'experiments/hia_compiler_owners_modular/slot_bridge.hepta'
            self.packer = self.area / 'current-slot-packer'
            self.run_consumer(packer_source, 'service_packer', 2, self.packer)
            self.packer_sha = self.record(self.packer / 'report.json')['sha256']
            packer, abi, retained = self.admission.admit_consumer(self.context, self.packer, self.packer_sha)
            packer_tree = self.product_tree(self.packer)
            for item in retained:
                item.recheck()
            self.products.append(packer_tree)
            self.authority['slot_packer'] = {'source': self.record(packer_source),
                'compilation': self.record(self.packer / 'report.json'),
                'image': self.record(self.packer / 'compiled.elf'), 'slot_abi': abi,
                'actual_complete_image': pin(packer), 'native_compile_calls': 6}
            base.write_json(self.area / 'COMPILER_CUSTODY.json', self.authority)
            self.custody = self.capture(self.area / 'COMPILER_CUSTODY.json')
            self.descriptor = {'schema': 'hepta.runtime.current-service-compiler-bootstrap.v2',
                'record': str(self.custody.path), 'pin': dict(self.custody.pin)}
            self.identity = {key: self.source_identity[key] for key in ('commit', 'tree')}
            self.identity.update(admission=dict(self.custody.pin),
                compiler_custody_sha256=self.custody.pin['sha256'], mode=MODE)
            self._recheck()
            self.start_read_workers(read_workers)

        def product_tree(self, folder):
            require(self._product_byte_witnesses is self._product_byte_witnesses_bound,
                    'product byte witness construction binding changed')
            return self.admission.ProductEvidenceTree(folder, self.context.selection,
                self._product_byte_witnesses, base.source_byte_witness, base.source_byte_match)

        def start_read_workers(self, workers):
            """Select complete reads before replay; a failed pool never falls back.

            The retained authority replay forks a read-only native consumer. Its
            child rechecks every inherited witness but cannot use a parent's
            process pool. That author explicitly selects the serial reader at
            construction through its named profile; ordinary service builds
            retain four read workers.
            """
            require(type(workers) is int and workers in (1, 4)
                    and not hasattr(self, 'read_workers'),
                    'complete read strategy must be selected once before execution')
            require(type(self.driver_session) is self.admission.CurrentG3Session,
                    'actual complete construction session required')
            self.driver_session.check_scope()
            require(not self.driver_session.active and self.driver_session.read_pool is None,
                    'complete read strategy requires a fresh idle session')
            if workers == 4:
                self.driver_session.enable_parallel_reads(4,
                    source_inputs=(self.hepta, base.read_source_member, base.source_reader_binding()))
                if self.driver_session.read_pool is not None:
                    self._source_read_pool = self._source_read_pool_bound = self.driver_session.read_pool
            self.read_workers = workers

        def capture(self, path):
            value = PhysicalFile(path, base.read_regular)
            self.retained.append(value)
            return value

        def record(self, path):
            return self.capture(path).record()

        def read_source_tree(self):
            result = super().read_source_tree()
            tree = self.git('ls-tree', '-rz', 'HEAD', '--', 'experiments')
            for name, member in self.read_source_rows(tree, 'nonordinary compiler source member',
                    'compiler source or executable mode differs: '):
                result[name] = member
            return result

        def loaded_sources(self):
            self.source_loader.recheck_executed()
            result = {}
            for name, module in sorted(sys.modules.items()):
                if not self.source_loader.owns(name) or not getattr(module, '__file__', None):
                    continue
                path = Path(module.__file__).resolve(strict=True)
                require(path.is_relative_to(self.hepta), 'compiler module escaped captured source')
                relative = path.relative_to(self.hepta).as_posix()
                require(self.source_loader.executed.get(name) == (relative, module)
                        and pin(base.read_regular(path)) == {k: self.sources[relative][k] for k in ('bytes', 'sha256')},
                        'compiler did not execute its admitted source bytes: ' + name)
                result[relative] = self.sources[relative]
            return result

        def owner_records(self):
            selected, corpus = read_json(self.context.selected), read_json(self.context.corpus)
            result = {}
            for row in selected['owners']:
                role = row['role']
                folder = self.generations / ('G3-' + role)
                source = self.generations / 'corpus' / (role + '.source.hepta')
                require(pin(base.read_regular(source))['sha256'] == row['source_sha256']
                        == corpus['owners'][role]['source_sha256'], 'complete owner source differs')
                result[role] = {'metadata': row, 'source': self.record(source),
                    'image': self.record(folder / 'compiled.elf'), 'entry_offset': row['entry_offset'],
                    'compilation': self.record(folder / 'report.json')}
            require(set(result) == {'graph', 'frontend', 'object', 'linker'}, 'complete four owner identity required')
            return result

        def _check_inputs(self):
            self.context.recheck()
            for item in self.retained:
                item.recheck()
            require(self.git_identity() == self.source_identity and self.read_source_tree() == self.sources
                    and base.read_regular(self.profile_path) == self.profile_raw,
                    'complete current compiler source/profile changed')
            self.loaded_sources()

        def _recheck(self):
            self._check_inputs()
            for tree in self.products:
                tree.recheck()
            if hasattr(self, 'custody'):
                self.custody.recheck()
                require(read_json(base.read_regular(self.custody.path)) == self.authority,
                        'compiler custody record differs')

        def bootstrap(self):
            self._recheck()
            return read_json(canonical(self.descriptor))

        def run_driver(self, name, arguments, output):
            self._check_inputs()
            executable = self.driver_root / name
            arguments = ['--compiler-root', str(self.hepta),
                '--baseline', str(self.baseline), '--baseline-report-sha256', self.profile['baseline']['sha256'],
                '--generations', str(self.generations), '--generations-report-sha256', self.profile['generations']['sha256'],
                *arguments, '--output', str(output)]
            command = self.admission.captured_driver_command(name, arguments,
                {filename: self.adapters['service_current_g3/' + filename].raw for filename in DRIVER_PINS})
            observed = {'parent_execution': 'captured-driver-in-same-construction',
                'equivalent_fresh_driver_command': command,
                'original_owner_budgets': self.admission.BUDGETS, 'returned': False}
            try:
                if name not in self.driver_modules:
                    self.driver_modules[name] = execute_captured(
                        '_hia_service_session_' + name.removesuffix('.py'), executable,
                        self.adapters['service_current_g3/' + name].raw)
                driver = self.driver_modules[name]
                with (output.parent / (output.name + '.stdout')).open('x', encoding='utf-8') as stdout, \
                        (output.parent / (output.name + '.stderr')).open('x', encoding='utf-8') as stderr:
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        driver.run_in_session(self.driver_session, arguments)
                observed['returned'] = True
            except BaseException as error:
                observed['error'] = {'type': type(error).__name__, 'message': str(error)}
                raise ValueError('selected current G3 producer failed; no fallback: ' + name) from error
            finally:
                base.write_json(output.parent / (output.name + '.process.json'), observed)
            self._check_inputs()

        def close_session(self):
            self.driver_session.close()

        def run_consumer(self, source, namespace, parts, output):
            raw = base.read_regular(source)
            from experiments.hia_compiler_owners_modular.run_bool_consumer import partition
            # Complete lowered source, SCCs, import records and module budgets
            # are checked before launching the unchanged native producer.
            partition(raw, namespace, parts)
            self.run_driver('run_current_consumer.py', ['--source', str(source),
                '--source-sha256', pin(raw)['sha256'], '--namespace', namespace, '--parts', str(parts)], output)

        def projection(self, source, checked, folder):
            original = checked.as_dict()
            if original['schema'] == 'hepta.hia.program.v8':
                word_checked, word_raw = checked, source
                word_proof = {'schema': 'hepta.runtime.current-service-v8-identity.v1',
                    'profile': 'complete-v8-identity.v1', 'operation_mapping': [],
                    'original_canonical_document': pin(canonical(original)),
                    'projected_canonical_document': pin(canonical(original)),
                    'complete_original_source_preserved': True,
                    'complete_original_function_bodies_preserved': True}
            else:
                if not hasattr(self, 'lowering'):
                    root = self.runtime / 'scripts/service_word64'
                    base_path, outer_path = root / 'project_word64_v1.py', root / 'project_word64_workspace.py'
                    self.lowering_base = execute_captured('_hia_service_word64_base', base_path,
                        self.adapters['service_word64/project_word64_v1.py'].raw)
                    self.lowering = execute_captured('_hia_service_word64_workspace', outer_path,
                        self.adapters['service_word64/project_word64_workspace.py'].raw)
                word_checked, word_proof = self.lowering.project(checked, self.lowering_base)
                word_raw = self.render_assembly(word_checked).encode()
            require(self.assemble_program(word_raw).as_dict() == word_checked.as_dict(),
                    'complete word lowering round trip differs')
            if not hasattr(self, 'bulk_lowering'):
                path = self.runtime / 'scripts/service_bulk/project_buffer_fill_range.py'
                self.bulk_lowering = execute_captured('_hia_service_fill_range_workspace', path,
                    self.adapters['service_bulk/project_buffer_fill_range.py'].raw)
            lowered, fill_proof = self.bulk_lowering.project(word_checked)
            require(self.bulk_lowering.restore(lowered, fill_proof).as_dict() == word_checked.as_dict(),
                    'complete ordered fill then word inverse differs')
            raw = (self.render_assembly(lowered).encode() if fill_proof['operation_mapping'] else word_raw)
            require(self.assemble_program(raw).as_dict() == lowered.as_dict(),
                    'complete fill lowering round trip differs')
            require(0 < len(raw) <= LIMIT, 'complete lowered source exceeds unchanged byte capacity')
            proof = {'schema': 'hepta.runtime.current-service-projection.v2',
                'profile': 'ordered-complete-word64-fill-range-workspace.v1',
                'stages': [dict(name='word64', source=pin(source), output=pin(word_raw), proof=word_proof),
                           dict(name='fill_range', source=pin(word_raw), output=pin(raw), proof=fill_proof)],
                'complete_original_document_inverse_exact': True,
                'all_original_function_effects_unchanged': True,
                'complete_final_lowered_module_budgets_checked_by_consumer': True,
                'native_projection_semantics_inherited': False}
            proof.update(original_source=pin(source), projected_source=pin(raw),
                source_identity={k: self.source_identity[k] for k in ('commit', 'tree')},
                compiler_custody_sha256=self.custody.pin['sha256'],
                direct_v9_machine_compilation=False,
                lowering_adapters={folder + '/' + name: self.adapters[folder + '/' + name].record()
                    for folder, names in (('service_word64', LOWERING_PINS), ('service_bulk', BULK_PINS))
                    for name in names})
            (folder / 'word64.hepta').write_bytes(word_raw)
            (folder / 'projected.hepta').write_bytes(raw)
            base.write_json(folder / 'PROJECTION.json', proof)
            return folder / 'projected.hepta'

        def compile(self, name, source_path, standalone=None, buffer_profile='history.v1',
                    *, _public_b3_source=False):
            require(type(name) is str and re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,63}', name)
                    and standalone is None and buffer_profile == 'history.v1'
                    and type(_public_b3_source) is bool, 'unsupported service invocation')
            self._recheck()
            path = Path(source_path).absolute()
            original = self.capture(path)
            source = original.raw
            require(path.suffix == '.hepta' and 0 < len(source) <= LIMIT, 'complete bounded service source required')
            checked = self.assemble_program(source)
            plan = source_plan(checked.as_dict(), self.contract['limits'],
                public_b3_contract=self.contract if _public_b3_source else None)
            folder = self.root / name
            folder.mkdir(mode=0o700)
            (folder / (name + '.hepta')).write_bytes(source)
            base.write_json(folder / 'ROUTE.json', plan)
            captures = ()
            if plan['producer_path'] == 'cold-b3':
                image, actual = self.compile_stage(folder, 'module', self.compiler, source)
                receipt = self.record(folder / 'module.receipt.json')
                require(read_json(base.read_regular(Path(receipt['path']))) == actual,
                        'original B3 receipt readback differs')
                receipts = {'compilation': receipt}
            else:
                projected = self.projection(source, checked, folder)
                consumer, bridge = folder / 'consumer', folder / 'bridge'
                namespace = 'service_' + re.sub('[^a-z0-9_]', '_', name.lower())[:32]
                self.run_consumer(projected, namespace, 4, consumer)
                consumer_sha = self.record(consumer / 'report.json')['sha256']
                self.run_driver('run_current_source_slot_bridge.py', ['--consumer', str(consumer),
                    '--consumer-report-sha256', consumer_sha, '--packer', str(self.packer),
                    '--packer-report-sha256', self.packer_sha], bridge)
                bridge_sha = self.record(bridge / 'bridge.json')['sha256']
                packed, metadata, captures = self.admission.admit_bridge(self.context, bridge, bridge_sha,
                    consumer, consumer_sha, self.packer, self.packer_sha)
                image = folder / 'module.image.bin'
                image.write_bytes(packed)
                receipts = {'compilation': self.record(consumer / 'report.json'),
                    'projection': self.record(folder / 'PROJECTION.json'), 'bridge': self.record(bridge / 'bridge.json')}
            raw = base.read_regular(image)
            require(0 < len(raw) <= LIMIT and not raw.startswith(b'\x7fELF'),
                    'classic entry-zero output must fit unchanged image capacity')
            original.recheck()
            manifest = {'schema': 'hepta.runtime.native-module.v2', 'name': name,
                'abi': 'hepta.runtime.borrowed-bytes.linux-x86_64.v1', 'target': 'linux-x86_64',
                'compiler_commit': self.profile['source_commit'], 'compiler_custody': self.bootstrap(),
                'compiler_custody_sha256': self.custody.pin['sha256'],
                'producer_path': plan['producer_path'], 'producer_receipts': receipts,
                'source': name + '.hepta', 'source_sha256': pin(source)['sha256'],
                'image': image.name, 'image_sha256': pin(raw)['sha256'], 'entry_offset': 0,
                'input_capacity': 128 << 20, 'output_capacity': 128 << 20, 'workspace_capacity': 256 << 20,
                'buffer_profile': 'history.v1', 'standalone': None,
                'qualification': 'same-source-cold-and-complete-current-G3-producer-admission'}
            base.write_json(folder / 'build.json', {'compiler_dependency': self.identity,
                'route': plan, 'producer_receipts': receipts, 'target_executed': False, 'whole_runtime_replaced': False})
            base.write_json(folder / 'manifest.json', manifest)
            self.products.append(self.product_tree(folder))
            # Capture the final digest/identity tree before releasing original
            # admission captures, so a new tree cannot legitimize a drift.
            for item in captures:
                item.recheck()
            self._recheck()
            return folder / 'manifest.json'

    return CurrentServiceCompilerV2


def author_profile(base, runtime, source, cold, output, *, expected_commit, expected_tree,
                   g3_baseline, g3_generations):
    runtime, source, cold, output, baseline, generations = (Path(value).absolute() for value in
        (runtime, source, cold, output, g3_baseline, g3_generations))
    require(re.fullmatch('[0-9a-f]{40}', expected_commit) and re.fullmatch('[0-9a-f]{40}', expected_tree),
            'explicit complete compiler commit and tree required')
    require(not output.exists() and output.parent.resolve(strict=True) == output.parent
            and not output.is_relative_to(runtime) and not output.is_relative_to(source),
            'fresh profile output outside source trees required')
    cold_raw = base.read_regular(cold)
    cold_value = read_json(cold_raw)
    nested_path = Path(cold_value['nested_report'])
    nested_raw = base.read_regular(nested_path)
    require(pin(nested_raw)['sha256'] == cold_value['nested_report_sha256'], 'cold nested digest differs')
    nested = read_json(nested_raw)
    compiler = Path(nested['generations'][-1]['produced_image'])
    record = lambda path: {'path': str(path), **pin(base.read_regular(path))}
    profile = {'schema': SCHEMA, 'mode': MODE, 'source_commit': expected_commit, 'source_tree': expected_tree,
        'compile_entry': 'tools.qualify_hia_selfhost.compile_stage', 'compiler': pin(base.read_regular(compiler)),
        'source_capacity': LIMIT, 'output_capacity': LIMIT, 'workspace_capacity': LIMIT,
        'cold': {'report': record(cold), 'qualification': record(nested_path),
                 'budgets': {'wall_seconds': 180, 'cleanup_seconds': 3}},
        'baseline': record(baseline / 'chain.json'), 'generations': record(generations / 'chain.json')}
    output.mkdir(mode=0o700)
    candidate = output / 'candidate-profile.json'
    base.write_json(candidate, profile)
    area = output / 'admission'
    area.mkdir(mode=0o700)
    admitted = compiler_type(base)(runtime, source, cold, area, g3_baseline=baseline,
        g3_generations=generations, _profile_input=candidate, _author_only=True)
    admitted._check_inputs()
    target = output / 'public_hia_service_compiler.json'
    base.write_json(target, profile)
    report = {'schema': 'hepta.runtime.current-service-compiler-profile-author.v2',
        'status': 'COMPLETE_CURRENT_COLD_AND_G3_PROFILE_ADMITTED', 'profile': record(target),
        'source_identity': {k: admitted.source_identity[k] for k in ('commit', 'tree')},
        'compiler_custody_inputs': admitted.authority, 'target_executed': False,
        'whole_public_runtime_qualified': False, 'production_activated': False}
    base.write_json(output / 'PROFILE_AUTHOR.json', report)
    return report
