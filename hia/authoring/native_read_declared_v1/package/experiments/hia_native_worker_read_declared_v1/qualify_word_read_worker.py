"""Finite installed native Read requests over the real pipe-facing launcher.

This development owner supplies explicit requests and observes native outputs.
It never supplies Worker decisions, Store rows, readiness or terminal responses.
The original native initializer, artifact publisher, Store and nineteen roles
perform those operations. These controls grant no Runtime/provider, cold or
whole-Worker release authority.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import argparse
import base64
from hashlib import sha256
import importlib
import json
import os
from pathlib import Path
import resource
import selectors
import signal
import stat
import struct
import subprocess
import sys
import time
import traceback
ROOT = _package_context.current().core_root
if __package__ in (None, ''):
    sys.path.insert(0, str(ROOT))
from experiments.hia_native_worker_read_declared_v1 import build_word_capsule as capsule
from experiments.hia_native_worker_read_declared_v1 import install_word_read_set as read_set
from experiments.hia_native_worker_read_declared_v1 import current_inventory as inventory
from experiments.hia_native_worker_read_declared_v1 import current_profile as current
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
HERE = Path(__file__).resolve().parent
PROFILE = 'declared-native-word-read-worker-development-v1'
SCHEMA = 'hepta.hia.declared-word-read-worker-development.v1'
MANIFEST_PIN = _package_context.current().bound_value('qualify_word_read_worker.py', 'MANIFEST_PIN')
ENV = {'PATH': '', 'LANG': 'C', 'LC_ALL': 'C', 'TZ': 'UTC'}
CAPACITY = 8 << 20
FILE_BYTES = (64 << 20) + 4096
BUDGETS = {'wall_seconds': 20, 'cleanup_seconds': 3, 'native_process_seconds': 3, 'CPU_seconds': 10, 'address_bytes': 2 << 30, 'output_bytes': CAPACITY, 'file_bytes': FILE_BYTES}
PROCESS_BOUNDARY = {'protocol': 'same-owner-inherited-admission-fd-exec.v1', 'deadline_start': 'before-pipe-allocation-and-fork', 'deadline_nanoseconds': 3000000000, 'child_source_check': 'complete-current-core-and-frozen-extensions-before-exec', 'child_call_check': 'original-request-capsule-and-all-27-installed-members', 'stdio': 'three-real-pipes', 'completion': 'original-child-waitpid-and-pipe-eof-before-deadline'}
FALSE_BOUNDARIES = current.FALSE_BOUNDARIES
ENTRY_MODULES = ('tools.hia_native_adapter_binding', 'tools.qualify_hia_selfhost_cli')
EXTENSIONS = tuple(sorted(set(read_set.EXTENSIONS) | set(capsule.EXTENSIONS) | {'experiments/hia_native_worker_read_declared_v1/qualify_word_read_worker.py', 'experiments/hia_native_worker_read_declared_v1/WORD_READ_WORKER_INPUTS.json', 'experiments/hia_native_worker_read_declared_v1/WORD_READ_WORKER_ORIGINAL_FIXTURES.json', 'experiments/hia_native_worker_read_declared_v1/test_word_read_worker_source.py'}))
require, canonical = (current.require, current.canonical)
save, observed, read_file = (read_set.save, read_set.observed, read_set.read_file)

def wire(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()

def file_resource_contract():
    """Bind the original launcher and stored-Read file limit to their sources."""
    launcher = capsule.launcher
    launcher_inputs, _ = launcher.load_inputs()
    carrier_inputs, _ = launcher.carrier.load_inputs()
    selected = {launcher.PACKER: launcher_inputs['retained_files'][launcher.PACKER]}
    for role in ('read-store', 'read-external'):
        name = 'examples/hia_bootstrap/release_stage_read_adapters/' + role + '.S'
        selected[name] = carrier_inputs['retained_files'][name]
    sources = {name: {**pin, **admission.pin(admission.capture(launcher.HISTORICAL, name, pin))} for name, pin in selected.items()}
    return {'resource': 'RLIMIT_FSIZE', 'soft_bytes': FILE_BYTES, 'hard_bytes': FILE_BYTES, 'launcher_platform': launcher.PLATFORM, 'retained_sources': sources}

def apply_native_limits(budgets):
    require(type(budgets) is dict and budgets == BUDGETS and all((type(value) is int for value in budgets.values())), 'native Read resource budget differs')
    nofile = resource.getrlimit(resource.RLIMIT_NOFILE)
    limits = {'CORE': (0, 0), 'CPU': (budgets['CPU_seconds'],) * 2, 'AS': (budgets['address_bytes'],) * 2, 'STACK': (8 << 20,) * 2, 'FSIZE': (budgets['file_bytes'],) * 2}
    for name, pair in limits.items():
        resource.setrlimit(getattr(resource, 'RLIMIT_' + name), pair)
    observed = {name: list(resource.getrlimit(getattr(resource, 'RLIMIT_' + name))) for name in (*limits, 'NOFILE')}
    require(all((observed[name] == list(pair) for name, pair in limits.items())) and observed['NOFILE'] == list(nofile), 'native Read applied resource limits differ')
    return observed

def load_inputs():
    raw = admission.read_regular(_package_context.package_input(HERE, 'WORD_READ_WORKER_INPUTS.json'))
    require(admission.pin(raw) == MANIFEST_PIN, 'native Read input manifest changed')
    value = json.loads(raw, object_pairs_hook=admission.unique_object)
    original, _ = read_set.load_inputs()
    authority, _ = capsule.load_inputs()
    require(canonical(value) == raw and value.get('schema') == SCHEMA + '.inputs' and (value.get('profile') == PROFILE) and (value.get('core') == current.CORE) and (value.get('catalog') == current.CATALOG) and (value.get('core_snapshot') == original['core_snapshot']) and (value.get('read_set_manifest') == read_set.MANIFEST_PIN) and (value.get('capsule_manifest') == capsule.MANIFEST_PIN) and (value.get('physical_files') == original['physical_files']) and (value.get('role_names') == original['role_names']) and (value.get('public_tools') == ['hia_read']) and (value.get('resource_tools') == ['hia_resource_read']) and (value.get('outer_argv') == ['launcher', 'absolute_state_root', 'absolute_installed_root', 'absolute_capsule_path', 'lowercase_capsule_sha256']) and (value.get('budgets') == BUDGETS) and all((type(item) is int for item in value['budgets'].values())) and (value.get('process_boundary') == PROCESS_BOUNDARY) and (value.get('file_resource_contract') == file_resource_contract()) and all((value.get(key) is False for key in (*FALSE_BOUNDARIES, 'python_store_used', 'python_worker_used', 'runtime_provider_integrated'))), 'closed native Read domain differs')
    for name, row in authority['physical_files'].items():
        require({key: row[key] for key in ('bytes', 'sha256', 'mode', 'kind')} == value['physical_files'][name], 'capsule/installed physical projection differs')
    return (value, raw)

def entry_modules():
    modules = {name: importlib.import_module(name) for name in ENTRY_MODULES}
    for name, module in modules.items():
        require(getattr(module, '__file__', None) == str(_package_context.mapped_input(ROOT, name.replace('.', '/') + '.py')), 'native Read public helper came from a foreign source: ' + name)
    return modules

def snapshot():
    baseline, base_raw = current.load_manifest()
    before = current.capture_core(ROOT, baseline)
    manifest, raw = load_inputs()
    require(admission.pin(canonical(before)) == manifest['core_snapshot'], 'complete current Core source snapshot differs')
    frozen = {name: admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) for name in EXTENSIONS}
    from tools import hia_selfhost_process_owner
    from hepta import hia_module_compiler_v9_producer
    entry_modules()
    loaded = inventory.imported_sources(baseline, frozen)
    return (baseline, base_raw, before, manifest, raw, frozen, loaded)

def recheck_sources(state):
    base, base_raw, before, manifest, raw, frozen, loaded = state
    require(current.capture_core(ROOT, base) == before and current.load_manifest()[1] == base_raw and (load_inputs() == (manifest, raw)), 'native Read source domain changed')
    require({name: admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) for name in EXTENSIONS} == frozen and inventory.imported_sources(base, frozen) == loaded, 'native Read author changed')

def preflight():
    state = snapshot()
    recheck_sources(state)
    return {'schema': SCHEMA + '.source', 'profile': PROFILE, 'passed': True, 'source_after': True, 'core': current.CORE, 'catalog': current.CATALOG, 'complete_core_source_files': len(state[2]), 'complete_core_snapshot': admission.pin(canonical(state[2])), 'role_names': state[3]['role_names'], 'physical_files': 27, 'native_target_entries': 0, 'budgets': state[3]['budgets'], 'loaded_repository_sources': state[6], 'entry_modules': list(ENTRY_MODULES), **{key: False for key in FALSE_BOUNDARIES}}

def admit_capsule_report(proof, manifest):
    rows = proof.get('native_calls')
    expected = ['capsule', *('role-' + name for name in capsule.ROLE_NAMES), 'capsule-digest-differs', 'role-digest-differs', 'role-count', 'helpers-presence', 'decimal-limit', 'role-order', 'unknown-operation', 'zero-role', 'out-of-range-role', 'elf-class', 'input-extent']
    require(type(rows) is list and len(rows) == 31 and all((type(row) is dict for row in rows)) and ([row.get('name') for row in rows] == expected) and all((type(row.get('returncode')) is int and type(row.get('expected_returncode')) is int and (row['returncode'] == row['expected_returncode'] == int(index < 20)) and all((row.get(key) is True for key in ('input_unchanged', 'output_flags_unchanged', 'guards_unchanged', 'code_unchanged'))) for index, row in enumerate(rows))) and (proof.get('native_positive_calls') == 20) and (proof.get('native_refusal_calls') == 11) and (proof.get('original_outputs_reconciled_after_ECHILD') is True) and (proof.get('all_19_role_images_authenticated') is True) and (proof.get('all_27_physical_files_bound_by_collection') is True) and (proof.get('complete_role_set_loaded') is False) and (proof.get('products') == {'capsule.bin': manifest['capsule'], 'native-identity.json': manifest['native_identity']}), 'original finite authority controls differ')
    for index, row in enumerate(rows[:20]):
        image = manifest['capsule'] if index == 0 else {key: manifest['physical_files'][capsule.ROLE_NAMES[index - 1]][key] for key in ('bytes', 'sha256')}
        require(row.get('operation') == (1 if index == 0 else 2) and row.get('ordinal') == index and (row.get('input') == image) and (row.get('extent') == image['bytes']) and (row.get('selected_sha256') == image['sha256']) and (row.get('digest_written') is True), 'original accepted authority input differs')

def capture_original(root, name, pin, mode):
    if name != 'collection.hiaset':
        return inventory.capture_file(root, name, pin, mode)
    root = Path(root)
    require(root.is_absolute() and root.resolve(strict=True) == root and (mode == 256), 'actual original collection root required')
    parent = root.lstat()
    fd = None
    primary = None
    require(stat.S_ISDIR(parent.st_mode), 'collection parent is not a directory')
    try:
        fd = read_set.acquire(root / name, pin, mode)
        identity = admission.identity(os.fstat(fd))
        parts = []
        remaining = pin['bytes'] + 1
        while remaining:
            part = os.read(fd, min(remaining, 1 << 20))
            if not part:
                break
            parts.append(part)
            remaining -= len(part)
        raw = b''.join(parts)
        require(admission.pin(raw) == pin and admission.identity(os.fstat(fd)) == identity and (admission.identity((root / name).lstat()) == identity) and (admission.identity(root.lstat()) == admission.identity(parent)), 'original complete collection changed')
        return (raw, list(identity))
    except BaseException as exc:
        primary = exc
        raise
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except BaseException as exc:
                if primary is not None:
                    primary.add_note('collection close: ' + repr(exc))
                else:
                    raise

def capture_inputs(roots, state, retained):
    manifest = state[3]
    require(type(roots) is dict and set(roots) == {'read_set', 'capsule'}, 'actual set and capsule producer roots required')

    def capture(domain, name, pin, mode):
        raw, identity = capture_original(roots[domain], name, pin, mode)
        retained.append((domain, name, pin, mode, raw, identity))
        return raw
    reports = {}
    for name, selection in manifest['components'].items():
        raw = capture(name, 'BUILD.json', selection['report'], 384)
        report = json.loads(raw, object_pairs_hook=admission.unique_object)
        require(canonical(report) == raw and report.get('schema') == selection['schema'] and (report.get('profile') == selection['profile']) and (report.get('passed') is True) and (report.get('core') == current.CORE) and (report.get('catalog') == current.CATALOG) and (report.get('source_after') is True) and (report.get('cleanup_errors') == []) and (report.get('complete_core_source_files') == current.FILES) and (report.get('complete_core_snapshot') == manifest['core_snapshot']) and all((report.get(key) is False for key in FALSE_BOUNDARIES)), 'actual original component result differs: ' + name)
        reports[name] = report
    raw_set = capture('read_set', 'collection.hiaset', manifest['release_set'], 256)
    installed = Path(roots['read_set']) / 'depot' / manifest['release_set']['sha256']
    authority, _ = capsule.load_inputs()
    files, _ = capsule.capture_installed(installed, raw_set, authority)
    members = read_set.recheck_members(installed, manifest['physical_files'])
    native_identity = capture('capsule', 'native-identity.json', manifest['native_identity'], 256)
    identity = json.loads(native_identity, object_pairs_hook=admission.unique_object)
    require(capsule.wire(identity) == native_identity and identity == capsule.make_identity(raw_set, authority), 'explicit native identity domains differ')
    raw_capsule = capture('capsule', 'capsule.bin', manifest['capsule'], 256)
    catalog = admission.capture(ROOT, capsule.CATALOG, state[0]['core_files'][capsule.CATALOG])
    role_files = {name: files[name] for name in capsule.ROLE_NAMES}
    require(raw_capsule == capsule.make_capsule(catalog, identity, role_files), 'actual capsule is not the original complete native dossier')
    proof = reports['capsule']
    admit_capsule_report(proof, manifest)
    return {'reports': reports, 'installed': installed, 'files': files, 'members': members, 'raw_set': raw_set, 'capsule': raw_capsule, 'identity': identity, 'identity_bytes': native_identity}

def command(request, kind, target=0, body=b''):
    return struct.pack('<8s5Q', b'HIATCM01', 1, request, kind, target, len(body)) + body

def text_bindings(magic, values, *, insert_table=None):
    header_size = 32 if insert_table is None else 40
    offset = header_size + 24 * len(values)
    cells = []
    contents = []
    for value in values:
        require(value is None or type(value) is str, 'native Store text value required')
        data = b'' if value is None else value.encode()
        cells.append(struct.pack('<3Q', 0 if value is None else 3, offset, len(data)))
        contents.append(data)
        offset += len(data)
    header = struct.pack('<8s3Q', magic, 1, len(values), offset) if insert_table is None else struct.pack('<8s4Q', magic, 1, insert_table, 0, len(values))
    return header + b''.join(cells + contents)

def store_replies(raw, kinds, expected_rows, receipts, *, queries):
    """Observe the original Store frames; no response or readiness is supplied."""
    require(type(queries) is list and all((type(plan) is int and plan in (2, 3) for plan in queries)), 'closed artifact ID/URI query plans required')
    at = 0
    acks = []
    rows = []
    current_row = None
    receipt_count = 0
    query_count = 0
    query_rows = 0
    while at < len(raw):
        magic = raw[at:at + 8]
        if magic == b'HIATXR01':
            require(at + 80 <= len(raw), 'truncated native Store acknowledgement')
            words = struct.unpack_from('<8s9Q', raw, at)
            require(words[1] == 1 and words[2] == len(acks) and (words[4] == 0), 'native Store acknowledgement identity/status differs')
            if not acks:
                require(words[2:6] == (0, 0, 0, 0) and words[7:] == (0, 0, 0), 'actual Store startup readiness differs')
            acks.append(words[3])
            at += 80
        elif magic == b'HIAWTA01':
            require(at + 256 <= len(raw), 'truncated original Store commit receipt')
            receipt_count += 1
            at += 256
        else:
            require(magic == b'HIAQRF01' and at + 64 <= len(raw), 'unknown native Store frame')
            _, kind, table, rowid, offset, size, flags, reserved = struct.unpack_from('<8s7Q', raw, at)
            body = raw[at + 64:at + 64 + size]
            require(reserved == 0 and len(body) == size, 'native Store frame extent differs')
            if kind == 1:
                require(current_row is None and table == 1 and (rowid > 0) and (offset == 0) and (size == 128) and (body[:8] == b'HIAIXLF1'), 'artifact row start differs')
                current_row = (table, rowid, bytearray())
            elif kind == 2:
                require(current_row is not None and (table, rowid) == current_row[:2] and (offset == len(current_row[2])), 'artifact row fragment differs')
                current_row[2].extend(body)
            elif kind == 3:
                require(current_row is not None and (table, rowid) == current_row[:2] and (offset == len(current_row[2])) and (size == 0), 'artifact row end differs')
                row = bytes(current_row[2])
                require(len(row) >= 176 and struct.unpack_from('<8s3Q', row) == (b'HIAROW01', 1, 1, 6), 'artifact physical row shape differs')
                values = []
                end = 176
                for i in range(6):
                    tag, start, length = struct.unpack_from('<3Q', row, 32 + 24 * i)
                    require(tag == 3 and start == end and (length <= len(row) - start), 'artifact text row extent differs')
                    values.append(row[start:start + length].decode())
                    end += length
                require(end == len(row), 'artifact row has a suffix')
                rows.append(tuple(values))
                current_row = None
                query_rows += 1
            else:
                require(kind == 4 and current_row is None and (size == 416) and (query_count < len(queries)) and (query_rows == 1) and (struct.unpack_from('<4Q', body, 384) == (queries[query_count], 63, 1, query_rows)), 'native Store query completion differs')
                query_count += 1
                query_rows = 0
            at += 64 + size
    require(at == len(raw) and current_row is None and (acks == [0, *kinds]) and (rows == expected_rows) and (receipt_count == receipts) and (query_count == len(queries)) and (query_rows == 0), 'complete native Store output differs')
    return {'acknowledgements': acks, 'artifact_rows': len(rows), 'commit_receipts': receipts, 'query_completions': query_count, 'bytes': len(raw), 'startup_ready_observed': True}

def expected_command(folder, request):
    modes = {'init': 'hia-agent-store-init', 'put': 'hia-artifact', 'get': 'hia-artifact', 'store': 'hia-agent-store', 'read': 'hia-agent-read-launcher'}
    mode = request['mode']
    paths = request['locations']
    require(mode in modes and request['tool'] == modes[mode], 'closed native executable selection differs')
    state, installed, cap = (paths['state'], paths['installed'], paths['capsule'])
    program = str(Path(installed) / request['tool'])
    if mode == 'init':
        require(request['input']['bytes'] == 0 and request['digest'] is None, 'native initializer input differs')
        return [program, state, 'store']
    if mode == 'put':
        require(request['digest'] is None, 'artifact put digest is not caller selected')
        return [program, 'store-put', str(Path(state) / 'artifacts'), '-']
    if mode == 'get':
        digest = request['digest']
        require(type(digest) is str and len(digest) == 64 and all((c in '0123456789abcdef' for c in digest)) and (request['input']['bytes'] == 0), 'artifact get identity differs')
        return [program, 'store-get', str(Path(state) / 'artifacts'), digest]
    require(request['digest'] is None, 'unexpected native command argument')
    if mode == 'store':
        return [program, state, 'store', installed]
    selected = request['capsule_sha256']
    require(selected == ('0' * 64 if request['case'] == 'capsule-mismatch' else load_inputs()[0]['capsule']['sha256']), 'native capsule argument differs')
    return [program, state, installed, cap, selected]

def load_call(folder, pin):
    return admit_call(folder, pin, snapshot())

def admit_call(folder, pin, state):
    """Recheck each live call object against an already captured source domain."""
    manifest = state[3]
    raw = read_file(Path(folder) / 'request.json', pin, 256, 1 << 20)
    request = json.loads(raw, object_pairs_hook=admission.unique_object)
    require(canonical(request) == raw and type(request) is dict and (set(request) == {'schema', 'case', 'mode', 'tool', 'program', 'input', 'locations', 'digest', 'capsule_sha256', 'core', 'catalog', 'root', 'extensions', 'budgets', 'manifest'}), 'closed native call request required')
    require(request['schema'] == SCHEMA + '.call' and type(request['case']) is str and request['case'] and all((c in 'abcdefghijklmnopqrstuvwxyz0123456789-' for c in request['case'])) and (request['core'] == current.CORE) and (request['catalog'] == current.CATALOG) and (request['root'] == str(ROOT)) and (request['extensions'] == state[5]) and (request['manifest'] == MANIFEST_PIN) and (request['budgets'] == manifest['budgets']), 'native call source or budget binding differs')
    locations = request['locations']
    require(type(locations) is dict and set(locations) == {'state', 'installed', 'capsule'} and all((type(v) is str and Path(v).is_absolute() and (Path(v).resolve(strict=True) == Path(v)) for v in locations.values())), 'native call paths must be actual absolute objects')
    require(Path(locations['installed']).name == manifest['release_set']['sha256'] and Path(locations['state']).is_dir() and (stat.S_IMODE(Path(locations['state']).lstat().st_mode) == 448) and (request['tool'] in manifest['physical_files']) and (request['program'] == {k: manifest['physical_files'][request['tool']][k] for k in ('bytes', 'sha256')}), 'native call is outside the selected installed set')
    read_file(locations['capsule'], manifest['capsule'], 256, 1 << 20)
    read_set.recheck_members(locations['installed'], manifest['physical_files'])
    require(type(request['input']) is dict and set(request['input']) == {'bytes', 'sha256'} and (type(request['input']['bytes']) is int) and (0 <= request['input']['bytes'] <= CAPACITY), 'bounded native input required')
    argv = expected_command(folder, request)
    return (state, request, raw, argv)

def exec_admitted_call(folder, pin, admitted, *, boundary=None):
    state, request, raw, argv = admitted
    fd = None
    primary = None
    try:
        fd = read_set.acquire(Path(request['locations']['installed']) / request['tool'], request['program'], 320)
        require(os.execve in os.supports_fd and (not os.get_inheritable(fd)), 'original native image requires close-on-exec FD execution')
        require(stat.S_ISFIFO(os.fstat(0).st_mode) and stat.S_ISFIFO(os.fstat(1).st_mode) and stat.S_ISFIFO(os.fstat(2).st_mode), 'ordinary native stdio must be pipes')
        recheck_sources(state)
        require(read_file(Path(folder) / 'request.json', pin, 256, 1 << 20) == raw, 'native call changed before exec')
        limits = apply_native_limits(request['budgets'])
        entry = {'schema': SCHEMA + '.entry', 'case': request['case'], 'request': pin, 'program': request['program'], 'input': request['input'], 'command': argv, 'environment': ENV, 'program_identity': list(admission.identity(os.fstat(fd))), 'program_close_on_exec': True, 'stdin_pipe': True, 'stdout_pipe': True, 'stderr_pipe': True, 'source_after': True, 'native_target_entries': 0, 'resource_limits': limits, 'resource_budgets': request['budgets']}
        if boundary is not None:
            now = time.monotonic_ns()
            require(type(boundary) is dict and set(boundary) == {'started_ns', 'deadline_ns'} and all((type(value) is int for value in boundary.values())) and (boundary['deadline_ns'] - boundary['started_ns'] == 3000000000) and (boundary['started_ns'] <= now < boundary['deadline_ns']), 'original native deadline expired before exec')
            entry.update(process_protocol=PROCESS_BOUNDARY['protocol'], process_boundary=boundary, entry_monotonic_ns=now, native_pid=os.getpid(), source_admission_inherited=True)
        save(Path(folder) / 'entry-ready.json', canonical(entry), 256)
        os.execve(fd, argv, ENV)
        raise admission.SourceRefused('native exec unexpectedly returned')
    except BaseException as exc:
        primary = exc
        raise
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except BaseException as exc:
                if primary is not None:
                    primary.add_note('native image close: ' + repr(exc))
                else:
                    raise

def exec_call(folder, pin):
    """Keep the original explicit standalone admission entry available."""
    return exec_admitted_call(folder, pin, load_call(folder, pin))

def fork_exec_call(folder, pin, admitted, boundary):
    """The fork inherits only the parent's checked source memory, never trust in paths."""
    fresh = admit_call(folder, pin, admitted[0])
    require(fresh[1:] == admitted[1:], 'native call changed across fork')
    return exec_admitted_call(folder, pin, fresh, boundary=boundary)

def close_child_descriptors():
    names = os.listdir('/proc/self/fd')
    require(all((name.isascii() and name.isdecimal() for name in names)), 'original process descriptor inventory is not numeric')
    for descriptor in sorted({int(name) for name in names}):
        if descriptor > 2:
            try:
                os.close(descriptor)
            except OSError as exc:
                if exc.errno != 9:
                    raise

def forked_process(folder, pin, admitted, data, command, timing, streams):
    """Use one original 3-second deadline for fork, checks, exec, I/O and wait.

    The existing 20+3 process owner still owns this observer and every direct
    or adopted descendant. This helper reaps only its own freshly forked child;
    it cannot claim that the complete owner or a Worker release has finished.
    """
    started = time.monotonic_ns()
    deadline = started + 3000000000
    timing.update(started_ns=started, deadline_ns=deadline, parent_pid=os.getpid(), child_pid=None, child_reaped=False)
    descriptors = set()
    selector = None
    child = None
    status = None
    primary = None
    buffers = {'stdout': bytearray(), 'stderr': bytearray()}
    try:
        require(type(data) is bytes and len(data) <= CAPACITY, 'bounded original pipe input required')
        require(len(os.listdir('/proc/self/task')) == 1, 'inherited native admission requires its single-thread owner')
        pipes = []
        for _ in range(3):
            pair = os.pipe2(os.O_CLOEXEC)
            descriptors.update(pair)
            pipes.append(pair)
        if time.monotonic_ns() >= deadline:
            raise subprocess.TimeoutExpired(command, 3, output=b'', stderr=b'')
        child = os.fork()
        if child == 0:
            try:
                os.dup2(pipes[0][0], 0)
                os.dup2(pipes[1][1], 1)
                os.dup2(pipes[2][1], 2)
                close_child_descriptors()
                os.chdir(folder)
                fork_exec_call(folder, pin, admitted, {'started_ns': started, 'deadline_ns': deadline})
                raise admission.SourceRefused('native fork entry unexpectedly returned')
            except BaseException:
                diagnostic = traceback.format_exc().encode('utf-8', 'backslashreplace')[:1 << 16]
                try:
                    os.write(2, diagnostic)
                except BaseException:
                    pass
            os._exit(1)
        timing.update(child_pid=child, fork_returned_ns=time.monotonic_ns())
        for descriptor in (pipes[0][0], pipes[1][1], pipes[2][1]):
            os.close(descriptor)
            descriptors.remove(descriptor)
        selector = selectors.DefaultSelector()
        positions = {pipes[0][1]: 0}
        for descriptor, kind, event in ((pipes[0][1], 'stdin', selectors.EVENT_WRITE), (pipes[1][0], 'stdout', selectors.EVENT_READ), (pipes[2][0], 'stderr', selectors.EVENT_READ)):
            os.set_blocking(descriptor, False)
            if kind == 'stdin' and (not data):
                os.close(descriptor)
                descriptors.remove(descriptor)
            else:
                selector.register(descriptor, event, kind)
        while True:
            if status is None:
                pid, observed = os.waitpid(child, os.WNOHANG)
                if pid:
                    require(pid == child, 'native wait returned a different child')
                    status = observed
                    timing.update(child_reaped=True, wait_status=status, child_reaped_ns=time.monotonic_ns())
            now = time.monotonic_ns()
            if now >= deadline:
                raise subprocess.TimeoutExpired(command, 3, output=bytes(buffers['stdout']), stderr=bytes(buffers['stderr']))
            if status is not None and (not selector.get_map()):
                break
            for key, _ in selector.select(min((deadline - now) / 1000000000.0, 0.01)):
                descriptor, kind = (key.fd, key.data)
                closed = False
                if kind == 'stdin':
                    try:
                        at = positions[descriptor]
                        written = os.write(descriptor, data[at:at + 4096])
                        positions[descriptor] = at + written
                        closed = positions[descriptor] == len(data)
                    except BrokenPipeError:
                        closed = True
                    except BlockingIOError:
                        continue
                else:
                    try:
                        part = os.read(descriptor, 65536)
                    except BlockingIOError:
                        continue
                    closed = not part
                    if part:
                        buffers[kind].extend(part)
                        require(len(buffers[kind]) <= (CAPACITY if kind == 'stdout' else 1 << 16), 'native pipe output exceeds bound')
                if closed:
                    selector.unregister(descriptor)
                    os.close(descriptor)
                    descriptors.remove(descriptor)
        timing['completed_ns'] = time.monotonic_ns()
        require(timing['completed_ns'] < deadline, 'original native deadline expired at completion')
        return subprocess.CompletedProcess(command, os.waitstatus_to_exitcode(status), bytes(buffers['stdout']), bytes(buffers['stderr']))
    except BaseException as exc:
        primary = exc
        if isinstance(exc, subprocess.TimeoutExpired):
            exc.output = bytes(buffers['stdout'])
            exc.stderr = bytes(buffers['stderr'])
        raise
    finally:
        errors = []
        try:
            streams.update(stdout=bytes(buffers['stdout']), stderr=bytes(buffers['stderr']))
        except BaseException as exc:
            errors.append(('partial-stream-retention', exc))
        if child is not None and child > 0 and (status is None):
            try:
                os.kill(child, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except BaseException as exc:
                errors.append(('original-child-kill', exc))
            try:
                pid, status = os.waitpid(child, 0)
                require(pid == child, 'native cleanup reaped a different child')
                timing.update(child_reaped=True, wait_status=status, child_reaped_ns=time.monotonic_ns())
            except BaseException as exc:
                errors.append(('original-child-wait', exc))
        if selector is not None:
            try:
                selector.close()
            except BaseException as exc:
                errors.append(('pipe-selector-close', exc))
        for descriptor in sorted(descriptors):
            try:
                os.close(descriptor)
            except BaseException as exc:
                errors.append(('pipe-close', exc))
        timing['observer_finished_ns'] = time.monotonic_ns()
        if errors:
            detail = '; '.join((stage + ': ' + repr(exc) for stage, exc in errors))
            if primary is not None:
                primary.add_note('native fork cleanup: ' + detail)
            else:
                raise admission.SourceRefused(detail) from errors[0][1]

def retain_process(folder, record, stdout, stderr, primary):
    errors = []
    for name, raw in (('native.stdout.bin', stdout), ('native.stderr.bin', stderr), ('native-process.json', canonical(record))):
        try:
            save(Path(folder) / name, raw)
        except BaseException as exc:
            errors.append((name, exc))
    if errors:
        detail = '; '.join((name + ': ' + repr(exc) for name, exc in errors))
        if primary is not None:
            primary.add_note('native pipe evidence: ' + detail)
        else:
            raise admission.SourceRefused(detail) from errors[0][1]

def observe_call(folder, pin):
    admitted = load_call(folder, pin)
    state, request, raw, argv = admitted
    data = read_file(Path(folder) / 'input.bin', request['input'], 256, CAPACITY)
    timing = {}
    streams = {}
    record = {'schema': SCHEMA + '.fork-process', 'case': request['case'], 'request': pin, 'command': argv, 'timeout_seconds': 3, 'environment': ENV, 'completed': False, 'timed_out': False, 'returncode': None, 'process_boundary': PROCESS_BOUNDARY, 'timing': timing}
    primary = None
    stdout = stderr = b''
    try:
        result = forked_process(folder, pin, admitted, data, argv, timing, streams)
        stdout, stderr = (result.stdout, result.stderr)
        record.update(completed=True, returncode=result.returncode)
        require(len(stdout) <= CAPACITY and len(stderr) <= 1 << 16, 'native pipe output exceeds bound')
        recheck_sources(state)
        require(read_file(Path(folder) / 'input.bin', request['input'], 256, CAPACITY) == data and read_file(Path(folder) / 'request.json', pin, 256, 1 << 20) == raw, 'native input/request changed during execution')
        record['source_after'] = True
    except subprocess.TimeoutExpired as exc:
        primary = exc
        stdout = exc.stdout or b''
        stderr = exc.stderr or b''
        record.update(timed_out=True, error=repr(exc))
        raise
    except BaseException as exc:
        primary = exc
        record['error'] = repr(exc)
        stdout = streams.get('stdout', stdout)
        stderr = streams.get('stderr', stderr)
        raise
    finally:
        record['stdout'] = admission.pin(stdout)
        record['stderr'] = admission.pin(stderr)
        retain_process(folder, record, stdout, stderr, primary)

def admit_fork_timing(process, owner):
    timing = process.get('timing')
    require(type(timing) is dict and set(timing) == {'started_ns', 'deadline_ns', 'parent_pid', 'child_pid', 'child_reaped', 'fork_returned_ns', 'wait_status', 'child_reaped_ns', 'completed_ns', 'observer_finished_ns'} and (timing['child_reaped'] is True) and all((type(value) is int for key, value in timing.items() if key != 'child_reaped')) and (timing['deadline_ns'] - timing['started_ns'] == 3000000000) and (0 < timing['started_ns'] <= timing['fork_returned_ns'] <= timing['completed_ns']) and (timing['started_ns'] <= timing['child_reaped_ns'] <= timing['completed_ns']) and (timing['completed_ns'] < timing['deadline_ns']) and (timing['completed_ns'] <= timing['observer_finished_ns']) and (timing['parent_pid'] == owner.get('qualification_pid')) and (timing['child_pid'] > 0) and (timing['child_pid'] != timing['parent_pid']) and (os.waitstatus_to_exitcode(timing['wait_status']) == process['returncode']), 'native original-child deadline or reap relation differs')
    return timing

def owned_call(output, case, mode, tool, data, inputs, state, calls, *, digest=None):
    from tools.hia_selfhost_process_owner import run_owned
    from hepta.hia_module_compiler_v9_producer import completed_owner
    folder = output / 'calls' / case
    folder.mkdir(mode=448)
    request = {'schema': SCHEMA + '.call', 'case': case, 'mode': mode, 'tool': tool, 'program': admission.pin(inputs['files'][tool]), 'input': admission.pin(data), 'locations': {'state': str(output / 'state'), 'installed': str(inputs['installed']), 'capsule': str(output / 'capsule.bin')}, 'digest': digest, 'capsule_sha256': '0' * 64 if case == 'capsule-mismatch' else state[3]['capsule']['sha256'], 'core': current.CORE, 'catalog': current.CATALOG, 'root': str(ROOT), 'extensions': state[5], 'budgets': state[3]['budgets'], 'manifest': MANIFEST_PIN}
    raw = canonical(request)
    pin = admission.pin(raw)
    save(folder / 'program', inputs['files'][tool], 320)
    save(folder / 'input.bin', data, 256)
    save(folder / 'request.json', raw, 256)
    argv = _package_context.current().forward_python([sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--observe-call', str(folder), '--request-sha256', pin['sha256'], '--request-bytes', str(pin['bytes'])])
    row = {'case': case, 'mode': mode, 'tool': tool, 'request': pin, 'input': request['input'], 'program': request['program'], 'passed': False, 'native_returncode': None}
    calls.append(row)
    result = run_owned(argv, cwd=folder, env=ENV, stdout_path=folder / 'owner.stdout.bin', stderr_path=folder / 'owner.stderr.bin', receipt_path=folder / 'owner.json', qualification_seconds=20, cleanup_seconds=3)
    row['owner'] = result
    require(completed_owner(result), 'native Read call lacks original completed 20/3 owner: ' + case)
    owner_raw = observed(folder / 'owner.json', maximum=4 << 20)
    owner = json.loads(owner_raw, object_pairs_hook=admission.unique_object)
    owner_request = observed(folder / 'owner.json.request.json', maximum=1 << 20)
    owner_value = json.loads(owner_request, object_pairs_hook=admission.unique_object)
    require(admission.pin(owner_raw)['sha256'] == result.get('receipt_sha256') and owner == {k: v for k, v in result.items() if k not in ('receipt_sha256', 'supervisor_returncode')} and (owner_value.get('command') == argv) and (owner_value.get('env') == ENV) and (owner_value.get('cwd') == str(folder)) and (owner_value.get('qualification_seconds') == 20) and (owner_value.get('cleanup_seconds') == 3) and (owner.get('request_sha256') == admission.pin(owner_request)['sha256']), 'native Read owner/request differs')
    require(observed(folder / 'owner.stdout.bin') == b'' and observed(folder / 'owner.stderr.bin') == b'', 'native observation owner emitted diagnostics')
    stdout = observed(folder / 'native.stdout.bin', maximum=CAPACITY)
    stderr = observed(folder / 'native.stderr.bin', maximum=1 << 16)
    process_raw = observed(folder / 'native-process.json', maximum=1 << 20)
    process = json.loads(process_raw, object_pairs_hook=admission.unique_object)
    native_command = expected_command(folder, request)
    entry_raw = observed(folder / 'entry-ready.json', 256, 1 << 20)
    entry = json.loads(entry_raw, object_pairs_hook=admission.unique_object)
    require(canonical(process) == process_raw and process.get('schema') == SCHEMA + '.fork-process' and (process.get('case') == case) and (process.get('request') == pin) and (process.get('completed') is True) and (process.get('timed_out') is False) and (type(process.get('returncode')) is int) and (process.get('source_after') is True) and (process.get('timeout_seconds') == 3) and (process.get('environment') == ENV) and (process.get('command') == native_command) and (process.get('process_boundary') == PROCESS_BOUNDARY) and (process.get('stdout') == admission.pin(stdout)) and (process.get('stderr') == admission.pin(stderr)), 'native process original full pipe result differs')
    timing = admit_fork_timing(process, owner)
    require(canonical(entry) == entry_raw and entry.get('schema') == SCHEMA + '.entry' and (entry.get('case') == case) and (entry.get('request') == pin) and (entry.get('program') == request['program']) and (entry.get('input') == request['input']) and (entry.get('command') == expected_command(folder, request)) and (entry.get('environment') == ENV) and (entry.get('source_after') is True) and (entry.get('process_protocol') == PROCESS_BOUNDARY['protocol']) and (entry.get('process_boundary') == {key: timing[key] for key in ('started_ns', 'deadline_ns')}) and (type(entry.get('entry_monotonic_ns')) is int) and (timing['started_ns'] <= entry['entry_monotonic_ns'] <= timing['child_reaped_ns']) and (entry['entry_monotonic_ns'] < timing['deadline_ns']) and (type(entry.get('native_pid')) is int) and (entry['native_pid'] == timing['child_pid']) and (entry.get('source_admission_inherited') is True) and all((entry.get(k) is True for k in ('program_close_on_exec', 'stdin_pipe', 'stdout_pipe', 'stderr_pipe'))), 'actual native entry/stdio binding differs')
    for name, pinned, mode_value in (('program', request['program'], 320), ('input.bin', request['input'], 256), ('request.json', pin, 256)):
        read_file(folder / name, pinned, mode_value, CAPACITY)
    require(entry['program_identity'] == list(admission.identity((inputs['installed'] / tool).lstat())), 'original native image changed after exit')
    recheck_sources(state)
    row.update(native_returncode=process['returncode'], stdout=admission.pin(stdout), stderr=admission.pin(stderr), pipe_boundary_observed=True, original_after_ECHILD=True, files={name: admission.pin(observed(folder / name, mode, maximum=CAPACITY)) for name, mode in (('request.json', 256), ('native.stdout.bin', 384), ('native.stderr.bin', 384), ('native-process.json', 384), ('entry-ready.json', 256), ('owner.json', 384), ('owner.json.request.json', 384), ('owner.stdout.bin', 384), ('owner.stderr.bin', 384))})
    return (process['returncode'], stdout, stderr, row)

def state_snapshot(path):
    """Read the actual finite state for no-effect controls; never create state rows."""
    path = Path(path)
    result = {}
    for child in sorted(path.rglob('*')):
        info = child.lstat()
        name = child.relative_to(path).as_posix()
        if stat.S_ISDIR(info.st_mode):
            result[name] = {'kind': 'directory', 'mode': format(stat.S_IMODE(info.st_mode), '04o')}
        else:
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'unexpected state entry')
            raw = admission.read_regular(child, max_bytes=64 << 20)
            require(admission.identity(info) == admission.identity(child.lstat()), 'state observation changed')
            result[name] = {'kind': 'file', 'mode': format(stat.S_IMODE(info.st_mode), '04o'), **admission.pin(raw)}
    return result

def request_body(tool, arguments, operator):
    value = {'schema': 'hia-agent-worker-request-v1', 'tool': tool, 'arguments': arguments, 'catalog_sha256': current.CATALOG['sha256'], 'profile_sha256': sha256(wire(operator)).hexdigest()}
    value['request_sha256'] = sha256(wire(value)).hexdigest()
    return (value, wire(value))

def terminal(raw, request, bindings):
    value = json.loads(raw, object_pairs_hook=admission.unique_object)
    require(type(value) is dict and set(value) == {'schema', 'tool', 'request_sha256', 'profile_sha256', 'catalog_sha256', 'backend_sha256', 'worker_sha256', 'native_helpers_sha256', 'complete', 'response'} and (value['schema'] == 'hia-agent-worker-report-v1') and (value['complete'] is True) and all((value[key] == request[key] for key in ('tool', 'request_sha256', 'profile_sha256', 'catalog_sha256'))) and all((value[key] == bindings[key] for key in ('catalog_sha256', 'backend_sha256', 'worker_sha256', 'native_helpers_sha256'))), 'actual terminal is not bound to the request/native identities')
    response = value['response']
    require(type(response) is dict and response.get('contract_version') == 'hepta.hia.agent-native.v1' and (type(response.get('request_id')) is str) and response['request_id'], 'actual native public response header differs')
    return (value, response)

def completed_content(response, reference):
    require(set(response) == {'contract_version', 'request_id', 'status', 'result'} and response['status'] == 'completed', 'native Read did not complete')
    result = response['result']
    require(type(result) is dict and set(result) == {'artifact', 'encoding', 'content', 'next_cursor'} and (result['artifact'] == reference) and (type(result['content']) is str) and (result['encoding'] in ('utf8', 'base64')) and (result['next_cursor'] is None or (type(result['next_cursor']) is str and 0 < len(result['next_cursor']) <= 512)), 'actual native page result differs')
    content = result['content'].encode() if result['encoding'] == 'utf8' else base64.b64decode(result['content'], validate=True)
    return (content, result['next_cursor'], result['encoding'])

def run_cases(output, inputs, state, report):
    calls = report['native_calls']
    checks = report['controls']
    operator = {'schema': SCHEMA + '.operator', 'profile': PROFILE, 'implementation': 'native-hia-read', 'entry': str(inputs['installed'] / 'hia-agent-read-launcher'), 'state_root': str(output / 'state'), 'installed_root': str(inputs['installed']), 'capsule_path': str(output / 'capsule.bin'), 'capsule': state[3]['capsule'], 'native_identity': state[3]['native_identity'], 'catalog': current.CATALOG, 'budgets': state[3]['budgets'], 'public_tools': ['hia_read'], 'resource_tools': ['hia_resource_read']}
    save(output / 'operator.json', canonical(operator), 256)
    report['operator_profile_sha256'] = sha256(wire(operator)).hexdigest()

    def invoke(case, mode, tool, body=b'', *, digest=None):
        result = owned_call(output, case, mode, tool, body, inputs, state, calls, digest=digest)
        return result

    def successful(case, mode, tool, body=b'', *, digest=None):
        code, out, err, row = invoke(case, mode, tool, body, digest=digest)
        require(code == 0 and err == b'', 'actual native operation failed: ' + case)
        return (out, row)
    out, row = successful('store-initialize', 'init', 'hia-agent-store-init')
    require(out[:8] == b'HIAWNA01' and (output / 'state' / 'store').is_dir(), 'native initializer did not publish its actual namespace')
    row['passed'] = True
    checks.append({'name': 'native-store-initialized', 'passed': True, 'receipt': admission.pin(out)})
    payloads = {'text': b'Current native Read retained bytes.\n' * 31, 'binary': b'\x00HIA\xff' + bytes(range(64))}
    references = {}
    values = []
    for name, payload in payloads.items():
        digest = sha256(payload).hexdigest()
        reference = {'id': 'native-read-' + name, 'sha256': digest, 'uri': 'hia://artifacts/native-read-' + name}
        references[name] = reference
        out, row = successful('artifact-put-' + name, 'put', 'hia-artifact', payload)
        require(json.loads(out, object_pairs_hook=admission.unique_object) == {'sha256': digest, 'bytes': len(payload)}, 'native artifact publication receipt differs')
        path = output / 'state' / 'artifacts' / digest
        require(read_file(path, admission.pin(payload), 256, 64 << 20) == payload, 'native artifact publication bytes differ')
        row['passed'] = True
        out, row = successful('artifact-get-' + name, 'get', 'hia-artifact', digest=digest)
        require(out == payload, 'native artifact retrieval differs')
        row['passed'] = True
        metadata = {}
        key = sha256(wire({'sha256': digest, 'kind': 'input', 'metadata': metadata})).hexdigest()
        values.append((reference['id'], digest, reference['uri'], 'input', wire(metadata).decode(), key))
    inserts = b''.join((command(index + 1, 27, 1, text_bindings(b'HIAINS01', value, insert_table=9)) for index, value in enumerate(values)))
    out, row = successful('store-seed-artifacts', 'store', 'hia-agent-store', inserts + command(3, 2))
    row['store'] = store_replies(out, [27, 27, 2], [], 1, queries=[])
    row['passed'] = True
    lookup = command(1, 27, 5, text_bindings(b'HIAQPA01', (values[0][0],))) + command(2, 27, 6, text_bindings(b'HIAQPA01', (values[1][2],))) + command(3, 3)
    out, row = successful('store-reopen-artifacts', 'store', 'hia-agent-store', lookup)
    row['store'] = store_replies(out, [27, 27, 3], values, 0, queries=[2, 3])
    row['passed'] = True
    checks.append({'name': 'native-artifacts-published-and-committed', 'passed': True, 'artifacts': references, 'actual_rows': 2})
    report['native_store_ready_observed'] = True
    save(output / 'state-before-read.json', canonical(state_snapshot(output / 'state')))

    def worker(case, tool, args):
        request, body = request_body(tool, args, operator)
        out, row = successful(case, 'read', 'hia-agent-read-launcher', body)
        term, response = terminal(out, request, inputs['identity']['bindings'])
        row['terminal'] = term
        return (out, row, response)

    def read_args(name, maximum=512, cursor=None):
        args = {'catalog_sha256': current.CATALOG['sha256'], 'artifact': references[name], 'max_bytes': maximum}
        if cursor is not None:
            args['cursor'] = cursor
        return args
    first, row, response = worker('read-text-first', 'hia_read', read_args('text'))
    chunk, cursor, encoding = completed_content(response, references['text'])
    require(encoding == 'utf8' and cursor is not None and chunk and payloads['text'].startswith(chunk), 'native first page did not retain a cursor')
    row['passed'] = True
    chunks = [chunk]
    seen = {cursor}
    first_result = response['result']
    replay, replay_row, replay_response = worker('read-text-reopen', 'hia_read', read_args('text'))
    again, again_cursor, again_encoding = completed_content(replay_response, references['text'])
    require(replay_response['result'] == first_result and again == chunk and (again_cursor == cursor) and (again_encoding == encoding), 'fresh native process did not reproduce the same first-page request')
    replay_row['passed'] = True
    checks.append({'name': 'same-request-fresh-process', 'passed': True, 'terminal_bytes_equal': replay == first, 'result_bytes_equal': True})
    page = 1
    while cursor is not None:
        require(page <= 16, 'native read pagination did not finish within the finite control')
        out, row, response = worker('read-text-page-' + str(page), 'hia_read', read_args('text', cursor=cursor))
        chunk, next_cursor, encoding = completed_content(response, references['text'])
        require(chunk and encoding == 'utf8' and (next_cursor is None or next_cursor not in seen), 'native pagination failed to advance')
        chunks.append(chunk)
        row['passed'] = True
        if next_cursor is not None:
            seen.add(next_cursor)
        cursor = next_cursor
        page += 1
    require(b''.join(chunks) == payloads['text'], 'native recovered pages differ from published bytes')
    checks.append({'name': 'cursor-recovered-by-fresh-processes', 'passed': True, 'pages': page, 'content': admission.pin(b''.join(chunks))})
    out, row, response = worker('read-binary', 'hia_read', read_args('binary'))
    data, cursor, encoding = completed_content(response, references['binary'])
    require(data == payloads['binary'] and cursor is None and (encoding == 'base64'), 'native binary Read differs')
    row['passed'] = True
    checks.append({'name': 'binary-page', 'passed': True, 'content': admission.pin(data)})
    out, row, response = worker('resource-read', 'hia_resource_read', {'uri': references['binary']['uri'], 'max_bytes': 512})
    data, cursor, encoding = completed_content(response, references['binary'])
    require(data == payloads['binary'] and cursor is None and (encoding == 'base64'), 'native resource URI lookup differs')
    row['passed'] = True
    checks.append({'name': 'resource-uri-read', 'passed': True, 'content': admission.pin(data), 'public_catalog_tool': False})
    absent = {'id': 'native-read-missing', 'sha256': '0' * 64, 'uri': 'hia://artifacts/native-read-missing'}
    out, row, response = worker('read-missing-artifact', 'hia_read', {'catalog_sha256': current.CATALOG['sha256'], 'artifact': absent, 'max_bytes': 512})
    require(set(response) == {'contract_version', 'request_id', 'status', 'error'} and response['status'] == 'rejected' and (type(response['error']) is dict) and (type(response['error'].get('code')) is str) and response['error']['code'], 'missing native artifact was not rejected')
    row['passed'] = True
    checks.append({'name': 'missing-artifact-rejected', 'passed': True, 'error': response['error']})
    before = state_snapshot(output / 'state')
    _, body = request_body('hia_read', read_args('text'), operator)
    code, out, err, row = invoke('capsule-mismatch', 'read', 'hia-agent-read-launcher', body)
    require(code == 4 and out == b'' and (0 < len(err) <= 1 << 16) and (state_snapshot(output / 'state') == before), 'changed capsule selection did not refuse before state effects')
    row['passed'] = True
    checks.append({'name': 'capsule-pin-refusal-before-state-effects', 'passed': True, 'native_returncode': code, 'diagnostic': admission.pin(err)})
    out, row = successful('store-after-worker', 'store', 'hia-agent-store', lookup)
    row['store'] = store_replies(out, [27, 27, 3], values, 0, queries=[2, 3])
    row['passed'] = True
    save(output / 'state-after-read.json', canonical(state_snapshot(output / 'state')))
    require(all((row['passed'] is True for row in calls)) and len(checks) == 8, 'finite native Read control inventory differs')
    report.update(native_worker_stdio_invoked=True, finite_read_component_passed=True, cursor_reopen_component_passed=True, artifact_reopen_component_passed=True, actual_artifacts=references, complete_role_set_selected=True, completed_native_processes=len(calls), completed_controls=len(checks))

def build(roots, output):
    require(type(roots) is dict and set(roots) == {'read_set', 'capsule'}, 'two original immutable component roots required')
    roots = {key: Path(value) for key, value in roots.items()}
    output = Path(output)
    require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent and (not output.exists()) and (not _package_context.overlaps_sources(output, ROOT)) and (len(set(roots.values())) == 2) and all((p.is_absolute() and p.resolve(strict=True) == p and (not output.is_relative_to(p)) and (not p.is_relative_to(output)) for p in roots.values())), 'distinct original roots and fresh private output required')
    state = snapshot()
    manifest = state[3]
    report = {'schema': SCHEMA, 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'passed': False, 'phase': 'input-admission', 'source_after': False, 'cleanup_errors': [], 'complete_core_source_files': len(state[2]), 'complete_core_snapshot': admission.pin(canonical(state[2])), 'author_sources': state[5], 'loaded_repository_sources': state[6], 'source_manifest': MANIFEST_PIN, 'budgets': manifest['budgets'], 'native_calls': [], 'controls': [], 'native_worker_stdio_invoked': False, 'finite_read_component_passed': False, 'cursor_reopen_component_passed': False, 'artifact_reopen_component_passed': False, 'native_store_ready_observed': False, 'complete_role_set_selected': False, 'runtime_provider_integrated': False, 'python_worker_used': False, 'python_store_used': False, 'subject_issued': False, **{key: False for key in FALSE_BOUNDARIES}}
    output.mkdir(mode=448)
    retained = []
    inputs = None
    primary = None
    errors = []
    try:
        inputs = capture_inputs(roots, state, retained)
        report.update(original_components=manifest['components'], release_set=manifest['release_set'], native_identity=manifest['native_identity'], identity_bindings=inputs['identity']['bindings'], capsule=manifest['capsule'], installed_root=str(inputs['installed']))
        save(output / 'capsule.bin', inputs['capsule'], 256)
        save(output / 'native-identity.json', inputs['identity_bytes'], 256)
        (output / 'calls').mkdir(mode=448)
        (output / 'state').mkdir(mode=448)
        (output / 'state' / 'artifacts').mkdir(mode=448)
        report['phase'] = 'actual-native-read'
        run_cases(output, inputs, state, report)
        report.update(passed=True, phase='completed')
    except BaseException as exc:
        primary = exc
        report['failure'] = repr(exc)
        raise
    finally:
        for domain, name, pin, mode, raw, identity in retained:
            try:
                found, now = capture_original(roots[domain], name, pin, mode)
                require(found == raw and now == identity, 'original component changed: ' + domain + '/' + name)
            except BaseException as exc:
                errors.append(('input-recheck', exc))
        if inputs is not None:
            try:
                require(read_set.recheck_members(inputs['installed'], manifest['physical_files']) == inputs['members'], 'original installed physical objects changed')
                report['original_installed_outputs_after'] = True
            except BaseException as exc:
                errors.append(('installed-recheck', exc))
            for name, raw in (('capsule.bin', inputs['capsule']), ('native-identity.json', inputs['identity_bytes'])):
                try:
                    require(read_file(output / name, admission.pin(raw), 256, 1 << 20) == raw, 'captured native authority input changed')
                except BaseException as exc:
                    errors.append(('authority-copy-recheck', exc))
        try:
            recheck_sources(state)
            report['source_after'] = True
        except BaseException as exc:
            errors.append(('source-recheck', exc))
        report['cleanup_errors'] = [{'phase': name, 'error': repr(exc)} for name, exc in errors]
        if errors:
            report['passed'] = False
        try:
            save(output / 'BUILD.json', canonical(report))
        except BaseException as exc:
            errors.append(('report-retention', exc))
        if errors:
            detail = '; '.join((name + ': ' + repr(exc) for name, exc in errors))
            if primary is not None:
                primary.add_note('native Read finalization: ' + detail)
            else:
                raise admission.SourceRefused(detail) from errors[0][1]
    return report

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-check', action='store_true')
    parser.add_argument('--read-set-root', type=Path)
    parser.add_argument('--capsule-root', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--observe-call', type=Path)
    parser.add_argument('--exec-call', type=Path)
    parser.add_argument('--request-sha256')
    parser.add_argument('--request-bytes', type=int)
    args = parser.parse_args(argv)
    if args.observe_call is not None or args.exec_call is not None:
        require((args.observe_call is None) != (args.exec_call is None) and (not args.source_check) and (args.read_set_root is None) and (args.capsule_root is None) and (args.output is None) and (type(args.request_bytes) is int) and (0 < args.request_bytes <= 1 << 20) and (type(args.request_sha256) is str) and (len(args.request_sha256) == 64) and all((c in '0123456789abcdef' for c in args.request_sha256)), 'closed private native call entry required')
        pin = {'bytes': args.request_bytes, 'sha256': args.request_sha256}
        (observe_call if args.observe_call is not None else exec_call)(args.observe_call or args.exec_call, pin)
        return
    require(args.request_sha256 is None and args.request_bytes is None, 'unexpected private native call identity')
    if args.source_check:
        require(args.read_set_root is None and args.capsule_root is None and (args.output is None), 'source-only preflight cannot select native outputs')
        print(json.dumps(preflight(), sort_keys=True))
    else:
        require(args.read_set_root is not None and args.capsule_root is not None and (args.output is not None), 'actual set/capsule roots and fresh output are required')
        result = build({'read_set': args.read_set_root, 'capsule': args.capsule_root}, args.output)
        print(json.dumps({'passed': result['passed'], 'native_processes': len(result['native_calls']), 'controls': len(result['controls']), 'schema': SCHEMA}, sort_keys=True))
if __name__ == '__main__':
    main()
