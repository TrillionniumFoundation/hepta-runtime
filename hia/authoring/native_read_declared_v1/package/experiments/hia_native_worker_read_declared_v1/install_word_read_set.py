"""Install the exact 27-file current native read development set through HIASET01.

The original native collection tools own packaging, admission, installation and
verification. This host author preserves their actual receipts and grants no
whole Worker, cold, ordinary MCP, subject or recovery qualification.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import argparse
from contextvars import ContextVar
from copy import deepcopy
import json
import os
from pathlib import Path
import resource
import stat
import sys
import threading
ROOT = _package_context.current().core_root
if __package__ in (None, ''):
    sys.path.insert(0, str(ROOT))
from hia_native_worker_read_declared_v1 import current_inventory as inventory
from hia_native_worker_read_declared_v1 import current_profile as current
from hia_native_worker_read_declared_v1 import build_word_launcher as word_launcher
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
HERE = Path(__file__).resolve().parent
PROFILE = 'declared-native-word-read-set-install-development-v1'
SCHEMA = 'hepta.hia.declared-word-read-set-install-development.v1'
MANIFEST_PIN = _package_context.current().bound_value('install_word_read_set.py', 'MANIFEST_PIN')
CAPACITY = 32 << 20
OWNER_SECONDS = 20
CLEANUP_SECONDS = 3
ENV = {'PATH': '', 'LANG': 'C', 'LC_ALL': 'C', 'TZ': 'UTC'}
FALSE_BOUNDARIES = current.FALSE_BOUNDARIES
EXTRA_FILES = ('install_word_read_set.py', 'WORD_READ_SET_INPUTS.json', 'WORD_LAUNCHER_INSTALL_FIXTURES.json', 'test_word_read_set_source.py')
EXTENSIONS = tuple(sorted(set(inventory.EXTENSIONS) | set(word_launcher.EXTENSIONS) | {str(Path('experiments/hia_native_worker_read_declared_v1') / n) for n in EXTRA_FILES}))
require, canonical = (current.require, current.canonical)

_WORD_SOURCE_CACHE = ContextVar('native_read_word_source_plan', default=None)

def _word_source_plan():
    """Recapture one verified plan within the exact process, thread and context."""
    cache = _WORD_SOURCE_CACHE.get()
    require(cache is None or type(cache) is word_launcher._SourcePlanCache,
            'exact word source contract cache required')
    owner = (os.getpid(), threading.get_ident())
    context = _package_context.current()
    if cache is None or cache._owner != owner or cache._context is not context:
        # A fork, another thread or a new PackageContext performs full admission.
        cache = word_launcher._SourcePlanCache()
        require(cache._owner == owner and cache._context is context,
                'word source contract owner changed during admission')
        _WORD_SOURCE_CACHE.set(cache)
        plan = cache.plan
    else:
        plan = cache.recheck(cache.plan)
    # The caller owns its result; it cannot mutate the cache's admitted facts.
    return deepcopy(plan)

def word_source_contract():
    plan, derived, relation, canonical_core = _word_source_plan()
    return {'schema': 'hepta.hia.declared-word-launcher-install-contract.v1', 'producer_schema': word_launcher.SCHEMA, 'producer_profile': word_launcher.PROFILE, 'source_relation': relation, 'canonical_core_sha256': canonical_core, 'authority_source': admission.pin(derived), 'packer_source': admission.pin(plan[2][word_launcher.original.PACKER]), 'digest_control_source': admission.pin(word_launcher.author.digest_control_source(derived)), 'stage_order': ['word-io-authority', 'original-launcher-packer', 'word-io-launcher-pack', 'word-io-digest-control'], 'native_compile_or_pack_calls': 4, 'original_authority_controls': 31, 'candidate_authority_controls': 31, 'digest_controls': 25, 'platform': word_launcher.original.PLATFORM, 'outer_argv': list(word_launcher.original.OUTER_ARGV), 'role_names': list(word_launcher.original.ROLE_NAMES)}

def admit_word_launcher(report, manifest, binary):
    """Bind the new full image to its original four-stage functional result."""
    from hepta.hia_module_compiler_v9_producer import completed_owner
    contract = word_source_contract()
    require(manifest.get('launcher_source_contract') == contract, 'word launcher source contract differs')
    pin = {key: manifest['physical_files']['hia-agent-read-launcher'][key] for key in ('bytes', 'sha256')}
    require(type(binary) is bytes and admission.pin(binary) == pin, 'complete word launcher image differs')
    require(type(report) is dict and report.get('schema') == word_launcher.SCHEMA and (report.get('profile') == word_launcher.PROFILE) and (report.get('core') == current.CORE) and (report.get('catalog') == current.CATALOG) and (report.get('complete_core_source_files') == current.FILES) and (report.get('complete_core_snapshot') == manifest['core_snapshot']) and (report.get('passed') is True) and (report.get('phase') == 'completed') and (report.get('source_after') is True) and (report.get('mappings_closed') is True) and (report.get('cleanup_errors') == []) and (report.get('source_relation') == contract['source_relation']) and (report.get('platform') == contract['platform']) and (report.get('outer_argv') == contract['outer_argv']) and (report.get('role_names') == contract['role_names']) and (report.get('retained_B3') == manifest['retained_B3']) and (report.get('full_elf_and_compiled_authority_checked') is True) and (report.get('capsule_issued') is False) and (report.get('complete_role_set_loaded') is False) and all((report.get(key) is False for key in FALSE_BOUNDARIES)), 'complete current word launcher construction result differs')
    authority = binary[word_launcher.original.HEADER_SIZE + contract['platform']['bytes']:]
    require(admission.pin(authority) == report.get('authority') == manifest.get('launcher_authority') and report.get('digest_control') == manifest.get('launcher_digest_control') and ({key: report.get('executable', {}).get(key) for key in pin} == pin) and (word_launcher.original.verify_launcher(binary, authority) == report.get('inspection')), 'full ELF and compiled word authority relation differs')
    calls, attempts = (report.get('native_calls'), report.get('native_stage_attempts'))
    require(type(calls) is list and type(attempts) is list and (len(calls) == len(attempts) == 4) and (type(report.get('native_compile_or_pack_calls')) is int) and (report['native_compile_or_pack_calls'] == 4) and ([row.get('case') for row in calls] == contract['stage_order']) and ([row.get('case') for row in attempts] == contract['stage_order']), 'all four original word launcher compilation stages required')
    sources = [contract['authority_source'], contract['packer_source'], admission.pin(word_launcher.original.pack_frame(authority)), contract['digest_control_source']]
    images = [report['authority'], calls[1]['image'], pin, report['digest_control']]
    predecessors = [manifest['retained_B3'], manifest['retained_B3'], calls[1]['image'], manifest['retained_B3']]
    for index, (call, attempt) in enumerate(zip(calls, attempts)):
        receipt = call.get('receipt', {})
        require(call.get('source') == sources[index] and call.get('image') == images[index] and (call.get('predecessor') == predecessors[index]) and (call.get('original_wall_limit_seconds') == 20) and (attempt.get('verified') is True) and all((attempt.get(key) == call.get(key) for key in ('case', 'image', 'predecessor', 'source'))) and (type(receipt) is dict) and (receipt.get('source_unchanged') is True) and (receipt.get('status') == 'returned') and (receipt.get('case') == call['case']) and (receipt.get('format') == 'flat-x86-64') and (receipt.get('artifact_sha256') == predecessors[index]['sha256']) and (receipt.get('image_sha256') == predecessors[index]['sha256']) and (receipt.get('source_sha256') == sources[index]['sha256']) and (receipt.get('input_sha256') == sources[index]['sha256']) and (type(receipt.get('input_bytes')) is int) and (receipt['input_bytes'] == sources[index]['bytes']) and (type(receipt.get('abi_status')) is int) and (receipt['abi_status'] == 0) and (type(receipt.get('core_u32')) is int) and (receipt['core_u32'] == images[index]['bytes']) and (type(receipt.get('produced_bytes')) is int) and (receipt['produced_bytes'] == images[index]['bytes']) and (receipt.get('produced_sha256') == images[index]['sha256']), 'word launcher original stage source, predecessor or output differs')
    packer, startup = (report.get('packer_refusals'), report.get('startup_refusals'))
    expected_packer_codes = [4294967295, 4294967295, 4294967295, 4294967295, 4294967294]
    expected_startup = word_launcher.original.startup_cases()
    require(type(packer) is list and len(packer) == 5 and ([row.get('case') for row in packer] == ['empty', 'short-magic', 'missing-authority', 'wrong-magic', 'small-output']) and ([row.get('expected_core_u32') for row in packer] == expected_packer_codes) and all((row.get('original_wall_limit_seconds') == 20 and type(row.get('expected_core_u32')) is int and (row.get('receipt', {}).get('status') == 'returned') and (row['receipt'].get('source_unchanged') is True) and (row['receipt'].get('output_unchanged') is True) and (type(row['receipt'].get('core_u32')) is int) and (row['receipt'].get('core_u32') == row.get('expected_core_u32')) for row in packer)) and (type(startup) is list) and (len(startup) == len(expected_startup) == 7) and all((row.get('completed') is True and row.get('timed_out') is False and (row.get('timeout_seconds') == 3) and (row.get('returncode') == 4) and (row.get('retention_errors') == []) and (row.get('case') == case) and (row.get('args') == [report['executable']['path'], *arguments]) and (row.get('environment') == {'PATH': ''}) and (row.get('input') == admission.pin(b'{}')) and (row.get('stdout') == admission.pin(b'')) and (row.get('stderr') == admission.pin(diagnostic)) for row, (case, arguments, diagnostic) in zip(startup, expected_startup))), 'original launcher packer or real entry refusals incomplete')
    controls = report.get('functional_controls', {})
    result = controls.get('result', {})
    require(controls.get('original_outputs_reconciled_after_ECHILD') is True and completed_owner(controls.get('owner', {})) and (controls.get('result_pin') == admission.pin(canonical(result))) and (result.get('schema') == word_launcher.SCHEMA + '.native') and (result.get('passed') is True) and (result.get('source_after') is True) and (result.get('mappings_closed') is True) and (result.get('cleanup_errors') == []) and (result.get('relation') == contract['source_relation']) and (result.get('images') == {'authority': report['authority'], 'digest': report['digest_control']}) and (result.get('original_inputs') == report.get('original_inputs')) and (result.get('capsule_issued') is False) and (result.get('complete_role_set_loaded') is False) and all((result.get(key) is False for key in FALSE_BOUNDARIES)), 'original word launcher functional owner or result differs')
    original, candidate = (result.get('original_authority_calls'), result.get('candidate_authority_calls'))
    names = ['capsule'] + ['role-' + name for name in contract['role_names']] + ['capsule-digest-differs', 'role-digest-differs', 'role-count', 'helpers-presence', 'decimal-limit', 'role-order', 'unknown-operation', 'zero-role', 'out-of-range-role', 'elf-class', 'input-extent']
    require(type(original) is list and type(candidate) is list and (len(original) == len(candidate) == 31) and (candidate == original) and ([row.get('name') for row in candidate] == names) and ([row.get('returncode') for row in candidate] == [1] * 20 + [0] * 11) and all((type(row.get('returncode')) is int and type(row.get('expected_returncode')) is int and (row['returncode'] == row['expected_returncode']) and all((row.get(key) is True for key in ('input_unchanged', 'output_flags_unchanged', 'guards_unchanged', 'code_unchanged'))) for row in candidate)), 'all 31 original and candidate authority outcomes required')
    vectors = [(name, admission.pin(body)) for name, body in word_launcher.digest_vectors()]
    digests = result.get('digest_calls')
    require(type(digests) is list and len(digests) == 25 and ([(row.get('name'), row.get('input')) for row in digests] == vectors) and all((row.get('result') == 32 and row.get('digest') == row['input']['sha256'] and all((row.get(key) is True for key in ('input_unchanged', 'guards_unchanged', 'image_unchanged'))) for row in digests)), 'all 25 complete digest inputs and unchanged buffers required')
    return {'authority': report['authority'], 'executable': pin, 'original_authority_controls': 31, 'candidate_authority_controls': 31, 'digest_controls': 25, 'native_compile_or_pack_calls': 4}

def load_inputs():
    raw = admission.read_regular(_package_context.package_input(HERE, 'WORD_READ_SET_INPUTS.json'))
    require(admission.pin(raw) == MANIFEST_PIN, 'read set input identity differs')
    value = json.loads(raw, object_pairs_hook=admission.unique_object)
    original, _ = inventory.load_inputs()
    require(canonical(value) == raw and value.get('schema') == SCHEMA + '.inputs' and (value.get('profile') == PROFILE) and (value.get('core') == current.CORE) and (value.get('catalog') == current.CATALOG) and (value.get('inventory_source_manifest') == inventory.MANIFEST_PIN) and (value.get('launcher_source_contract') == word_source_contract()) and (value.get('components', {}).get('launcher', {}).get('schema') == word_launcher.SCHEMA) and (value.get('components', {}).get('launcher', {}).get('profile') == word_launcher.PROFILE) and (value.get('role_names') == original['role_names']) and (set(value.get('physical_files', {})) == set(original['physical_files']) | {'hia-agent-read-launcher'}) and (value.get('budgets') == {'wall_seconds': 20, 'cleanup_seconds': 3, 'CPU_seconds': 10, 'address_bytes': 2 << 30, 'output_bytes': CAPACITY}) and all((value.get(k) is False for k in FALSE_BOUNDARIES)), 'closed current native read set inputs differ')
    for name, row in original['physical_files'].items():
        require(value['physical_files'][name] == {k: row[k] for k in ('bytes', 'sha256', 'mode', 'kind')}, 'original physical member changed')
    return (value, raw)

def read_file(path, pin, mode, maximum=CAPACITY):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and (stat.S_IMODE(before.st_mode) == mode), 'set file metadata differs')
    raw = admission.read_regular(path, max_bytes=maximum)
    require(admission.identity(before) == admission.identity(path.lstat()) and admission.pin(raw) == pin, 'set file identity changed')
    return raw

def save(path, raw, mode=384):
    with Path(path).open('xb') as stream:
        stream.write(raw)
    Path(path).chmod(mode)

def snapshot():
    baseline, base_raw = current.load_manifest()
    before = current.capture_core(ROOT, baseline)
    manifest, raw = load_inputs()
    require(admission.pin(canonical(before)) == manifest['core_snapshot'], 'complete current source snapshot differs')
    frozen = {name: admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) for name in EXTENSIONS}
    from tools import hia_selfhost_process_owner
    from hepta import hia_module_compiler_v9_producer
    word_launcher.preload()
    loaded = inventory.imported_sources(baseline, frozen)
    return (baseline, base_raw, before, manifest, raw, frozen, loaded)

def recheck_sources(state):
    baseline, base_raw, before, manifest, raw, frozen, loaded = state
    require(current.capture_core(ROOT, baseline) == before and current.load_manifest()[1] == base_raw and (load_inputs() == (manifest, raw)), 'read set source domain changed')
    require({name: admission.pin(admission.read_regular(_package_context.mapped_input(ROOT, name))) for name in EXTENSIONS} == frozen, 'read set author changed')
    require(inventory.imported_sources(baseline, frozen) == loaded, 'read set loaded source changed')

def recheck_members(root, expected):
    require(set((p.name for p in Path(root).iterdir())) == set(expected), 'physical directory membership differs')
    observed = {}
    for name, row in expected.items():
        raw, identity = inventory.capture_file(root, name, {k: row[k] for k in ('bytes', 'sha256')}, int(row['mode'], 8))
        observed[name] = {'image': admission.pin(raw), 'identity': identity}
    return observed

def preflight():
    state = snapshot()
    recheck_sources(state)
    return {'schema': SCHEMA + '.source', 'profile': PROFILE, 'passed': True, 'source_after': True, 'core': current.CORE, 'catalog': current.CATALOG, 'complete_core_source_files': len(state[2]), 'complete_core_snapshot': admission.pin(canonical(state[2])), 'role_names': state[3]['role_names'], 'physical_files': 27, 'native_target_entries': 0, 'budgets': state[3]['budgets'], 'loaded_repository_sources': state[6], **{key: False for key in FALSE_BOUNDARIES}}

def capture_inputs(roots, manifest, retained):
    require(type(roots) is dict and set(roots) == {'inventory', 'launcher', 'collection'}, 'three actual producer output roots required')
    reports = {}

    def capture(component, name, pin, mode):
        raw, identity = inventory.capture_file(roots[component], name, pin, mode)
        retained.append((component, name, raw, identity, pin, mode))
        return raw
    for component in roots:
        selection = manifest['components'][component]
        raw = capture(component, 'BUILD.json', selection['report'], 384)
        report = json.loads(raw, object_pairs_hook=admission.unique_object)
        require(canonical(report) == raw and report.get('schema') == selection['schema'] and (report.get('profile') == selection['profile']) and (report.get('passed') is True) and (report.get('phase') == 'completed') and (report.get('core') == current.CORE) and (report.get('catalog') == current.CATALOG) and (report.get('source_after') is True) and (report.get('cleanup_errors') == []) and (type(report.get('complete_core_source_files')) is int) and (report['complete_core_source_files'] == current.FILES) and (report.get('complete_core_snapshot') == manifest['core_snapshot']) and all((report.get(k) is False for k in FALSE_BOUNDARIES)), 'actual component result or source domain differs: ' + component)
        reports[component] = report
    inv_raw = capture('inventory', 'INVENTORY.json', manifest['inventory'], 256)
    inv_manifest, _ = inventory.load_inputs()
    require(inv_raw == canonical(inventory.inventory_record(inv_manifest)) and reports['inventory'].get('native_target_entries') == 0 and (reports['inventory'].get('component_inputs_after') is True) and (reports['inventory'].get('copied_outputs_after') is True), 'original complete physical capture differs')
    members = Path(roots['inventory']) / 'members'
    require(set((p.name for p in members.iterdir())) == set(inv_manifest['physical_files']), 'original staged directory is not the complete exact inventory')
    products = {}
    for name, row in inv_manifest['physical_files'].items():
        products[name] = capture('inventory', 'members/' + name, {k: row[k] for k in ('bytes', 'sha256')}, int(row['mode'], 8))
    row = manifest['physical_files']['hia-agent-read-launcher']
    products['hia-agent-read-launcher'] = capture('launcher', 'hia-agent-read-launcher', {k: row[k] for k in ('bytes', 'sha256')}, 320)
    admit_word_launcher(reports['launcher'], manifest, products['hia-agent-read-launcher'])
    collection = reports['collection']
    require(collection.get('mappings_closed') is True and collection.get('native_compile_calls') == 13 and (len(collection.get('native_calls', [])) == 13) and (len(collection.get('pack_calls', [])) == 4) and (collection.get('original_tests_changed') is False) and (collection.get('historical_full_worker_authority_selected') is False) and (collection.get('original_tests', {}).get('tests') == {'run': 17, 'failures': 0, 'errors': 0, 'skipped': 0, 'expected_failures': 0, 'unexpected_successes': 0}) and (len(collection.get('original_tests', {}).get('mappings_closed', [])) == 7) and (collection.get('native_collection_qualified') is False), 'complete original collection component controls required')
    require(set(collection.get('products', {})) == set(manifest['collection_products']), 'original four collection tools required')
    tools = {}
    for name, pin in manifest['collection_products'].items():
        actual = collection['products'][name]
        require({k: actual.get(k) for k in ('bytes', 'sha256')} == pin and actual.get('complete_elf_comparison') is True, 'collection complete ELF differs')
        raw = capture('collection', 'transport/' + name, pin, 320)
        if name in ('hia-directory-release-set', 'hia-release-set'):
            tools[name] = raw
    require(set(tools) == {'hia-directory-release-set', 'hia-release-set'} and len(products) == 27, 'closed physical set/tool selection incomplete')
    return (products, tools, reports)

def recheck_inputs(roots, retained):
    for component, name, raw, identity, pin, mode in retained:
        require(inventory.capture_file(roots[component], name, pin, mode) == (raw, identity), 'original retained set input changed')

def expected_command(mode, folder, request):
    executable = str(folder / 'program')
    if mode == 'pack':
        require(request['tool'] == 'hia-directory-release-set' and request['input']['bytes'] == 0, 'closed directory pack input required')
        return [executable, request['directory']]
    require(mode in ('install', 'verify') and request['tool'] == 'hia-release-set' and (request['input']['bytes'] > 0), 'closed native install/verify input required')
    digest = request['input']['sha256']
    return [executable, mode, request['directory'], digest]

def acquire(path, pin, mode):
    before = Path(path).lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and (stat.S_IMODE(before.st_mode) == mode) and (before.st_size == pin['bytes']) and (0 <= pin['bytes'] <= CAPACITY), 'exec input metadata differs')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(admission.identity(os.fstat(fd)) == admission.identity(before), 'exec input changed before opening')
        chunks = []
        remaining = pin['bytes'] + 1
        while remaining:
            block = os.read(fd, min(remaining, 1 << 20))
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
        raw = b''.join(chunks)
        require(admission.pin(raw) == pin and admission.identity(os.fstat(fd)) == admission.identity(before) == admission.identity(Path(path).lstat()), 'exec input changed during capture')
        os.lseek(fd, 0, os.SEEK_SET)
        return fd
    except BaseException as primary:
        try:
            os.close(fd)
        except BaseException as exc:
            primary.add_note('exec input close: ' + repr(exc))
        raise

def exec_child(folder, expected):
    """Replace the private owner child with one exact native ELF and stdin FD."""
    folder = Path(folder)
    require(folder.is_absolute() and folder.resolve(strict=True) == folder and (Path.cwd() == folder), 'private exec directory differs')
    raw = read_file(folder / 'request.json', expected, 256, 1 << 20)
    request = json.loads(raw, object_pairs_hook=admission.unique_object)
    require(canonical(request) == raw, 'native call request encoding differs')
    state = snapshot()
    manifest = state[3]
    phases = {'source-pack': ('pack', 'hia-directory-release-set'), 'install': ('install', 'hia-release-set'), 'verify': ('verify', 'hia-release-set'), 'installed-pack': ('pack', 'hia-directory-release-set')}
    require(type(request) is dict and set(request) == {'schema', 'phase', 'mode', 'tool', 'directory', 'program', 'input', 'collection_sha256', 'core', 'catalog', 'root', 'extensions', 'budgets', 'manifest'} and (request.get('schema') == SCHEMA + '.exec-request') and (request.get('phase') in phases), 'closed native exec request required')
    mode, tool = phases[request['phase']]
    require(request['mode'] == mode and request['tool'] == tool and (request['program'] == manifest['collection_products'][tool]) and (request['core'] == current.CORE) and (request['catalog'] == current.CATALOG) and (request['root'] == str(ROOT)) and (request['extensions'] == state[5]) and (request['budgets'] == manifest['budgets']) and (request['manifest'] == MANIFEST_PIN), 'native request source/tool binding differs')
    digest = request['collection_sha256']
    require(digest is None if request['phase'] == 'source-pack' else type(digest) is str and len(digest) == 64 and all((c in '0123456789abcdef' for c in digest)), 'native collection identity differs')
    output = folder.parent.parent
    directory = output / 'members' if request['phase'] == 'source-pack' else output / 'depot' / digest if request['phase'] == 'installed-pack' else output / 'depot'
    require(request['directory'] == str(directory) and directory.resolve(strict=True) == directory and stat.S_ISDIR(directory.lstat().st_mode), 'native directory selection differs')
    require(type(request['input']) is dict and set(request['input']) == {'bytes', 'sha256'} and (type(request['input']['bytes']) is int) and (0 <= request['input']['bytes'] <= CAPACITY), 'native input extent differs')
    if mode in ('install', 'verify'):
        require(request['input']['sha256'] == digest, 'native set input/selected digest differ')
    command = expected_command(mode, folder, request)
    require(os.execve in os.supports_fd, 'FD exec is unavailable')
    descriptors = []
    primary = None
    try:
        program = acquire(folder / 'program', request['program'], 320)
        descriptors.append(program)
        incoming = acquire(folder / 'input.bin', request['input'], 256)
        descriptors.append(incoming)
        recheck_sources(state)
        require(read_file(folder / 'request.json', expected, 256, 1 << 20) == raw, 'native request changed before execution')
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
        resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
        resource.setrlimit(resource.RLIMIT_STACK, (8 << 20, 8 << 20))
        resource.setrlimit(resource.RLIMIT_FSIZE, (CAPACITY, CAPACITY))
        entry = {'schema': SCHEMA + '.exec-entry', 'phase': request['phase'], 'request': expected, 'program': request['program'], 'input': request['input'], 'command': command, 'environment': ENV, 'program_identity': list(admission.identity(os.fstat(program))), 'input_identity': list(admission.identity(os.fstat(incoming))), 'source_after': True, 'native_target_entries': 0}
        save(folder / 'entry-ready.json', canonical(entry), 256)
        os.dup2(incoming, 0)
        os.close(incoming)
        descriptors.remove(incoming)
        os.execve(program, command, ENV)
        raise admission.SourceRefused('native exec unexpectedly returned')
    except BaseException as exc:
        primary = exc
        raise
    finally:
        errors = []
        for fd in reversed(descriptors):
            try:
                os.close(fd)
            except BaseException as exc:
                errors.append(exc)
        if errors:
            detail = 'native exec acquisition cleanup: ' + repr(errors)
            if primary is not None:
                primary.add_note(detail)
            else:
                raise admission.SourceRefused(detail) from errors[0]

def observed(path, mode=384, maximum=CAPACITY):
    before = Path(path).lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and (stat.S_IMODE(before.st_mode) == mode), 'observed file metadata differs')
    raw = admission.read_regular(path, max_bytes=maximum)
    require(admission.identity(before) == admission.identity(Path(path).lstat()), 'observed file changed')
    return raw

def owned_call(output, phase, tool, image, data, selected_directory, state, calls):
    from tools.hia_selfhost_process_owner import run_owned
    from hepta.hia_module_compiler_v9_producer import completed_owner
    folder = output / 'calls' / phase
    folder.mkdir(mode=448)
    mode = {'source-pack': 'pack', 'install': 'install', 'verify': 'verify', 'installed-pack': 'pack'}[phase]
    set_sha = None if phase == 'source-pack' else admission.pin(data)['sha256'] if mode in ('install', 'verify') else selected_directory.name
    request = {'schema': SCHEMA + '.exec-request', 'phase': phase, 'mode': mode, 'tool': tool, 'directory': str(selected_directory), 'program': admission.pin(image), 'input': admission.pin(data), 'collection_sha256': set_sha, 'core': current.CORE, 'catalog': current.CATALOG, 'root': str(ROOT), 'extensions': state[5], 'budgets': state[3]['budgets'], 'manifest': MANIFEST_PIN}
    raw = canonical(request)
    request_pin = admission.pin(raw)
    save(folder / 'program', image, 320)
    save(folder / 'input.bin', data, 256)
    save(folder / 'request.json', raw, 256)
    command = _package_context.current().forward_python([sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--exec', str(folder), '--request-sha256', request_pin['sha256'], '--request-bytes', str(request_pin['bytes'])])
    row = {'phase': phase, 'directory': str(folder), 'request': request_pin, 'program': request['program'], 'input': request['input'], 'passed': False}
    calls.append(row)
    result = run_owned(command, cwd=folder, env=ENV, stdout_path=folder / 'stdout.bin', stderr_path=folder / 'stderr.bin', receipt_path=folder / 'owner.json', qualification_seconds=OWNER_SECONDS, cleanup_seconds=CLEANUP_SECONDS)
    row['owner'] = result
    require(completed_owner(result), 'native set operation lacks original completed owner')
    owner_raw = observed(folder / 'owner.json', maximum=4 << 20)
    owner = json.loads(owner_raw, object_pairs_hook=admission.unique_object)
    require(result.get('receipt_sha256') == admission.pin(owner_raw)['sha256'] and owner == {k: v for k, v in result.items() if k not in ('receipt_sha256', 'supervisor_returncode')}, 'native set operation owner receipt differs')
    owner_request = observed(folder / 'owner.json.request.json', maximum=1 << 20)
    owner_value = json.loads(owner_request, object_pairs_hook=admission.unique_object)
    require(owner_value.get('command') == command and owner_value.get('cwd') == str(folder) and (owner_value.get('env') == ENV) and (owner_value.get('qualification_seconds') == OWNER_SECONDS) and (owner_value.get('cleanup_seconds') == CLEANUP_SECONDS) and (owner.get('request_sha256') == admission.pin(owner_request)['sha256']), 'native set operation owner/request binding differs')
    stdout = observed(folder / 'stdout.bin')
    stderr = observed(folder / 'stderr.bin', maximum=1 << 16)
    entry_raw = observed(folder / 'entry-ready.json', 256, 1 << 20)
    entry = json.loads(entry_raw, object_pairs_hook=admission.unique_object)
    require(canonical(entry) == entry_raw and set(entry) == {'schema', 'phase', 'request', 'program', 'input', 'command', 'environment', 'program_identity', 'input_identity', 'source_after', 'native_target_entries'} and (entry['schema'] == SCHEMA + '.exec-entry') and (entry['phase'] == phase) and (entry['request'] == request_pin) and (entry['program'] == request['program']) and (entry['input'] == request['input']) and (entry['environment'] == ENV) and (entry['command'] == expected_command(mode, folder, request)) and (entry['source_after'] is True) and (entry['native_target_entries'] == 0), 'original native exec entry observation differs')
    for name, pin, mode_value, key in (('program', request['program'], 320, 'program_identity'), ('input.bin', request['input'], 256, 'input_identity')):
        read_file(folder / name, pin, mode_value)
        require(list(admission.identity((folder / name).lstat())) == entry[key], 'native exec object changed after observed exit')
    require(read_file(folder / 'request.json', request_pin, 256, 1 << 20) == raw, 'native exec request changed after observed exit')
    files = {name: {'pin': admission.pin(value), 'mode': format(mode_value, '04o')} for name, value, mode_value in (('program', image, 320), ('input.bin', data, 256), ('request.json', raw, 256), ('owner.json', owner_raw, 384), ('owner.json.request.json', owner_request, 384), ('stdout.bin', stdout, 384), ('stderr.bin', stderr, 384), ('entry-ready.json', entry_raw, 256))}
    row.update(passed=True, files=files, stdout=admission.pin(stdout), stderr=admission.pin(stderr))
    return (stdout, stderr)

def check_pack(stdout, stderr):
    require(len(stdout) > 8 and len(stdout) <= CAPACITY and (stdout[:8] == b'HIASET01') and (stderr == (admission.pin(stdout)['sha256'] + '\n').encode()), 'original native collection bytes/digest differ')
    return admission.pin(stdout)

def check_receipt(raw, digest, published):
    value = json.loads(raw, object_pairs_hook=admission.unique_object)
    require(type(value) is dict and value.get('schema') == 'hepta.hia.release-set-install.v1' and (value.get('sha256') == digest) and (type(value.get('files')) is int) and (value['files'] == 27) and (type(value.get('volumes')) is int) and (value['volumes'] == 1) and (value.get('published') is published), 'original native install/verify receipt differs')
    return value

def build(roots, output):
    require(type(roots) is dict and set(roots) == {'inventory', 'launcher', 'collection'}, 'all original producer roots required')
    roots = {name: Path(path) for name, path in roots.items()}
    output = Path(output)
    require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent and (not output.exists()) and (not _package_context.overlaps_sources(output, ROOT)) and (len(set(roots.values())) == 3) and all((root.is_absolute() and root.resolve(strict=True) == root and (not output.is_relative_to(root)) and (not root.is_relative_to(output)) for root in roots.values())), 'distinct original inputs and fresh private output required')
    state = snapshot()
    manifest = state[3]
    output.mkdir(mode=448)
    report = {'schema': SCHEMA, 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'complete_core_source_files': len(state[2]), 'complete_core_snapshot': manifest['core_snapshot'], 'author_sources': state[5], 'loaded_repository_sources': state[6], 'source_manifest': MANIFEST_PIN, 'components': manifest['components'], 'budgets': manifest['budgets'], 'role_names': manifest['role_names'], 'physical_files': 27, 'phase': 'capturing', 'passed': False, 'native_target_entries': None, 'completed_native_operations': 0, 'native_calls': [], 'source_after': False, 'original_inputs_after': False, 'copied_outputs_after': False, 'installed_outputs_after': False, 'cleanup_errors': [], 'capsule_issued': False, 'native_subject_issued': False, 'generic_install_receipt_relabelled': False, 'ordinary_worker_invoked': False, **{key: False for key in FALSE_BOUNDARIES}}
    retained = []
    products = {}
    copied = {}
    records = {}
    installed = None
    installed_snapshot = None
    primary = None
    try:
        products, tools, reports = capture_inputs(roots, manifest, retained)
        report['original_input_observations'] = [{'component': component, 'relative_path': name, 'pin': pin, 'mode': format(mode, '04o'), 'identity': identity} for component, name, _, identity, pin, mode in retained]
        members = output / 'members'
        members.mkdir(mode=448)
        (output / 'calls').mkdir(mode=448)
        depot = output / 'depot'
        depot.mkdir(mode=448)
        for name, raw in products.items():
            row = manifest['physical_files'][name]
            save(members / name, raw, int(row['mode'], 8))
            copied[name] = row
        members.chmod(320)
        source_members = recheck_members(members, manifest['physical_files'])
        report['payload_bytes'] = sum((len(value) for value in products.values()))
        report['source_members'] = source_members
        report['phase'] = 'source-pack'
        collection, stderr = owned_call(output, 'source-pack', 'hia-directory-release-set', tools['hia-directory-release-set'], b'', members, state, report['native_calls'])
        set_pin = check_pack(collection, stderr)
        save(output / 'collection.hiaset', collection, 256)
        records['collection.hiaset'] = {'pin': set_pin, 'mode': '0400'}
        report['collection'] = set_pin
        report['collection_path'] = str(output / 'collection.hiaset')
        report['phase'] = 'install'
        raw, stderr = owned_call(output, 'install', 'hia-release-set', tools['hia-release-set'], collection, depot, state, report['native_calls'])
        require(stderr == b'', 'native installer emitted diagnostics')
        installed = depot / set_pin['sha256']
        report['install_receipt'] = check_receipt(raw, set_pin['sha256'], True)
        report['installed_root'] = str(installed)
        require(set((path.name for path in depot.iterdir())) == {set_pin['sha256']} and stat.S_IMODE(installed.lstat().st_mode) == 320, 'native installed directory publication differs')
        installed_snapshot = recheck_members(installed, manifest['physical_files'])
        report['phase'] = 'verify'
        raw, stderr = owned_call(output, 'verify', 'hia-release-set', tools['hia-release-set'], collection, depot, state, report['native_calls'])
        require(stderr == b'', 'native verifier emitted diagnostics')
        report['verify_receipt'] = check_receipt(raw, set_pin['sha256'], False)
        report['phase'] = 'installed-pack'
        rebuilt, stderr = owned_call(output, 'installed-pack', 'hia-directory-release-set', tools['hia-directory-release-set'], b'', installed, state, report['native_calls'])
        require(check_pack(rebuilt, stderr) == set_pin and rebuilt == collection, 'native installed collection did not reproduce every original byte')
        require(recheck_members(members, manifest['physical_files']) == source_members, 'native packaging changed the staged physical files')
        report['installed_collection_byte_exact'] = True
        physical = {'schema': SCHEMA + '.physical-manifest', 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'source_manifest': MANIFEST_PIN, 'collection': set_pin, 'role_names': manifest['role_names'], 'files': manifest['physical_files'], 'physical_files': 27, 'payload_bytes': report['payload_bytes'], 'launcher_included': True, 'capsule_included': False, **{key: False for key in FALSE_BOUNDARIES}}
        raw = canonical(physical)
        save(output / 'PHYSICAL.json', raw, 256)
        records['PHYSICAL.json'] = {'pin': admission.pin(raw), 'mode': '0400'}
        report['physical_manifest'] = admission.pin(raw)
        report['native_target_entries'] = 4
        report['phase'] = 'native-operations-completed'
    except BaseException as exc:
        primary = exc
        report['error'] = {'type': type(exc).__name__, 'message': str(exc)}
        report['phase'] = 'failed'
        raise
    finally:
        failures = []
        try:
            recheck_inputs(roots, retained)
            report['original_inputs_after'] = bool(retained)
        except BaseException as exc:
            failures.append(exc)
        try:
            if copied:
                recheck_members(output / 'members', copied)
                report['copied_outputs_after'] = len(copied) == 27
            for name, row in records.items():
                read_file(output / name, row['pin'], int(row['mode'], 8))
        except BaseException as exc:
            failures.append(exc)
        try:
            if installed_snapshot is not None:
                require(installed is not None and stat.S_IMODE(installed.lstat().st_mode) == 320 and (set((path.name for path in installed.parent.iterdir())) == {installed.name}) and (recheck_members(installed, manifest['physical_files']) == installed_snapshot), 'installed physical files changed after original verification')
                report['installed_outputs_after'] = True
                report['installed_members'] = installed_snapshot
        except BaseException as exc:
            failures.append(exc)
        for call in report['native_calls']:
            try:
                if call.get('passed') is True:
                    for name, row in call['files'].items():
                        read_file(Path(call['directory']) / name, row['pin'], int(row['mode'], 8))
            except BaseException as exc:
                failures.append(exc)
        try:
            recheck_sources(state)
            report['source_after'] = True
        except BaseException as exc:
            failures.append(exc)
        report['completed_native_operations'] = sum((row.get('passed') is True for row in report['native_calls']))
        if primary is None and (not failures):
            try:
                require(report['completed_native_operations'] == 4 and report['source_after'] and report['original_inputs_after'] and report['copied_outputs_after'] and report['installed_outputs_after'], 'native set final relations incomplete')
            except BaseException as exc:
                failures.append(exc)
        report['cleanup_errors'] = [repr(exc) for exc in failures]
        report['passed'] = primary is None and (not failures)
        report['phase'] = 'completed' if report['passed'] else 'failed'
        try:
            save(output / 'BUILD.json', canonical(report))
        except BaseException as exc:
            failures.append(exc)
        if failures:
            detail = 'native read set finalization: ' + repr(failures)
            if primary is not None:
                primary.add_note(detail)
            else:
                raise admission.SourceRefused(detail) from failures[0]
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-import-preflight', action='store_true')
    parser.add_argument('--exec', dest='exec_directory', type=Path)
    parser.add_argument('--request-sha256')
    parser.add_argument('--request-bytes', type=int)
    for component in ('inventory', 'launcher', 'collection'):
        parser.add_argument('--' + component + '-build', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    roots = {name: getattr(args, name + '_build') for name in ('inventory', 'launcher', 'collection')}
    if args.exec_directory is not None:
        require(not args.source_import_preflight and args.output is None and all((value is None for value in roots.values())) and (type(args.request_bytes) is int) and (0 < args.request_bytes <= 1 << 20) and (type(args.request_sha256) is str) and (len(args.request_sha256) == 64) and all((c in '0123456789abcdef' for c in args.request_sha256)), 'closed internal exec invocation required')
        exec_child(args.exec_directory, {'bytes': args.request_bytes, 'sha256': args.request_sha256})
        raise admission.SourceRefused('native exec did not replace its private owner child')
    require(args.request_bytes is None and args.request_sha256 is None, 'native request flags require internal exec selection')
    if args.source_import_preflight:
        require(args.output is None and all((value is None for value in roots.values())), 'source preflight has no installation side effect')
        report = preflight()
    else:
        require(args.output is not None and all((value is not None for value in roots.values())), 'three original producer outputs and a fresh output required')
        report = build(roots, args.output)
    print(canonical(report).decode(), end='')
    return 0
if __name__ == '__main__':
    raise SystemExit(main())
