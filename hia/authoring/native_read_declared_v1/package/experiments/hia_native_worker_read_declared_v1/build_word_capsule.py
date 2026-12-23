"""Explicit native Read identities and source-bound capsule authentication.

HIASET01 bytes bind all physical files. Independent native backend, helpers
and Worker domains supply the four compatibility digests. Capsules remain
outside the collection; no Python installation identity supplies authority.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import argparse
import base64
import zlib
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import resource
import stat
import struct
import sys
import time
import traceback
ROOT = _package_context.current().core_root
if __package__ in (None, ''):
    sys.path.insert(0, str(ROOT))
from experiments.hia_native_worker_read_declared_v1 import build_current_launcher as launcher
from experiments.hia_native_worker_read_declared_v1 import build_current_capsule as baseline_capsule
from experiments.hia_native_worker_read_declared_v1 import build_word_launcher as word_launcher
from experiments.hia_native_worker_read_declared_v1 import install_word_read_set as word_install
from experiments.hia_native_worker_read_declared_v1 import current_profile as current
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
HERE = Path(__file__).resolve().parent
PROFILE = 'declared-native-word-read-capsule-development-v1'
SCHEMA = 'hepta.hia.declared-native-word-read-capsule.v1'
MANIFEST_PIN = _package_context.current().bound_value('build_word_capsule.py', 'MANIFEST_PIN')
BASELINE_MANIFEST_PIN = _package_context.current().bound_value('build_word_capsule.py', 'BASELINE_MANIFEST_PIN')
WORD_FIXTURE_PIN = _package_context.current().bound_value('build_word_capsule.py', 'WORD_FIXTURE_PIN')
ORIGINAL_MANIFEST_PIN = {'bytes': 11059, 'sha256': 'cfd110382a216a82be1505c6978dd7dc1c137081b93ee4c96b603b1cbc5db88d'}
CATALOG = 'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json'
ROLE_NAMES = launcher.ROLE_NAMES
DOMAINS = {name: 'hepta.hia.native-read.' + name + '.v1' for name in ('backend', 'helpers', 'worker', 'installation')}
EXTENSIONS = tuple(sorted(set(word_install.EXTENSIONS) | set(baseline_capsule.EXTENSIONS) | {'experiments/hia_native_worker_read_declared_v1/build_word_capsule.py', 'experiments/hia_native_worker_read_declared_v1/WORD_CAPSULE_INPUTS.json'}))
FALSE_BOUNDARIES = current.FALSE_BOUNDARIES
require, canonical = (current.require, current.canonical)

def wire(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()

def read(path, limit=2 << 20):
    return admission.read_regular(Path(path), max_bytes=limit)

def save(path, raw, mode=384):
    with Path(path).open('xb') as stream:
        stream.write(raw)
    Path(path).chmod(mode)

def load_inputs():
    word_launcher.preload()
    raw = read(_package_context.package_input(HERE, 'WORD_CAPSULE_INPUTS.json'))
    require(admission.pin(raw) == MANIFEST_PIN, 'word capsule input manifest changed')
    value = json.loads(raw, object_pairs_hook=admission.unique_object)
    require(canonical(value) == raw and value.get('schema') == 'hepta.hia.declared-native-word-read-capsule-inputs.v1' and (value.get('profile') == PROFILE) and (value.get('core') == current.CORE) and (value.get('catalog') == current.CATALOG) and (value.get('catalog_path') == CATALOG) and (value.get('role_names') == list(ROLE_NAMES)) and (value.get('identity_domains') == DOMAINS) and (type(value.get('physical_files')) is dict) and (len(value['physical_files']) == 27) and (set(ROLE_NAMES) <= set(value['physical_files'])) and (value.get('launcher_platform') == launcher.PLATFORM) and (value.get('integer_decimal_limit') == 4300) and (value.get('native_helpers_present') is True) and (value.get('capsule_included_in_release_set') is False) and (value.get('python_installation_identity_used') is False) and all((value.get(key) is False for key in FALSE_BOUNDARIES)), 'word capsule source, identity domain or physical inventory differs')
    prior_raw = read(launcher.RETAINED / 'CAPSULE_SOURCE_PINS.json')
    require(admission.pin(prior_raw) == ORIGINAL_MANIFEST_PIN and value.get('retained_capsule_manifest') == ORIGINAL_MANIFEST_PIN, 'original capsule source manifest changed')
    prior = json.loads(prior_raw, object_pairs_hook=admission.unique_object)
    baseline, baseline_raw = baseline_capsule.load_inputs()
    require(admission.pin(baseline_raw) == BASELINE_MANIFEST_PIN and value.get('baseline_capsule_manifest') == BASELINE_MANIFEST_PIN and (baseline['authority_image'] == prior['authority_image']) and (value.get('baseline_authority_image') == prior['authority_image']) and (value.get('authority_image') != prior['authority_image']) and all((value[field] == prior[field] == baseline[field] for field in ('launcher_platform', 'role_names', 'identity_domains', 'integer_decimal_limit', 'native_helpers_present', 'catalog_path', 'capsule_included_in_release_set', 'python_installation_identity_used'))), 'word capsule replaced the retained baseline or original ABI binding')
    inventory_raw = read(_package_context.package_input(HERE, 'CURRENT_INVENTORY_INPUTS.json'))
    installation_raw = read(_package_context.package_input(HERE, 'WORD_READ_SET_INPUTS.json'))
    require(admission.pin(inventory_raw) == value.get('base_inventory') and admission.pin(installation_raw) == value.get('installation_inputs'), 'current inventory or word installation source manifest changed')
    inventory = json.loads(inventory_raw, object_pairs_hook=admission.unique_object)
    installation = json.loads(installation_raw, object_pairs_hook=admission.unique_object)
    require(canonical(inventory) == inventory_raw and canonical(installation) == installation_raw and (installation.get('schema') == word_install.SCHEMA + '.inputs') and (installation.get('profile') == word_install.PROFILE) and all((row[field] == value[field] for row in (inventory, installation, baseline) for field in ('core', 'core_snapshot', 'catalog', 'retained_B3', 'role_names'))) and (inventory['components'] == {name: row for name, row in value['components'].items() if name != 'launcher'}) and (installation['physical_files'] == {name: {key: row[key] for key in ('bytes', 'sha256', 'mode', 'kind')} for name, row in value['physical_files'].items()}) and (set(inventory['physical_files']) == set(value['physical_files']) - {'hia-agent-read-launcher'}) and all(({key: row[key] for key in ('bytes', 'sha256', 'mode', 'kind', 'component')} == value['physical_files'][name] == baseline['physical_files'][name] for name, row in inventory['physical_files'].items())), 'word capsule current producer or installed member relation differs')
    contract = word_install.word_source_contract()
    require(value.get('launcher_source_contract') == installation.get('launcher_source_contract') == contract and value['authority_image'] == installation.get('launcher_authority') and (value.get('launcher_digest_control') == installation.get('launcher_digest_control')) and (contract['producer_profile'] == word_launcher.PROFILE) and (contract['producer_schema'] == word_launcher.SCHEMA) and (contract['native_compile_or_pack_calls'] == 4) and (contract['original_authority_controls'] == 31) and (contract['candidate_authority_controls'] == 31) and (contract['digest_controls'] == 25) and (contract['source_relation']['original'] == admission.pin(launcher.source_plan()[2][launcher.AUTHORITY])) and (contract['source_relation']['authentication_policy_changed'] is False) and (contract['source_relation']['sha256_algorithm_changed'] is False) and (contract['source_relation']['backend_refinement_proved'] is False) and (contract['source_relation']['whole_worker_release_qualified'] is False), 'word authority lacks its exact source derivation and four-stage producer relation')
    component = value['components']['launcher']
    installed_launcher = installation['components']['launcher']
    require(component['native_compile_or_pack_calls'] == 4 and component['producer'] == {key: installed_launcher[key] for key in ('commit', 'tree')} and all((component[key] == installed_launcher[key] for key in ('profile', 'schema', 'report'))), 'word capsule launcher producer differs from the current installation')
    fixture_raw = read(_package_context.package_input(HERE, 'WORD_LAUNCHER_INSTALL_FIXTURES.json'))
    require(admission.pin(fixture_raw) == WORD_FIXTURE_PIN and value.get('launcher_original_fixture') == WORD_FIXTURE_PIN, 'original word launcher evidence source differs')
    fixture = json.loads(fixture_raw, object_pairs_hook=admission.unique_object)
    require(canonical(fixture) == fixture_raw and fixture.get('schema') == 'hepta.hia.declared-word-launcher-install-originals.v1' and (fixture.get('producer') == component['producer']['commit']) and (fixture.get('tree') == component['producer']['tree']) and (set(fixture.get('original_files', {})) == {'BUILD.json', 'hia-agent-read-launcher'}), 'original word launcher evidence producer differs')
    files = {}
    for name, row in fixture['original_files'].items():
        require(row.get('encoding') == 'base64-zlib' and type(row.get('bytes')) is int and (0 < row['bytes'] <= 1 << 20), 'bounded original word launcher fixture required')
        payload = zlib.decompress(base64.b64decode(row['data'], validate=True))
        require(admission.pin(payload) == {key: row[key] for key in ('bytes', 'sha256')}, 'original word launcher fixture bytes differ')
        files[name] = payload
    require(admission.pin(files['BUILD.json']) == component['report'], 'original word launcher report differs')
    original_report = json.loads(files['BUILD.json'], object_pairs_hook=admission.unique_object)
    observed = word_install.admit_word_launcher(original_report, installation, files['hia-agent-read-launcher'])
    require(observed['authority'] == value['authority_image'] and observed['native_compile_or_pack_calls'] == 4, 'word capsule authority lacks the complete original producer relation')
    return (value, raw)

def extensions():
    return {name: admission.pin(read(_package_context.mapped_input(ROOT, name))) for name in EXTENSIONS}

def preflight():
    baseline, baseline_raw = current.load_manifest()
    before, frozen = (current.capture_core(ROOT, baseline), extensions())
    inputs, raw = load_inputs()
    plan = launcher.source_plan()
    launcher.entry_modules()
    loaded = launcher.carrier.imported_sources(baseline, frozen)
    catalog = admission.capture(ROOT, CATALOG, baseline['core_files'][CATALOG])
    require(admission.pin(catalog) == current.CATALOG and current.capture_core(ROOT, baseline) == before and (current.load_manifest()[1] == baseline_raw) and (load_inputs() == (inputs, raw)) and (launcher.source_plan() == plan) and (extensions() == frozen), 'complete capsule source changed')
    return {'schema': SCHEMA + '.preflight', 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'complete_core_source_files': len(before), 'physical_files': len(inputs['physical_files']), 'role_names': list(ROLE_NAMES), 'identity_domains': DOMAINS, 'native_target_entries': 0, 'loaded_sources': loaded, 'passed': True, 'source_after': True, **{key: False for key in FALSE_BOUNDARIES}}

def check_release_set(raw, expected):
    """Independently bind the original one-volume HIASET01 and every member."""
    require(type(raw) is bytes and 128 <= len(raw) <= 64 << 20 and (type(expected) is dict) and (0 < len(expected) <= 256) and (list(expected) == sorted(expected)), 'bounded canonical collection required')
    magic, version, volumes, count, manifest, total, payload, reserved = struct.unpack_from('<8s7Q', raw)
    require((magic, version, volumes, count, total, reserved) == (b'HIASET01', 1, 1, len(expected), len(raw), 0) and 128 <= manifest <= len(raw), 'collection header differs')
    offset, size, first, members = struct.unpack_from('<4Q', raw, 64)
    require((offset, size, first, members) == (manifest, len(raw) - manifest, 0, len(expected)), 'collection volume index differs')
    volume = raw[offset:]
    require(len(volume) >= 24 and raw[96:128] == sha256(volume).digest() and (struct.unpack_from('<8s2Q', volume) == (b'HIAREL01', len(expected), 0)), 'collection volume identity differs')
    at, cursor, extent, files = (128, 24, 0, {})
    for name, pin in expected.items():
        encoded = name.encode('ascii')
        require(name and '/' not in name and (name not in ('.', '..')) and (len(encoded) <= 255), 'closed physical member name required')
        require(at + 72 <= manifest and cursor + 24 <= len(volume), 'collection row truncated')
        n, mode, length, vol, body_at = struct.unpack_from('<5Q', raw, at)
        vn, vm, vl = struct.unpack_from('<3Q', volume, cursor)
        require((n, mode, length, vol, body_at) == (len(encoded), int(pin['mode'], 8), pin['bytes'], 0, cursor + 24 + len(encoded)) and (vn, vm, vl) == (n, mode, length) and (mode in (256, 320)) and (at + 72 + n <= manifest) and (body_at + length <= len(volume)) and (raw[at + 72:at + 72 + n] == encoded) and (volume[cursor + 24:body_at] == encoded), 'collection member layout differs')
        body = volume[body_at:body_at + length]
        require(admission.pin(body) == {k: pin[k] for k in ('bytes', 'sha256')} and raw[at + 40:at + 72] == sha256(body).digest(), 'collection member bytes differ')
        files[name] = body
        at += 72 + n
        cursor = body_at + length
        extent += length
    require(at == manifest and cursor == len(volume) and (extent == payload), 'collection has missing or trailing bytes')
    return files

def capture_installed(root, raw_set, inputs):
    root = Path(root).absolute()
    require(root.resolve(strict=True) == root and root.name == sha256(raw_set).hexdigest(), 'explicit digest-named installed collection required')
    before = root.stat()
    require(stat.S_ISDIR(before.st_mode) and stat.S_IMODE(before.st_mode) == 320, 'installed collection directory mode differs')
    expected = inputs['physical_files']
    require({p.name for p in root.iterdir()} == set(expected), 'installed physical inventory differs')
    files = check_release_set(raw_set, expected)
    for name, pin in expected.items():
        path = root / name
        require(stat.S_IMODE(path.lstat().st_mode) == int(pin['mode'], 8) and read(path, 8 << 20) == files[name], 'installed file differs: ' + name)
    require(admission.identity(root.stat()) == admission.identity(before), 'installed directory changed')
    binary = files['hia-agent-read-launcher']
    authority = binary[launcher.HEADER_SIZE + launcher.PLATFORM['bytes']:]
    require(admission.pin(authority) == inputs['authority_image'], 'native capsule authority differs')
    launcher.verify_launcher(binary, authority)
    return (files, authority)

def make_identity(raw_set, inputs):
    check_release_set(raw_set, inputs['physical_files'])
    backend = {'schema': DOMAINS['backend'], 'core': inputs['core'], 'core_snapshot': inputs['core_snapshot'], 'retained_B3': inputs['retained_B3'], 'target': 'linux-x86_64-lp64', 'integer_decimal_limit': 4300, 'source_profiles': {name: value['producer'] for name, value in inputs['components'].items()}, 'fresh_cold_qualification_inherited': False}
    helpers = {'schema': DOMAINS['helpers'], 'physical_files': inputs['physical_files'], 'logical_roles': list(ROLE_NAMES), 'outer_argv': list(launcher.OUTER_ARGV), 'capsule_authority': inputs['authority_image'], 'launcher_platform': launcher.PLATFORM}
    bindings = {'catalog_sha256': inputs['catalog']['sha256'], 'backend_sha256': sha256(wire(backend)).hexdigest(), 'native_helpers_sha256': sha256(wire(helpers)).hexdigest()}
    worker = {'schema': DOMAINS['worker'], 'release_set': admission.pin(raw_set), 'backend_sha256': bindings['backend_sha256'], 'native_helpers_sha256': bindings['native_helpers_sha256'], 'catalog_sha256': bindings['catalog_sha256'], 'capsule_outside_collection': True}
    bindings['worker_sha256'] = sha256(wire(worker)).hexdigest()
    return {'schema': DOMAINS['installation'], 'implementation': 'native-hia-read', 'backend': backend, 'helpers': helpers, 'worker': worker, 'bindings': bindings, 'python_installation_identity_used': False, **{key: False for key in FALSE_BOUNDARIES}}

def make_capsule(catalog, identity, role_files):
    require(admission.pin(catalog) == current.CATALOG and tuple(role_files) == ROLE_NAMES, 'exact catalog and private role order required')
    require(identity.get('schema') == DOMAINS['installation'] and identity.get('implementation') == 'native-hia-read' and (identity.get('python_installation_identity_used') is False) and all((identity.get(key) is False for key in FALSE_BOUNDARIES)), 'explicit native identity required')
    bindings = identity['bindings']
    require(bindings.get('catalog_sha256') == current.CATALOG['sha256'] and identity['helpers']['logical_roles'] == list(ROLE_NAMES) and (identity['worker']['capsule_outside_collection'] is True) and all((identity[name].get('schema') == DOMAINS[name] for name in ('backend', 'helpers', 'worker'))), 'native identity material or catalog differs')
    for material, binding in (('backend', 'backend_sha256'), ('helpers', 'native_helpers_sha256'), ('worker', 'worker_sha256')):
        require(sha256(wire(identity[material])).hexdigest() == bindings[binding], 'native identity material digest differs: ' + material)
    require(all((identity['worker'][name] == bindings[name] for name in ('catalog_sha256', 'backend_sha256', 'native_helpers_sha256'))), 'native Worker identity does not bind its dependencies')
    require(all((admission.pin(raw) == {key: identity['helpers']['physical_files'][name][key] for key in ('bytes', 'sha256')} for name, raw in role_files.items())), 'native role differs from the explicit helper inventory')
    observed = wire(identity)
    names = ('catalog_sha256', 'backend_sha256', 'worker_sha256', 'native_helpers_sha256')
    pins = [bindings[name].encode('ascii') for name in names]
    require(all((len(p) == 64 and all((c in b'0123456789abcdef' for c in p)) for p in pins)), 'native compatibility digests differ')
    dossier = struct.pack('<8s6Q64s64s64s64s', b'HIARWD01', 4300, 1, len(catalog), len(observed), len(observed), 0, *pins) + catalog + observed + observed
    rows = []
    for ordinal, (name, raw) in enumerate(role_files.items(), 1):
        require(type(raw) is bytes and 64 <= len(raw) <= 8 << 20, 'complete role image required')
        rows.append(struct.pack('<2Q32s', ordinal, len(raw), sha256(raw).digest()))
    capsule = struct.pack('<8s4Q', b'HIARCP01', 1, len(ROLE_NAMES), len(dossier), 0) + b''.join(rows) + dossier
    require(len(capsule) <= 1 << 20, 'original capsule bound exceeded')
    return capsule

def retain(path, report, primary, errors):
    """Preserve the first failure when cleanup or evidence storage also fails."""
    if errors:
        report['passed'] = False
    try:
        save(path, canonical(report))
    except BaseException as exc:
        errors.append(('report-retention', exc))
    if errors:
        detail = '; '.join((stage + ': ' + repr(exc) for stage, exc in errors))
        if primary is not None:
            primary.add_note('Capsule cleanup/source observations: ' + detail)
        else:
            raise admission.SourceRefused(detail) from errors[0][1]

def native_controls(authority, capsule, roles, observations):
    """Call the captured original authority with disjoint guarded buffers."""
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    image = NativeHiaJsonImage(authority, sha256(authority).hexdigest())
    primary = None
    try:

        def invoke(label, raw, operation, ordinal, accepted, *, selected=None, extent=None, hashed=True):
            selected = sha256(raw).digest() if selected is None else selected
            extent = len(raw) if extent is None else extent
            flags = selected + struct.pack('<3Q', operation, ordinal, extent)
            guard = bytes(range(32))
            source = ctypes.create_string_buffer(guard + raw + guard)
            output = ctypes.create_string_buffer(guard + bytes(32) + flags + guard)
            scratch = ctypes.create_string_buffer(guard + bytes(1088) + guard)
            result = int(image._entry(ctypes.addressof(source) + 32, len(raw), ctypes.addressof(output) + 32, 88, ctypes.addressof(scratch) + 32, 1088))
            require(result == int(accepted) and source.raw == guard + raw + guard + b'\x00' and (output.raw[:32] == guard) and (output.raw[120:] == guard + b'\x00') and (output.raw[64:120] == flags) and (output.raw[32:64] == (sha256(raw).digest() if hashed else bytes(32))) and (scratch.raw[:32] == guard) and (scratch.raw[1120:] == guard + b'\x00') and (bytes(image._mapping[:]) == authority), 'original capsule authority observation differs: ' + label)
            observations.append({'name': label, 'operation': operation, 'ordinal': ordinal, 'input': admission.pin(raw), 'selected_sha256': selected.hex(), 'extent': extent, 'returncode': result, 'expected_returncode': int(accepted), 'input_unchanged': True, 'output_flags_unchanged': True, 'guards_unchanged': True, 'code_unchanged': True, 'digest_written': hashed})
        invoke('capsule', capsule, 1, 0, True)
        for ordinal, (name, raw) in enumerate(roles.items(), 1):
            invoke('role-' + name, raw, 2, ordinal, True)
        first = roles[ROLE_NAMES[0]]

        def other_digest(raw):
            digest = bytearray(sha256(raw).digest())
            digest[0] ^= 1
            return bytes(digest)
        invoke('capsule-digest-differs', capsule, 1, 0, False, selected=other_digest(capsule))
        invoke('role-digest-differs', first, 2, 1, False, selected=other_digest(first))
        dossier = 40 + 48 * len(ROLE_NAMES)
        for label, offset, value in (('role-count', 16, 18), ('helpers-presence', dossier + 16, 2), ('decimal-limit', dossier + 8, 639), ('role-order', 40, 2)):
            changed = bytearray(capsule)
            struct.pack_into('<Q', changed, offset, value)
            invoke(label, bytes(changed), 1, 0, False, hashed=False)
        invoke('unknown-operation', first, 3, 1, False, hashed=False)
        invoke('zero-role', first, 2, 0, False, hashed=False)
        invoke('out-of-range-role', first, 2, 20, False, hashed=False)
        changed = bytearray(first)
        changed[4] = 1
        invoke('elf-class', bytes(changed), 2, 1, False, hashed=False)
        invoke('input-extent', first, 2, 1, False, extent=len(first) + 1, hashed=False)
        require(len(observations) == 31 and sum((row['returncode'] for row in observations)) == 20, 'finite capsule control inventory differs')
    except BaseException as exc:
        primary = exc
        raise
    finally:
        try:
            image._mapping.close()
        except BaseException as exc:
            if primary is not None:
                primary.add_note('Capsule mapping close failed: ' + repr(exc))
            else:
                raise

def child(folder, expected):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_STACK, (8 << 20, 8 << 20))
    require(folder.is_absolute() and folder == Path.cwd() and (folder.resolve(strict=True) == folder), 'private capsule author directory required')
    request_raw = read(folder / 'request.json')
    require(sha256(request_raw).hexdigest() == expected, 'capsule author request changed')
    request = json.loads(request_raw, object_pairs_hook=admission.unique_object)
    baseline, baseline_raw = current.load_manifest()
    frozen, before = (extensions(), current.capture_core(ROOT, baseline))
    inputs, inputs_raw = load_inputs()
    require(set(request) == {'schema', 'root', 'core', 'catalog', 'manifest', 'extensions', 'inputs', 'python', 'release_set', 'installed_root'} and request['schema'] == SCHEMA + '.request' and (request['root'] == str(ROOT)) and (request['core'] == current.CORE) and (request['catalog'] == current.CATALOG) and (request['manifest'] == admission.pin(baseline_raw)) and (request['extensions'] == frozen) and (request['inputs'] == admission.pin(inputs_raw)) and (canonical(request) == request_raw), 'closed capsule author request differs')
    python = Path(sys.executable).resolve(strict=True)
    require(request['python'] == {'path': str(python), **admission.pin(read(python, 32 << 20))}, 'capsule author interpreter differs')
    set_path, installed = (Path(request['release_set']['path']), Path(request['installed_root']))
    require(set_path.is_absolute() and set_path.resolve(strict=True) == set_path, 'explicit collection path required')
    raw_set = read(set_path, 64 << 20)
    require(request['release_set'] == {'path': str(set_path), **admission.pin(raw_set)}, 'captured collection differs')
    files, authority = capture_installed(installed, raw_set, inputs)
    catalog = admission.capture(ROOT, CATALOG, baseline['core_files'][CATALOG])
    report = {'schema': SCHEMA + '.native', 'request_sha256': expected, 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'release_set': admission.pin(raw_set), 'authority': admission.pin(authority), 'native_calls': [], 'passed': False, 'mappings_closed': False, 'capsule_issued': False, 'complete_role_set_loaded': False, 'python_installation_identity_used': False, **{key: False for key in FALSE_BOUNDARIES}}
    primary, started = (None, time.monotonic())
    try:
        launcher.entry_modules()
        launcher.carrier.imported_sources(baseline, frozen)
        roles = {name: files[name] for name in ROLE_NAMES}
        identity = make_identity(raw_set, inputs)
        capsule = make_capsule(catalog, identity, roles)
        native_controls(authority, capsule, roles, report['native_calls'])
        report['mappings_closed'] = True
        save(folder / 'capsule.bin', capsule, 256)
        save(folder / 'native-identity.json', wire(identity), 256)
        report.update(passed=True, capsule_issued=True, products={'capsule.bin': admission.pin(capsule), 'native-identity.json': admission.pin(wire(identity))}, native_positive_calls=20, native_refusal_calls=11, native_helpers_presence=True, all_19_role_images_authenticated=True, physical_files_captured=27, all_27_physical_files_bound_by_collection=True, identity_bindings=identity['bindings'])
    except BaseException as exc:
        primary = exc
        report['error'] = traceback.format_exc()
        raise
    finally:
        errors = []
        try:
            require(current.capture_core(ROOT, baseline) == before and current.load_manifest()[1] == baseline_raw and (extensions() == frozen) and (load_inputs() == (inputs, inputs_raw)) and (read(set_path, 64 << 20) == raw_set) and (capture_installed(installed, raw_set, inputs) == (files, authority)) and ({'path': str(python), **admission.pin(read(python, 32 << 20))} == request['python']), 'capsule author source or installed collection changed')
            report.update(source_after=True, loaded_sources=launcher.carrier.imported_sources(baseline, frozen))
        except BaseException as exc:
            report.update(source_after=False, passed=False)
            errors.append(('source-recheck', exc))
        report.update(native_call_count=len(report['native_calls']), elapsed_seconds=time.monotonic() - started, cleanup_errors=[{'stage': stage, 'error': repr(exc)} for stage, exc in errors])
        retain(folder / 'native-result.json', report, primary, errors)

def check_native_result(output, owner, request_raw, inputs, raw_set, files, baseline):
    from hepta.hia_module_compiler_v9_producer import completed_owner
    require(completed_owner(owner), 'capsule native owner did not complete successfully')
    original_owner = read(output / 'owner.json', 4 << 20)
    require(sha256(original_owner).hexdigest() == owner.get('receipt_sha256') and all((owner.get(key) == value for key, value in json.loads(original_owner).items())), 'original capsule owner receipt differs')
    result_raw = read(output / 'native-result.json')
    result = json.loads(result_raw, object_pairs_hook=admission.unique_object)
    require(result.get('schema') == SCHEMA + '.native' and result.get('passed') is True and (result.get('request_sha256') == sha256(request_raw).hexdigest()) and (result.get('source_after') is True) and (result.get('mappings_closed') is True) and (result.get('cleanup_errors') == []) and (result.get('native_call_count') == 31) and (result.get('native_positive_calls') == 20) and (result.get('native_refusal_calls') == 11) and (result.get('all_19_role_images_authenticated') is True) and (result.get('all_27_physical_files_bound_by_collection') is True) and (result.get('physical_files_captured') == 27) and (result.get('capsule_issued') is True) and (result.get('complete_role_set_loaded') is False) and (result.get('python_installation_identity_used') is False) and all((result.get(key) is False for key in FALSE_BOUNDARIES)) and (set(result.get('products', {})) == {'capsule.bin', 'native-identity.json'}), 'complete original capsule controls required')
    identity = make_identity(raw_set, inputs)
    catalog = admission.capture(ROOT, CATALOG, baseline['core_files'][CATALOG])
    products = {'capsule.bin': make_capsule(catalog, identity, {name: files[name] for name in ROLE_NAMES}), 'native-identity.json': wire(identity)}
    require({name: admission.pin(value) for name, value in products.items()} == result['products'] and all((stat.S_IMODE((output / name).lstat().st_mode) == 256 and read(output / name) == value for name, value in products.items())) and (read(output / 'child.stdout') == b'') and (read(output / 'child.stderr') == b''), 'capsule products or original streams differ')
    calls = result.get('native_calls')
    require(type(calls) is list and len(calls) == 31 and ([row['name'] for row in calls[:20]] == ['capsule'] + ['role-' + name for name in ROLE_NAMES]) and ([row['returncode'] for row in calls] == [1] * 20 + [0] * 11) and all((row['returncode'] == row['expected_returncode'] and all((row[key] is True for key in ('input_unchanged', 'output_flags_unchanged', 'guards_unchanged', 'code_unchanged'))) for row in calls)), 'original native control rows differ')
    return (result, admission.pin(result_raw))

def build(core_source_root, release_set, installed_root, output):
    from tools.hia_selfhost_process_owner import run_owned
    require(Path(core_source_root).absolute() == ROOT, 'selected current source root differs')
    baseline, baseline_raw = current.load_manifest()
    before, frozen = (current.capture_core(ROOT, baseline), extensions())
    source_preflight = preflight()
    inputs, inputs_raw = load_inputs()
    set_path, installed = (Path(release_set).absolute(), Path(installed_root).absolute())
    require(set_path.resolve(strict=True) == set_path, 'collection path traverses a symlink')
    raw_set = read(set_path, 64 << 20)
    files, authority = capture_installed(installed, raw_set, inputs)
    output = Path(output).absolute()
    require(installed not in output.parents and output != installed and (output.parent.resolve(strict=True) == output.parent), 'capsule must stay outside the collection')
    output.mkdir(mode=448)
    python = Path(sys.executable).resolve(strict=True)
    interpreter = {'path': str(python), **admission.pin(read(python, 32 << 20))}
    request = {'schema': SCHEMA + '.request', 'root': str(ROOT), 'core': current.CORE, 'catalog': current.CATALOG, 'manifest': admission.pin(baseline_raw), 'extensions': frozen, 'inputs': admission.pin(inputs_raw), 'python': interpreter, 'release_set': {'path': str(set_path), **admission.pin(raw_set)}, 'installed_root': str(installed)}
    raw = canonical(request)
    save(output / 'request.json', raw)
    report = {'schema': SCHEMA, 'profile': PROFILE, 'passed': False, 'core': current.CORE, 'catalog': current.CATALOG, 'request': admission.pin(raw), 'python': interpreter, 'release_set': admission.pin(raw_set), 'input_manifest': admission.pin(inputs_raw), 'source_import_preflight': source_preflight, 'driver_sources': frozen, 'qualification_seconds': 20, 'cleanup_seconds': 3, 'capsule_issued': False, 'python_installation_identity_used': False, 'complete_role_set_loaded': False, **{key: False for key in FALSE_BOUNDARIES}}
    primary, started = (None, time.monotonic())
    try:
        owner = run_owned(_package_context.current().forward_python([sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--child', str(output), '--request-sha256', sha256(raw).hexdigest()]), cwd=output, env={'PATH': '', 'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1'}, stdout_path=output / 'child.stdout', stderr_path=output / 'child.stderr', receipt_path=output / 'owner.json', qualification_seconds=20, cleanup_seconds=3)
        report['owner'] = owner
        result, result_pin = check_native_result(output, owner, raw, inputs, raw_set, files, baseline)
        report.update(passed=True, capsule_issued=True, products=result['products'], native_result=result_pin, native_calls=result['native_calls'], native_positive_calls=20, native_refusal_calls=11, mappings_closed=True, all_19_role_images_authenticated=True, all_27_physical_files_bound_by_collection=True, identity_bindings=result['identity_bindings'], original_outputs_reconciled_after_ECHILD=True)
    except BaseException as exc:
        primary = exc
        report['error'] = traceback.format_exc()
        raise
    finally:
        errors = []
        try:
            require(current.capture_core(ROOT, baseline) == before and current.load_manifest()[1] == baseline_raw and (extensions() == frozen) and (load_inputs() == (inputs, inputs_raw)) and (read(output / 'request.json') == raw) and (read(set_path, 64 << 20) == raw_set) and (capture_installed(installed, raw_set, inputs) == (files, authority)) and ({'path': str(python), **admission.pin(read(python, 32 << 20))} == interpreter), 'capsule owner inputs changed')
            report.update(source_after=True, loaded_sources=launcher.carrier.imported_sources(baseline, frozen))
        except BaseException as exc:
            report.update(source_after=False, passed=False)
            errors.append(('source-recheck', exc))
        report.update(complete_core_source_files=len(before), complete_core_snapshot=admission.pin(canonical(before)), elapsed_seconds=time.monotonic() - started, cleanup_errors=[{'stage': stage, 'error': repr(exc)} for stage, exc in errors])
        retain(output / 'BUILD.json', report, primary, errors)
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-import-preflight', action='store_true')
    parser.add_argument('--child', type=Path)
    parser.add_argument('--request-sha256')
    for name in ('core-source-root', 'release-set', 'installed-root', 'output'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    paths = (args.core_source_root, args.release_set, args.installed_root, args.output)
    if args.source_import_preflight:
        require(all((value is None for value in paths + (args.child, args.request_sha256))), 'source-only preflight has no native inputs')
        print(canonical(preflight()).decode(), end='')
    elif args.child is not None:
        require(all((value is None for value in paths)) and args.request_sha256 is not None, 'closed capsule child arguments required')
        child(args.child, args.request_sha256)
    else:
        require(all((value is not None for value in paths)) and args.request_sha256 is None, 'all capsule source, collection, installed and output inputs required')
        result = build(*paths)
        print(json.dumps({key: result[key] for key in ('passed', 'capsule_issued', 'native_positive_calls', 'native_refusal_calls', 'source_after')}, sort_keys=True))
if __name__ == '__main__':
    main()
