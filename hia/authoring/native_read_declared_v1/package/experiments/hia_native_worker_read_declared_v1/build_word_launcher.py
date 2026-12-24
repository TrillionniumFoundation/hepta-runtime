"""Build and observe the explicit word-I/O Read launcher component.

The complete DeclaredCore source domain, B3, ELF transport and argc5 ABI are bound
explicitly. No retained a9 component result is consumed. This produces a new launcher identity; it neither replaces an installed
collection nor issues a capsule, subject, release or ordinary Worker claim.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import argparse
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import resource
import struct
import sys
import threading
import time
import traceback
ROOT = _package_context.current().core_root
if __package__ in (None, ''):
    sys.path.insert(0, str(ROOT))
from hia_native_worker_read_declared_v1 import build_current_launcher as original
from hia_native_worker_read_declared_v1 import build_current_capsule as capsule
from hia_native_worker_read_declared_v1 import derive_launcher_word_io as author
from hia_native_worker_read_declared_v1 import current_profile as current
from experiments.hia_native_worker_read_recovery_v1.build_store import NativeStages, CAPACITY
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
PROFILE = author.PROFILE
SCHEMA = 'hepta.hia.declared-word-io-launcher-development.v1'
EXTENSIONS = tuple(sorted(set(capsule.EXTENSIONS) | {'experiments/hia_native_worker_read_declared_v1/derive_launcher_word_io.py', 'experiments/hia_native_worker_read_declared_v1/build_word_launcher.py'}))
require, canonical, read, save = (current.require, current.canonical, capsule.read, capsule.save)
FALSE_BOUNDARIES = current.FALSE_BOUNDARIES

def extensions():
    return {name: admission.pin(read(_package_context.mapped_input(ROOT, name))) for name in EXTENSIONS}

def source_plan():
    plan = original.source_plan()
    raw = plan[2][original.AUTHORITY]
    derived = author.derive_candidate(raw)
    relation = author.verify_candidate_relation(raw, derived)
    from hepta.hia_agent_assembly import assemble_program
    program = assemble_program(derived)
    data = program.as_dict()
    require(len(data['functions']) == 11 and sum((len(f['blocks']) for f in data['functions'])) == 129, 'closed derived authority shape differs')
    return (plan, derived, relation, program.sha256)

def _plan_input_facts(captured):
    require(type(captured) is tuple and len(captured) == 3, 'closed launcher plan capture required')
    manifest, raw, sources = captured
    require(type(manifest) is dict and type(raw) is bytes and type(sources) is dict and
            all(type(name) is str and type(body) is bytes for name, body in sources.items()),
            'exact immutable launcher plan input bytes required')
    return (canonical(manifest), raw, tuple(sorted(sources.items())))

def _plan_facts(plan):
    require(type(plan) is tuple and len(plan) == 4 and type(plan[0]) is tuple and
            len(plan[0]) == 4 and type(plan[0][3]) is dict and type(plan[1]) is bytes and
            type(plan[2]) is dict and type(plan[3]) is str, 'closed verified word plan required')
    return (*_plan_input_facts(plan[0][:3]), canonical(plan[0][3]), plan[1],
            canonical(plan[2]), plan[3])

def _plan_functions():
    from hepta import hia_agent_assembly as assembly
    from hepta import hia_core_admission_native as core_admission
    from hepta import hia_native_helpers as helpers
    from hepta import hia_program as program
    from hepta import hia_producer_scope_state as scopes
    return (original, original.source_plan, original.capture_source_inputs,
            author, author.derive, author.verify_relation,
            author._inline_fragment, author._inline_layout, author.inline_rotate_calls,
            author.verify_inline_relation, author.derive_candidate,
            author.verify_candidate_relation, source_plan,
            assembly, assembly.assemble_program, assembly._native_assembly_selection,
            assembly.verify_program, assembly._admit_assembly_document,
            assembly._parse_assembly_document, core_admission,
            core_admission.selected_core_structure,
            program, program.verify_program, helpers, helpers.native_helpers_identity,
            helpers.native_helpers_scope_active, scopes, scopes.COMPILER_PRODUCER,
            scopes.HOSTED_SCALAR_PRODUCER, scopes.MODULE_CORE_JSON_OWNER,
            scopes.MODULE_CORE_JSON_INTAKE)

def _unselected_plan_domain():
    from hepta import hia_native_helpers as helpers
    from hepta import hia_producer_scope_state as scopes
    # Run the original helper ownership checks even on a reuse attempt.
    helpers.native_helpers_identity()
    return (not helpers.native_helpers_scope_active() and threading.active_count() == 1
            and not any(name.startswith('HEPTA_') for name in os.environ)
            and all(scope.get() is None for scope in (
                scopes.COMPILER_PRODUCER, scopes.HOSTED_SCALAR_PRODUCER,
                scopes.MODULE_CORE_JSON_OWNER, scopes.MODULE_CORE_JSON_INTAKE)))

class _SourcePlanCache:
    """One invocation's immutable facts; never a serialized Core authority."""
    __slots__ = ('_plan', '_facts', '_owner', '_context', '_functions', '_unselected')

    def __init__(self):
        require(type(self) is _SourcePlanCache, 'exact local source plan cache required')
        # The original public parser and full Core verifier always run first.
        plan = source_plan()
        object.__setattr__(self, '_plan', plan)
        object.__setattr__(self, '_facts', _plan_facts(plan))
        object.__setattr__(self, '_owner', (os.getpid(), threading.get_ident()))
        object.__setattr__(self, '_context', _package_context.current())
        object.__setattr__(self, '_functions', _plan_functions())
        object.__setattr__(self, '_unselected', _unselected_plan_domain())

    def __setattr__(self, name, value):
        raise AttributeError('source plan admission facts are immutable')

    @property
    def plan(self):
        return self._plan

    def recheck(self, plan):
        require((os.getpid(), threading.get_ident()) == self._owner and
                _package_context.current() is self._context, 'source plan cache owner or context changed')
        require(_plan_facts(plan) == self._facts, 'verified source plan was mutated')
        if not (self._unselected and _unselected_plan_domain() and
                _plan_functions() == self._functions):
            # Preserve every original selected frontend/Core/helper refusal.
            fresh = source_plan()
            require(_plan_facts(fresh) == self._facts, 'revalidated source plan changed')
            return fresh
        captured = original.capture_source_inputs()
        require(_plan_input_facts(captured) == self._facts[:3], 'captured source plan inputs changed')
        derived = author.derive_candidate(captured[2][original.AUTHORITY])
        relation = author.verify_candidate_relation(captured[2][original.AUTHORITY], derived)
        require(derived == self._facts[4] and canonical(relation) == self._facts[5],
                'captured source plan derivation changed')
        return plan

def preload():
    original.entry_modules()
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    from hepta.hia_module_compiler_v9_producer import completed_owner
    from tools.hia_selfhost_process_owner import run_owned
    return (NativeHiaJsonImage, completed_owner, run_owned)

def snapshot():
    baseline, baseline_raw = current.load_manifest()
    before, frozen = (current.capture_core(ROOT, baseline), extensions())
    cache = _SourcePlanCache()
    plan = cache.plan
    preload()
    loaded = original.carrier.imported_sources(baseline, frozen)
    require(current.capture_core(ROOT, baseline) == before and extensions() == frozen and (current.load_manifest()[1] == baseline_raw) and (cache.recheck(plan) == plan), 'word-I/O source admission changed')
    return (baseline, baseline_raw, before, frozen, plan, loaded, cache)

def recheck(state):
    baseline, baseline_raw, before, frozen, plan, loaded, cache = state
    require(type(cache) is _SourcePlanCache, 'exact local source plan cache required')
    require(current.capture_core(ROOT, baseline) == before and extensions() == frozen and (current.load_manifest()[1] == baseline_raw) and (cache.recheck(plan) == plan) and (original.carrier.imported_sources(baseline, frozen) == loaded), 'complete word-I/O source or imported entry changed')

def original_inputs(release_set, installed_root, capsule_path):
    paths = [Path(p).absolute() for p in (release_set, installed_root, capsule_path)]
    require(all((p.resolve(strict=True) == p for p in paths)), 'explicit original control inputs required')
    inputs, inputs_raw = capsule.load_inputs()
    raw_set = read(paths[0], 64 << 20)
    files, authority = capsule.capture_installed(paths[1], raw_set, inputs)
    raw_capsule = read(paths[2])
    baseline, _ = current.load_manifest()
    catalog = admission.capture(ROOT, capsule.CATALOG, baseline['core_files'][capsule.CATALOG])
    identity = capsule.make_identity(raw_set, inputs)
    roles = {name: files[name] for name in original.ROLE_NAMES}
    require(capsule.make_capsule(catalog, identity, roles) == raw_capsule, 'original native capsule differs from its complete collection')
    bindings = {'release_set': {'path': str(paths[0]), **admission.pin(raw_set)}, 'installed_root': str(paths[1]), 'capsule': {'path': str(paths[2]), **admission.pin(raw_capsule)}, 'manifest': admission.pin(inputs_raw), 'original_authority': admission.pin(authority), 'physical_files': {name: admission.pin(raw) for name, raw in files.items()}}
    return (bindings, raw_capsule, roles, authority)

def digest_vectors():
    yield ('empty', b'')
    yield ('abc', b'abc')
    yield ('fips-long', b'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')
    for size in (1, 7, 31, 32, 54, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 255, 256, 257, 1024):
        yield ('binary-' + str(size), bytes((i * 137 + 29 & 255 for i in range(size))))
    yield ('million-a', b'a' * 1000000)
    yield ('maximum-8MiB', b'\x00\x80\xff.' * ((8 << 20) // 4))

def digest_controls(raw_image):
    Image = preload()[0]
    image, primary, rows = (Image(raw_image, sha256(raw_image).hexdigest()), None, [])
    try:
        for name, body in digest_vectors():
            guard = bytes(range(32))
            source = ctypes.create_string_buffer(guard + body + guard)
            output = ctypes.create_string_buffer(guard + bytes([165] * 32) + guard)
            scratch = ctypes.create_string_buffer(guard + bytes([90] * 1088) + guard)
            started = time.monotonic_ns()
            result = int(image._entry(ctypes.addressof(source) + 32, len(body), ctypes.addressof(output) + 32, 32, ctypes.addressof(scratch) + 32, 1088))
            elapsed = time.monotonic_ns() - started
            require(result == 32 and source.raw == guard + body + guard + b'\x00' and (output.raw == guard + sha256(body).digest() + guard + b'\x00') and (scratch.raw[:32] == guard) and (scratch.raw[1120:] == guard + b'\x00') and (bytes(image._mapping[:]) == raw_image), 'native full digest or caller guards differ: ' + name)
            rows.append({'name': name, 'input': admission.pin(body), 'result': result, 'digest': output.raw[32:64].hex(), 'guards_unchanged': True, 'input_unchanged': True, 'image_unchanged': True, 'elapsed_ns': elapsed})
        require(len(rows) == 25, 'complete finite digest vector inventory required')
        return rows
    except BaseException as exc:
        primary = exc
        raise
    finally:
        try:
            image._mapping.close()
        except BaseException as exc:
            if primary is not None:
                primary.add_note('Digest mapping close failed: ' + repr(exc))
            else:
                raise

def child(folder, expected):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_STACK, (8 << 20, 8 << 20))
    require(folder.is_absolute() and folder == Path.cwd() and (folder.resolve(strict=True) == folder), 'private word-I/O control directory required')
    raw = read(folder / 'request.json')
    require(sha256(raw).hexdigest() == expected, 'word-I/O child request changed')
    request = json.loads(raw, object_pairs_hook=admission.unique_object)
    state = snapshot()
    require(set(request) == {'schema', 'root', 'core', 'catalog', 'manifest', 'extensions', 'relation', 'python', 'inputs', 'images'} and request['schema'] == SCHEMA + '.request' and (request['root'] == str(ROOT)) and (request['core'] == current.CORE) and (request['catalog'] == current.CATALOG) and (request['manifest'] == admission.pin(state[1])) and (request['extensions'] == state[3]) and (request['relation'] == state[4][2]) and (canonical(request) == raw), 'closed word-I/O child request differs')
    python = Path(sys.executable).resolve(strict=True)
    require(request['python'] == {'path': str(python), **admission.pin(read(python, 32 << 20))}, 'word-I/O child interpreter differs')
    bindings = request['inputs']
    captured = original_inputs(bindings['release_set']['path'], bindings['installed_root'], bindings['capsule']['path'])
    require(captured[0] == bindings and set(request['images']) == {'authority', 'digest'}, 'word-I/O captured control inputs differ')
    images = {}
    for name, pin in request['images'].items():
        require(set(pin) == {'bytes', 'sha256'}, 'closed native control image pin required')
        images[name] = read(folder / (name + '.image.bin'))
        require(admission.pin(images[name]) == pin, 'native control image changed')
    report = {'schema': SCHEMA + '.native', 'request_sha256': expected, 'passed': False, 'relation': state[4][2], 'images': request['images'], 'original_inputs': bindings, 'original_authority_calls': [], 'candidate_authority_calls': [], 'digest_calls': [], 'capsule_issued': False, 'complete_role_set_loaded': False, **{key: False for key in FALSE_BOUNDARIES}}
    primary, started = (None, time.monotonic_ns())
    try:
        baseline_started = time.monotonic_ns()
        capsule.native_controls(captured[3], captured[1], captured[2], report['original_authority_calls'])
        report['original_authority_elapsed_ns'] = time.monotonic_ns() - baseline_started
        candidate_started = time.monotonic_ns()
        capsule.native_controls(images['authority'], captured[1], captured[2], report['candidate_authority_calls'])
        report['candidate_authority_elapsed_ns'] = time.monotonic_ns() - candidate_started
        require(report['candidate_authority_calls'] == report['original_authority_calls'], 'all original authority outcomes or complete bytes differ')
        report['digest_calls'] = digest_controls(images['digest'])
        report.update(passed=True, mappings_closed=True)
    except BaseException as exc:
        primary = exc
        report['error'] = traceback.format_exc()
        raise
    finally:
        errors = []
        try:
            recheck(state)
            require(read(folder / 'request.json') == raw and original_inputs(bindings['release_set']['path'], bindings['installed_root'], bindings['capsule']['path']) == captured and all((read(folder / (name + '.image.bin')) == image for name, image in images.items())) and ({'path': str(python), **admission.pin(read(python, 32 << 20))} == request['python']), 'word-I/O control inputs changed')
            report['source_after'] = True
        except BaseException as exc:
            report.update(passed=False, source_after=False)
            errors.append(('source-recheck', exc))
        report.update(elapsed_ns=time.monotonic_ns() - started, cleanup_errors=[{'stage': stage, 'error': repr(exc)} for stage, exc in errors])
        capsule.retain(folder / 'native-result.json', report, primary, errors)

def observe_images(output, state, captured, authority, digest):
    _, completed_owner, run_owned = preload()
    output.mkdir(mode=448)
    python = Path(sys.executable).resolve(strict=True)
    request = {'schema': SCHEMA + '.request', 'root': str(ROOT), 'core': current.CORE, 'catalog': current.CATALOG, 'manifest': admission.pin(state[1]), 'extensions': state[3], 'relation': state[4][2], 'python': {'path': str(python), **admission.pin(read(python, 32 << 20))}, 'inputs': captured[0], 'images': {'authority': admission.pin(authority), 'digest': admission.pin(digest)}}
    raw = canonical(request)
    save(output / 'request.json', raw)
    save(output / 'authority.image.bin', authority, 256)
    save(output / 'digest.image.bin', digest, 256)
    owner = run_owned(_package_context.current().forward_python([sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--child', str(output), '--request-sha256', sha256(raw).hexdigest()]), cwd=output, env={'PATH': '', 'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1'}, stdout_path=output / 'child.stdout', stderr_path=output / 'child.stderr', receipt_path=output / 'owner.json', qualification_seconds=20, cleanup_seconds=3)
    require(completed_owner(owner), 'native word-I/O owner did not complete')
    original_owner = read(output / 'owner.json', 4 << 20)
    require(sha256(original_owner).hexdigest() == owner.get('receipt_sha256') and all((owner.get(key) == value for key, value in json.loads(original_owner).items())), 'original word-I/O owner receipt differs')
    result_raw = read(output / 'native-result.json')
    result = json.loads(result_raw, object_pairs_hook=admission.unique_object)
    require(result.get('schema') == SCHEMA + '.native' and result.get('request_sha256') == sha256(raw).hexdigest() and (result.get('passed') is True) and (result.get('source_after') is True) and (result.get('mappings_closed') is True) and (result.get('cleanup_errors') == []) and (result.get('relation') == state[4][2]) and (result.get('images') == request['images']) and (result.get('original_inputs') == captured[0]) and (len(result.get('original_authority_calls', [])) == 31) and (result.get('candidate_authority_calls') == result['original_authority_calls']) and ([row['returncode'] for row in result['candidate_authority_calls']] == [1] * 20 + [0] * 11) and (len(result.get('digest_calls', [])) == 25) and all((result.get(key) is False for key in FALSE_BOUNDARIES)) and (result.get('capsule_issued') is False) and (result.get('complete_role_set_loaded') is False), 'complete original authority and full digest controls required')
    calls = result['candidate_authority_calls']
    require([row['name'] for row in calls] == ['capsule'] + ['role-' + name for name in original.ROLE_NAMES] + ['capsule-digest-differs', 'role-digest-differs', 'role-count', 'helpers-presence', 'decimal-limit', 'role-order', 'unknown-operation', 'zero-role', 'out-of-range-role', 'elf-class', 'input-extent'] and all((type(row['returncode']) is int and type(row['expected_returncode']) is int and (row['returncode'] == row['expected_returncode']) and all((row[key] is True for key in ('input_unchanged', 'output_flags_unchanged', 'guards_unchanged', 'code_unchanged'))) for row in calls)), 'all original named authority controls and their unchanged buffers required')
    expected_vectors = [(name, admission.pin(body)) for name, body in digest_vectors()]
    require([(row['name'], row['input']) for row in result['digest_calls']] == expected_vectors and all((row['result'] == 32 and row['digest'] == row['input']['sha256'] and all((row[key] is True for key in ('input_unchanged', 'guards_unchanged', 'image_unchanged'))) for row in result['digest_calls'])) and (read(output / 'request.json') == raw) and (read(output / 'authority.image.bin') == authority) and (read(output / 'digest.image.bin') == digest) and (read(output / 'child.stdout') == read(output / 'child.stderr') == b''), 'after-ECHILD native outputs differ')
    return {'owner': owner, 'result': result, 'result_pin': admission.pin(result_raw), 'original_outputs_reconciled_after_ECHILD': True}

def build(core_root, compiler, release_set, installed_root, capsule_path, output):
    require(Path(core_root).absolute() == ROOT, 'word-I/O build requires its own complete source tree')
    state = snapshot()
    captured = original_inputs(release_set, installed_root, capsule_path)
    compiler = Path(compiler).absolute()
    compiler_raw = admission.read_regular(compiler, max_bytes=original.B3_BYTES)
    require(admission.pin(compiler_raw) == {'bytes': original.B3_BYTES, 'sha256': original.B3_SHA256} and state[2][original.B3_SOURCE] == original.B3_SOURCE_PIN, 'retained B3 or its current source differs')
    output = Path(output).absolute()
    require(output.parent.resolve(strict=True) == output.parent and Path(installed_root).absolute() not in output.parents, 'private build outside installation required')
    output.mkdir(mode=448)
    stages = NativeStages(compiler, compiler_raw, state[2]['tools/hia_selfhost_child.py']['sha256'])
    report = {'schema': SCHEMA, 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'complete_core_source_files': len(state[2]), 'complete_core_snapshot': admission.pin(canonical(state[2])), 'driver_sources': state[3], 'source_relation': state[4][2], 'retained_B3': admission.pin(compiler_raw), 'platform': original.PLATFORM, 'outer_argv': list(original.OUTER_ARGV), 'role_names': list(original.ROLE_NAMES), 'original_inputs': captured[0], 'phase': 'source-admitted', 'passed': False, 'capsule_issued': False, 'complete_role_set_loaded': False, **{key: False for key in FALSE_BOUNDARIES}}
    primary, retained, started = (None, {}, time.monotonic_ns())
    try:
        directory = output / 'native-stages'
        directory.mkdir(mode=448)
        old_plan, derived, relation, _ = state[4]
        save(output / 'worker_read_capsule_word_io.hepta', derived, 256)
        control_source = author.digest_control_source(derived)
        save(output / 'digest_control.hepta', control_source, 256)
        report['phase'] = 'native-authority-packer-and-digest-control'
        authority, _ = stages.compile(directory, 'word-io-authority', compiler, derived)
        packer, _ = stages.compile(directory, 'original-launcher-packer', compiler, old_plan[2][original.PACKER])
        frame = original.pack_frame(stages.images[authority])
        packed, _ = stages.compile(directory, 'word-io-launcher-pack', packer, frame, output_extension='.elf')
        control, _ = stages.compile(directory, 'word-io-digest-control', compiler, control_source)
        binary = stages.images[packed]
        inspection = original.verify_launcher(binary, stages.images[authority])
        require(len(stages.calls) == 4, 'all four source-bound compile/pack calls required')
        executable = output / 'hia-agent-read-launcher'
        save(executable, binary, 320)
        retained[executable] = binary
        report.update(executable={'path': str(executable), **admission.pin(binary)}, authority=admission.pin(stages.images[authority]), digest_control=admission.pin(stages.images[control]), inspection=inspection, full_elf_and_compiled_authority_checked=True)
        report['phase'] = 'original-packer-and-entry-refusals'
        refusals = output / 'packer-refusals'
        refusals.mkdir(mode=448)
        cases = [('empty', b'', CAPACITY, 4294967295), ('short-magic', original.MAGIC[:-1], CAPACITY, 4294967295), ('missing-authority', original.MAGIC, CAPACITY, 4294967295), ('wrong-magic', b'X' + frame[1:], CAPACITY, 4294967295), ('small-output', frame, 1, 4294967294)]
        report['packer_refusals'] = [original.carrier.negative_call(stages, refusals, label, packer, raw, capacity, expected) for label, raw, capacity, expected in cases]
        report['startup_refusals'] = original.startup_refusals(executable, output / 'startup-refusals')
        report['phase'] = 'owned-original-and-candidate-authority-controls'
        report['functional_controls'] = observe_images(output / 'functional-controls', state, captured, stages.images[authority], stages.images[control])
        require(len(report['packer_refusals']) == 5 and len(report['startup_refusals']) == 7, 'original launcher refusal inventory differs')
        report.update(passed=True, phase='completed')
    except BaseException as exc:
        primary = exc
        report['error'] = traceback.format_exc()
        raise
    finally:
        errors = []
        try:
            stages.recheck()
            recheck(state)
            require(original_inputs(release_set, installed_root, capsule_path) == captured and all((read(path) == raw for path, raw in retained.items())), 'original installed inputs or new launcher changed')
            report['source_after'] = True
        except BaseException as exc:
            report.update(passed=False, source_after=False)
            errors.append(('source-recheck', exc))
        try:
            stages.close()
            report['mappings_closed'] = True
        except BaseException as exc:
            report.update(passed=False, mappings_closed=False)
            errors.append(('mapping-close', exc))
        report.update(native_compile_or_pack_calls=len(stages.calls), native_calls=stages.calls, native_stage_attempts=stages.attempts, elapsed_ns=time.monotonic_ns() - started, cleanup_errors=[{'stage': stage, 'error': repr(exc)} for stage, exc in errors])
        capsule.retain(output / 'BUILD.json', report, primary, errors)
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--child', type=Path)
    parser.add_argument('--request-sha256')
    for name in ('core-source-root', 'compiler', 'release-set', 'installed-root', 'capsule', 'output'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    paths = (args.core_source_root, args.compiler, args.release_set, args.installed_root, args.capsule, args.output)
    if args.child is not None:
        require(all((p is None for p in paths)) and args.request_sha256 is not None, 'closed child arguments required')
        child(args.child, args.request_sha256)
    else:
        require(all((p is not None for p in paths)) and args.request_sha256 is None, 'all exact component inputs required')
        result = build(*paths)
        print(json.dumps({key: result[key] for key in ('passed', 'phase', 'native_compile_or_pack_calls', 'source_after')}, sort_keys=True))
if __name__ == '__main__':
    main()
