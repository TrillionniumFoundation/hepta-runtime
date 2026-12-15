"""Execute native/oracle and pinned-checkpoint tests without writing checkpoints."""

import argparse
import ctypes as ct
import json
import math
from pathlib import Path
import random
import struct
import tempfile
import threading
import time

import numpy as np

from . import oracle
from .native import Native, NativeRejected, PAGE, check, digest
from .preview import Preview, SOURCE_SHA, parse, permissions, profile

ROOT = Path(__file__).resolve().parent
DIRECT_SHA = 'e877c10853c07dd75aaa77b904c0ea2dc5a820ae6451aafaa29654dfba8c4dc4'
CE_SHA = '37e42e43330040a590598fff9ce530e1404496fdce584e559561b9ee7a8ce273'


def need(value, message):
    if not value:
        raise AssertionError(message)


def raises(kind, call):
    try:
        call()
    except kind as error:
        return error
    raise AssertionError('did not reject with ' + kind.__name__)


def words(body):
    return np.frombuffer(body, dtype='<u4').copy()


def raw(native, expected, candidate, allowed, current):
    arrays = [np.frombuffer(body, dtype='u1').copy() for body in (expected, candidate, allowed, current)]
    arguments = [value for array in arrays for value in (array.ctypes.data, array.nbytes)]
    status = int(native.function(*arguments))
    return status, arrays[3].tobytes()


def compare(native, before, after, permit, present):
    expected_status, expected_current = oracle.swap(before, after, permit, present)
    current = words(present)
    result = native.swap(words(before), words(after), np.frombuffer(permit, dtype='u1').copy(), current)
    need(result == expected_status, f'native/oracle status {result} != {expected_status}')
    need(current.tobytes() == expected_current, 'native/oracle bytes differ or rejection wrote partially')
    return result


def apply_once(preview, candidate, selection):
    with preview.apply(candidate, candidate_sha256=digest(candidate), selection=selection):
        need(preview.snapshot() == candidate, 'candidate readback differs')


def qualify(source_path, direct_path, ce_path):
    started = time.perf_counter()
    native = Native()
    source = Path(source_path).read_bytes()
    candidates = [('direct_m4_r128', Path(direct_path).read_bytes(), DIRECT_SHA, 677),
                  ('ce_r128_s67', Path(ce_path).read_bytes(), CE_SHA, 676)]
    need(digest(source) == SOURCE_SHA, 'actual source identity differs')
    for name, candidate, sha, changed in candidates:
        need(digest(candidate) == sha, name + ' candidate identity differs')
    spec = profile()
    prefix, source_words = parse(source, spec)
    results, details = [], {}

    def run(name, function):
        when = time.perf_counter()
        try:
            function()
            results.append({'name': name, 'passed': True, 'wall_seconds': time.perf_counter() - when})
        except Exception as error:
            results.append({'name': name, 'passed': False, 'error': type(error).__name__ + ': ' + str(error),
                            'wall_seconds': time.perf_counter() - when})

    def boundaries():
        finite = [0, 0x80000000, 1, 0x80000001, 0x007fffff, 0x807fffff,
                  0x00800000, 0x80800000, 0x7f7fffff, 0xff7fffff, 0x3f800000, 0xbf800000]
        body = struct.pack('<' + 'I' * len(finite), *finite)
        changed = struct.pack('<' + 'I' * len(finite), *list(reversed(finite)))
        need(compare(native, body, changed, bytes([1] * len(finite)), body) == 0, 'finite boundaries rejected')
        signed_zero = struct.pack('<I', 0)
        negative_zero = struct.pack('<I', 0x80000000)
        need(compare(native, signed_zero, negative_zero, b'\0', signed_zero) == 5, 'signed-zero bit edit unguarded')
        need(compare(native, signed_zero, negative_zero, b'\1', signed_zero) == 0, 'authorized signed-zero edit rejected')
        for nonfinite in (0x7f800000, 0xff800000, 0x7fc00000, 0x7f800001, 0xffc00000):
            bad = struct.pack('<I', nonfinite)
            for role in range(3):
                operands = [signed_zero, signed_zero, signed_zero]
                operands[role] = bad
                need(compare(native, operands[0], operands[1], b'\1', operands[2]) == 3, 'nonfinite accepted')
        details['ieee_boundary_cases'] = 18

    def late_rejection():
        before = np.ones(257, dtype='<f4').view('<u4').tobytes()
        changed = words(before)
        changed[0] ^= np.uint32(1)
        mask = np.ones(257, dtype='u1')
        for value in (0x7fc00000, 0x7f800000, 0xff800000):
            after = changed.copy()
            after[-1] = value
            need(compare(native, before, after.tobytes(), mask.tobytes(), before) == 3, 'late nonfinite accepted')
        after = changed.copy()
        after[-1] ^= np.uint32(1)
        forbidden = mask.copy()
        forbidden[-1] = 0
        need(compare(native, before, after.tobytes(), forbidden.tobytes(), before) == 5, 'late authorization accepted')
        invalid = mask.copy()
        invalid[-1] = 2
        need(compare(native, before, changed.tobytes(), invalid.tobytes(), before) == 2, 'late mask accepted')
        stale = words(before)
        stale[-1] ^= np.uint32(1)
        need(compare(native, before, changed.tobytes(), mask.tobytes(), stale.tobytes()) == 4, 'late stale source accepted')
        details['late_rejection_cases'] = 6

    def random_oracle():
        randomizer = random.Random(21)
        tallies = {status: 0 for status in range(6)}
        for trial in range(240):
            count = randomizer.randint(2, 129)
            before = struct.pack('<' + 'f' * count, *(randomizer.uniform(-1e4, 1e4) for _ in range(count)))
            after, present = words(before), words(before)
            permit = np.zeros(count, dtype='u1')
            for index in randomizer.sample(range(count), randomizer.randint(1, count)):
                permit[index] = 1
                after[index] ^= np.uint32(1)
            category = trial % 6
            if category == 1:
                permit[-1] = 2
            elif category == 2:
                after[-1] = 0x7f800000
            elif category == 3:
                present[-1] ^= np.uint32(1)
            elif category == 4:
                after[-1] = words(before)[-1] ^ np.uint32(1)
                permit[-1] = 0
            result = compare(native, before, after.tobytes(), permit.tobytes(), present.tobytes())
            tallies[result] += 1
        need(tallies == {0: 80, 1: 0, 2: 40, 3: 40, 4: 40, 5: 40}, 'oracle categories not exercised')
        details['random_oracle_status_counts'] = tallies

    def extent_and_abi():
        bad_extents = [(b'', b'', b'', b''), (b'\0' * 3, b'\0' * 3, b'\1', b'\0' * 3),
                       (b'\0' * 8, b'\0' * 4, b'\1' * 2, b'\0' * 8),
                       (b'\0' * 4, b'\0' * 4, b'\1' * 2, b'\0' * 4),
                       (b'\0' * 4, b'\0' * 4, b'\1', b'\0' * 8)]
        for operands in bad_extents:
            status, current = raw(native, *operands)
            need(status != 0 and current == operands[-1], 'invalid extent accepted or wrote')
        source_page = b'\0' * PAGE
        need(compare(native, source_page, source_page, b'\0' * (PAGE // 4), source_page) == 0, 'maximum legal extent rejected')
        status, current = raw(native, b'\0' * (PAGE + 4), b'\0' * 4, b'\1', b'\0' * 4)
        need(native.function.restype is ct.c_uint64 and status >> 32 != 0, 'ABI high error bits lost')
        need(current == b'\0' * 4, 'ABI failure wrote current')
        error = raises(NativeRejected, lambda: check(status))
        need(error.status == status, 'packed ABI status truncated by exception')
        details['abi_rejection_status_u64'] = status
        details['core_invalid_extents'] = len(bad_extents)

    def host_boundaries():
        original = np.array([0, 1, 2], dtype='<u4')
        def attempt(**substitutions):
            arrays = {'expected': original.copy(), 'candidate': original.copy(),
                      'allowed': np.zeros(3, dtype='u1'), 'current': original.copy()}
            arrays.update(substitutions)
            return native.swap(**arrays)
        shared = original.copy()
        raises(ValueError, lambda: attempt(expected=shared, current=shared))
        raises(ValueError, lambda: attempt(expected=shared, candidate=shared))
        readonly = original.copy()
        readonly.setflags(write=False)
        raises(ValueError, lambda: attempt(current=readonly))
        backing = np.zeros(13, dtype='u1')
        unaligned = np.ndarray(shape=(3,), dtype='<u4', buffer=backing, offset=1)
        raises(ValueError, lambda: attempt(expected=unaligned))
        raises(ValueError, lambda: attempt(expected=np.zeros(3, dtype='<f4')))
        raises(ValueError, lambda: attempt(expected=np.zeros(6, dtype='<u4')[::2]))
        raises(ValueError, lambda: attempt(expected=np.zeros((1, 3), dtype='<u4')))
        raises(ValueError, lambda: attempt(expected=np.zeros(0, dtype='<u4')))
        raises(ValueError, lambda: attempt(expected=np.zeros(PAGE // 4 + 1, dtype='<u4')))
        raises(ValueError, lambda: attempt(allowed=np.zeros(3, dtype='<u4')))
        raises(ValueError, lambda: attempt(allowed=np.zeros(2, dtype='u1')))
        details['host_boundary_cases'] = 11

    run('ieee_f32_boundaries', boundaries)
    run('late_invalid_never_partially_writes', late_rejection)
    run('240_independent_oracle_cases', random_oracle)
    run('extent_and_full_64bit_abi', extent_and_abi)
    run('borrowed_buffer_host_boundaries', host_boundaries)

    # Pinned-checkpoint tests below never overwrite the provided source file.
    preview = Preview(source_path, native)
    one_ulp = source_words.copy()
    one_ulp[-1] ^= np.uint32(1)
    synthetic = prefix + one_ulp.tobytes()
    selection = {'model.scorer.3.B': [0]}

    def ordinary_preview():
        need(preview.snapshot() == source, 'initial pinned image differs')
        apply_once(preview, synthetic, selection)
        need(preview.digest() == SOURCE_SHA and preview.applied == preview.restored == 1, 'ordinary recovery failed')
        need(preview.events[-1]['bit_changed_words'] == 1 and preview.events[-1]['restored'], 'ordinary event missing')

    def exception_preview():
        class BodyFailure(Exception):
            pass
        def body():
            with preview.apply(synthetic, candidate_sha256=digest(synthetic), selection=selection):
                need(preview.snapshot() == synthetic, 'exception preview not applied')
                raise BodyFailure('intentional private-test exception')
        raises(BodyFailure, body)
        need(preview.digest() == SOURCE_SHA and preview.applied == preview.restored == 2, 'exception recovery failed')
        need(preview.events[-1]['restored'] and preview.events[-1]['body_exception'] == 'BodyFailure', 'exception receipt missing')

    def private_guard_failures():
        header_changed = bytearray(synthetic)
        header_changed[20] ^= 1
        raises(ValueError, lambda: apply_once(preview, bytes(header_changed), selection))
        def bad_hash():
            with preview.apply(synthetic, candidate_sha256='0' * 64, selection=selection):
                raise AssertionError('bad candidate identity entered')
        raises(ValueError, bad_hash)
        for permitted in ({'unknown': [0]}, {'model.scorer.3.B': [1]},
                          {'model.scorer.3.B': [0, 0]}, {'model.scorer.3.B': [True]},
                          {'model.scorer.3.B': range(1)}):
            raises(ValueError, lambda permitted=permitted: apply_once(preview, synthetic, permitted))
        error = raises(NativeRejected, lambda: apply_once(preview, synthetic, {}))
        need(error.status == 5 and preview.digest() == SOURCE_SHA, 'private unauthorized rejection failed')
        bad = words(source[len(prefix):])
        bad[0] ^= np.uint32(1)
        bad[-1] = 0x7f800000
        bad_candidate = prefix + bad.tobytes()
        error = raises(NativeRejected, lambda: apply_once(preview, bad_candidate,
                              {'model.act_head.2.A': [0], 'model.scorer.3.B': [0]}))
        need(error.status == 3 and preview.digest() == SOURCE_SHA, 'actual late infinity partially wrote')
        details['pinned_host_and_native_rejections'] = 9

    def exclusive_ownership():
        thread_result = []
        with preview.apply(synthetic, candidate_sha256=digest(synthetic), selection=selection):
            raises(ValueError, lambda: apply_once(preview, synthetic, selection))
            def other_thread():
                try:
                    apply_once(preview, synthetic, selection)
                    thread_result.append('entered')
                except RuntimeError:
                    thread_result.append('refused')
            thread = threading.Thread(target=other_thread)
            thread.start()
            thread.join(timeout=5)
            need(not thread.is_alive() and thread_result == ['refused'], 'concurrent transaction was not refused')
            need(preview.snapshot() == synthetic, 'reentrant rejection modified current')
        need(preview.digest() == SOURCE_SHA, 'exclusive ownership recovery failed')

    def unexpected_state():
        corrupt = Preview(source_path, native)
        def body():
            with corrupt.apply(synthetic, candidate_sha256=digest(synthetic), selection=selection):
                # Deliberately violate private ownership to check fail-closed recovery.
                corrupt._current[0] ^= np.uint32(1)
        raises(RuntimeError, body)
        need(corrupt.invalid and not corrupt.events[-1]['restored'], 'unexpected state falsely reported restored')
        need(corrupt.events[-1]['recovery_action'] == 'refused_unknown_state', 'unknown private state was not refused')
        raises(ValueError, lambda: apply_once(corrupt, synthetic, selection))
        need(digest(Path(source_path).read_bytes()) == SOURCE_SHA, 'source was overwritten during failed recovery')

    def interrupted_native_return():
        class CancelAtReturn(BaseException):
            pass
        class ReturnBoundary:
            identity = native.identity
            armed = False
            def swap(self, *arguments):
                result = native.swap(*arguments)
                if self.armed:
                    self.armed = False
                    need(result == 0, 'real forward swap did not succeed before cancellation')
                    raise CancelAtReturn('injected after the real native copy')
                return result
        boundary = ReturnBoundary()
        interrupted = Preview(source_path, boundary)
        boundary.armed = True
        raises(CancelAtReturn, lambda: apply_once(interrupted, synthetic, selection))
        need(interrupted.digest() == SOURCE_SHA and not interrupted.invalid, 'FFI-boundary cancellation left candidate active')
        need(interrupted.applied == interrupted.restored == 1, 'interrupted forward was not accounted for')
        need(interrupted.events[-1]['recovered_after_interrupted_forward'], 'missing interrupted-forward recovery evidence')
        need(interrupted.events[-1]['reverse_status_u64'] == 0, 'interrupted forward did not use native reverse')
        need(digest(Path(source_path).read_bytes()) == SOURCE_SHA, 'FFI cancellation changed disk source')

    def source_identity_changes():
        with tempfile.TemporaryDirectory(prefix='w21-source-test-') as folder:
            copied = Path(folder) / 'source.safetensors'
            copied.write_bytes(source)
            early = Preview(copied, native)
            copied.write_bytes(synthetic)
            raises(ValueError, lambda: apply_once(early, synthetic, selection))
            need(early.applied == 0 and early.digest() == SOURCE_SHA, 'changed source entered transaction')
            copied.write_bytes(source)
            late = Preview(copied, native)
            def body():
                with late.apply(synthetic, candidate_sha256=digest(synthetic), selection=selection):
                    copied.write_bytes(synthetic)
            raises(RuntimeError, body)
            need(late.invalid and late.digest() == SOURCE_SHA, 'source change was not detected after private recovery')
            need(copied.read_bytes() == synthetic, 'external source edit was overwritten')
        need(digest(Path(source_path).read_bytes()) == SOURCE_SHA, 'actual source changed in copy test')

    def actual_candidates():
        permitted = {'model.scorer.3.A': list(range(768))}
        mask, _ = permissions(permitted, spec)
        summaries = []
        for name, candidate, sha, expected_changed in candidates:
            _, candidate_words = parse(candidate, spec)
            bit_changed = int(np.count_nonzero(source_words != candidate_words))
            numeric_changed = int(np.count_nonzero(source_words.view('<f4') != candidate_words.view('<f4')))
            need(bit_changed == numeric_changed == expected_changed, name + ' change count differs')
            need(np.array_equal(source_words[mask == 0], candidate_words[mask == 0]), name + ' changes protected words')
            need(all(math.isfinite(value[0]) for value in struct.iter_unpack('<f', candidate[len(prefix):])), name + ' nonfinite')
            apply_once(preview, candidate, permitted)
            need(preview.digest() == SOURCE_SHA and preview.applied == preview.restored, name + ' recovery failed')
            need(preview.events[-1]['candidate_sha256'] == sha, name + ' identity receipt differs')
            summaries.append({'name': name, 'sha256': sha, 'bit_changed_f32_words': bit_changed,
                              'numeric_changed_f32_words': numeric_changed, 'bit_only_equal_value_words': 0,
                              'allowed_tensor': 'model.scorer.3.A', 'allowed_words': 768,
                              'protected_words': 2379 - 768, 'private_preview_restored': True,
                              'production_eligible': False})
        details['actual_candidates'] = summaries
        details['candidate_provenance'] = 'R18 direct/CE candidates reproduced by the parallel neuron audit; this test verifies byte identities and preview semantics only.'
        details['admission_note'] = 'Separate neuron audit reports both effective delta norms exceed production bounds. This module does not evaluate admission or model quality.'

    run('actual_source_and_one_ulp_private_preview', ordinary_preview)
    run('body_exception_reverse_cas_restores', exception_preview)
    run('pinned_profile_hash_mask_and_late_nonfinite_guards', private_guard_failures)
    run('reentrant_and_concurrent_preview_refused', exclusive_ownership)
    run('unexpected_private_mutation_invalidates_without_overwrite', unexpected_state)
    run('exception_after_real_ffi_copy_recovers_before_propagation', interrupted_native_return)
    run('changed_source_detected_before_and_after_private_preview', source_identity_changes)
    run('actual_direct_and_ce_candidates_preview_restore', actual_candidates)

    final_source = Path(source_path).read_bytes()
    source_unchanged = final_source == source and digest(final_source) == SOURCE_SHA
    artifacts = ['native.py', 'preview.py', 'oracle.py', 'qualify.py', 'build.py', 'author.py',
                 'kernel.author', 'w21_f32.hepta', 'PROFILE.json', 'target/build.json']
    report = {'schema': 'hepta.wsp21.f32.qualification.v1',
              'passed': all(row['passed'] for row in results) and source_unchanged,
              'source_sha256': SOURCE_SHA, 'source_unchanged': source_unchanged,
              'source_bytes': len(source), 'f32_parameters': source_words.size,
              'header_prefix_bytes': len(prefix), 'native': native.identity,
              'cases': results, 'details': details,
              'private_successes': preview.applied, 'private_restorations': preview.restored,
              'artifacts_sha256': {name: digest((ROOT / name).read_bytes()) for name in artifacts},
              'wall_seconds': time.perf_counter() - started,
              'scope': 'Native guard/CAS/copy plus private in-process rollback semantics only. No training, inference-quality, trading, production-admission, durable or cross-process-atomic claim.'}
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--direct', required=True, type=Path)
    parser.add_argument('--ce', required=True, type=Path)
    parser.add_argument('--output', type=Path, default=ROOT / 'qualification.json')
    arguments = parser.parse_args()
    report = qualify(arguments.source, arguments.direct, arguments.ce)
    arguments.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report['passed'] else 1)
