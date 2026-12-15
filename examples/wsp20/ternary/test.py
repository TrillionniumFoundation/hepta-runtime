"""Synthetic qualification only. This test does not open any October data file."""
from hashlib import sha256
import json
from pathlib import Path
import sys
import time

import numpy as np

import native
import oracle

ROOT = Path(__file__).resolve().parent


def rejects(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError('invalid input accepted')


def run(comparison=None):
    started = time.monotonic()
    rng = np.random.default_rng(20261214)
    states = np.array([[0, 1, 2, 3, 4, 5, 6, 7],
                       [7, 6, -1, 4, 3, 2, 1, 0]], dtype='<i8')
    payments = rng.integers(-7 * 10**9, 10 * 10**9, size=(2, 8, 12, 2), dtype='<i8')
    payments[1, 3, 7] = native.MISSING
    actual = native.search(states, payments, keep_metrics=True)
    expected = oracle.integer_metrics(states, payments, np.arange(6561))
    np.testing.assert_array_equal(actual['metrics'], expected)
    expected_winners = oracle.select(expected)
    np.testing.assert_array_equal(actual['winners'], expected_winners)
    repartition = native.search(states, payments, batch=37)
    np.testing.assert_array_equal(repartition['winners'], expected_winners)
    assert repartition['metrics_sha256'] == actual['metrics_sha256']
    tiny_states = np.array([[0, 1, 2, 3]], dtype='<i8')
    tiny_pay = np.zeros((1, 4, 12, 2), dtype='<i8')
    tiny_pay[0, 3, :, 0] = -1
    tiny = native.evaluate(tiny_states, tiny_pay, 27, 1)
    assert (tiny[..., 0] == -1).all() and (tiny[..., 1:4] == 0).all()
    for policy in [0, 1, 3, 27, 81, 729, 2187, 3280, 6560, 1234, 5757]:
        np.testing.assert_array_equal(native.paths(states, policy), oracle.actions(states, [policy])[0])
    untouched = np.full((1, 2, 12, 7), 773, dtype='<i8')
    work = np.full(24, 557, dtype='<i8')
    broken = payments.copy()
    broken[-1, -1, -1, -1] = native.MISSING
    assert native.call('eval', (states, broken, work, untouched), 0, 1, 2, 8)
    assert (work == 557).all() and (untouched == 773).all()
    bad_states = states.copy()
    bad_states[-1, -1] = 8
    assert native.call('eval', (bad_states, payments, work, untouched), 0, 1, 2, 8)
    assert (work == 557).all() and (untouched == 773).all()
    assert native.call('eval', (states, payments, work, untouched), 6560, 2, 2, 8)
    assert (untouched == 773).all()
    rejects(lambda: native.call('eval', (states, payments, work, untouched), 2**64, 1, 2, 8))
    winners = np.zeros((32, 7), dtype='<i8')
    winners[:, 0] = -1
    stale = winners.copy()
    stale[-1, -1] = 1
    before = stale.copy()
    assert native.call('select', (expected[:1].copy(), stale), 0, 1, 2)
    np.testing.assert_array_equal(stale, before)
    bad_metrics = expected[:1].copy()
    bad_metrics[-1, -1, -1, 4] = 41
    assert native.call('select', (bad_metrics, winners), 0, 1, 2)
    assert (winners[:, 0] == -1).all() and (winners[:, 1:] == 0).all()
    blank = np.zeros(8, dtype='<i8')
    image = native.image(1234)
    scratch = blank.copy()
    raw_swap = native.library().w20_ternary_swap
    abi_rejections = [
        raw_swap(None, 64, image.ctypes.data, 64, scratch.ctypes.data, 64),
        raw_swap(scratch.ctypes.data, 64, image.ctypes.data, 64, scratch.ctypes.data, 64),
        raw_swap(blank.ctypes.data, native.PAGE + 1, image.ctypes.data, 64, scratch.ctypes.data, 64)]
    assert abi_rejections == [2 << 32, 4 << 32, 1 << 32]
    for status in abi_rejections:
        rejects(lambda: native.check(status))
    assert not scratch.any()
    malformed = image.copy()
    malformed[-1] = 2
    assert native.call('swap', (blank, malformed, scratch))
    assert not scratch.any()
    native.check(native.call('swap', (blank, image, scratch)))
    assert native.call('swap', (blank, image, scratch))
    np.testing.assert_array_equal(scratch, image)
    native.check(native.call('swap', (image, blank, scratch)))
    assert not scratch.any()
    rejects(lambda: native.call('swap', (scratch, image, scratch)))
    scratch.flags.writeable = False
    rejects(lambda: native.call('swap', (blank, image, scratch)))
    preview = native.Preview()
    try:
        with preview.apply(image, native.digest(image)):
            assert preview.digest() == native.digest(image)
            raise ArithmeticError('injected interruption')
    except ArithmeticError:
        pass
    assert preview.digest() == native.BLANK and preview.applied == preview.restored == 1
    rejects(lambda: preview.path(states))
    rejects(lambda: preview.apply(image, '0' * 64).__enter__())
    assert preview.digest() == native.BLANK
    for x, value in [(1/1024, 976562), (3/1024, 2929688), (-1/1024, -976562),
                     (-3/1024, -2929688), (0., 0), (-0., 0), (1000., 10**12)]:
        assert oracle.exact_round(x) == value
    marks = rng.normal(size=(2, 8, 3, 2)).astype('<f8')
    marks[..., 0] *= 7
    marks[..., 1] = abs(marks[..., 1]) / 10
    marks[0, 6, 2] = np.nan
    quantized = oracle.quantize(marks)
    largest_error = 0.
    checked_comparisons = 0
    external = None
    if comparison is not None:
        sys.path.insert(0, str(Path(comparison).resolve()))
        import match
        external = match
    for policy in [0, 1, 1234, 3280, 5190, 5757, 6560]:
        acts = native.paths(states, policy)
        raw = oracle.float_metrics(acts, marks)
        integer = native.evaluate(states, quantized, policy, 1)[0]
        np.testing.assert_array_equal(raw[..., 4:], integer[..., 4:])
        error = abs(raw[..., :4] - integer[..., :4] / native.SCALE)
        assert (error[..., 0] <= 8 * .5e-9 + 1e-12).all()
        assert (error[..., 1:3] <= 24e-9 + 1e-12).all()
        assert (error[..., 3] <= 2 * 24e-9 + 1e-12).all()
        largest_error = max(largest_error, float(error.max()))
        if external is not None:
            reference = np.array([external.evaluate({'pay': marks[d]}, acts[d]) for d in range(2)])
            np.testing.assert_array_equal(reference.view('<u8'), raw.view('<u8'))
            checked_comparisons += reference.size
    losing = np.full((2, 8, 12, 2), -native.SCALE, dtype='<i8')
    rejected = native.search(states, losing)
    assert (rejected['winners'][:, 0] == -1).all()
    assert (rejected['winners'][:, 1:6] == 0).all()
    np.testing.assert_array_equal(native.evaluate(states, losing, 0, 1), 0)
    record = {'schema': 'hepta.wsp20.ternary.synthetic.v1', 'data_scope': 'synthetic only',
              'policies_compared': 6561, 'integer_words_compared': int(expected.size),
              'selection_variants_compared': 32, 'batch_sizes': [64, 37],
              'packed_abi_rejections_checked': ['null', 'alias', 'extent'],
              'metrics_sha256': actual['metrics_sha256'],
              'winner_sha256': sha256(actual['winners']).hexdigest(),
              'raw_float_words_compared_to_locked_settlement': checked_comparisons,
              'largest_raw_float_error_bp': largest_error,
              'source_sha256': native.digest((ROOT / 'w20_ternary.hepta').read_bytes()),
              'protocol_sha256': native.digest((ROOT / 'PROTOCOL.json').read_bytes()),
              'code_sha256': {name: native.digest((ROOT / name).read_bytes())
                              for name in ('native.py', 'oracle.py', 'test.py')},
              'native_build': json.loads((ROOT / 'target' / 'build.json').read_text()),
              'seconds': time.monotonic() - started, 'status': 'passed'}
    print(json.dumps(record, indent=2))
    return record


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('assertions required')
    run(sys.argv[1] if len(sys.argv) > 1 else None)
