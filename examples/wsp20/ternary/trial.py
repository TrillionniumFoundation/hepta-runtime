"""Three locked phases. Importing this module never opens a market-data file."""
import argparse
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile

import numpy as np

import native
import oracle

ROOT = Path(__file__).resolve().parent
PROTOCOL_HASH = '312820356b07c794ac6f0998259a3a2a1cf640c53267ce8bedfb54273726d92c'
COMPARISON = {'match.py': '7d27903cdabd43387f249cdb418ec053d20956d2b7b2f22431872762f0840e89',
              'LOCK.md': '26f41f380c6942d6f226eb459fb4da9a314131e33dd960cec10c747e453e5851',
              'lock.sha256': 'e75ded115532706547efc9947d29ef644903c5105bd6787af48180b65931c722'}
CODE = ('LOCK.md', 'PROTOCOL.json', 'kernel.author', 'author.py', 'w20_ternary.hepta',
        'build.py', 'native.py', 'oracle.py', 'trial.py')
PROTOCOL = json.loads((ROOT / 'PROTOCOL.json').read_text())


def file_hash(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def identity(comparison):
    if not __debug__:
        raise ValueError('assertions required by the locked October comparison')
    comparison = Path(comparison).resolve(strict=True)
    if file_hash(ROOT / 'PROTOCOL.json') != PROTOCOL_HASH:
        raise ValueError('protocol changed after pre-data freeze')
    if file_hash(ROOT / 'LOCK.md') != PROTOCOL['parent_lock_sha256']:
        raise ValueError('parent ternary lock changed')
    external = {}
    for line in (comparison / 'lock.sha256').read_text().splitlines():
        expected, name = line.split()
        path = (comparison.parent / name).resolve(strict=True)
        path.relative_to(comparison.parent)
        if file_hash(path) != expected:
            raise ValueError('October locked dependency changed: ' + name)
        external[name] = expected
    for name in ('match.py', 'LOCK.md', 'lock.sha256'):
        external['october/' + name] = file_hash(comparison / name)
        if external['october/' + name] != COMPARISON[name]:
            raise ValueError('October comparison version mismatch: ' + name)
    build = json.loads((ROOT / 'target' / 'build.json').read_text())
    native.library()
    for filename, key in (('PROTOCOL.json', 'protocol_sha256'),
                          ('author.py', 'author_sha256'), ('kernel.author', 'kernel_author_sha256')):
        if file_hash(ROOT / filename) != build[key]:
            raise ValueError('build authoring identity mismatch')
    sys.path.insert(0, str(comparison))
    spec = importlib.util.spec_from_file_location('ternary_locked_comparison', comparison / 'match.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {'code_sha256': {name: file_hash(ROOT / name) for name in CODE},
            'comparison_sha256': external, 'native_build': build}, module


def load_panel(folder, dates, clock, comparison):
    """Only the caller's explicit locked date slice is opened."""
    folder = Path(folder).resolve(strict=True)
    panels, hashes, states, boundaries = [], {}, [], []
    for day in dates:
        path = folder / f'{day:02}.npz'
        before = file_hash(path)
        p = comparison.read(folder, day, clock)
        if file_hash(path) != before:
            raise ValueError('data changed while being read')
        idx, code, post = np.asarray(p['ix']), np.asarray(p['code']), np.asarray(p['post'])
        if (idx.dtype.kind not in 'iu' or code.dtype.kind not in 'iu' or code.shape != idx.shape
                or post.ndim != 2 or post.shape[0] != len(idx) or post.shape[1] < 1
                or np.any((post < 0) | (post > 1)) or
                np.asarray(p['pay']).shape != (len(p['t']), 3, 2)):
            raise ValueError('state panel domain')
        state = np.full(len(p['t']), -1, dtype='<i8')
        state[idx] = code + 4 * (post[:, 0] > .5)
        states.append(state)
        distance = abs(post[:, 0] - .5)
        observed = code + 4 * (post[:, 0] > .5)
        by_state = []
        for state_id in range(8):
            distances = distance[observed == state_id]
            by_state.append({'state': state_id, 'observations': int(len(distances)),
                             'exact_half': int((distances == 0).sum()),
                             'within_1e_12': int((distances <= 1e-12).sum()),
                             'minimum_distance_to_half': float(distances.min()) if len(distances) else None})
        boundaries.append({'day': day, 'exact_half': int((distance == 0).sum()),
                           'within_1e_12': int((distance <= 1e-12).sum()),
                           'minimum_distance_to_half': float(distance.min()), 'by_state': by_state})
        panels.append(p)
        hashes[f'{day:02}.npz'] = before
    states = np.asarray(states, dtype='<i8')
    marks = np.asarray([p['pay'] for p in panels], dtype='<f8')
    payments = oracle.quantize(marks)
    return {'states': states, 'marks': marks, 'payments': payments, 'panels': panels,
            'data_sha256': hashes, 'belief_boundary': boundaries, 'dates': list(dates), 'clock': clock}


def summary(metrics, comparison):
    return comparison.summarize(metrics)


def assessment(panel, policy, comparison):
    acts = native.paths(panel['states'], policy)
    np.testing.assert_array_equal(acts, oracle.actions(panel['states'], [policy])[0])
    raw = oracle.float_metrics(acts, panel['marks'])
    original = np.array([comparison.evaluate(p, a) for p, a in zip(panel['panels'], acts)])
    np.testing.assert_array_equal(raw, original)
    integer = native.evaluate(panel['states'], panel['payments'], policy, 1)[0]
    np.testing.assert_array_equal(integer[..., 4:], raw[..., 4:])
    errors = abs(integer[..., :4] / native.SCALE - raw[..., :4])
    slots = panel['states'].shape[1]
    if (np.any(errors[..., 0] > slots * .5e-9 + 1e-10) or
            np.any(errors[..., 1:3] > 24e-9 + 1e-10) or
            np.any(errors[..., 3] > slots / 4 * 24e-9 + 1e-10)):
        raise ValueError('integer/float oracle error bound exceeded')
    total = raw.sum(axis=0)
    omissions = total[None] - raw
    days = len(panel['dates'])
    near_cash = days * slots * .5e-9
    near_day = days * 24e-9
    near_hour = near_day * slots / 4
    return {'policy_id': int(policy), 'image_sha256': native.digest(native.image(policy)),
            'actions_sha256': native.digest(acts), 'raw_float_by_day': raw.tolist(),
            'integer_by_day': integer.tolist(), 'raw_summary': summary(raw, comparison),
            'integer_summary': summary(np.concatenate((integer[..., :4] / native.SCALE,
                                                       integer[..., 4:]), axis=-1), comparison),
            'max_integer_float_error_bp': errors.max(axis=(0, 1)).tolist(),
            'near_zero': {'cash_scenarios': np.flatnonzero(abs(total[:, 0]) <= near_cash).tolist(),
                          'daily_scenarios': np.flatnonzero(abs(total[:, 1]) <= near_day).tolist(),
                          'hourly_scenarios': np.flatnonzero(abs(total[:, 3]) <= near_hour).tolist(),
                          'cash_bound_bp': near_cash, 'daily_bound_bp': near_day,
                          'hourly_bound_bp': near_hour,
                          'deletion_cash_pairs': np.argwhere(abs(omissions[..., 0]) <= near_cash).tolist(),
                          'deletion_daily_pairs': np.argwhere(abs(omissions[..., 1]) <= near_day).tolist()}}


def base(phase, code):
    return {'schema': 'hepta.wsp20.ternary.' + phase + '.v1', 'identity': code,
            'scope': 'isolated eight-state ternary controllers; no live model adoption',
            'primary_comparison': PROTOCOL['primary_comparison']}


def fit(folder, code, comparison):
    panel = load_panel(folder, PROTOCOL['fit_dates'], 'Y', comparison)
    search = native.search(panel['states'], panel['payments'])
    records, policies = [], {}
    for definition, winner in zip(native.VARIANTS, search['winners']):
        restriction, objective, eligibility = definition
        proposal = max(0, int(winner[0]))
        if proposal not in policies:
            policies[proposal] = assessment(panel, proposal, comparison)
        metrics = np.asarray(policies[proposal]['raw_float_by_day'])
        confirmed = int(winner[0]) >= 0 and oracle.eligibility(metrics, objective, eligibility == 'delete_one')
        records.append({'variant': '/'.join(definition), 'integer_winner': winner.tolist(),
                        'proposal_id': proposal, 'float_confirmed': bool(confirmed),
                        'candidate_id': proposal if confirmed else 0})
    if 0 not in policies:
        policies[0] = assessment(panel, 0, comparison)
    record = base('fit', code)
    record.update(dates=panel['dates'], clock='Y', data_sha256=panel['data_sha256'],
                  belief_boundary=panel['belief_boundary'], variants=records,
                  policies={str(k): v for k, v in policies.items()},
                  enumeration={'policies': search['policies'], 'metrics_sha256': search['metrics_sha256'],
                               'seconds': search['seconds'], 'selection': 'native HIA'})
    return record


def pinned(path, phase, code):
    data = Path(path).read_bytes()
    result = json.loads(data)
    if result['schema'] != 'hepta.wsp20.ternary.' + phase + '.v1' or result['identity'] != code:
        raise ValueError('frozen ' + phase + ' identity mismatch')
    if [r['variant'] for r in result['variants']] != ['/'.join(v) for v in native.VARIANTS]:
        raise ValueError('frozen variant order mismatch')
    return result, sha256(data).hexdigest()


def veto(folder, fit_file, code, comparison):
    frozen, frozen_sha = pinned(fit_file, 'fit', code)
    panel = load_panel(folder, PROTOCOL['veto_dates'], 'Y', comparison)
    policies = {p: assessment(panel, p, comparison) for p in sorted({0} | {v['candidate_id'] for v in frozen['variants']})}
    variants = []
    for row in frozen['variants']:
        policy = row['candidate_id']
        passed = oracle.eligibility(np.asarray(policies[policy]['raw_float_by_day']), 'daily', False)
        variants.append({'variant': row['variant'], 'candidate_id': policy,
                         'veto_passed': passed, 'adopted_for_report_id': policy if passed else 0})
    record = base('veto', code)
    record.update(fit_sha256=frozen_sha, dates=panel['dates'], clock='Y',
                  data_sha256=panel['data_sha256'], belief_boundary=panel['belief_boundary'],
                  variants=variants, policies={str(k): v for k, v in policies.items()})
    return record


def report(folder, fit_file, veto_file, code, comparison):
    frozen, frozen_sha = pinned(fit_file, 'fit', code)
    selected, selected_sha = pinned(veto_file, 'veto', code)
    if selected['fit_sha256'] != frozen_sha:
        raise ValueError('veto belongs to another fit artifact')
    policies = {0} | {v['candidate_id'] for v in frozen['variants']}
    clocks = {}
    for clock in PROTOCOL['report_clocks']:
        panel = load_panel(folder, PROTOCOL['report_dates'], clock, comparison)
        metrics = {str(p): assessment(panel, p, comparison) for p in sorted(policies)}
        clocks[clock] = {'data_sha256': panel['data_sha256'], 'belief_boundary': panel['belief_boundary'],
                         'policies': metrics}
    variants = []
    for f, v in zip(frozen['variants'], selected['variants']):
        if f['candidate_id'] != v['candidate_id'] or v['adopted_for_report_id'] not in (0, f['candidate_id']):
            raise ValueError('veto candidate mismatch')
        variants.append({'variant': f['variant'], 'raw_policy_id': f['candidate_id'],
                         'vetoed_policy_id': v['adopted_for_report_id'], 'veto_passed': v['veto_passed']})
    record = base('report', code)
    record.update(fit_sha256=frozen_sha, veto_sha256=selected_sha,
                  dates=PROTOCOL['report_dates'], variants=variants, clocks=clocks)
    return record


def _same_frozen_record(record, recomputed):
    """Elapsed wall time is observational, never part of policy selection."""
    left = json.loads(json.dumps(record, allow_nan=False))
    right = json.loads(json.dumps(recomputed, allow_nan=False))
    for value in (left, right):
        if 'enumeration' in value:
            value['enumeration'].pop('seconds', None)
    if left != right:
        raise ValueError('receipt does not reproduce the frozen computation')


def verify_fit_receipt(fit_file, data_folder, comparison):
    """Verify all eight fit dates, never opening veto/final dates.

    A schema-shaped document is insufficient: reproduce the full native search,
    every selected coefficient image, F64 confirmation, data and code identities.
    The download collector must separately bind receipt_sha256 to its published
    Git artifact and authenticate upstream hourly files and decoding.
    """
    code, original = identity(comparison)
    frozen, frozen_sha = pinned(fit_file, 'fit', code)
    reproduced = fit(data_folder, code, original)
    _same_frozen_record(frozen, reproduced)
    return {'verified': True, 'phase': 'fit', 'receipt_sha256': frozen_sha,
            'protocol_sha256': code['code_sha256']['PROTOCOL.json'],
            'code_sha256': code['code_sha256'], 'dates': PROTOCOL['fit_dates'],
            'data_sha256': reproduced['data_sha256'], 'variants': len(reproduced['variants'])}


def verify_veto_receipt(veto_file, fit_file, data_folder, comparison):
    """Verify the eight fit plus four veto dates, never opening the final eight."""
    fit_proof = verify_fit_receipt(fit_file, data_folder, comparison)
    code, original = identity(comparison)
    frozen, frozen_sha = pinned(veto_file, 'veto', code)
    reproduced = veto(data_folder, fit_file, code, original)
    _same_frozen_record(frozen, reproduced)
    if frozen['fit_sha256'] != fit_proof['receipt_sha256']:
        raise ValueError('veto receipt references another fit')
    return {'verified': True, 'phase': 'veto', 'receipt_sha256': frozen_sha,
            'fit_sha256': fit_proof['receipt_sha256'],
            'protocol_sha256': code['code_sha256']['PROTOCOL.json'],
            'code_sha256': code['code_sha256'],
            'dates': PROTOCOL['fit_dates'] + PROTOCOL['veto_dates'],
            'data_sha256': {**fit_proof['data_sha256'], **reproduced['data_sha256']},
            'variants': len(reproduced['variants'])}


def write_new(path, record):
    """An atomic new artifact; never replaces an earlier fit or veto decision."""
    path = Path(path).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(record, indent=2, allow_nan=False) + '\n').encode()
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix='ternary-', delete=False) as f:
            temporary = Path(f.name)
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.link(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return sha256(payload).hexdigest()


def main():
    if not __debug__:
        raise SystemExit('assertions required for locked original comparison')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=('fit', 'veto', 'report'))
    parser.add_argument('--data', required=True, type=Path)
    parser.add_argument('--comparison', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--fit', type=Path)
    parser.add_argument('--veto', type=Path)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError('refusing to replace a frozen artifact')
    code, comparison = identity(args.comparison)
    if args.phase == 'fit':
        if args.fit or args.veto:
            parser.error('fit cannot consume later-phase documents')
        record = fit(args.data, code, comparison)
    elif args.phase == 'veto':
        if not args.fit or args.veto:
            parser.error('veto requires --fit and cannot consume --veto')
        verify_fit_receipt(args.fit, args.data, args.comparison)
        record = veto(args.data, args.fit, code, comparison)
    else:
        if not args.fit or not args.veto:
            parser.error('report requires --fit and --veto')
        verify_veto_receipt(args.veto, args.fit, args.data, args.comparison)
        record = report(args.data, args.fit, args.veto, code, comparison)
    sha = write_new(args.output, record)
    print(json.dumps({'phase': args.phase, 'sha256': sha, 'path': str(args.output.resolve()),
                      'status': 'complete'}, indent=2))


if __name__ == '__main__':
    main()
