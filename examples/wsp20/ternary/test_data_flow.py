"""Qualify phase isolation using manufactured NPZ files, never downloaded outcomes."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import numpy as np

import trial


def synthetic_day(folder, day, clocks, reverse=False):
    """Deterministic fabricated returns, explicitly unrelated to a market price."""
    arrays = {}
    for clock in clocks:
        slots = dict(Y=40, W=8, X=8, Z=28, A=40)[clock]
        indices = np.arange(slots, dtype='<i8')
        idx = indices[indices % 11 != 7]
        code = idx % 4
        belief = np.where((idx // 4) % 2, .5 + 1e-13, .5)
        gross = np.where(indices % 2 == 0, 2., -2.) * (-1 if reverse else 1)
        pay = np.empty((slots, 3, 2), dtype='<f8')
        pay[..., 0] = gross[:, None]
        pay[..., 1] = .01
        # Each clock has exactly the shape and date domain required by the old reader.
        start = np.datetime64(f'2026-10-{day:02}T05:00:00', 'ms').astype('<i8')
        panel = dict(t=start + 900000 * indices, ix=idx, code=code,
                     post=np.c_[belief, 1-belief], cost=np.full(len(idx), .01),
                     pay=pay, age=np.full(len(idx), 100, dtype='<i8'))
        arrays.update({clock + '_' + name: value for name, value in panel.items()})
    np.savez(folder / f'{day:02}.npz', **arrays)


def expect_reject(fn):
    try:
        fn()
    except (ValueError, FileExistsError):
        return
    raise AssertionError('expected a frozen-artifact rejection')


def run(comparison):
    began = time.monotonic()
    optimized = subprocess.run([sys.executable, '-B', '-O', '-c',
                                "import trial; trial.identity('/this/path/must/not/be/opened')"],
                               cwd=trial.ROOT, capture_output=True, text=True)
    assert optimized.returncode != 0 and 'assertions required' in optimized.stderr
    code, original = trial.identity(comparison)
    with tempfile.TemporaryDirectory(prefix='ternary-synthetic-') as tmp:
        folder = Path(tmp)
        for day in trial.PROTOCOL['fit_dates']:
            synthetic_day(folder, day, 'Y')
        # Later files do not exist; a fit accidentally reading one cannot succeed.
        fitted = trial.fit(folder, code, original)
        assert fitted['dates'] == trial.PROTOCOL['fit_dates']
        assert set(fitted['data_sha256']) == {f'{day:02}.npz' for day in fitted['dates']}
        assert len(fitted['variants']) == 32
        assert any(v['candidate_id'] != 0 for v in fitted['variants'])
        fit_file = folder / 'fit.json'
        fit_hash = trial.write_new(fit_file, fitted)
        expect_reject(lambda: trial.write_new(fit_file, fitted))
        assert trial.file_hash(fit_file) == fit_hash
        fit_proof = trial.verify_fit_receipt(fit_file, folder, comparison)
        assert fit_proof['receipt_sha256'] == fit_hash and len(fit_proof['data_sha256']) == 8
        altered = json.loads(fit_file.read_text())
        altered['identity']['code_sha256']['trial.py'] = '0' * 64
        bad_file = folder / 'bad-fit.json'
        trial.write_new(bad_file, altered)
        expect_reject(lambda: trial.pinned(bad_file, 'fit', code))
        manufactured = json.loads(fit_file.read_text())
        manufactured['variants'][0]['candidate_id'] = 0
        if manufactured == fitted:
            manufactured['enumeration']['metrics_sha256'] = '0' * 64
        manufactured_file = folder / 'manufactured-fit.json'
        trial.write_new(manufactured_file, manufactured)
        expect_reject(lambda: trial.verify_fit_receipt(manufactured_file, folder, comparison))
        for day in trial.PROTOCOL['veto_dates']:
            synthetic_day(folder, day, 'Y', reverse=True)
        selected = trial.veto(folder, fit_file, code, original)
        assert selected['fit_sha256'] == fit_hash
        assert all(v['adopted_for_report_id'] == 0 for v in selected['variants'])
        veto_file = folder / 'veto.json'
        veto_hash = trial.write_new(veto_file, selected)
        veto_proof = trial.verify_veto_receipt(veto_file, fit_file, folder, comparison)
        assert veto_proof['receipt_sha256'] == veto_hash and len(veto_proof['data_sha256']) == 12
        fake_veto = json.loads(veto_file.read_text())
        fake_veto['variants'][0]['veto_passed'] = not fake_veto['variants'][0]['veto_passed']
        fake_veto_file = folder / 'manufactured-veto.json'
        trial.write_new(fake_veto_file, fake_veto)
        expect_reject(lambda: trial.verify_veto_receipt(fake_veto_file, fit_file, folder, comparison))
        for day in trial.PROTOCOL['report_dates']:
            synthetic_day(folder, day, 'YWXZA')
        reported = trial.report(folder, fit_file, veto_file, code, original)
        assert reported['fit_sha256'] == fit_hash and reported['veto_sha256'] == veto_hash
        assert set(reported['clocks']) == set('YWXZA')
        assert all(v['vetoed_policy_id'] == 0 for v in reported['variants'])
        assert any(v['raw_policy_id'] != 0 for v in reported['variants'])
        assert all('0' in value['policies'] for value in reported['clocks'].values())
        assert trial.file_hash(fit_file) == fit_hash
        assert trial.file_hash(veto_file) == veto_hash
        candidate = fitted['variants'][0]['candidate_id']
        raw = reported['clocks']['Y']['policies'][str(candidate)]['raw_summary']
        assert candidate > 0 and raw['pass_day'] == 12
        held = reported['clocks']['Y']['policies']['0']['raw_summary']
        assert held['cash'] == held['day'] == held['calls'] == held['puts'] == 0
        report_file = folder / 'report.json'
        report_hash = trial.write_new(report_file, reported)
        result = {'schema': 'hepta.wsp20.ternary.phase-qualification.v1',
                  'data_scope': 'manufactured synthetic NPZ only; no market files',
                  'fit_before_veto_files_exist': True, 'veto_before_report_files_exist': True,
                  'veto_rejects_reversed_synthetic_outcomes': True,
                  'report_retains_raw_candidate_after_veto': True,
                  'refuses_changed_code_identity': True, 'refuses_artifact_overwrite': True,
                  'recomputes_fit_receipt_before_veto_files_exist': True,
                  'recomputes_veto_receipt_before_final_files_exist': True,
                  'refuses_manufactured_fit_and_veto_receipts': True,
                  'api_rejects_optimized_python_before_external_access': True,
                  'complete_variants': len(reported['variants']), 'complete_clocks': list(reported['clocks']),
                  'fit_sha256': fit_hash, 'veto_sha256': veto_hash, 'report_sha256': report_hash,
                  'test_sha256': trial.file_hash(Path(__file__)),
                  'identity': code, 'seconds': time.monotonic() - began, 'status': 'passed'}
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('assertions required')
    run(sys.argv[1])
