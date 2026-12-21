"""Reconcile frozen training labels with original data functions and receipts.

This is a data/source audit, not a new model evaluation or target selection.
The 22 outcomes absent from the frozen dataset's embedded quotes remain unverified
against a raw quote; their label/receipt/time identities are checked separately.
"""
import collections
from decimal import Decimal
from fractions import Fraction
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import time
import types

HERE = Path(__file__).resolve().parent


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def save_new(path, value):
    encoded = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False)+'\n').encode()
    with path.open('xb') as handle:
        handle.write(encoded)
    return pin(encoded)


def original_modules():
    package = types.ModuleType('laya_label_original')
    package.__path__ = [str(HERE/'source/learn/laya_cell')]
    sys.modules[package.__name__] = package
    modules = {}
    for name in ('integrity', 'dataset'):
        path = HERE/'source/learn/laya_cell'/(name+'.py')
        spec = importlib.util.spec_from_file_location(package.__name__+'.'+name, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        modules[name] = module
    return modules


def main():
    cpu, wall = time.process_time(), time.monotonic()
    closure = json.loads((HERE/'AUDIT_SOURCE_FROZEN.json').read_bytes())
    for entry in closure['files']:
        if pin((HERE/entry['path']).read_bytes()) != {k: entry[k] for k in ('bytes', 'sha256')}:
            raise ValueError('Frozen audit input changed: '+entry['path'])
    extracted = json.loads(gzip.decompress((HERE/'SELECTED_ORIGINAL32.private.json.gz').read_bytes()))
    quote_lookup = json.loads((HERE/'OUTCOME_QUOTES.private.json').read_bytes())
    request = json.loads((HERE/'EXTRACTION_REQUEST.private.json').read_bytes())
    if extracted['request'] != request or quote_lookup['dataset_sha256'] != request['dataset_sha256']:
        raise ValueError('Original dataset/request identity')
    if quote_lookup['conflicting_same_receipt']:
        raise ValueError('Inconsistent embedded quote receipts')
    modules = original_modules()
    data, integrity = modules['dataset'], modules['integrity']
    rows, exclusions = data.rows_for_training(extracted['dataset'], request['window'])
    by_id = {integrity.digest([row['sample_id'], row['horizon_sec'],
                              row['outcome_receipt_digest']]): row for row in rows}
    samples = {s['sample_id']: s for s in extracted['dataset']['samples']}
    records = []
    for index, key in enumerate(request['row_ids']):
        row = by_id[key]
        if row['target_class'] != request['expected_targets'][index]:
            raise ValueError('Original target disagrees with frozen capture')
        sample = samples[row['sample_id']]
        horizon_index = data.HORIZONS.index(row['horizon_sec'])
        outcome = sample['outcome_receipts'][horizon_index]
        target = float(sample['targets'][horizon_index])
        bps = target * 100
        exact_scaled_bps = Fraction.from_float(target) * 100
        exact_class = sum(exact_scaled_bps >= Fraction(edge) for edge in data.BIN_EDGES_BPS)
        if exact_class != row['target_class']:
            raise ValueError('F64 multiplication changed a bin at an actual selected target')
        record = {'index': index, 'row_id': key, 'sample_id': row['sample_id'],
                  'horizon_sec': row['horizon_sec'], 'anchor_ms': row['anchor_ms'],
                  'target_class': row['target_class'], 'target_scaled': target,
                  'target_bps': bps,
                  'nearest_bin_boundary_distance_bps': min(abs(bps-x) for x in data.BIN_EDGES_BPS),
                  'exact_scaled_bin_class_equal': True,
                  'state_digest': integrity.digest(row['state']),
                  'question_digest': integrity.digest(row['question']),
                  'quote_history_count': len(row['state']['quotes']),
                  'input_snapshot_identity_passed': integrity.digest(sample['input_snapshot']) == sample['sample_id'],
                  'outcome_receipt_digest': row['outcome_receipt_digest'],
                  'outcome_lag_after_due_ms': outcome['observed_at_ms']-row['anchor_ms']-row['horizon_sec']*1000,
                  'availability_lag_ms': outcome['available_at_ms']-outcome['observed_at_ms'],
                  'outcome_available_before_training_cutoff': outcome['available_at_ms'] <= request['window']['training_end_ms'],
                  'teacher_present': row['teacher_probs'] is not None}
        quote = quote_lookup['quotes_by_receipt'].get(outcome['source_receipt'])
        if quote is None:
            record['raw_outcome_recheck'] = {'status': 'QUOTE_NOT_IN_FROZEN_EMBEDDED_SNAPSHOTS'}
        else:
            recomputed = 10000 * (quote['mid']/sample['reference_mid']-1) / 100
            decimal_mid = float((Decimal(str(quote['bid']))+Decimal(str(quote['ask'])))/2)
            checks = {'label_F64_word_equal': recomputed.hex() == target.hex() == float(outcome['target_scaled']).hex(),
                      'observation_time_equal': quote['t'] == outcome['observed_at_ms'],
                      'availability_time_equal': quote['known_at_ms'] == outcome['available_at_ms'],
                      'original_decimal_mid_rule_equal': decimal_mid.hex() == float(quote['mid']).hex()}
            if not all(checks.values()):
                raise ValueError('Embedded quote independent label reconstruction failed')
            record['raw_outcome_recheck'] = {'status': 'PASS', 'source_receipt': outcome['source_receipt'],
                                            'recomputed_target': recomputed, **checks}
        records.append(record)
    if any(name in sys.modules for name in ('numpy', 'torch', 'tokenizers', 'laya')):
        raise ValueError('Unexpected numeric/model/tokenizer import')
    result = {'schema': 'hepta.laya.original32.semantic-audit.v1',
              'status': 'LABEL_AND_ROW_IDENTITIES_PASS_RAW_QUOTE_COVERAGE_PARTIAL',
              'selected_rows': 32, 'label_class_matches': 32,
              'exact_scaled_bin_class_matches': 32,
              'input_snapshot_identity_matches': sum(r['input_snapshot_identity_passed'] for r in records),
              'raw_outcome_quote_reconstructions': sum(r['raw_outcome_recheck']['status']=='PASS' for r in records),
              'raw_outcome_quotes_unavailable_in_embedded_snapshots': sum(r['raw_outcome_recheck']['status']!='PASS' for r in records),
              'original_dataset': {'bytes': request['dataset_bytes'], 'sha256': request['dataset_sha256']},
              'original_job_sha256': request['job_sha256'], 'frozen_capture_payload_sha256': request['payload_sha256'],
              'target_histogram': dict(sorted(collections.Counter(r['target_class'] for r in records).items())),
              'horizon_histogram': dict(sorted(collections.Counter(r['horizon_sec'] for r in records).items())),
              'minimum_actual_bin_boundary_distance_bps': min(r['nearest_bin_boundary_distance_bps'] for r in records),
              'max_actual_outcome_lag_after_due_ms': max(r['outcome_lag_after_due_ms'] for r in records),
              'max_actual_availability_lag_ms': max(r['availability_lag_ms'] for r in records),
              'all_selected_outcomes_available_before_cutoff': all(r['outcome_available_before_training_cutoff'] for r in records),
              'source_prefix_archive_verification_repeated': False,
              'tokenized_input_text_equivalence_newly_verified': False,
              'new_holdout': False, 'profit_or_model_quality_claimed': False,
              'model_forward_tokenizer_fit_calls': 0,
              'records': records, 'CPU_seconds': time.process_time()-cpu,
              'wall_seconds': time.monotonic()-wall}
    receipt = save_new(HERE/'SEMANTIC_AUDIT_RESULT.private.json', result)
    print(json.dumps({'result': receipt, **{k:v for k,v in result.items() if k!='records'}}, sort_keys=True))


if __name__ == '__main__':
    main()
