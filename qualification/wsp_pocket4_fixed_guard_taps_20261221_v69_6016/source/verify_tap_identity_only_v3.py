"""Read existing ZIP/JSON/raw bytes only; no numeric tensor decoding or model calls."""
from pathlib import Path
import hashlib
import io
import json
import os
import struct
import zipfile

B = Path('/workspace/scratch/601614ff46a5/hia_pocket4_tap_followup_v67')
PHASE = Path('/tmp/wsp601614-pocket4-tap-audit-v67/Hepta_WSP_PRICE_PhaseA_Completed_R7_20261220.private.zip')
JOINT = B / 'archive/Hepta_Pocket4_Joint_W1_W3_Exact_Upper_Bounds_20261221_0b80.private.zip'
PHASE_SHA = '76a94d15eafd1e9b565e2e6b1bd149253f58934046f76279257aee4937407539'
JOINT_SHA = 'e22c127e813592adb4fd534fd589bb39e040c90370bf8abc3c7d3f852435671a'
INNER_NAME = 'Pocket4_Original32_Joint_Bound_Inputs_0b80.private.zip'
INNER_SHA = '034f2a540beb5dbdb33e18ba8d22952be502a86576ce343a5cb28b2a548bbc56'
ORIGINAL = 'frozen_prelaunch/prior_R7_complete/original_inputs/inputs/'
CAPTURE = ORIGINAL + 'original72_capture/'
CURRENT = '94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0'
PARENT = '52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73'
BASE_ID = '24a87544b623b73d2a94e8e7110c7e640e1b1d88f15f234540ef252a4ed29af7'
CANDIDATE = '8fe51f354c8a75001b0948c3588cab7d62dcb54c90f932f32e7bf9eb1505bf5a'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def parse(raw):
    def pairs(items):
        d = {}
        for k, v in items:
            assert k not in d
            d[k] = v
        return d
    return json.loads(raw, object_pairs_hook=pairs, parse_float=str)


def save(relative, raw):
    p = B / relative
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if p.exists():
        assert p.read_bytes() == raw
    else:
        with p.open('xb') as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
    return {'path': relative, 'bytes': len(raw), 'sha256': sha(raw)}


def main():
    destination = B / 'TAP_IDENTITY_BYTE_REVIEW.json'
    assert not destination.exists()
    phase_raw = PHASE.read_bytes()
    joint_raw = JOINT.read_bytes()
    assert len(phase_raw) == 9109248 and sha(phase_raw) == PHASE_SHA
    assert len(joint_raw) == 4352187 and sha(joint_raw) == JOINT_SHA
    with zipfile.ZipFile(io.BytesIO(phase_raw)) as phase, zipfile.ZipFile(io.BytesIO(joint_raw)) as joint:
        assert len(phase.namelist()) == len(set(phase.namelist())) == 1322
        inner_raw = joint.read(INNER_NAME)
        assert sha(inner_raw) == INNER_SHA
        with zipfile.ZipFile(io.BytesIO(inner_raw)) as inner:
            assert len(inner.namelist()) == len(set(inner.namelist())) == 54
            imraw = inner.read('INPUT_MANIFEST.json')
            assert imraw == joint.read('INPUT_MANIFEST.original.json')
            im = parse(imraw)
            assert im['epoch'] == 'ORIGINAL_CAPTURE_AND_R7_STORED_EFFECTIVE_WORDS'
            assert im['failed552_output_reads'] == im['historical480_tensor_reads'] == 0
            checked = []
            for record in im['files']:
                raw = inner.read(record['path'])
                assert len(raw) == record['bytes'] and sha(raw) == record['sha256']
                checked.append(record)
            assert len(checked) == 53
            assert sum(x['bytes'] for x in checked) == 6496285
            assert sum(x['bytes'] for x in checked) + len(imraw) == 6503533
            capture_raw = phase.read(CAPTURE + 'MANIFEST.json')
            assert capture_raw == inner.read('provenance/CAPTURE72_MANIFEST.original.json')
            capture = parse(capture_raw)
            assert capture['status'] == 'CAPTURE_COMPLETE_NOT_REPAIR'
            assert capture['model_forwards_started'] == capture['model_forwards_returned'] == capture['complete_row_receipts'] == 72
            assert capture['parameter_writes'] == capture['training_steps'] == capture['new_candidates'] == 0
            assert capture['heldout_quality_claimed'] is False
            records = {r['name']: r for r in capture['records']}
            assert len(records) == len(capture['records']) == 937
            read_bytes = 0
            for name, r in records.items():
                assert Path(name).name == name
                raw = phase.read(CAPTURE + name)
                assert len(raw) == r['bytes'] and sha(raw) == r['sha256']
                read_bytes += len(raw)
            assert read_bytes == capture['content_bytes'] + records['STARTED.json']['bytes']
            started_raw = phase.read(CAPTURE + 'STARTED.json')
            assert started_raw == inner.read('provenance/CAPTURE72_STARTED.original.json')
            binding = parse(started_raw)['binding']
            assert binding['adapter_sha256'] == CURRENT and binding['candidate_id'] == CANDIDATE
            assert binding['base_id'] == BASE_ID
            assert len(binding['ordered_rows']) == 72
            adapter = phase.read(ORIGINAL + 'bound_original_adapter/candidate_adapter.safetensors')
            assert sha(adapter) == CURRENT
            header_len = struct.unpack_from('<Q', adapter)[0]
            assert 0 < header_len < len(adapter) - 8
            header = parse(adapter[8:8 + header_len])
            factors = {}
            for name, info in header.items():
                if name == '__metadata__':
                    continue
                lo, hi = info['data_offsets']
                assert info['dtype'] == 'F32' and 0 <= lo < hi <= len(adapter) - 8 - header_len
                body = adapter[8 + header_len + lo:8 + header_len + hi]
                factors[name] = {'bytes': len(body), 'shape': info['shape'], 'dtype': 'float32', 'sha256': sha(body)}
            assert factors == binding['factor_words']
            head_raw = inner.read('provenance/HEAD_MANIFEST.original.json')
            head = parse(head_raw)
            assert head['parent_adapter_sha256'] == PARENT and head['latest_adapter_sha256'] == CURRENT
            assert head['base_id'] == BASE_ID and head['latest_factor_words'] == factors
            assert head['parent_anchor_is_actual_F32_norm_reference'] is True
            assert head['effective_BA_real_arithmetic_identity_substituted_for_words'] is False
            index = parse(inner.read('ROW_INDEX.json'))
            assert len(index) == 32
            packed = {k: inner.read('train32_' + k + '.f32le') for k in ('X', 'H', 'PRICE_logits')}
            spec = {'X': ('scorer1_input', [1, 7, 768], 21504), 'H': ('scorer3_input', [1, 7, 768], 21504), 'PRICE_logits': ('price_logits', [1, 7], 28)}
            rows = []
            packed_equal = 0
            source_records = []
            for i in range(72):
                rr = phase.read(CAPTURE + f'{i:03d}_receipt.json')
                r = parse(rr)
                kind = 'PRICE' if i < 32 else 'ACT'
                assert r['index'] == i and r['kind'] == kind and r['batch_rows'] == 1
                assert r['forward_mode'] == 'EVAL_NO_GRAD' and r['historical_pair_grad_mode_replay_claimed'] is False
                assert all(r[k] == binding['ordered_rows'][i][k] for k in ('kind', 'row_id', 'input_id'))
                assert phase.read(CAPTURE + r['tensors']['input_marker_mask']['name']) == bytes([1]) * 7
                assert phase.read(CAPTURE + r['tensors']['input_qtype']['name']) == bytes(8)
                row = {'ordinal': i, 'group': 'PRICE_train32' if i < 32 else 'ACT_protection40', 'row_id': r['row_id'], 'input_id': r['input_id'], 'receipt_sha256': sha(rr), 'taps': {}}
                for key, shape, size in [('scorer1_input', [1, 7, 768], 21504), ('scorer3_input', [1, 7, 768], 21504), ('act2_input', [1, 256], 1024)]:
                    t = r['tensors'][key]
                    assert t['shape'] == shape and t['dtype'] == 'torch.float32' and t['byte_order'] == 'little' and t['bytes'] == size
                    raw = phase.read(CAPTURE + t['name'])
                    assert len(raw) == size and sha(raw) == t['sha256']
                    row['taps'][key] = {'archive_member': CAPTURE + t['name'], 'bytes': size, 'sha256': t['sha256'], 'shape': shape, 'dtype': 'F32_LE', 'numeric_values_decoded_here': False}
                row['taps']['act2_first64'] = {'source_tap': 'act2_input', 'byte_offset': 0, 'bytes': 256, 'columns': list(range(64)), 'byte_slice_sha256': sha(phase.read(CAPTURE + r['tensors']['act2_input']['name'])[:256]), 'not_a_new_activation': True}
                if i < 32:
                    assert rr == inner.read(f'receipts/{i:03d}_receipt.json')
                    ix = index[i]
                    assert ix['index'] == i and all(ix[k] == r[k] for k in ('kind', 'row_id', 'input_id'))
                    for short, (key, shape, size) in spec.items():
                        t = r['tensors'][key]
                        raw = phase.read(CAPTURE + t['name'])
                        assert ix[short] == {'sha256': sha(raw), 'offset': i * size, 'bytes': size}
                        assert packed[short][i * size:(i + 1) * size] == raw
                        packed_equal += 1
                rows.append(row)
                save('selected_sources/capture72_receipts/' + f'{i:03d}_receipt.json', rr)
            for name in ('model.py', 'resident_model.py', 'common.py'):
                raw = inner.read('pinned_sources/' + name)
                source_records.append(save('selected_sources/pinned_sources/' + name, raw))
            for name in ('capture_contract.py', 'runtime_bridge.py', 'storage_and_replay.py'):
                raw = phase.read('frozen_prelaunch/prior_R7_complete/R7_current/source/' + name)
                source_records.append(save('selected_sources/phasea/' + name, raw))
            save('selected_sources/inner/provenance/CAPTURE72_MANIFEST.original.json', capture_raw)
            save('TAP72_WORKLIST_PRIVATE.json', (json.dumps(rows, sort_keys=True, indent=2) + '\n').encode())
            report = {
                'schema': 'hia.pocket4.saved-tap-identity.byte-review.v1',
                'status': 'FULL_ORIGINAL72_BYTES_BOUND_NO_NUMERIC_MODEL_EXECUTION',
                'phasea_archive': {'bytes': len(phase_raw), 'sha256': PHASE_SHA, 'members': 1322, 'scope': 'whole archive SHA; all 937 capture payloads CRC/SHA checked; unrelated PhaseA members not interpreted'},
                'joint_archive': {'bytes': len(joint_raw), 'sha256': JOINT_SHA},
                'inner53': {'sha256': INNER_SHA, 'members': 54, 'payload_files': 53, 'payload_bytes': 6496285, 'all_member_bytes': 6503533, 'all_53_payload_pins_and_manifest_checked': True},
                'capture72': {'manifest_sha256': sha(capture_raw), 'started_sha256': sha(started_raw), 'records_verified': 937, 'payload_bytes_verified': read_bytes, 'declared_content_bytes_excludes_STARTED': True, 'capture_manifest_claims': {k:v for k,v in capture.items() if k != 'records'}},
                'checkpoint_binding': {'adapter_sha256': CURRENT, 'candidate_id': CANDIDATE, 'parent_adapter_sha256': PARENT, 'base_id': BASE_ID, 'six_factor_slices_match_started_and_head_manifest': True, 'factor_words': factors},
                'saved_inputs': {'PRICE_train_rows': 32, 'ACT_protection_rows': 40, 'scorer1_vectors': 504, 'scorer3_vectors': 504, 'act2_vectors': 72, 'act2_full_width': 256, 'act2_adapter_input_width': 64, 'packed_train32_original_slice_matches': packed_equal},
                'sources': source_records,
                'numerical_operations': {'tensor_float_decode': 0, 'moments': 0, 'matrix_rank': 0, 'projection': 0, 'model_forward': 0, 'training': 0, 'candidate_edit': 0},
                'limitations': ['Metadata and byte provenance do not independently reproduce original capture execution.', 'No moment arrays are created or claimed present by this audit.', 'ACT40 is the preselected exposed protection set, not a newly sampled guard distribution.', 'The failed 552 tail replay is not used as the tap producer.', 'Historical480 original tensors are not recovered or numerically evaluated in this audit.'],
            }
            save('TAP_IDENTITY_BYTE_REVIEW.json', (json.dumps(report, sort_keys=True, indent=2) + '\n').encode())
            print(json.dumps({'status': report['status'], 'capture_records_verified': 937, 'capture_bytes': read_bytes, 'packed_train32_matches': packed_equal, 'model_calls': 0}))


if __name__ == '__main__':
    main()
