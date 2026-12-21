"""Completed artifacts only: byte/record framing checks; no products or dot sums."""
from pathlib import Path
import hashlib
import json
import re
import zipfile

B = Path('/workspace/scratch/601614ff46a5/hia_pocket4_tap_followup_v67')
F = B / 'fixed_guard_witness_preparation_v1'
R = Path('/tmp/wsp601614-pocket4-first-act-guard-exact-dots-20261221-v1')
ROOT = Path('/workspace/scratch/601614ff46a5/wsp_root_v63')
OUT = B / 'fixed_guard_actual_closeout'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    OUT.mkdir(mode=0o700, exist_ok=False)
    ready = json.loads((F / 'READY.json').read_bytes())
    process_raw = (R / 'PROCESS_RECEIPT.json').read_bytes()
    process = json.loads(process_raw)
    result_raw = (R / 'scientific/RESULT.json').read_bytes()
    result = json.loads(result_raw)
    assert sha(result_raw) == '35c6be9c54f58868293d3d8c451866411ac5d039bb2cf90f175bfde449aba03a'
    assert process['passed'] is True and process['returncode'] == 0 and process['child_launches'] == 1
    assert process['timed_out'] is False and process['cleanup_signal'] is None and process['input_source_pins_unchanged'] is True
    assert result['status'] == 'COMPLETED_TWO_FIXED_DOTS' and result['fixed_B_cannot_match_parent_selected_four_channel_real_update_on_this_k'] is True
    assert result['counts'] == {'exact_dot_products': 2, 'f32_words_decoded': 2304, 'integer_additions': 1536, 'integer_products': 1536, 'max_accumulator_bits': 298, 'max_product_bits': 294}
    assert len(result['dot_integer_numerators']) == 2 and all(re.fullmatch('[1-9][0-9]*', x) for x in result['dot_integer_numerators'])
    assert result['dot_denominator_power_of_two'] == 298
    payload = {}
    checked = []
    for rec in process['files']:
        raw = (R / rec['path']).read_bytes()
        assert len(raw) == rec['bytes'] and sha(raw) == rec['sha256']
        payload['actual/' + rec['path']] = raw
        checked.append(rec)
    expected = {x['path'] for x in checked} | {'PROCESS_RECEIPT.json'}
    assert {str(p.relative_to(R)) for p in R.rglob('*') if p.is_file()} == expected
    terms = (R / 'scientific/TERMS.bin').read_bytes()
    assert len(terms) == 122880 and sha(terms) == '82b5a5c09368cdb9b1246c6be500855f4f8f27a8426c5dc60929d433a907c004'
    for ordinal in range(1536):
        record = terms[80 * ordinal:80 * (ordinal + 1)]
        assert record[0] == ordinal // 768 and record[1] in (0, 1) and record[2:8] == bytes(6)
        assert any(record[8:]) or record[1] == 0
    for pin in ready['pins']:
        raw = Path(pin['path']).read_bytes()
        assert len(raw) == pin['bytes'] and sha(raw) == pin['sha256']
    payload['actual/PROCESS_RECEIPT.json'] = process_raw
    for p in sorted(F.rglob('*')):
        if p.is_file():
            payload['preparation/' + str(p.relative_to(F))] = p.read_bytes()
    roots = []
    for name, digest in [('V69_Pocket4_Fixed_Guard_Root_Admission.json', 'ef242a9e9379b2ee96ca9daf7bf34783add9080495bb86c8a2d3e1846eba243b'), ('V69_Pocket4_Fixed_Guard_Root_Tool_Originals.json', '5e3cd48e5282067238b0582fdb4dee84ebae076708de9db0adb89d506542b439')]:
        raw = (ROOT / name).read_bytes()
        assert sha(raw) == digest
        payload['root/' + name] = raw
        roots.append({'name': name, 'bytes': len(raw), 'sha256': digest})
    review = {'schema': 'pocket4.fixed-first-act-guard.after-only-byte-review.v1', 'status': 'COMPLETE_ORIGINAL_BYTES_VERIFIED', 'source_input_pins': len(ready['pins']), 'actual_files': len(checked) + 1, 'actual_original_bytes': sum(x['bytes'] for x in checked) + len(process_raw), 'terms_full_bytes': len(terms), 'term_records': 1536, 'term_products_or_dot_sums_recomputed': 0, 'root_originals': roots, 'saved_result_counts': result['counts'], 'saved_parent_cost': {k: process[k] for k in ['child_cpu_measurement', 'child_user_seconds', 'child_system_seconds', 'parent_cpu_ns_before_receipt', 'wall_ns_before_receipt']}, 'new_model_native_rank_or_moment_calls': 0, 'scope': 'Read original positive signs and fixed result; did not independently recompute any arithmetic.'}
    review_raw = (json.dumps(review, sort_keys=True, indent=2) + '\n').encode()
    (OUT / 'ACTUAL_BYTE_REVIEW.json').write_bytes(review_raw)
    payload['after_only/ACTUAL_BYTE_REVIEW.json'] = review_raw
    payload['after_only/close_fixed_guard_after_only.py'] = Path(__file__).read_bytes()
    archive = Path('/tmp/wsp601614-pocket4-tap-audit-v67/Hepta_Pocket4_First_ACT_Guard_Two_Exact_Dots_ACTUAL.private.zip')
    manifest = [{'path': name, 'bytes': len(raw), 'sha256': sha(raw)} for name, raw in sorted(payload.items())]
    with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for name, raw in sorted(payload.items()):
            z.writestr(name, raw)
        z.writestr('PACKAGE_MANIFEST.json', (json.dumps({'files': manifest, 'new_scientific_calls_in_closeout': 0}, indent=2) + '\n').encode())
    with zipfile.ZipFile(archive) as z:
        assert z.testzip() is None
        for rec in manifest:
            raw = z.read(rec['path'])
            assert len(raw) == rec['bytes'] and sha(raw) == rec['sha256']
    final = {'path': str(archive), 'bytes': archive.stat().st_size, 'sha256': sha(archive.read_bytes()), 'members': len(manifest) + 1, 'all_members_CRC_SHA_checked': True, 'new_science': 0}
    (OUT / 'ARCHIVE_BYTE_REVIEW.json').write_text(json.dumps(final, indent=2) + '\n')
    print(json.dumps(final))


if __name__ == '__main__':
    main()
