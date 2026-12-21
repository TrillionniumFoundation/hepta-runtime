"""Independent stored-byte and cached-scalar audit; no model parse or norm."""
import ast
import hashlib
import json
import struct
import time
from pathlib import Path
ROOT = Path(__file__).resolve().parent


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def checked(root, pin):
    p = Path(pin['path'])
    if not p.is_absolute():
        p = root/p
    raw = p.read_bytes()
    assert len(raw) == pin['bytes'] and sha(raw) == pin['sha256']
    return raw


def main():
    if not __debug__:
        raise RuntimeError('audit checks required')
    review = json.loads((ROOT/'PROTOCOL_FROZEN.json').read_bytes())
    assert sha(Path(__file__).read_bytes()) == review['checker_sha256']
    base = Path(review['author_root'])
    raw = (base/'PROTOCOL_FROZEN.json').read_bytes()
    assert sha(raw) == review['author_protocol_sha256']
    p = json.loads(raw)
    out = ROOT/'execution_v1'
    out.mkdir()
    cpu, wall = time.process_time(), time.monotonic()
    pins = []
    for item in p['source_files']:
        content = checked(base/'source', item)
        ast.parse(content)
        pins.append(item)
    preparer = next(x for x in p['driver_files'] if x['path'] == 'prepare_actual_inputs_once.py')
    ast.parse(checked(base, preparer))
    external = {k: checked(base, v) for k, v in p['external_inputs'].items()}
    inputs = {v['path']: checked(Path(p['input_root']), v) for v in p['input_files']}
    prepared = json.loads(checked(base, p['host_preparation_result']))
    assert prepared['passed'] is True and prepared['failure'] is None
    assert prepared['work_accounting'] == 'complete_preparation_and_paired_parses'
    assert prepared['counts']['actual_gzip_JSON_parse_intents'] == prepared['counts']['actual_gzip_JSON_parses_returned'] == 2
    assert prepared['counts']['actual_head_words_extracted'] == 392
    manifest = json.loads(inputs['INPUT_MANIFEST.json'])
    assert manifest['case_count'] == 2 and manifest['bias_word_indices'] == [48, 97, 146, 195]
    parameter = external['shared_parameters']
    assert len(parameter) == 686*8
    reference = parameter[490*8:686*8]
    fixed_b = parameter[441*8:490*8]
    assert inputs['ORIGINAL_R196.f64le'] == reference and reference[147*8:] != fixed_b
    assert sha(fixed_b) == manifest['fixed_B49_pin']['sha256']
    assert sha(reference[147*8:]) == manifest['original_R_B49_pin']['sha256']
    assert inputs['case000.head.f64le'] == parameter[:147*8]+fixed_b
    assert inputs['case001.head.f64le'] == external['e6_lift']+fixed_b
    for i in range(147):
        source = external['e6_q147'][i*4:(i+1)*4]
        assert struct.pack('<d', struct.unpack('<f', source)[0]) == external['e6_lift'][i*8:(i+1)*8]
    old = json.loads(external['old_endpoint_result'])
    old_r3 = json.loads(external['old_r3_result'])
    cached = {x['name']: x['full196_distance_squared_exact'] for x in old['endpoint_domain']}
    values = [cached['original_R3_unquantized'], cached['stored_e6_exact_lift']]
    assert old_r3['full_head_distance_coordinates'] == 196 and old_r3['completed'] is True
    assert values[0] == old_r3['full196_parent_distance_squared_exact']
    assert manifest['saved_B49_contribution_exact'] == old_r3['B49_parent_distance_squared_exact']
    cases = []
    for index, case in enumerate(manifest['cases']):
        prefix = 'case%03d' % index
        candidate, header, wire = (inputs[prefix+s] for s in ('.head.f64le', '.header.bin', '.wire.bin'))
        assert candidate[147*8:] == fixed_b and len(candidate) == 196*8
        assert len(header) == 256 and len(wire) == 6528
        rows = b''.join(struct.pack('<Q', i)+reference[i*8:(i+1)*8]+candidate[i*8:(i+1)*8]+bytes(8) for i in range(196))
        artifact = external[case['candidate_artifact_key']]
        commits = [p['functional_specification_sha256'], sha(parameter), sha(reference), sha(artifact), sha(candidate), sha(rows)]
        expected_header = struct.pack('<8Q', int.from_bytes(b'HR4F0001', 'little'), 1, 196, 32, 2048, 16, 2148, 1)
        expected_header += b''.join(bytes.fromhex(x) for x in commits)
        assert header == expected_header and wire == header+rows
        assert case['saved_full196_norm_squared_exact'] == values[index]
        numerator, denominator = map(int, values[index].split('/'))
        assert denominator > 0 and denominator & (denominator-1) == 0
        scalar = numerator << (2148-(denominator.bit_length()-1))
        assert 0 <= scalar < 1 << 2152
        expected = bytearray(2048)
        expected[:80] = struct.pack('<10Q', int.from_bytes(b'R4F_DONE', 'little'), 1, 196, 16, 2148, 1, 66, 196, 1, 4206)
        expected[512:768] = header
        expected[768:1296] = scalar.to_bytes(528, 'little')
        assert bytes(expected) == inputs[prefix+'.expected.bin']
        cases.append(dict(index=index, all196_rows_bound=True, four_bias_slots=[48,97,146,195],
                          fixed_B49_preserved=True, expected2048_bytes_match_cached_scalar=True))
    result = dict(status='PASS_INDEPENDENT_BYTES_AND_CACHED_SCALAR_NOT_NATIVE_ADMISSION',
        author_protocol_sha256=review['author_protocol_sha256'], complete_wire_rows_checked=392,
        existing_F32_to_F64_word_checks=147, old_scalar_serializations_checked=2,
        source_AST_files=4, external_raw_pins_checked=len(external), input_pins_checked=len(inputs),
        actual_gzip_or_JSON_model_reparses=0, actual_head_extractions=0, new_norm_evaluations=0,
        new_native_or_model_calls=0, new_quantizations=0, new_candidates=0, cases=cases,
        source_extraction_binding_inherited_from_pinned_preparation_receipt=True,
        cpu_seconds=time.process_time()-cpu, wall_seconds=time.monotonic()-wall)
    (out/'RESULT.json').write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
