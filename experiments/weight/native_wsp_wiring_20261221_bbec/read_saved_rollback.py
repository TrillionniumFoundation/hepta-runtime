"""Read retained transaction bytes only; no model, kernel, fitting or DP calls."""
from pathlib import Path
import gzip, hashlib, json, math, resource, struct, time

ROOT = Path('/tmp/bbec3217471b-native-bridge/attempt2')
OUT = Path(__file__).resolve().parent
INPUTS = {}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def read(path):
    path = ROOT / path
    raw = path.read_bytes()
    INPUTS[str(path)] = {'sha256': sha(raw), 'bytes': len(raw)}
    return raw

def document(path):
    return json.loads(read(path))

def head(raw):
    model = json.loads(gzip.decompress(raw))
    n = model['network']
    assert len(n['w2']) == len(n['b2']) == 4
    assert all(len(row) == 48 for row in n['w2'])
    values = [x for row, bias in zip(n['w2'], n['b2']) for x in [*row, bias]]
    assert all(type(x) in (int, float) and math.isfinite(x) for x in values)
    return model, b''.join(struct.pack('<d', x) for x in values)

def main():
    wall, cpu = time.perf_counter(), time.process_time()
    models, raw, heads = [], [], []
    for i in range(3):
        raw.append(read(f'research_owner/generation_{i:04d}.json.gz'))
        model, encoded = head(raw[-1])
        stored = read(f'research_owner/generation_{i:04d}.head')
        assert stored == encoded and len(stored) == 196 * 8
        models.append(model)
        heads.append(stored)
    assert raw[0] == raw[2] and heads[0] == heads[2]
    changed = [i for i in range(196) if heads[0][i*8:i*8+8] != heads[1][i*8:i*8+8]]
    assert changed == [56]
    assert heads[0][147*8:] == heads[1][147*8:] == heads[2][147*8:]
    rest = json.loads(json.dumps(models[1]))
    for row in range(3):
        rest['network']['w2'][row] = models[0]['network']['w2'][row]
        rest['network']['b2'][row] = models[0]['network']['b2'][row]
    assert rest == models[0]
    state = document('research_owner/state.json')
    assert state['generation'] == 2
    assert state['checkpoint_gzip_sha256'] == sha(raw[2])
    assert state['head_sha256'] == sha(heads[2])
    phases = []
    for k, phase in enumerate(('forward', 'rollback')):
        buffers = [read(f'{phase}_patch/after_{i}.bin') for i in range(4)]
        snapshot = buffers[0][32:32+1568]
        expected = buffers[2][32:32+384]
        output = buffers[3][32:32+1568]
        header = buffers[1][32:32+384]
        count = struct.unpack_from('<Q', header, 16)[0]
        request = buffers[1][32:32+384+32*count]
        assert header == expected and snapshot == heads[k] and output == heads[k+1]
        assert struct.unpack_from('<Q', header, 0)[0] == int.from_bytes(b'HQ64PT01', 'little')
        assert struct.unpack_from('<QQQ', header, 256) == (k, k+1, k)
        assert struct.unpack_from('<QQQQQ', header, 8) == (1, 1, 32, 8, 1568)
        assert struct.unpack_from('<QQ', header, 48) == (0, 147)
        record = struct.unpack_from('<QQQQ', request, 384)
        assert record[:2] == (56, 56*8)
        assert struct.pack('<Q', record[2]) == heads[k][56*8:57*8]
        assert struct.pack('<Q', record[3]) == heads[k+1][56*8:57*8]
        lengths = (1568, len(request), 384, 1568)
        assert all(b[:32] == b'\xcc'*32 and b[32+n:] == b'\xcc'*(len(b)-32-n)
                   for b, n in zip(buffers, lengths))
        receipt_raw = read(f'{phase}_patch/CORE_RECEIPT.json')
        receipt = json.loads(receipt_raw)
        assert receipt_raw == read(f'research_owner/generation_{k+1:04d}.receipt.json')
        assert receipt['source_generation'] == k and receipt['target_generation'] == k+1
        assert receipt['source_gzip_sha256'] == sha(raw[k])
        assert receipt['target_gzip_sha256'] == sha(raw[k+1])
        assert receipt['native_input_head_sha256'] == sha(snapshot)
        assert receipt['native_output_head_sha256'] == sha(output)
        assert receipt['native_request_sha256'] == sha(request)
        bindings = {64: state['owner_sha256'], 96: sha(raw[k]), 128: sha(raw[k+1]),
                    160: sha(heads[k]), 192: sha(heads[k+1]),
                    224: receipt['problem_sha256'], 288: receipt['request_sha256'],
                    320: receipt['protocol_sha256'], 352: sha(raw[0])}
        assert all(header[o:o+32] == bytes.fromhex(value) for o, value in bindings.items())
        call = document(f'{phase}_patch/CALL.json')
        assert call['status'] == 0 and call['guards'] is True
        phases.append({'phase': phase, 'source_generation': k, 'target_generation': k+1,
                       'head_bytes': len(output), 'request_bytes': len(request),
                       'request_sha256': sha(request), 'saved_call': call,
                       'all_header_bindings_match': True,
                       'complete_input_and_output_heads_match_generations': True,
                       'surrounding_guard_bytes_match': True,
                       'receipt_same_bytes_as_generation_receipt': True})
    forward = document('RESEARCH_FORWARD_PUBLICATION.json')
    rollback = document('ROLLBACK.json')
    result = document('RESULT.json')
    assert forward['generation'] == 1 and rollback['generation'] == 2
    assert forward['research_atomic_publication'] and rollback['research_atomic_publication']
    assert not forward['production'] and not rollback['production']
    assert not forward['crash_recovery_tested'] and not rollback['crash_recovery_tested']
    assert result['rollback_completed'] and result['full_parent_gzip_restored_exact']
    assert result['production_owner_publications'] == 0
    evidence = {
        'schema': 'hepta.independent.saved-rollback-readback.v1',
        'status': 'PASS', 'scope': 'retained bytes and receipts only; no scientific replay',
        'inputs': INPUTS, 'native_calls': 0, 'actor_calls': 0, 'fit_calls': 0, 'DP_calls': 0,
        'gzip_bytes': [len(x) for x in raw], 'gzip_sha256': [sha(x) for x in raw],
        'head_sha256': [sha(x) for x in heads],
        'layout': {'head_rows': 4, 'weights_per_row': 48, 'biases': 4,
                   'word_dtype': 'little-endian F64', 'head_words': 196,
                   'editable_Q_words': 147, 'preserved_Belief_words': 49,
                   'patch_header_bytes': 384, 'patch_record_bytes': 32},
        'forward_changed_flat_head_coordinates': changed,
        'whole_gzip_exact_restore': True, 'whole_head_exact_restore': True,
        'non_Q_JSON_unchanged': True, 'all_Belief_word_bytes_unchanged': True,
        'final_state': state, 'phases': phases,
        'research_generation_path': [0, 1, 2], 'production_publications': 0,
        'crash_recovery_tested_by_original_run': False,
        'full_actor_activation_version_binding_proven': False,
        'single_native_call_cpu_ns_resolution_warning':
            'Saved calls report cpu_ns=0; this is not evidence of zero compute cost.',
        'cpu_seconds': time.process_time()-cpu, 'wall_seconds': time.perf_counter()-wall,
        'peak_rss_kib': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
    }
    encoded = (json.dumps(evidence, ensure_ascii=False, indent=2, sort_keys=True)+'\n').encode()
    path = OUT / 'ROLLBACK_EVIDENCE_READBACK.json'
    with path.open('xb') as stream:
        stream.write(encoded)
    print(json.dumps({'status': 'PASS', 'path': str(path), 'sha256': sha(encoded),
                      'bytes': len(encoded), 'input_files': len(INPUTS),
                      'cpu_seconds': evidence['cpu_seconds'],
                      'wall_seconds': evidence['wall_seconds'],
                      'native_calls': 0, 'actor_calls': 0, 'fit_calls': 0, 'DP_calls': 0}))

if __name__ == '__main__':
    main()
