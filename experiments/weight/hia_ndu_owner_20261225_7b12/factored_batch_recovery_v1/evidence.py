# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read-only complete native state-chain verification; no evaluator replay."""
import json
from pathlib import Path
import sys
BASE = Path(__file__).resolve().parent.parent / 'factored_batch_v2'
sys.path.insert(0, str(BASE))
from contract import *


def read_segment(folder, p, initial_state, case, start_batch, count, total_steps, lease, physical_parameters):
    folder = Path(folder)
    stream = (folder / 'TRACE.private.bin').read_bytes()
    expected_steps = min(count * BATCH, total_steps - start_batch * BATCH)
    assert len(stream) == expected_steps * STATE_BYTES
    previous = initial_state
    position = enters = leaves = 0
    for batch in range(start_batch, start_batch + count):
        intent = json.loads((folder / ('BATCH_%04d_INTENT.json' % batch)).read_bytes())
        row = json.loads((folder / ('BATCH_%04d_RESULT.json' % batch)).read_bytes())
        assert intent['case'] == row['case'] == case
        assert intent['batch'] == row['batch'] == batch
        assert intent['lease'] == lease and intent['input_state'] == pin(previous)
        assert intent['plan'] == pin(p) and intent['native_calls'] == [batch, batch + 1]
        assert intent['physical_parameters'] == physical_parameters
        n = min(BATCH, total_steps - batch * BATCH)
        assert intent['expected_steps'] == n
        body = stream[position * STATE_BYTES:(position + n) * STATE_BYTES]
        final = body[-STATE_BYTES:]
        assert row['native_calls'] == batch + 1
        assert row['logical_steps'] == batch * BATCH + n
        assert row['output'] == pin(final)
        trace = bytearray(TRACE_BYTES)
        head = [MAGIC_TRACE, 2, n, BATCH, case, u(previous, 48), u(final, 48),
                int(u(final, 24) == 2), u(previous, 16), STATE_BYTES, TRACE_HEADER, 0]
        for j, value in enumerate(head): put(trace, j * 8, value)
        trace[96:128] = bytes.fromhex(PROFILE_SHA)
        trace[128:256] = final[128:256]
        trace[256:256 + len(body)] = body
        assert row['trace'] == pin(bytes(trace))
        inv = row['invocation']
        assert inv['status'] == 'returned' and inv['termination_confirmed'] is True
        assert inv['values'] == [n << 16]
        assert inv['artifact'] == lease['artifact'] and inv['generation'] == lease['generation']
        captured = {item['argument']: item['artifact'] for item in inv['buffers']}
        assert captured[6]['sha256'] == pin(final)['sha256']
        assert captured[7]['sha256'] == pin(bytes(trace))['sha256']
        cursor = previous
        for j in range(n):
            if u(cursor, 16) == 2:
                frame = frame_at(u(cursor, 40) - 1)
                if u(cursor, frame) == 0:
                    enters += 1
                    if u(p, node_at(u(cursor, frame + 8))) == 6: leaves += 1
            cursor = body[j * STATE_BYTES:(j + 1) * STATE_BYTES]
            validate_state(p, cursor, allow_done=True)
        previous = final
        position += n
    assert position == expected_steps
    return previous, {'native_batches': count, 'states': position, 'enter_nodes': enters,
                      'terminal_nodes': leaves, 'trace': pin(stream)}


def original_prefix(recovery, frozen, case, p, state):
    item = frozen['prefixes'].get(str(case))
    if item is None:
        return state, {'native_batches': 0, 'states': 0, 'enter_nodes': 0, 'terminal_nodes': 0}
    folder = Path(item['folder'])
    for name, expected in item['files'].items():
        assert pin((folder / name).read_bytes()) == expected, name
    release = json.loads((BASE / item['release_file']).read_bytes())
    assert pin((BASE / item['release_file']).read_bytes()) == item['release_pin']
    assert release['formal_release']['released'] and release['after']['active'] == 0
    lease = json.loads((folder / 'LEASE.json').read_bytes())
    assert lease == release['lease']
    assert (folder / 'INITIAL.private.bin').read_bytes() == state
    prefix, counts = read_segment(folder, p, state, case, 0, item['native_batches'],
                                  frozen['cases'][case]['logical_steps'], lease, frozen['physical_parameters'])
    pending = json.loads((folder / ('BATCH_%04d_INTENT.json' % item['native_batches'])).read_bytes())
    assert pending['input_state'] == pin(prefix)
    assert pending['native_calls'] == [item['native_batches'], item['native_batches'] + 1]
    assert pending['reference_steps_completed'] == counts['states'] + BATCH
    assert not (folder / ('BATCH_%04d_RESULT.json' % item['native_batches'])).exists()
    assert item['failed_final_attempt'] == 'original_pinned_runner_failed_before_child_spawn'
    return prefix, counts
