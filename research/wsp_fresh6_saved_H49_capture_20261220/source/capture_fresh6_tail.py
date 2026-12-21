"""One frozen capture of saved-representation Fresh6 hidden states; no policy edit."""
from pathlib import Path
import ctypes
import gzip
import hashlib
import io
import json
import os
import resource
import signal
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
COUNTS = {'tail_calls_started': 0, 'tail_calls_completed': 0,
          'completed_hidden_evaluations': 0, 'completed_head_evaluations': 0,
          'completed_matmul_expressions': 0, 'public_features_completed': 0,
          'q_belief_logit_words_checked': 0, 'whole_Actor_with_represent_calls': 0,
          'upstream_represent_calls': 0, 'new_value_DP': 0, 'new_occupancy_DP': 0,
          'new_argmax_calls': 0, 'optimizer_calls': 0, 'candidate_edits': 0,
          'backward_calls': 0, 'scientific_random_draws': 0}

def need(ok, why):
    if not ok:
        raise ValueError(why)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(obj):
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()

def read_pin(pin):
    path = Path(pin['path'])
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(before.st_size == pin['bytes'] <= 32 * 1024**2, 'bounded pinned input')
        with os.fdopen(os.dup(fd), 'rb') as f:
            raw = f.read(pin['bytes'] + 1)
        after = os.fstat(fd)
        key = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        need(key(before) == key(after) == key(path.lstat()), 'stable pinned input')
    finally:
        os.close(fd)
    need(len(raw) == pin['bytes'] and sha(raw) == pin['sha256'], 'whole pinned input SHA')
    return raw

def parent_guard():
    expected = int(os.environ['WSP_CAPTURE_EXPECTED_PARENT_PID'])
    need(os.getppid() == expected and expected > 1, 'original owner parent')
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    libc.prctl.restype = ctypes.c_int
    need(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0, 'Linux parent-death SIGKILL')
    need(os.getppid() == expected, 'owner still present after parent-death guard')
    return {'expected_parent_pid': expected, 'parent_death_signal': 'SIGKILL', 'process_group': os.getpgrp()}

def main():
    os.umask(0o077)
    started, cpu_started = time.monotonic(), time.process_time()
    need(len(sys.argv) == 2, 'one protocol SHA argument')
    raw = (ROOT / 'preparation/PROTOCOL_FROZEN.private.json').read_bytes()
    need(sha(raw) == sys.argv[1], 'protocol SHA')
    p = json.loads(raw)
    need(p['event_key'] == 'wsp4e1f-fresh6-saved-tail-capture-20261220-r1', 'one event identity')
    need(p['source_pins']['capture_fresh6_tail.py']['sha256'] == sha(Path(__file__).read_bytes()), 'worker source')
    for pin in p['source_pins'].values():
        read_pin(pin)
    release = json.loads((ROOT / 'preparation/ROOT_RELEASE.json').read_text())
    need(release['authorized'] is True and release['protocol_sha256'] == sha(raw)
         and release['event_key'] == p['event_key'], 'root release for exact capture event')
    parent = parent_guard()
    limits = p['resources']
    resource.setrlimit(resource.RLIMIT_CPU, (limits['worker_CPU_soft_seconds'], limits['worker_CPU_hard_seconds']))
    resource.setrlimit(resource.RLIMIT_AS, (limits['worker_AS_bytes'],) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (limits['single_file_bytes'],) * 2)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    def alarm(*_):
        raise TimeoutError('frozen capture worker wall limit')
    signal.signal(signal.SIGALRM, alarm)
    signal.alarm(limits['worker_wall_seconds'])
    out = ROOT / 'run'
    out.mkdir(mode=0o700)
    saved, total = {}, 0
    def save(name, value, final=False):
        nonlocal total
        reserve = 0 if final else 1024**2
        need('/' not in name and len(value) <= limits['single_file_bytes'], 'bounded flat owned output')
        need(total + len(value) + reserve <= limits['worker_output_bytes'], 'aggregate owned output cap')
        target = out / name
        with target.open('xb') as f:
            f.write(value); f.flush(); os.fsync(f.fileno())
        need(target.read_bytes() == value, 'output byte readback')
        saved[name] = {'bytes': len(value), 'sha256': sha(value)}
        total += len(value)
        return dict(saved[name], name=name)
    def budget():
        need(time.monotonic() - started < limits['worker_wall_seconds'], 'worker wall budget')
        need(time.process_time() - cpu_started < limits['worker_CPU_soft_seconds'], 'worker CPU budget')
        need(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024 <= limits['worker_RSS_bytes'], 'worker RSS budget')
    save('RUN_STARTED.json', canonical({'protocol_sha256': sha(raw), 'counts': COUNTS,
                                       'parent_guard': parent, 'automatic_retry': False}))
    try:
        payload = {name: read_pin(pin) for name, pin in p['inputs'].items()}
        expected = json.loads(payload['numeric_profile'])
        need(set(expected['affinity']).issubset(os.sched_getaffinity(0)), 'original affinity available')
        os.sched_setaffinity(0, set(expected['affinity']))
        for key, value in expected['thread_env'].items():
            need(os.environ.get(key) == value, 'original thread environment')
        sys.path.insert(0, str(ROOT / 'source'))
        import numpy as np
        import scipy
        from scipy.linalg import expm
        from pinned_numeric_profile import RoundingGuard
        from fresh16_profile import observe_profile
        from inherited_capture_helpers import instrument, one_function
        guard = RoundingGuard()
        observed = observe_profile(np, scipy, guard)
        save('OBSERVED_NUMERIC_PROFILE.json', canonical(observed))
        need(observed == expected, 'same frozen numerical profile before tail')
        prior = json.loads(payload['original_fresh6_protocol'])
        need(prior['numeric_profile_pin']['sha256'] == sha(payload['numeric_profile']), 'original Fresh6 profile binding')
        need(sha(payload['model']) == p['model_sha256'] == '57645267cdc92df5504804a9bfde44fe4debc46688fd70a45c58b8c591624156', 'fixed576 full model')
        model = json.loads(gzip.decompress(payload['model']))
        need(model['schema'] == 'joint-policy-v1' and model['public_dimensions'] == 43
             and model['head_dimensions'] == [85, 48, 4], 'original Actor model schema')
        old = one_function(payload['legacy_task'], 'public_features', {'np': np})
        features = one_function(payload['joint_task'], 'public_features', {'np': np, 'legacy_public_features': old})
        Policy, transformed = instrument(payload['joint_deploy'], np, features)
        need(sha(transformed) == p['inherited_transformed_class_sha256'], 'same original qualified AST transformation')
        transformed_pin = save('INSTRUMENTED_ORIGINAL_CLASS.py', transformed)
        actor = object.__new__(Policy)
        actor.network = {name: np.asarray(value) for name, value in model['network'].items()}
        need(actor.network['w1'].shape == (48,85) and actor.network['b1'].shape == (48,)
             and actor.network['w2'].shape == (4,48) and actor.network['b2'].shape == (4,), 'network shapes')
        need(all(x.dtype == np.float64 and np.isfinite(x).all() for x in actor.network.values()), 'finite frozen binary64 parameters')
        hidden = np.empty((55930,49), dtype=np.float64)
        masks = np.empty((55930,6), dtype=bool)
        offsets, world_receipts = [0], []
        for wi, item in enumerate(p['worlds']):
            need(item['world'] == wi, 'original world order')
            data = json.loads(gzip.decompress(payload[item['data_role']]))
            with np.load(io.BytesIO(payload[item['forward_role']]), allow_pickle=False) as z:
                arrays = {k: z[k].copy() for k in z.files}
            n = item['states']
            need(len(data['states']) == len(data['masks']) == n, 'original state extent')
            need(set(arrays) == {'q','belief','logit','mass','bank','actions','legal_masks'}, 'original saved forward schema')
            for key, shape in [('q',(n,6)),('belief',(n,)),('logit',(n,)),('mass',(n,33)),('bank',(n,9))]:
                need(arrays[key].shape == shape and arrays[key].dtype == np.float64
                     and np.isfinite(arrays[key]).all(), 'saved binary64 ' + key)
            need(arrays['actions'].dtype == np.int64 and arrays['actions'].shape == (n,), 'saved action metadata only')
            need(arrays['legal_masks'].dtype == np.bool_ and arrays['legal_masks'].shape == (n,6)
                 and arrays['legal_masks'].tobytes() == np.asarray(data['masks'],dtype=bool).tobytes(), 'original masks identical')
            save(f'WORLD_{wi:03d}_BEFORE.json', canonical({'world': wi, 'states': n, 'counts': COUNTS}))
            begin = COUNTS['tail_calls_completed']
            for si, state in enumerate(data['states']):
                COUNTS['tail_calls_started'] += 1
                need(COUNTS['tail_calls_started'] <= 55930, 'fixed maximum tail calls')
                pub = features(data['public'], state)
                COUNTS['public_features_completed'] += 1
                need(pub.shape == (43,), 'original public43')
                actor.represent = lambda public, s: (arrays['mass'][si], arrays['bank'][si], pub)
                pred = actor.predict(data['public'], state)
                COUNTS['completed_hidden_evaluations'] += 1
                COUNTS['completed_head_evaluations'] += 1
                COUNTS['completed_matmul_expressions'] += 2
                for key, width in [('q',6),('belief',1),('logit',1)]:
                    actual = np.asarray(pred[key], dtype=np.float64)
                    wanted = np.asarray(arrays[key][si], dtype=np.float64)
                    if actual.shape != wanted.shape or actual.tobytes() != wanted.tobytes():
                        save('FIRST_MISMATCH.private.json', canonical({'world': wi, 'state': si, 'key': key,
                            'actual_hex': actual.tobytes().hex(), 'saved_hex': wanted.tobytes().hex(), 'counts': COUNTS}))
                        raise ValueError('SAVED_ORIGINAL_TAIL_WORD_MISMATCH')
                    COUNTS['q_belief_logit_words_checked'] += width
                h = actor._captured_h
                need(h.shape == (48,) and h.dtype == np.float64 and np.isfinite(h).all(), 'captured original H48')
                row = COUNTS['tail_calls_completed']
                hidden[row,:48] = h
                hidden[row,48] = 1.
                masks[row] = arrays['legal_masks'][si]
                COUNTS['tail_calls_completed'] += 1
                guard.check()
                if si % 64 == 0:
                    budget()
            offsets.append(COUNTS['tail_calls_completed'])
            world_receipts.append({'world': wi, 'states': n, 'offset_begin': begin, 'offset_end': offsets[-1],
                                   'data_sha256': p['inputs'][item['data_role']]['sha256'],
                                   'forward_sha256': p['inputs'][item['forward_role']]['sha256'],
                                   'all_saved_output_words_equal': True})
            save(f'WORLD_{wi:03d}_COMPLETE.json', canonical({'world': wi, 'states': n, 'counts': COUNTS}))
            budget()
        need(len(world_receipts) == 128 and COUNTS['tail_calls_completed'] == 55930
             and COUNTS['q_belief_logit_words_checked'] == 447440, 'complete fixed domain')
        need(np.all(hidden[:,48] == 1.), 'H49 exact constant column')
        memory = io.BytesIO()
        np.savez_compressed(memory, H=hidden, masks=masks, world_offsets=np.asarray(offsets, dtype=np.int64))
        hp = save('FRESH6_576_H49.private.npz', memory.getvalue())
        need(observe_profile(np,scipy,guard) == expected, 'same frozen numerical profile at terminal')
        for pin in list(p['inputs'].values()) + list(p['source_pins'].values()):
            read_pin(pin)
        budget()
        result = {'schema': 'wsp.fresh6.saved-representation-tail-capture.v1', 'status': 'COMPLETE',
                  'event_key': p['event_key'], 'protocol_sha256': sha(raw), 'model_sha256': sha(payload['model']),
                  'numeric_profile_sha256': sha(payload['numeric_profile']), 'counts': COUNTS,
                  'H49': hp, 'instrumented_class': transformed_pin, 'worlds': world_receipts,
                  'all_q_belief_logit_words_equal': True, 'quality_admission': False,
                  'scope': 'Exposed128 simulation worlds; new counted hidden/head extraction from saved original mass/bank; not a new policy or value test.',
                  'wall_seconds': time.monotonic()-started, 'CPU_seconds': time.process_time()-cpu_started,
                  'max_RSS_bytes': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024}
        rp = save('RESULT.json', canonical(result))
        save('COMPLETE.json', canonical({'status': 'COMPLETE', 'result': rp, 'automatic_retry': False}), final=True)
        print(json.dumps({'status': 'COMPLETE', 'result': rp, 'H49': hp, 'counts': COUNTS}, sort_keys=True), flush=True)
    except BaseException as error:
        save('FAILURE.json', canonical({'status': 'INCOMPLETE_NO_RETRY', 'error': repr(error), 'counts': COUNTS,
             'attempted_uncompleted_tail_may_include_unobserved_hidden_or_head_arithmetic': COUNTS['tail_calls_started'] != COUNTS['tail_calls_completed'],
             'wall_seconds': time.monotonic()-started, 'CPU_seconds': time.process_time()-cpu_started}), final=True)
        raise
    finally:
        signal.alarm(0)

if __name__ == '__main__':
    main()
