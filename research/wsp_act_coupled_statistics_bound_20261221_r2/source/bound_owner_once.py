"""Bounded one-child owner for a fixed saved-input mathematical computation."""
from pathlib import Path
import argparse, hashlib, json, os, resource, signal, subprocess, sys, time

EVENT = 'wsp4e1f-act-coupled-statistics-real-bound-20261221-r2'


def need(ok, why):
    if not ok:
        raise RuntimeError(why)


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def identity(path, maximum=4194304):
    p = Path(path)
    before = p.lstat()
    need(p.is_file() and not p.is_symlink() and before.st_size <= maximum, 'PINNED_REGULAR_FILE')
    raw = p.read_bytes()
    after = p.lstat()
    fields = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    need(all(getattr(before, k) == getattr(after, k) for k in fields), 'PIN_CHANGED_DURING_READ')
    return raw, {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def exact(path, pin, maximum=4194304):
    raw, actual = identity(path, maximum)
    need(actual == {k: pin[k] for k in ('bytes', 'sha256')}, 'EXACT_PIN:' + str(path))
    return raw


def write(path, value):
    raw = encode(value)
    need(len(raw) <= 2097152, 'OWNER_FILE_CAP')
    with Path(path).open('xb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())


def lower_limits(cpu, memory):
    for kind, limits in ((resource.RLIMIT_CPU, (cpu, cpu + 1)),
            (resource.RLIMIT_AS, (memory, memory)),
            (resource.RLIMIT_FSIZE, (2097152, 2097152)),
            (resource.RLIMIT_NOFILE, (64, 64))):
        old = resource.getrlimit(kind)
        need(all(a == resource.RLIM_INFINITY or a >= b for a, b in zip(old, limits)), 'INHERITED_LIMIT_TOO_SMALL')
        resource.setrlimit(kind, limits)


def output_usage(root):
    total = count = 0
    for p in root.rglob('*'):
        need(not p.is_symlink(), 'OUTPUT_ALIAS')
        if p.is_file():
            count += 1
            size = p.stat().st_size
            need(size <= 2097152, 'OUTPUT_SINGLE_FILE_LIMIT')
            total += size
    need(total <= 8388608 and count <= 128, 'OUTPUT_TOTAL_LIMIT')
    return {'bytes': total, 'files': count}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--protocol', required=True)
    parser.add_argument('--sha256', required=True)
    args = parser.parse_args()
    started, cpu0 = time.monotonic(), time.process_time()
    os.umask(0o077)
    protocol_path = Path(args.protocol).resolve()
    raw, proto_id = identity(protocol_path, 65536)
    need(proto_id['sha256'] == args.sha256, 'FROZEN_PROTOCOL_IDENTITY')
    plan = json.loads(raw)
    root = protocol_path.parent
    need(plan['event_key'] == EVENT and plan['status'] == 'FROZEN_ROOT_RELEASED', 'ROOT_RELEASE_REQUIRED')
    need(plan['worker_CPU_soft_hard'] == [60, 61] and plan['worker_wall_seconds'] == 90
         and plan['owner_wall_seconds'] == 110 and plan['worker_AS_bytes'] == 268435456,
         'EXACT_RESOURCE_CONTRACT')
    release = json.loads(exact(root / plan['root_release']['path'], plan['root_release'], 65536))
    need(release['approval'] == 'ROOT_APPROVED_FIXED72_ACT_REAL_STATISTICS_BOUND_ONCE'
         and release['event_key'] == EVENT, 'RELEASE_SCOPE')
    claim = root / 'ACT_BOUND_ONCE.claim.json'
    write(claim, {'event_key': EVENT, 'protocol_sha256': args.sha256,
                  'started_unix_ns': time.time_ns(), 'automatic_retry': False})
    actual = root / 'actual'
    actual.mkdir(mode=0o700)
    process = None
    error = None
    final_pin_error = None
    returncode = None
    child_start = None
    rss_max = 0
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    pins = []
    def check_all():
        for pin in plan['source_and_method_pins']:
            exact(root / pin['path'], pin, 1048576)
        exact(Path(plan['python']['path']), plan['python'], 134217728)
        manifest = json.loads(exact(root / plan['input_manifest']['path'], plan['input_manifest'], 1048576))
        total = 0
        for pin in manifest['files']:
            p = Path(pin['path'])
            need(not p.is_absolute() and '..' not in p.parts and p.parts[0] == 'inputs', 'INPUT_RELATIVE')
            exact(root / p, pin, 1048576)
            total += pin['bytes']
        need(total <= 4194304, 'INPUT_TOTAL')
        return {'source_and_method_count': len(plan['source_and_method_pins']),
                'data_file_count': len(manifest['files']), 'data_bytes': total}
    def interrupt(signum, frame):
        raise RuntimeError('OWNER_SIGNAL_' + str(signum))
    previous = {s: signal.signal(s, interrupt) for s in (signal.SIGTERM, signal.SIGINT, signal.SIGXCPU, signal.SIGALRM)}
    signal.setitimer(signal.ITIMER_REAL, max(.001, 109 - (time.monotonic() - started)))
    try:
        pins = check_all()
        write(actual / 'BEFORE_PINS.json', pins)
        write(actual / 'DISPATCH_INTENT.json', {'event_key': EVENT, 'one_child_maximum': 1,
              'model_forwards': 0, 'fixed_saved_input_bound_computation': True})
        argv = [plan['python']['path'], '-I', '-B', str(root / plan['worker_source']),
                '--protocol', str(protocol_path), '--sha256', args.sha256]
        with (actual / 'stdout.bin').open('xb') as out, (actual / 'stderr.bin').open('xb') as err:
            child_start = time.monotonic()
            process = subprocess.Popen(argv, cwd=root, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                start_new_session=True, preexec_fn=lambda: lower_limits(60, 268435456),
                env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8'})
            # The child receives its own reviewed 60/61 limit at fork. Lowering
            # this parent's hard CPU limit before fork would prevent that.
            lower_limits(10, 268435456)
            while process.poll() is None:
                need(time.monotonic() - child_start <= 90, 'WORKER_WALL_90')
                need(time.monotonic() - started <= 105, 'OWNER_COLLECTION_RESERVE')
                output_usage(actual)
                try:
                    for line in Path('/proc/' + str(process.pid) + '/status').read_text().splitlines():
                        if line.startswith('VmRSS:'):
                            rss_max = max(rss_max, int(line.split()[1]) * 1024)
                except FileNotFoundError:
                    pass
                time.sleep(.05)
            returncode = process.wait()
    except BaseException as exc:
        error = {'type': type(exc).__name__, 'message': str(exc)[:1000]}
    finally:
        if process is not None:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            returncode = process.wait()
    reaped_at = time.monotonic()
    child_wall = None if child_start is None else reaped_at - child_start
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    try:
        final_pins = check_all()
        write(actual / 'AFTER_PINS.json', final_pins)
    except BaseException as exc:
        final_pin_error = {'type': type(exc).__name__, 'message': str(exc)[:1000]}
    result_pin = None
    result_status = None
    if (actual / 'worker' / 'RESULT.json').is_file():
        result_raw, result_pin = identity(actual / 'worker' / 'RESULT.json', 2097152)
        result = json.loads(result_raw)
        result_status = result.get('status')
    usage = output_usage(actual)
    passed = (process is not None and returncode == 0 and error is None and final_pin_error is None
              and result_status == 'COMPLETE_FIXED_REAL_SEMANTIC_BOUND'
              and child_wall is not None and child_wall <= 90
              and time.monotonic() - started < 110)
    receipt = {'event_key': EVENT, 'status': 'COMPLETE' if passed else 'FAILED_PRESERVED_NO_RETRY',
        'one_child_started': process is not None, 'exit_code': returncode,
        'child_reaped': process is not None and process.poll() is not None,
        'error': error, 'final_pin_error': final_pin_error, 'result_pin': result_pin,
        'full_reaped_child_CPU_seconds': after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime,
        'launch_to_reaped_wall_seconds': child_wall,
        'worker_wall_acceptance_gate_passed': child_wall is not None and child_wall <= 90,
        'owner_CPU_until_receipt_sample': time.process_time() - cpu0,
        'owner_wall_until_receipt_sample': time.monotonic() - started,
        'sampled_child_peak_RSS_bytes': rss_max,
        'RSS_sampling_not_continuous_bound': True, 'child_AS_limit_bytes': 268435456,
        'output_before_owner_receipt': usage, 'science_retry_allowed': False,
        'model_forwards': 0, 'parameter_writes': 0, 'new_quality_scores': 0,
        'incomplete_bound_counts': None if passed else 'See durable progress; later unrecorded work is UNKNOWN_NOT_ZERO',
        'nested_worker_timing_not_additive': True,
        'unconditional_FP32_factor_claim': False}
    write(actual / 'OWNER_RESULT.json', receipt)
    write(actual / 'OWNER_END.json', {'event_key': EVENT, 'passed': passed,
        'all_outputs_within_cap': output_usage(actual), 'wall_before_final_write': time.monotonic() - started})
    # The 109-second alarm and handler remain active through final receipts.
    signal.setitimer(signal.ITIMER_REAL, 0)
    for s, handler in previous.items():
        signal.signal(s, handler)
    print(json.dumps({'status': receipt['status'], 'child_exit_code': returncode,
                      'result_pin': result_pin, 'error': error}, sort_keys=True))
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
