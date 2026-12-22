"""One authorized byte/source preparation; no compiler, native library or value solver."""
from pathlib import Path
import hashlib
import json
import os
import resource
import signal
import stat
import sys
import time
import traceback
import types

ROOT = Path(__file__).resolve().parent
KEY = 'wsp0b80-joint-safe-filter-input-preparation-once-v1'
START = time.monotonic_ns()
RESOURCES = dict(cpu_soft=15, cpu_hard=18, python_wall=28, H_wall=30,
    AS_bytes=536870912, MemoryMax_bytes=536870912, metadata_bytes=2097152,
    source_plus_expanded_bytes=268435456, output_bytes=16777216, per_file_bytes=4194304)


def need(ok, message):
    if not ok:
        raise ValueError(message)


def main(protocol_sha):
    resource.setrlimit(resource.RLIMIT_CPU, (15, 18))
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 << 20, 4 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    def timeout(*_):
        raise TimeoutError('preparation wall')
    signal.signal(signal.SIGALRM, timeout); signal.alarm(28)
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    os.setpriority(os.PRIO_PROCESS, 0, 15)
    protocol_path = ROOT / 'PREPARATION_PROTOCOL_FROZEN.json'
    need(protocol_path.stat().st_size <= 65536, 'protocol extent')
    raw = protocol_path.read_bytes()
    need(hashlib.sha256(raw).hexdigest() == protocol_sha, 'frozen preparation protocol')
    p = json.loads(raw)
    need(p['key'] == KEY and p['status'] == 'FROZEN_FOR_SOURCE_AND_INPUT_PREPARATION' and p['preparation_authorized'] is True and p['native_authorized'] is False, 'source-only authority')
    need(p['root'] == str(ROOT) and p['resources'] == RESOURCES, 'exact root and resource contract')
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, 'isolated Python')
    fd = os.open(ROOT / 'PREPARATION_CLAIM.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write((json.dumps(dict(key=KEY, protocol_sha256=protocol_sha, pid=os.getpid(), automatic_retry=False)) + '\n').encode())
        f.flush(); os.fsync(f.fileno())
    # The small I/O helper is pinned before its first execution.
    pin = p['sources']['io']
    need(pin['path'] == str(ROOT / 'prep_io.py') and 0 < pin['bytes'] < 32768, 'exact I/O source path')
    fd = os.open(pin['path'], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        s = os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_size == pin['bytes'], 'regular I/O helper')
        with os.fdopen(fd, 'rb', closefd=False) as f:
            source = f.read(pin['bytes'])
        after = os.fstat(fd)
        fields = lambda v: (v.st_dev, v.st_ino, v.st_size, v.st_mtime_ns, v.st_ctime_ns)
        need(fields(s) == fields(after) and len(source) == pin['bytes'] and hashlib.sha256(source).hexdigest() == pin['sha256'], 'I/O helper exact source')
    finally:
        os.close(fd)
    module = types.ModuleType('prep_io'); module.__file__ = pin['path']; module.__package__ = ''
    sys.modules['prep_io'] = module
    exec(compile(source, pin['path'], 'exec'), module.__dict__)
    io = module.State(ROOT, START, len(raw))
    io.counts['source_bytes'] += len(source); io.counts['source_files'] += 1
    io.reads.append(dict(pin, role='source', observed_inode=list(fields(s))))
    result = dict(schema='hepta.joint-safe-filter.input-preparation.v1', key=KEY,
        passed=False, protocol_sha256=protocol_sha, native_calls=0, new_model_DP_PMF_calls=0)
    try:
        io.read(p['driver'])
        cases = io.load('prepare_cases', p['sources']['case_preparer'])
        result.update(cases.prepare(io, p)); io.budget(); result['passed'] = True
    except BaseException as exc:
        result.update(error=repr(exc), traceback=traceback.format_exc())
    io.obj('INPUT_READ_LOG.json', io.reads)
    result.update(counters=dict(io.counts), written_bytes_before_result=io.written)
    io.obj('RESULT.json', result)
    io.obj('OUTPUT_MANIFEST.json', list(io.files))
    io.fsync_directories()
    print(json.dumps(dict(key=KEY, passed=result['passed'], result_sha256=module.sha((io.out / 'RESULT.json').read_bytes()), output_bytes=io.written, counts=io.counts), sort_keys=True), flush=True)
    r = resource.getrusage(resource.RUSAGE_SELF)
    terminal = dict(post_fsync_post_summary_flush=True, own_CPU_seconds=r.ru_utime+r.ru_stime,
        wall_ns=time.monotonic_ns()-START, peak_RSS_KiB=r.ru_maxrss, output_bytes=io.written)
    terminal['resource_pass'] = terminal['own_CPU_seconds'] <= 15 and terminal['wall_ns'] <= 30_000_000_000 and io.written <= 16 << 20
    print(json.dumps(dict(terminal=terminal), sort_keys=True), flush=True)
    signal.alarm(0)
    return 0 if result['passed'] and terminal['resource_pass'] else 1


if __name__ == '__main__':
    need(len(sys.argv) == 2, 'one frozen protocol hash')
    raise SystemExit(main(sys.argv[1]))
