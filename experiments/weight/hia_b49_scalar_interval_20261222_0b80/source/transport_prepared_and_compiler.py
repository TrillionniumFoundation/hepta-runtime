"""Bounded byte-only source copy and sealed-output archive. No target imports."""
import time
START = time.monotonic()
import hashlib
import io
import json
import os
from pathlib import Path
import resource
import signal
import stat
import sys
import zipfile

ROOT = Path('/home/qian-qi/wsp0b80-hia-b49-scalar-interval-v1')
OLD = Path('/home/qian-qi/wsp0b80-hia-joint-safe-filter-v1/compiler')
OUT = ROOT / 'source_transport_once'
KEY = 'wsp0b80-hia-b49-source-copy-and-prepared-archive-once-v1'
read_bytes = written = 0
read_records, write_records, directories = [], [], set()

def need(value, message):
    if not value:
        raise ValueError(message)

def timed_out(signum, frame):
    raise TimeoutError('bounded transport signal %d' % signum)

def identity(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_uid, s.st_gid,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns)

def read_exact(path, pin=None, cap=2 << 20):
    global read_bytes
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
             before.st_uid == os.getuid() and 0 <= before.st_size <= cap,
             'regular owned bounded single-link input')
        need(read_bytes + before.st_size + 1 <= 8 << 20, 'transport read cap')
        read_bytes += before.st_size + 1
        chunks, left = [], before.st_size + 1
        while left:
            part = os.read(fd, min(left, 65536))
            if not part:
                break
            chunks.append(part)
            left -= len(part)
        raw = b''.join(chunks)
        need(len(raw) == before.st_size and identity(before) == identity(os.fstat(fd))
             == identity(Path(path).lstat()), 'stable full read')
        digest = hashlib.sha256(raw).hexdigest()
        if pin is not None:
            need(len(raw) == pin['bytes'] and digest == pin['sha256'], 'exact input identity')
        read_records.append({'path': str(path), 'bytes': len(raw), 'sha256': digest})
        return raw
    finally:
        os.close(fd)

def mkdir_new(path):
    path.mkdir(mode=0o700)
    directories.update((path, path.parent))

def put(path, raw):
    global written
    need(len(raw) <= 1 << 20 and written + len(raw) <= 2 << 20, 'prewrite cap')
    written += len(raw)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    directories.add(path.parent)
    pin = {'path': str(path), 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
    read_exact(path, pin)
    write_records.append(pin)
    return pin

def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()

def sync_dirs():
    need(len(directories) <= 32, 'bounded directory census')
    for path in sorted(directories, key=str):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

def usage():
    r = resource.getrusage(resource.RUSAGE_SELF)
    return {'CPU_seconds': r.ru_utime + r.ru_stime, 'wall_seconds': time.monotonic() - START,
            'peak_RSS_KiB': r.ru_maxrss, 'read_precharged_bytes': read_bytes, 'written_bytes': written}

def main(digest):
    for kind, limits in ((resource.RLIMIT_CPU, (10, 12)), (resource.RLIMIT_AS, (256 << 20, 256 << 20)),
                         (resource.RLIMIT_FSIZE, (1 << 20, 1 << 20)), (resource.RLIMIT_CORE, (0, 0)),
                         (resource.RLIMIT_NOFILE, (64, 64))):
        resource.setrlimit(kind, limits)
    os.sched_setaffinity(0, {0})
    os.setpriority(os.PRIO_PROCESS, 0, 15)
    signal.signal(signal.SIGALRM, timed_out)
    signal.signal(signal.SIGXCPU, timed_out)
    signal.setitimer(signal.ITIMER_REAL, max(0.001, 20 - (time.monotonic() - START)))
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, '-I -S -B')
    need(Path(__file__) == ROOT / 'transport_prepared_and_compiler.py', 'fixed source path')
    raw = read_exact(ROOT / 'TRANSPORT_INPUTS_FROZEN.json', cap=65536)
    need(hashlib.sha256(raw).hexdigest() == digest, 'frozen input manifest')
    p = json.loads(raw)
    need(p['key'] == KEY and p['root'] == str(ROOT) and p['source']['path'] == str(Path(__file__)),
         'fixed identity')
    read_exact(Path(__file__), p['source'], cap=32768)
    need(len(p['compiler']) == 52 and len(p['prepared']) == 82, 'fixed source/output census')
    need(len({r['relative'] for r in p['compiler']}) == 52 and len({r['name'] for r in p['prepared']}) == 82,
         'unique frozen entries')
    compiler, prepared = [], []
    for row in p['compiler']:
        rel = Path(row['relative'])
        need(not rel.is_absolute() and rel.parts and all(x not in ('', '.', '..') for x in rel.parts),
             'safe relative source path')
        need(row['path'] == str(OLD / rel) and row['destination'] == str(ROOT / 'compiler' / rel),
             'fixed compiler roots')
        compiler.append((row, read_exact(row['path'], row)))
    for row in p['prepared']:
        name = row['name']
        need(name and name not in ('.', '..') and '/' not in name and '\\' not in name, 'flat output name')
        need(row['path'] == str(ROOT / 'prepared_inputs' / name), 'fixed prepared root')
        prepared.append((row, read_exact(row['path'], row)))
    names = []
    with os.scandir(ROOT / 'prepared_inputs') as entries:
        for entry in entries:
            need(len(names) < 82 and entry.is_file(follow_symlinks=False), 'exact output inventory')
            names.append(entry.name)
    need(set(names) == {r['name'] for r in p['prepared']}, 'complete prepared output set')
    need(sum(len(b) for _, b in compiler) == 695781 and sum(len(b) for _, b in prepared) == 627581,
         'complete source and prepared byte counts')
    mkdir_new(OUT)
    result = {'schema': 'hepta.b49.byte-transport.v1', 'key': KEY, 'passed': False,
              'native': 0, 'compiler_imports': 0, 'reference_calls': 0, 'BFS_model_LP_DP_PMF': 0,
              'input_manifest_sha256': digest, 'automatic_retry': False}
    try:
        mkdir_new(ROOT / 'compiler')
        made = {ROOT / 'compiler'}
        for row, body in compiler:
            destination = Path(row['destination'])
            parents = list(reversed(destination.parent.parents)) + [destination.parent]
            for parent in parents:
                if parent.is_relative_to(ROOT / 'compiler') and parent not in made:
                    mkdir_new(parent)
                    made.add(parent)
            put(destination, body)
        memory = io.BytesIO()
        with zipfile.ZipFile(memory, 'w', compression=zipfile.ZIP_STORED, allowZip64=False) as archive:
            for row, body in prepared:
                info = zipfile.ZipInfo(row['name'], date_time=(1980, 1, 1, 0, 0, 0))
                info.external_attr = 0o600 << 16
                archive.writestr(info, body)
        archive_raw = memory.getvalue()
        need(len(archive_raw) <= 1 << 20, 'archive prepublication cap')
        with zipfile.ZipFile(io.BytesIO(archive_raw), 'r') as check:
            need(len(check.infolist()) == 82 and check.testzip() is None, 'archive CRC/member census')
            for row, body in prepared:
                need(check.read(row['name']) == body, 'archive member full bytes')
        archive_pin = put(OUT / 'B49_Prepared_Inputs_And_Expected.private.zip', archive_raw)
        result.update(passed=True, compiler_files=52, compiler_bytes=695781,
                      prepared_files=82, prepared_bytes=627581, archive=archive_pin)
    except BaseException as exc:
        result.update(error_type=type(exc).__name__, error=str(exc)[:1024])
    result['usage_before_receipts'] = usage()
    result['writes_before_receipts'] = list(write_records)
    result_pin = put(OUT / 'RESULT.json', encoded(result))
    reads_pin = put(OUT / 'READ_LOG.json', encoded(read_records))
    sync_dirs()
    terminal_pin = put(OUT / 'TERMINAL.json', encoded({'key': KEY, 'passed': result['passed'],
        'result': result_pin, 'read_log': reads_pin, 'usage_after_file_and_directory_fsync': usage(),
        'completed_source_and_output_integrity_only': True, 'requires_H_durable_exit_zero': True}))
    sync_dirs()
    print(json.dumps({'key': KEY, 'passed': result['passed'], 'result': result_pin,
        'terminal': terminal_pin, 'archive': result.get('archive'), 'post_fsync': usage()}, sort_keys=True), flush=True)
    final = usage()
    okay = result['passed'] and final['CPU_seconds'] <= 10 and final['wall_seconds'] <= 20
    signal.setitimer(signal.ITIMER_REAL, 0)
    return 0 if okay else 1

if __name__ == '__main__':
    try:
        need(len(sys.argv) == 2 and len(sys.argv[1]) == 64, 'one manifest digest')
        raise SystemExit(main(sys.argv[1]))
    except SystemExit:
        raise
    except BaseException as exc:
        print(json.dumps({'key': KEY, 'passed': False, 'error_type': type(exc).__name__,
                          'error': str(exc)[:1024], 'usage': usage()}, sort_keys=True), flush=True)
        raise SystemExit(1)
