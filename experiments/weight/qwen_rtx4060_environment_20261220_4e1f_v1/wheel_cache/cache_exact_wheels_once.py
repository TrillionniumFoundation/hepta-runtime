"""One bounded official-wheel byte-cache event; no installs/framework/model calls."""
import sys
sys.dont_write_bytecode = True
import argparse
import concurrent.futures
import hashlib
import http.client
import json
import os
from pathlib import Path
import resource
import socket
import ssl
import stat
import threading
import time
import urllib.parse
import zipfile


class ContractError(ValueError):
    pass


class RetryableHTTP(OSError):
    pass


def need(ok, message):
    if not ok:
        raise ContractError(message)


def digest_file(path, cap=1073741824):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= cap,
             'REGULAR_SINGLE_LINK_BOUNDED')
        h = hashlib.sha256()
        n = 0
        while True:
            b = os.read(fd, 1048576)
            if not b:
                break
            h.update(b)
            n += len(b)
        after = os.fstat(fd)
        key = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        need(key(before) == key(after) and n == before.st_size, 'STABLE_READ')
        return {'path': str(path), 'bytes': n, 'sha256': h.hexdigest()}
    finally:
        os.close(fd)


def verify(pin):
    actual = digest_file(pin['path'])
    need(all(actual[k] == pin[k] for k in ('bytes', 'sha256')), 'INPUT_PIN:' + pin['path'])
    return actual


def load_pin(pin):
    verify(pin)
    raw = Path(pin['path']).read_bytes()
    need(len(raw) == pin['bytes'] and hashlib.sha256(raw).hexdigest() == pin['sha256'], 'JSON_READ_PIN')
    return json.loads(raw)


def put(path, obj):
    raw = (json.dumps(obj, indent=2, sort_keys=True, allow_nan=False) + '\n').encode()
    need(len(raw) <= 16 * 1024 * 1024, 'RECEIPT_EXTENT')
    with Path(path).open('xb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    return digest_file(path)


def lower(kind, soft, hard):
    current = resource.getrlimit(kind)
    need(all(a == resource.RLIM_INFINITY or b <= a for a, b in zip(current, (soft, hard))),
         'NO_LIMIT_INCREASE')
    resource.setrlimit(kind, (soft, hard))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--protocol', required=True)
    parser.add_argument('--sha256', required=True)
    args = parser.parse_args()
    pp = digest_file(args.protocol, 1048576)
    need(pp['sha256'] == args.sha256, 'PROTOCOL_PIN')
    p = load_pin(pp)
    need(p['event_key'] == 'wsp4e1f-qwen-rtx4060-wheel-cache-20261221-r1', 'FIXED_EVENT')
    need(p['kind'] == 'PUBLIC_OFFICIAL_BYTES_ONLY' and not p['automatic_event_retry'], 'SCOPE')
    need(digest_file(__file__) == p['source_pin'], 'SOURCE_PIN')
    verify(p['python_pin'])
    need(str(Path(sys.executable).resolve()) == p['python_pin']['path'], 'PYTHON_EXECUTABLE')
    need(sys.flags.isolated == sys.flags.dont_write_bytecode == 1, 'ISOLATED_NO_BYTECODE')
    lock = load_pin(p['lock_pin'])
    failure = load_pin(p['original_failure_pin'])
    need(failure['status'] == 'FAILED_NO_RETRY' and failure['error'] == "ValueError('DOWNLOAD_EXIT_2')",
         'ORIGINAL_FAILURE_PRESERVED')
    packages = lock['packages']
    need(len(packages) == len({r['name'] for r in packages}) == 59, 'PACKAGE_COUNT')
    need(sum(r['bytes'] for r in packages) == 3063753364, 'TOTAL_OFFICIAL_BYTES')
    chunk_bytes = p['limits']['segment_bytes']
    need(chunk_bytes == 4194304, 'FIXED_4M_SEGMENTS')
    work = []
    for rec in packages:
        u = urllib.parse.urlsplit(rec['url'])
        need(u.scheme == 'https' and u.port in (None, 443) and not any((u.username, u.password, u.query, u.fragment)),
             'HTTPS_LOCKED_URL')
        allowed = (u.hostname == 'files.pythonhosted.org' and u.path.startswith('/packages/')) or (
            rec['name'] == 'torch' and u.hostname == 'download-r2.pytorch.org' and u.path.startswith('/whl/cu130/'))
        need(allowed, 'OFFICIAL_HOST_AND_PATH')
        name = urllib.parse.unquote(u.path.rsplit('/', 1)[1])
        need(Path(name).name == name and name.endswith('.whl'), 'WHEEL_FILENAME')
        need(type(rec['bytes']) is int and 0 < rec['bytes'] <= 600000000, 'WHEEL_BYTES')
        need(len(rec['sha256']) == 64 and all(x in '0123456789abcdef' for x in rec['sha256']), 'WHEEL_SHA')
        rec['filename'] = name
        for first in range(0, rec['bytes'], chunk_bytes):
            work.append((rec, first, min(first + chunk_bytes, rec['bytes']) - 1))
    need(len(work) == p['segment_count'], 'SEGMENT_COUNT')
    # Start large artifacts first to avoid an idle tail; order is frozen before dispatch.
    work.sort(key=lambda w: (-w[0]['bytes'], w[0]['name'], w[1]))
    root = Path(p['target_root'])
    need(root.is_absolute() and not root.exists() and not root.is_symlink(), 'CREATE_ONLY_ROOT')
    limits = p['limits']
    space = os.statvfs(root.parent)
    need(space.f_bavail * space.f_frsize >= limits['minimum_free_bytes'], 'INITIAL_DISK')
    lower(resource.RLIMIT_CPU, limits['cpu_seconds'], limits['cpu_seconds'] + 1)
    lower(resource.RLIMIT_AS, limits['address_space_bytes'], limits['address_space_bytes'])
    lower(resource.RLIMIT_FSIZE, limits['single_file_bytes'], limits['single_file_bytes'])
    lower(resource.RLIMIT_NOFILE, 128, 128)
    lower(resource.RLIMIT_CORE, 0, 0)
    os.umask(0o077)
    root.mkdir()
    for n in ('segments', 'attempts', 'wheels', 'logs'):
        (root / n).mkdir()
    put(root / 'PROTOCOL.json', p)
    started, cpu_started = time.monotonic(), time.process_time()
    stop, mutex = threading.Event(), threading.Lock()
    counts = dict(requests_started=0, requests_returned=0, completed_segments=0,
                  failed_attempts=0, network_body_bytes=0, wheels_completed=0)
    failures, successful, wheel_rows = [], {}, []
    result = dict(schema='hepta.qwen.rtx4060.wheel_cache.result.v1', accepted=False,
                  event_key=p['event_key'], protocol_pin=pp, scientific_calls=0,
                  installation_calls=0, framework_imports=0, original_failure_untouched=True,
                  source_pin=p['source_pin'], original_failed_download_wall_seconds=failure['wall_seconds'])
    context = ssl.create_default_context()

    def check():
        need(not stop.is_set(), 'CANCELLED_AFTER_FIRST_FAILURE')
        need(time.monotonic() - started <= limits['wall_seconds'], 'EVENT_WALL')
        need(time.process_time() - cpu_started <= limits['cpu_seconds'], 'EVENT_CPU')
        v = os.statvfs(root)
        need(v.f_bavail * v.f_frsize >= limits['minimum_free_bytes_during'], 'LIVE_DISK_RESERVE')

    def on_bytes(n):
        with mutex:
            counts['network_body_bytes'] += n
            need(counts['network_body_bytes'] <= limits['network_body_bytes'], 'NETWORK_BYTE_CAP')

    def task(rec, first, last):
        prefix = rec['name'] + '_' + str(first).zfill(12) + '_' + str(last).zfill(12)
        expected = last - first + 1
        u = urllib.parse.urlsplit(rec['url'])
        for attempt in range(1, 3):
            check()
            began = time.monotonic()
            deadline = min(started + limits['wall_seconds'], began + limits['attempt_wall_seconds'])
            partial = root / 'attempts' / (prefix + f'.a{attempt}.partial')
            outcome = dict(package=rec['name'], range=[first, last], attempt=attempt, accepted=False,
                           wall_at_intent=began-started)
            put(root / 'logs' / (prefix + f'.a{attempt}.intent.json'), outcome)
            with mutex:
                counts['requests_started'] += 1
                need(counts['requests_started'] <= 2 * len(work), 'REQUEST_CAP')
            connection = response = None
            retry = False
            n = 0
            try:
                remaining = lambda: deadline - time.monotonic()
                need(remaining() > 0, 'ATTEMPT_DEADLINE')
                connection = http.client.HTTPSConnection(u.hostname, port=443, context=context,
                    timeout=min(limits['socket_seconds'], remaining()))
                connection.connect()
                sock = connection.sock
                if remaining() <= 0:
                    raise TimeoutError('CONNECT_DEADLINE')
                sock.settimeout(min(limits['socket_seconds'], remaining()))
                connection.request('GET', u.path, headers={'Range': f'bytes={first}-{last}',
                    'Accept-Encoding': 'identity', 'Connection': 'close',
                    'User-Agent': 'Hepta-Qwen-official-wheel-cache/1'})
                if remaining() <= 0:
                    raise TimeoutError('REQUEST_DEADLINE')
                sock.settimeout(min(limits['socket_seconds'], remaining()))
                response = connection.getresponse()
                outcome['status'] = response.status
                outcome['headers'] = {k: response.headers.get(k) for k in (
                    'Content-Length', 'Content-Range', 'Content-Encoding', 'ETag', 'Last-Modified')}
                if response.status in (408, 429, 500, 502, 503, 504):
                    raise RetryableHTTP('HTTP_' + str(response.status))
                if response.status == 206:
                    need(response.headers.get('Content-Range') == f'bytes {first}-{last}/{rec["bytes"]}',
                         'EXACT_RANGE')
                else:
                    need(response.status == 200 and first == 0 and last + 1 == rec['bytes'],
                         'STATUS_OR_UNREQUESTED_FULL_BODY')
                need(response.headers.get('Content-Encoding') in (None, 'identity'), 'IDENTITY_ENCODING')
                length = response.headers.get('Content-Length')
                need(length is not None and length.isdecimal() and int(length) == expected, 'EXACT_LENGTH')
                h = hashlib.sha256()
                with partial.open('xb') as out:
                    while n < expected:
                        check()
                        if remaining() <= 0:
                            raise TimeoutError('ATTEMPT_DEADLINE')
                        sock.settimeout(min(limits['socket_seconds'], remaining()))
                        block = response.read1(min(65536, expected - n))
                        if not block:
                            raise http.client.IncompleteRead(b'', expected - n)
                        n += len(block)
                        on_bytes(len(block))
                        out.write(block)
                        h.update(block)
                    extra = response.read(1)
                    on_bytes(len(extra))
                    need(not extra, 'EXCESS_BODY')
                    out.flush()
                    os.fsync(out.fileno())
                if remaining() <= 0:
                    raise TimeoutError('ATTEMPT_RETURN_AFTER_DEADLINE')
                got = digest_file(partial, chunk_bytes)
                need(got['bytes'] == expected and got['sha256'] == h.hexdigest(), 'SEGMENT_READBACK')
                dest = root / 'segments' / (prefix + '.bin')
                need(not dest.exists(), 'CREATE_ONLY_SEGMENT')
                os.rename(partial, dest)
                got['path'] = str(dest)
                outcome.update(accepted=True, segment=got)
                with mutex:
                    counts['completed_segments'] += 1
                return rec['name'], first, got
            except ssl.SSLCertVerificationError as error:
                outcome.update(error_type=type(error).__name__, error=str(error), retry_scheduled=False)
                raise
            except (TimeoutError, ConnectionError, socket.gaierror, http.client.HTTPException, RetryableHTTP) as error:
                retry = attempt < 2
                outcome.update(error_type=type(error).__name__, error=str(error)[:1500], retry_scheduled=retry)
                if not retry:
                    raise
            except BaseException as error:
                outcome.update(error_type=type(error).__name__, error=str(error)[:1500], retry_scheduled=False)
                raise
            finally:
                if response is not None:
                    response.close()
                if connection is not None:
                    connection.close()
                with mutex:
                    counts['requests_returned'] += 1
                    counts['failed_attempts'] += int(not outcome['accepted'])
                if partial.exists():
                    outcome['retained_partial'] = digest_file(partial, chunk_bytes)
                outcome['wall_seconds'] = time.monotonic() - began
                put(root / 'logs' / (prefix + f'.a{attempt}.outcome.json'), outcome)
            if retry and stop.wait(1.0):
                raise ContractError('CANCELLED_BEFORE_SECOND_ATTEMPT')
        raise ContractError('UNREACHABLE_ATTEMPT_LOOP')

    try:
        put(root / 'BEGIN.json', dict(segment_count=len(work), package_count=len(packages),
            fixed_order='descending official artifact bytes, name, ascending offset',
            actual_limits={str(k): list(resource.getrlimit(k)) for k in (
                resource.RLIMIT_CPU, resource.RLIMIT_AS, resource.RLIMIT_FSIZE, resource.RLIMIT_NOFILE)},
            ssl_version=ssl.OPENSSL_VERSION))
        with concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix='qwen-wheel-byte') as pool:
            futures = {pool.submit(task, *w): w for w in work}
            for future in concurrent.futures.as_completed(futures):
                w = futures[future]
                try:
                    name, offset, pin = future.result()
                    successful[(name, offset)] = pin
                except BaseException as error:
                    failures.append(dict(package=w[0]['name'], range=list(w[1:]),
                        error_type=type(error).__name__, error=str(error)[:1500]))
                    stop.set()
                    for pending in futures:
                        pending.cancel()
        need(not failures and len(successful) == len(work), 'COMPLETE_SEGMENT_SET')
        put(root / 'SEGMENT_MANIFEST.json', {'segments': list(successful.values())})
        for rec in packages:
            check()
            dest = root / 'wheels' / rec['filename']
            partial = dest.with_name(dest.name + '.assembly.partial')
            h = hashlib.sha256()
            n = 0
            with partial.open('xb') as out:
                for first in range(0, rec['bytes'], chunk_bytes):
                    pin = successful[(rec['name'], first)]
                    verify(pin)
                    raw = Path(pin['path']).read_bytes()
                    need(len(raw) == pin['bytes'] and hashlib.sha256(raw).hexdigest() == pin['sha256'], 'SECOND_SEGMENT_READ')
                    n += len(raw)
                    h.update(raw)
                    out.write(raw)
                out.flush()
                os.fsync(out.fileno())
            need(n == rec['bytes'] and h.hexdigest() == rec['sha256'], 'COMPLETE_OFFICIAL_SHA')
            os.rename(partial, dest)
            got = digest_file(dest)
            need(all(got[k] == rec[k] for k in ('bytes', 'sha256')), 'OFFICIAL_WHEEL_READBACK')
            with zipfile.ZipFile(dest) as z:
                entries = z.infolist()
                need(len(entries) <= 200000 and len(entries) == len({x.filename for x in entries}), 'ZIP_ENTRY_SET')
                need(all(not Path(x.filename).is_absolute() and '..' not in Path(x.filename).parts for x in entries), 'ZIP_PATHS')
                metadata = [x for x in entries if x.filename.endswith('.dist-info/METADATA')]
                need(len(metadata) == 1 and metadata[0].file_size <= 1048576, 'ONE_BOUNDED_METADATA')
                raw = z.read(metadata[0])
                need(hashlib.sha256(raw).hexdigest() == rec['metadata_sha256'], 'ORIGINAL_RESOLVED_METADATA')
                zip_info = {'members': len(entries), 'uncompressed_bytes': sum(x.file_size for x in entries),
                            'metadata_sha256': rec['metadata_sha256'], 'full_member_CRC_audit_deferred_to_offline_install': True}
            wheel_rows.append(dict(name=rec['name'], version=rec['version'], pin=got,
                official_url=rec['url'], zip_summary=zip_info))
            counts['wheels_completed'] += 1
            # Only successful segments are removed; full wheel plus manifest recreates them exactly.
            for first in range(0, rec['bytes'], chunk_bytes):
                Path(successful[(rec['name'], first)]['path']).unlink()
        result['wheel_manifest_pin'] = put(root / 'WHEEL_MANIFEST.json', {'files': wheel_rows,
            'package_count': 59, 'total_bytes': 3063753364, 'lock_sha256': p['lock_pin']['sha256'],
            'successful_segment_bytes_reconstructible_from_exact_full_wheels': True})
        check()
        result['accepted'] = True
    except BaseException as error:
        stop.set()
        result.update(error_type=type(error).__name__, error=str(error)[:2000])
    finally:
        stop.set()
        result.update(counts=counts, failures=failures, wall_seconds=time.monotonic()-started,
            CPU_seconds=time.process_time()-cpu_started, peak_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024,
            automatic_event_retry=False, fixed_transport_attempt_maximum=2,
            failed_partials_and_all_attempt_receipts_retained=True)
        try:
            for pin in (pp, p['source_pin'], p['lock_pin'], p['original_failure_pin'], p['python_pin']):
                verify(pin)
            need(result['wall_seconds'] <= limits['wall_seconds'] and result['CPU_seconds'] <= limits['cpu_seconds'], 'FINAL_RESOURCE_GATE')
            need(not any(x in sys.modules for x in ('torch', 'transformers', 'numpy', 'jax', 'safetensors')), 'NO_FRAMEWORK_IMPORT')
            total = sum(x.stat().st_size for x in root.rglob('*') if x.is_file())
            need(total <= limits['directory_bytes'], 'FINAL_DIRECTORY_LIMIT')
            result['retained_directory_bytes'] = total
        except BaseException as error:
            result.update(accepted=False, terminal_error=repr(error))
        pin = put(root / 'CACHE_RESULT.json', result)
        print(json.dumps({'accepted': result['accepted'], 'result': pin, 'counts': counts}), flush=True)
    return 0 if result['accepted'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
