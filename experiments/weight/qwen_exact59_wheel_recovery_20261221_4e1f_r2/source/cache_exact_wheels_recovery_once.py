"""One independent R2 official-wheel byte cache; no install or model execution.

Read-only reuse of audited R1 segments. A segment exhausting its bounded
transport attempts does not cancel unrelated segments. Identity/resource
failures remain fatal. Original and new payloads and attempt receipts remain.
"""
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


def plain_pin(pin):
    return {k: pin[k] for k in ('path', 'bytes', 'sha256')}


def fixed_work(packages, chunk_bytes):
    need(len(packages) == len({r['name'] for r in packages}) == 59, 'PACKAGE_COUNT')
    need(sum(r['bytes'] for r in packages) == 3063753364, 'TOTAL_OFFICIAL_BYTES')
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
        need(all(len(rec[k]) == 64 and all(x in '0123456789abcdef' for x in rec[k])
                 for k in ('sha256', 'metadata_sha256')), 'WHEEL_SHA')
        rec['filename'] = name
        for first in range(0, rec['bytes'], chunk_bytes):
            work.append((rec, first, min(first + chunk_bytes, rec['bytes']) - 1))
    need(len(work) == 775, 'SEGMENT_COUNT')
    work.sort(key=lambda w: (-w[0]['bytes'], w[0]['name'], w[1]))
    return work


def validate_reuse(audit, old_result, old_protocol, work, old_root):
    need(audit['passed'] is True and audit['original_accepted'] is False and
         audit['all_original_paths_unchanged'] is True, 'AUDIT_PASSED')
    need(old_result['accepted'] is False and old_result['counts']['completed_segments'] == 46 and
         old_result['counts']['requests_started'] == old_result['counts']['requests_returned'] == 63 and
         old_result['counts']['failed_attempts'] == 17 and
         old_result['counts']['network_body_bytes'] == 225323760 and
         old_result['counts']['wheels_completed'] == 0, 'OLD_FAILED_TERMINAL')
    need(old_protocol['target_root'] == str(old_root), 'OLD_ROOT')
    expected = {(r['name'], first): (r, last) for r, first, last in work}
    reused = {}
    for row in audit['reusable_segments']:
        key = (row['package'], row['first'])
        need(key in expected and key not in reused, 'REUSE_UNIQUE_RANGE')
        rec, last = expected[key]
        need(row['last'] == last and row['whole_wheel_sha256'] == rec['sha256'] and
             row['whole_wheel_metadata_sha256'] == rec['metadata_sha256'], 'REUSE_OFFICIAL_IDENTITY')
        prefix = row['package'] + '_' + str(row['first']).zfill(12) + '_' + str(last).zfill(12)
        pin = plain_pin(row['segment_pin'])
        need(pin['path'] == str(old_root / 'segments' / (prefix + '.bin')) and
             pin['bytes'] == last - row['first'] + 1, 'REUSE_PATH_SIZE')
        verify(pin)
        outcome = load_pin(row['outcome_pin'])
        intent = load_pin(row['intent_pin'])
        need(outcome['accepted'] is True and outcome['package'] == row['package'] and
             outcome['range'] == [row['first'], last] and plain_pin(outcome['segment']) == pin,
             'REUSE_OUTCOME')
        need(intent['package'] == row['package'] and intent['range'] == outcome['range'] and
             intent['attempt'] == outcome['attempt'], 'REUSE_INTENT')
        reused[key] = pin
    need(len(reused) == audit['reused_complete_count'] == 46 and
         sum(x['bytes'] for x in reused.values()) == audit['reused_complete_bytes'] == 192937984,
         'REUSE_EXACT_COUNT')
    return reused


def main():
    invocation_started = time.monotonic()
    parser = argparse.ArgumentParser()
    parser.add_argument('--protocol', required=True)
    parser.add_argument('--sha256', required=True)
    args = parser.parse_args()
    pp = digest_file(args.protocol, 1048576)
    need(pp['sha256'] == args.sha256, 'PROTOCOL_PIN')
    p = load_pin(pp)
    need(p['event_key'] == 'wsp4e1f-qwen-rtx4060-wheel-cache-20261221-r2', 'FIXED_EVENT')
    need(p['kind'] == 'PUBLIC_OFFICIAL_BYTES_ONLY' and not p['automatic_event_retry'], 'SCOPE')
    need(p['status'] == 'APPROVED_ONCE', 'ROOT_RELEASE_REQUIRED')
    draft = load_pin(p['draft_pin'])
    need(set(p) == set(draft) and all(p[k] == draft[k] for k in p
         if k not in ('status', 'root_release_pin', 'draft_pin')), 'ONLY_RELEASE_FIELDS_CHANGED')
    need(draft['status'] == 'PREPARED_ONLY' and draft['root_release_pin'] is None and
         draft['draft_pin'] is None, 'ORIGINAL_DRAFT')
    release = load_pin(p['root_release_pin'])
    need(release['event_key'] == p['event_key'] and release['status'] == 'APPROVED_ONCE' and
         release['draft_sha256'] == p['draft_pin']['sha256'], 'EXPLICIT_ROOT_RELEASE')
    need(digest_file(__file__) == p['source_pin'], 'SOURCE_PIN')
    verify(p['python_pin'])
    need(str(Path(sys.executable).resolve()) == p['python_pin']['path'], 'PYTHON_EXECUTABLE')
    need(sys.flags.isolated == sys.flags.dont_write_bytecode == 1, 'ISOLATED_NO_BYTECODE')
    limits = p['limits']
    fixed_limits = dict(address_space_bytes=1073741824, attempt_wall_seconds=180, concurrency=8,
        cpu_seconds=600, directory_bytes=12884901888, http_requests_maximum=1550,
        minimum_free_bytes=8589934592, minimum_free_bytes_during=2147483648,
        network_body_bytes=6127508278, redirects=0, segment_bytes=4194304,
        single_file_bytes=1073741824, socket_seconds=30, transport_attempts_per_segment=3,
        wall_seconds=7200)
    need(limits == fixed_limits, 'FIXED_RESOURCE_AND_TRANSPORT_CONTRACT')
    lower(resource.RLIMIT_CPU, limits['cpu_seconds'], limits['cpu_seconds'] + 1)
    lower(resource.RLIMIT_AS, limits['address_space_bytes'], limits['address_space_bytes'])
    lower(resource.RLIMIT_FSIZE, limits['single_file_bytes'], limits['single_file_bytes'])
    lower(resource.RLIMIT_NOFILE, 128, 128)
    lower(resource.RLIMIT_CORE, 0, 0)
    lock = load_pin(p['lock_pin'])
    failure = load_pin(p['original_failure_pin'])
    need(failure['status'] == 'FAILED_NO_RETRY' and failure['error'] == "ValueError('DOWNLOAD_EXIT_2')",
         'ORIGINAL_PIP_FAILURE_PRESERVED')
    old_protocol = load_pin(p['old_protocol_pin'])
    old_result = load_pin(p['old_result_pin'])
    audit = load_pin(p['recovery_manifest_pin'])
    verify(p['old_source_pin'])
    need(plain_pin(audit['old_cache_result_pin']) == p['old_result_pin'] and
         plain_pin(audit['old_protocol_pin']) == p['old_protocol_pin'] and
         plain_pin(audit['lock_pin']) == p['lock_pin'], 'AUDIT_INPUT_BINDING')
    packages = lock['packages']
    chunk_bytes = limits['segment_bytes']
    work = fixed_work(packages, chunk_bytes)
    reused = validate_reuse(audit, old_result, old_protocol, work, Path(p['old_root']))
    missing = [w for w in work if (w[0]['name'], w[1]) not in reused]
    need(len(missing) == p['new_segment_count'] == 729 and
         len(work) == p['segment_count'] == 775 and p['reused_segment_count'] == 46,
         'EXACT_NEW_AND_BORROWED_RANGES')
    root = Path(p['target_root'])
    need(root.is_absolute() and root != Path(p['old_root']) and not root.exists() and not root.is_symlink(),
         'NEW_CREATE_ONLY_ROOT')
    space = os.statvfs(root.parent)
    need(space.f_bavail * space.f_frsize >= limits['minimum_free_bytes'], 'INITIAL_DISK')
    os.umask(0o077)
    root.mkdir()
    for name in ('segments', 'attempts', 'wheels', 'logs'):
        (root / name).mkdir()
    put(root / 'PROTOCOL.json', p)
    started = invocation_started
    stop, mutex = threading.Event(), threading.Lock()
    counts = dict(requests_started=0, requests_returned=0, http_get_attempted=0,
        completed_new_segments=0, exhausted_transport_segments=0, failed_attempts=0,
        network_body_bytes=0, wheels_completed=0, cancelled_before_dispatch=0)
    reserved_body_bytes = 0
    successful, exhausted, fatal_rows, wheel_rows = dict(reused), [], [], []
    assembled_names = set()
    result = dict(schema='hepta.qwen.rtx4060.wheel_cache.result.v2', accepted=False,
        event_key=p['event_key'], protocol_pin=pp, scientific_calls=0, installation_calls=0,
        framework_imports=0, original_failure_untouched=True, source_pin=p['source_pin'],
        reused_segments=46, reused_bytes=192937984,
        prior_event=dict(pip_wall_seconds=failure['wall_seconds'],
            cache_R1_wall_seconds=old_result['wall_seconds'], cache_R1_CPU_seconds=old_result['CPU_seconds'],
            cache_R1_counts=old_result['counts']),
        counter_scope='new R2 only; requests_started counts admitted transport attempts, not server responses')
    context = ssl.create_default_context()

    def check():
        need(not stop.is_set(), 'CANCELLED_AFTER_FATAL_FAILURE')
        need(time.monotonic() - started <= limits['wall_seconds'], 'EVENT_WALL')
        need(time.process_time() <= limits['cpu_seconds'], 'EVENT_PROCESS_CPU')
        v = os.statvfs(root)
        need(v.f_bavail * v.f_frsize >= limits['minimum_free_bytes_during'], 'LIVE_DISK_RESERVE')

    def bounded_read(response, amount, one):
        nonlocal reserved_body_bytes
        with mutex:
            need(counts['network_body_bytes'] + reserved_body_bytes + amount <= limits['network_body_bytes'],
                 'NETWORK_BYTE_CAP_BEFORE_READ')
            reserved_body_bytes += amount
        block = b''
        try:
            block = response.read1(amount) if one else response.read(amount)
            need(len(block) <= amount, 'HTTP_READ_BOUND')
            return block
        finally:
            with mutex:
                reserved_body_bytes -= amount
                counts['network_body_bytes'] += len(block)

    def task(rec, first, last):
        prefix = rec['name'] + '_' + str(first).zfill(12) + '_' + str(last).zfill(12)
        expected = last - first + 1
        u = urllib.parse.urlsplit(rec['url'])
        for attempt in range(1, limits['transport_attempts_per_segment'] + 1):
            check()
            with mutex:
                need(counts['requests_started'] < limits['http_requests_maximum'], 'REQUEST_CAP')
                counts['requests_started'] += 1
            began = time.monotonic()
            deadline = min(started + limits['wall_seconds'], began + limits['attempt_wall_seconds'])
            partial = root / 'attempts' / (prefix + f'.a{attempt}.partial')
            outcome = dict(package=rec['name'], range=[first, last], attempt=attempt, accepted=False,
                wall_at_intent=began-started, http_get_attempted=False)
            connection = response = None
            retry = False
            n = 0
            try:
                put(root / 'logs' / (prefix + f'.a{attempt}.intent.json'), outcome)
                remaining = lambda: deadline - time.monotonic()
                if remaining() <= 0:
                    raise TimeoutError('ATTEMPT_DEADLINE')
                connection = http.client.HTTPSConnection(u.hostname, port=443, context=context,
                    timeout=min(limits['socket_seconds'], remaining()))
                connection.connect()
                sock = connection.sock
                if remaining() <= 0:
                    raise TimeoutError('CONNECT_DEADLINE')
                sock.settimeout(min(limits['socket_seconds'], remaining()))
                with mutex:
                    counts['http_get_attempted'] += 1
                outcome['http_get_attempted'] = True
                connection.request('GET', u.path, headers={'Range': f'bytes={first}-{last}',
                    'Accept-Encoding': 'identity', 'Connection': 'close',
                    'User-Agent': 'Hepta-Qwen-official-wheel-cache/2'})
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
                        block = bounded_read(response, min(65536, expected - n), True)
                        if not block:
                            raise http.client.IncompleteRead(b'', expected - n)
                        n += len(block)
                        out.write(block)
                        h.update(block)
                    # HTTPResponse may have closed sock after the exact length.
                    # Do not set a socket timeout again before this EOF read.
                    extra = bounded_read(response, 1, False)
                    need(not extra, 'EXCESS_BODY')
                    out.flush()
                    os.fsync(out.fileno())
                if remaining() <= 0:
                    raise TimeoutError('ATTEMPT_RETURN_AFTER_DEADLINE')
                got = digest_file(partial, chunk_bytes)
                need(got['bytes'] == expected and got['sha256'] == h.hexdigest(), 'SEGMENT_READBACK')
                dest = root / 'segments' / (prefix + '.bin')
                need(not dest.exists() and not dest.is_symlink(), 'CREATE_ONLY_SEGMENT')
                os.rename(partial, dest)
                got['path'] = str(dest)
                outcome.update(accepted=True, segment=got)
                with mutex:
                    counts['completed_new_segments'] += 1
                    successful[(rec['name'], first)] = got
                return {'status': 'COMPLETE', 'package': rec['name'], 'first': first}
            except ssl.SSLCertVerificationError as error:
                outcome.update(error_type=type(error).__name__, error=str(error)[:1500], retry_scheduled=False)
                stop.set()
                raise
            except (TimeoutError, ConnectionError, socket.gaierror, http.client.HTTPException, RetryableHTTP) as error:
                retry = attempt < limits['transport_attempts_per_segment']
                outcome.update(error_type=type(error).__name__, error=str(error)[:1500], retry_scheduled=retry)
                if not retry:
                    row = dict(package=rec['name'], range=[first, last], attempts=attempt,
                        error_type=type(error).__name__, error=str(error)[:1500])
                    with mutex:
                        exhausted.append(row)
                        counts['exhausted_transport_segments'] += 1
                    return {'status': 'TRANSPORT_EXHAUSTED', 'package': rec['name'], 'first': first}
            except BaseException as error:
                outcome.update(error_type=type(error).__name__, error=str(error)[:1500], retry_scheduled=False)
                stop.set()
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
                raise ContractError('CANCELLED_BEFORE_NEXT_ATTEMPT')
        raise ContractError('UNREACHABLE_ATTEMPT_LOOP')

    def assemble_available(rec):
        if rec['name'] in assembled_names:
            return
        keys = [(rec['name'], first) for first in range(0, rec['bytes'], chunk_bytes)]
        with mutex:
            if not all(key in successful for key in keys):
                return
            pieces = [successful[key] for key in keys]
        check()
        dest = root / 'wheels' / rec['filename']
        partial = dest.with_name(dest.name + '.assembly.partial')
        put(root / 'logs' / (rec['name'] + '.assembly.intent.json'), {'name': rec['name'], 'segments': pieces})
        h = hashlib.sha256()
        n = 0
        with partial.open('xb') as out:
            for pin in pieces:
                check()
                verify(pin)
                raw = Path(pin['path']).read_bytes()
                need(len(raw) == pin['bytes'] and hashlib.sha256(raw).hexdigest() == pin['sha256'],
                     'SECOND_SEGMENT_READ')
                n += len(raw)
                h.update(raw)
                out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        need(n == rec['bytes'] and h.hexdigest() == rec['sha256'], 'COMPLETE_OFFICIAL_SHA')
        need(not dest.exists() and not dest.is_symlink(), 'CREATE_ONLY_WHEEL')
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
            zip_info = dict(members=len(entries), uncompressed_bytes=sum(x.file_size for x in entries),
                metadata_sha256=rec['metadata_sha256'], full_member_CRC_audit_deferred_to_offline_install=True)
        row = dict(name=rec['name'], version=rec['version'], pin=got, official_url=rec['url'], zip_summary=zip_info)
        put(root / 'logs' / (rec['name'] + '.assembly.complete.json'), row)
        wheel_rows.append(row)
        assembled_names.add(rec['name'])
        counts['wheels_completed'] += 1
        # Neither borrowed R1 segments nor R2 segments are removed or rewritten.

    try:
        put(root / 'BEGIN.json', dict(segment_count=775, borrowed_segments=46, new_segments=729,
            package_count=59, fixed_order='descending official artifact bytes, name, ascending offset',
            max_attempts_per_missing_segment=3, total_attempt_cap=1550,
            not_every_missing_segment_is_promised_three_attempts=True,
            actual_limits={str(k): list(resource.getrlimit(k)) for k in (
                resource.RLIMIT_CPU, resource.RLIMIT_AS, resource.RLIMIT_FSIZE, resource.RLIMIT_NOFILE)},
            ssl_version=ssl.OPENSSL_VERSION, argv=sys.argv, ignore_environment=sys.flags.ignore_environment,
            hash_randomization=sys.flags.hash_randomization))
        by_name = {r['name']: r for r in packages}
        for rec in packages:
            assemble_available(rec)
        with concurrent.futures.ThreadPoolExecutor(max_workers=limits['concurrency'], thread_name_prefix='qwen-wheel-byte') as pool:
            futures = {pool.submit(task, *w): w for w in missing}
            for future in concurrent.futures.as_completed(futures):
                w = futures[future]
                if future.cancelled():
                    counts['cancelled_before_dispatch'] += 1
                    continue
                try:
                    row = future.result()
                    if not stop.is_set() and row['status'] == 'COMPLETE':
                        assemble_available(by_name[row['package']])
                except BaseException as error:
                    fatal_rows.append(dict(package=w[0]['name'], range=list(w[1:]),
                        error_type=type(error).__name__, error=str(error)[:1500]))
                    stop.set()
                    for pending in futures:
                        pending.cancel()
        need(not fatal_rows, 'FATAL_FAILURE_PRESENT')
        for rec in packages:
            assemble_available(rec)
        need(not exhausted and len(successful) == 775 and len(wheel_rows) == 59, 'COMPLETE_OFFICIAL_WHEEL_SET')
        check()
        result['accepted'] = True
    except BaseException as error:
        stop.set()
        result.update(error_type=type(error).__name__, error=str(error)[:2000])
    finally:
        stop.set()
        try:
            result['segment_manifest_pin'] = put(root / 'SEGMENT_MANIFEST.json', {
                'segments': [{'package': k[0], 'first': k[1], 'borrowed_R1': k in reused, 'pin': successful[k]}
                             for k in sorted(successful)], 'borrowed_read_only': True,
                'all_original_and_new_successful_segments_retained': True})
            result['wheel_manifest_pin'] = put(root / 'WHEEL_MANIFEST.json', {
                'files': sorted(wheel_rows, key=lambda r: r['name']), 'complete_package_count': len(wheel_rows),
                'required_package_count': 59, 'required_total_bytes': 3063753364,
                'lock_sha256': p['lock_pin']['sha256'], 'complete_set_before_terminal_recheck': result['accepted']})
            for pin in (pp, p['source_pin'], p['lock_pin'], p['original_failure_pin'], p['python_pin'],
                        p['old_source_pin'], p['old_protocol_pin'], p['old_result_pin'],
                        p['recovery_manifest_pin'], p['draft_pin'], p['root_release_pin']):
                verify(pin)
            for pin in reused.values():
                verify(pin)
            need(reserved_body_bytes == 0, 'NO_UNSETTLED_NETWORK_RESERVATION')
            need(counts['requests_started'] == counts['requests_returned'] <= limits['http_requests_maximum'],
                 'SETTLED_ADMITTED_ATTEMPTS')
            need(counts['network_body_bytes'] <= limits['network_body_bytes'], 'FINAL_NETWORK_CAP')
            need(not any(x in sys.modules for x in ('torch', 'transformers', 'numpy', 'jax', 'safetensors')),
                 'NO_FRAMEWORK_IMPORT')
            total = sum(x.stat().st_size for x in root.rglob('*') if x.is_file())
            need(total + 16 * 1024 * 1024 <= limits['directory_bytes'], 'FINAL_DIRECTORY_LIMIT_WITH_RECEIPT_RESERVE')
            result['retained_directory_bytes_before_result'] = total
        except BaseException as error:
            result.update(accepted=False, terminal_error=repr(error))
        result.update(counts=dict(counts), fatal_failures=fatal_rows,
            transport_exhausted=sorted(exhausted, key=lambda r: (r['package'], r['range'][0])),
            missing_segments=[{'package': rec['name'], 'first': first, 'last': last}
                              for rec, first, last in work if (rec['name'], first) not in successful],
            wall_seconds=time.monotonic()-started, CPU_seconds=time.process_time(),
            peak_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024,
            automatic_event_retry=False, fixed_transport_attempt_maximum=3,
            failed_partials_and_all_attempt_receipts_retained=True,
            all_borrowed_segment_bytes_reverified_at_terminal=True if 'terminal_error' not in result else False)
        if result['wall_seconds'] > limits['wall_seconds'] or result['CPU_seconds'] > limits['cpu_seconds']:
            result.update(accepted=False, resource_acceptance_error='FINAL_PROCESS_CPU_OR_WALL')
        pin = put(root / 'CACHE_RESULT.json', result)
        print(json.dumps({'accepted': result['accepted'], 'result': pin, 'counts': counts}), flush=True)
    return 0 if result['accepted'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
