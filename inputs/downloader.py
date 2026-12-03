import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import threading
import time
import urllib.parse
import urllib.request

PLAN = json.loads(sys.argv[1])
if set(PLAN) != {'schema', 'cache_dir', 'deadline_ns', 'packages'} or PLAN['schema'] != 'hia.locked-crates.download.v1':
    raise ValueError('exact locked archive download plan required')
DEADLINE_NS = int(PLAN['deadline_ns'])
CACHE = Path(PLAN['cache_dir'])
PACKAGES = PLAN['packages']
if not isinstance(PACKAGES, list) or not 0 < len(PACKAGES) <= 360 or not CACHE.is_absolute():
    raise ValueError('bounded private archive list required')
STOP = threading.Event()
FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
DESCRIPTORS = []
PARENTS = []


def need(value, message):
    if not value:
        raise ValueError(message)


def remaining():
    value = (DEADLINE_NS - time.monotonic_ns()) / 1_000_000_000
    if value <= 0:
        raise TimeoutError('shared archive-download deadline expired')
    return value


def identity(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid)


def load_cache():
    need('..' not in CACHE.parts, 'ordinary absolute private cache path required')
    DESCRIPTORS.append(os.open('/', FLAGS | os.O_DIRECTORY))
    for part in CACHE.parts[1:]:
        parent = DESCRIPTORS[-1]
        fd = os.open(part, FLAGS | os.O_DIRECTORY, dir_fd=parent)
        before = os.fstat(fd)
        need(stat.S_ISDIR(before.st_mode), 'cache parent is not a directory')
        DESCRIPTORS.append(fd)
        PARENTS.append((parent, part, fd, identity(before)))
    s = os.fstat(DESCRIPTORS[-1])
    need(s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o700, 'owned private cache mode differs')
    return DESCRIPTORS[-1]


def fence():
    for parent, name, fd, expected in PARENTS:
        need(identity(os.fstat(fd)) == expected
             and identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) == expected,
             'download cache ancestor changed')


def download(package):
    need(set(package) == {'name', 'version', 'checksum'}, 'locked package fields differ')
    name, version, checksum = package['name'], package['version'], package['checksum']
    need(type(name) is str and re.fullmatch(r'[A-Za-z0-9_-]+', name) is not None
         and type(version) is str and re.fullmatch(r'[0-9A-Za-z.+-]+', version) is not None
         and type(checksum) is str and re.fullmatch(r'[0-9a-f]{64}', checksum) is not None,
         'locked package identity invalid')
    if STOP.is_set():
        return {'name': name, 'version': version, 'status': 'NOT_STARTED_AFTER_ERROR'}
    remaining()
    filename = name + '-' + version + '.crate'
    temporary = filename + '.download-part'
    url = 'https://static.crates.io/crates/' + name + '/' + filename
    row = {'name': name, 'version': version, 'checksum': checksum, 'url': url, 'status': 'HOLD'}
    began = time.monotonic()
    fd = None
    try:
        request = urllib.request.Request(url, headers={
            'Accept': 'application/octet-stream', 'Accept-Encoding': 'identity',
            'User-Agent': 'hia-locked-cargo-cache/1'})
        with urllib.request.urlopen(request, timeout=min(30.0, remaining())) as response:
            final = urllib.parse.urlsplit(response.geturl())
            need(response.status == 200 and final.scheme == 'https' and final.hostname == 'static.crates.io'
                 and final.port in (None, 443) and final.username is None and final.password is None,
                 'official crate response origin or status differs')
            need(response.headers.get('Content-Encoding', 'identity') == 'identity',
                 'unexpected encoded crate response')
            declared = response.headers.get('Content-Length')
            if declared is not None:
                need(declared.isdecimal() and 0 < int(declared) <= 64 << 20,
                     'bounded exact crate length required')
                declared = int(declared)
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600, dir_fd=CACHE_FD)
            digest, total = hashlib.sha256(), 0
            while True:
                remaining()
                block = response.read(65536)
                if not block:
                    break
                total += len(block)
                need(total <= 64 << 20, 'crate exceeded fixed complete-byte capture bound')
                digest.update(block)
                view = memoryview(block)
                while view:
                    count = os.write(fd, view)
                    need(count > 0, 'crate write made no progress')
                    view = view[count:]
            need(total > 0 and (declared is None or declared == total)
                 and digest.hexdigest() == checksum, 'complete official crate differs from Cargo.lock')
            os.fchmod(fd, 0o400)
            os.fsync(fd)
            s = os.fstat(fd)
            need(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and s.st_nlink == 1
                 and s.st_size == total and stat.S_IMODE(s.st_mode) == 0o400,
                 'private completed crate identity differs')
            need((s.st_dev, s.st_ino) == (lambda v: (v.st_dev, v.st_ino))(
                os.stat(temporary, dir_fd=CACHE_FD, follow_symlinks=False)),
                'private temporary crate name changed')
            remaining()
            fence()
            os.link(temporary, filename, src_dir_fd=CACHE_FD, dst_dir_fd=CACHE_FD, follow_symlinks=False)
            os.unlink(temporary, dir_fd=CACHE_FD)
            os.fsync(CACHE_FD)
            published = os.stat(filename, dir_fd=CACHE_FD, follow_symlinks=False)
            final_held = os.fstat(fd)
            need((published.st_dev, published.st_ino, published.st_nlink, published.st_size, published.st_mode)
                 == (final_held.st_dev, final_held.st_ino, 1, total, stat.S_IFREG | 0o400),
                 'published crate name does not retain the completed descriptor')
            fence()
            remaining()
            row.update(status='LOCKED_ARCHIVE_COMPLETE', bytes=total, sha256=digest.hexdigest(),
                       elapsed_seconds=time.monotonic()-began)
    except BaseException as error:
        STOP.set()
        row.update(error_type=type(error).__name__, error=str(error),
                   elapsed_seconds=time.monotonic()-began)
    finally:
        if fd is not None:
            os.close(fd)
    print(json.dumps(row, sort_keys=True), flush=True)
    return row


try:
    CACHE_FD = load_cache()
    names = [p.get('name', '') + '-' + p.get('version', '') + '.crate' for p in PACKAGES]
    need(len(names) == len(set(names)), 'duplicate locked download names')
    need(not (set(names) & set(os.listdir(CACHE_FD))), 'download would replace a private cached crate')
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(download, PACKAGES))
    fence()
    remaining()
    need(len(results) == len(PACKAGES)
         and all(r['status'] == 'LOCKED_ARCHIVE_COMPLETE' for r in results),
         'one or more locked official archives did not complete')
    print(json.dumps({'status': 'ALL_LOCKED_ARCHIVES_COMPLETE', 'count': len(results),
                      'bytes': sum(r['bytes'] for r in results)}, sort_keys=True), flush=True)
    remaining()
finally:
    for fd in reversed(DESCRIPTORS):
        os.close(fd)
