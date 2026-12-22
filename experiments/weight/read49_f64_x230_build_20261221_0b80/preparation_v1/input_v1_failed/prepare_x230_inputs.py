"""Prepare pinned Cargo directory sources only; never invoke a compiler."""
import concurrent.futures, hashlib, io, json, os, resource, signal, ssl, stat
import sys, tarfile, threading, time, tomllib, urllib.parse, urllib.request
from pathlib import Path, PurePosixPath

START = time.monotonic()
MiB = 1024**2
OUT = Path('/home/qian/HeptaWspRead49X230Inputs0b80V1')
CACHE = Path('/home/qian/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f')
COUNTS = {'downloads':0, 'download_bytes':0, 'packages':0, 'vendor_files':0,
          'vendor_bytes':0, 'source_files':0, 'source_bytes':0, 'cargo_calls':0}
DIRECTORIES = {OUT}
DIRECTORY_LOCK = threading.Lock()
CARGO_ANCESTOR_CONFIGS = tuple(
    str(parent / '.cargo' / name)
    for parent in (OUT/'project', OUT, Path('/home/qian'), Path('/home'), Path('/'))
    for name in ('config', 'config.toml'))
RESOURCE_CONTRACT = {'CPU_soft_hard':[60,62], 'AS_bytes':768*MiB,
    'H_memory_max_bytes':768*MiB, 'H_CPU_quota_percent':100, 'H_wall_seconds':300,
    'internal_alarm_seconds':280, 'post_flush_wall_seconds':290,
    'max_download_bytes':64*MiB, 'max_download_concurrency':4,
    'max_vendor_bytes':500*MiB, 'max_vendor_files':30000,
    'max_source_bytes':40*MiB, 'max_source_files':4096, 'max_directories':12000,
    'metadata_file_bytes':4*MiB, 'source_archive_bytes':16*MiB,
    'disk_free_initial_bytes':4*1024**3, 'disk_free_floor_bytes':3*1024**3}

def need(ok, message):
    if not ok:
        raise RuntimeError(message)

def digest(b):
    return hashlib.sha256(b).hexdigest()

def stable(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink)

def read_bound(path, cap):
    path = Path(path)
    need(path.resolve() == path, 'input path symlink')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size <= cap, 'input extent')
        result = bytearray()
        while True:
            b = os.read(fd, min(MiB, cap + 1 - len(result)))
            if not b:
                break
            result.extend(b)
            need(len(result) <= cap, 'input read cap')
        need(stable(os.fstat(fd)) == stable(before) and len(result) == before.st_size,
             'input changed while reading')
        return bytes(result)
    finally:
        os.close(fd)

def write_new(path, body, mode=0o600):
    path = Path(path)
    need(OUT in path.parents and len(body) <= 32 * MiB, 'owned bounded write')
    parents = set()
    parent = path.parent
    while parent != OUT:
        need(OUT in parent.parents, 'directory boundary')
        parents.add(parent)
        need(len(parents) <= 32, 'directory depth bound')
        parent = parent.parent
    with DIRECTORY_LOCK:
        need(len(DIRECTORIES | parents) <= 12000, 'pre-creation directory count bound')
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        need(path.parent.resolve() == path.parent, 'output parent symlink')
        DIRECTORIES.update(parents)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as f:
            f.write(body); f.flush(); os.fsync(f.fileno())
    finally:
        os.close(fd)
    need(read_bound(path, 32 * MiB) == body, 'new file readback')

def save(name, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + chr(10)).encode()
    need(len(raw) <= 4 * MiB, 'metadata cap')
    write_new(OUT / name, raw)
    return {'bytes':len(raw), 'sha256':digest(raw)}

def guard():
    need(time.monotonic() - START < 270, 'preparation wall guard')
    fs = os.statvfs(OUT)
    need(fs.f_bavail * fs.f_frsize >= 3 * 1024**3, 'preparation free-space floor')

def timeout_signal(signum, frame):
    raise RuntimeError('preparation wall timeout')

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        raise RuntimeError('redirect is not in the frozen source contract')

def download_one(row):
    archive = row['archive']
    need(row['source'] == 'official_download', 'download source')
    name = row['name']
    need(archive == name + '-' + row['version'] + '.crate', 'archive spelling')
    url = 'https://static.crates.io/crates/' + urllib.parse.quote(name, safe='-_.') + '/' + urllib.parse.quote(archive, safe='-_.+')
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    request = urllib.request.Request(url, headers={'Accept-Encoding':'identity', 'User-Agent':'Hepta-fixed-Cargo-input/1'})
    cap = row['maximum_archive_bytes']
    need(0 < cap <= 16 * MiB, 'download bound')
    body = bytearray()
    with opener.open(request, timeout=15) as response:
        need(response.status == 200 and response.url == url, 'exact official download response')
        need(response.headers.get('Content-Encoding') in (None, 'identity'), 'transport encoding')
        length = response.headers.get('Content-Length')
        if length is not None:
            need(int(length) <= cap, 'download announced extent')
        while True:
            b = response.read(min(65536, cap + 1 - len(body)))
            if not b:
                break
            body.extend(b)
            need(len(body) <= cap, 'download actual extent')
            need(time.monotonic() - START < 210, 'download wall guard')
    raw = bytes(body)
    need(digest(raw) == row['checksum'], 'official checksum mismatch')
    if row.get('exact_archive_bytes') is not None:
        need(len(raw) == row['exact_archive_bytes'], 'official exact archive size')
    write_new(OUT / 'downloads' / archive, raw)
    return {'archive':archive, 'url':url, 'bytes':len(raw), 'sha256':digest(raw)}

def check_relative(name):
    p = PurePosixPath(name)
    need(name and not p.is_absolute() and '..' not in p.parts and '.' not in p.parts,
         'archive path traversal')
    need(len(p.parts) <= 32 and len(name.encode()) <= 4096 and '\\' not in name, 'archive path spelling')
    return p

def check_cargo_ancestors():
    observations = []
    for name in CARGO_ANCESTOR_CONFIGS:
        try:
            os.lstat(name)
        except FileNotFoundError:
            observations.append({'path':name, 'exists':False, 'body_bytes_read':0})
        else:
            raise RuntimeError('unreviewed ancestor Cargo configuration: ' + name)
    return observations

def extract_source(protocol):
    archive = read_bound(protocol['source_archive']['path'], 16 * MiB)
    need(len(archive) == protocol['source_archive']['bytes'] and digest(archive) == protocol['source_archive']['sha256'],
         'fixed source archive pin')
    original = read_bound(protocol['source_manifest']['path'], MiB)
    need(len(original) == protocol['source_manifest']['bytes'] and digest(original) == protocol['source_manifest']['sha256'],
         'fixed source manifest pin')
    manifest = json.loads(original)
    need(manifest['source_tree'] == protocol['source_tree'] and manifest['source_commit'] == protocol['source_commit'],
         'fixed source tree binding')
    expected = {x['path']:x for x in manifest['selected_files']}
    need(len(expected) == len(manifest['selected_files']) <= 4096, 'source count')
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:xz') as tar:
        for info in tar:
            path = check_relative(info.name)
            need(info.isfile() and not info.issym() and not info.islnk(), 'regular source only')
            need(info.name in expected and info.name not in seen and info.size <= 8 * MiB, 'source inventory')
            row = expected[info.name]
            need(info.size == row['bytes'], 'source header extent')
            need(COUNTS['source_bytes'] + info.size <= 40 * MiB, 'source total cap')
            f = tar.extractfile(info)
            raw = f.read(info.size + 1)
            need(len(raw) == info.size and digest(raw) == row['sha256'], 'source exact bytes')
            need(hashlib.sha1(b'blob ' + str(len(raw)).encode() + bytes([0]) + raw).hexdigest() == row['git_blob'],
                 'source original Git object')
            write_new(OUT / 'project' / str(path), raw, 0o700 if row['mode'] == '100755' else 0o600)
            seen.add(info.name)
            COUNTS['source_files'] += 1; COUNTS['source_bytes'] += len(raw)
            guard()
    need(seen == set(expected), 'complete compact source extraction')
    lock = read_bound(OUT / 'project/Cargo.lock', MiB)
    need(digest(lock) == protocol['cargo_lock_sha256'], 'unchanged Cargo.lock')
    packages = tomllib.loads(lock.decode())['package']
    expected_registry = {(x['name'],x['version']):x['checksum'] for x in packages
                         if str(x.get('source','')).startswith('registry+')}
    declared_registry = {(x['name'],x['version']):x['checksum'] for x in protocol['packages']}
    need(len(expected_registry) == len(declared_registry) == 360
         and declared_registry == expected_registry, 'complete locked registry map')
    write_new(OUT / 'SOURCE_MANIFEST.original.json', original)
    return manifest

def extract_package(row):
    source = CACHE / row['archive'] if row['source'] == 'existing_cache' else OUT / 'downloads' / row['archive']
    raw = read_bound(source, 16 * MiB)
    need(digest(raw) == row['checksum'], 'package checksum before extraction')
    if row.get('exact_archive_bytes') is not None:
        need(len(raw) == row['exact_archive_bytes'], 'package archive size')
    prefix = row['name'] + '-' + row['version']
    checksums = {}
    package_bytes = 0
    seen_headers = set()
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as tar:
        for info in tar:
            path = check_relative(info.name)
            need(info.name not in seen_headers, 'duplicate package path')
            seen_headers.add(info.name)
            need(path.parts[0] == prefix and len(path.parts) > 1, 'package root prefix')
            need(info.isfile() and not info.issym() and not info.islnk(), 'package special/link entry')
            relative = PurePosixPath(*path.parts[1:]).as_posix()
            need(relative != '.cargo-checksum.json', 'package already has checksum')
            need(info.size <= 32 * MiB and package_bytes + info.size <= 64 * MiB, 'package extent')
            need(COUNTS['vendor_files'] < 30000 and COUNTS['vendor_bytes'] + info.size <= 500 * MiB,
                 'vendor aggregate cap')
            f = tar.extractfile(info)
            payload = f.read(info.size + 1)
            need(len(payload) == info.size, 'package body extent')
            checksums[relative] = digest(payload)
            write_new(OUT / 'vendor_registry' / prefix / relative, payload,
                      0o700 if info.mode & 0o111 else 0o600)
            COUNTS['vendor_files'] += 1; COUNTS['vendor_bytes'] += len(payload)
            package_bytes += len(payload)
            guard()
    need('Cargo.toml' in checksums, 'Cargo package manifest missing')
    checksum = (json.dumps({'package':row['checksum'], 'files':checksums}, sort_keys=True, separators=(',',':')) + chr(10)).encode()
    write_new(OUT / 'vendor_registry' / prefix / '.cargo-checksum.json', checksum)
    COUNTS['packages'] += 1
    return {'package':prefix, 'archive_sha256':row['checksum'], 'archive_bytes':len(raw),
            'payload_bytes':package_bytes, 'files':len(checksums),
            'checksum_file':{'bytes':len(checksum), 'sha256':digest(checksum)}}

def main():
    resource.setrlimit(resource.RLIMIT_CPU, (60, 62))
    resource.setrlimit(resource.RLIMIT_AS, (768 * MiB,) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (32 * MiB,) * 2)
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    need(len(sys.argv) == 4 and sys.argv[3] == '--reviewed-input-preparation', 'explicit preparation invocation')
    body = read_bound(sys.argv[1], MiB)
    need(digest(body) == sys.argv[2], 'preparation protocol pin')
    protocol = json.loads(body)
    need(protocol['schema'] == 'wsp.x230-fixed-input-preparation.v1' and protocol['status'] == 'FROZEN'
         and protocol['input_preparation_authorized'] is True and protocol['build_authorized'] is False,
         'preparation-only authorization')
    need(protocol['driver_sha256'] == digest(read_bound(__file__, MiB)), 'preparation source pin')
    need(protocol['resources'] == RESOURCE_CONTRACT, 'literal resource contract')
    need(protocol['cargo_ancestor_configs_required_absent'] == list(CARGO_ANCESTOR_CONFIGS),
         'explicit Cargo configuration boundary')
    need(protocol['output'] == str(OUT) and not os.path.lexists(OUT), 'new input root')
    need(len(protocol['packages']) == 360 and len({x['archive'] for x in protocol['packages']}) == 360,
         'exact lock package count')
    downloads = [x for x in protocol['packages'] if x['source'] == 'official_download']
    need(len(downloads) == 221 and sum(x['source'] == 'existing_cache' for x in protocol['packages']) == 139,
         'frozen cache inventory counts')
    need(sum(x['maximum_archive_bytes'] for x in downloads) <= 64 * MiB, 'reserved download cap')
    fs = os.statvfs('/home/qian')
    need(fs.f_bavail * fs.f_frsize >= 4 * 1024**3, 'initial free space')
    OUT.mkdir(mode=0o700)
    signal.signal(signal.SIGALRM, timeout_signal); signal.alarm(280)
    report = {'completed':False, 'compilation_or_model_calls':0, 'automatic_retry':False,
              'protocol_sha256':digest(body), 'download_counts_scope':'successfully saved complete archives; failed transfer byte count is not inferred'}
    code = 1
    try:
        report['cargo_ancestor_config_observations_before'] = check_cargo_ancestors()
        extract_source(protocol)
        report['cargo_ancestor_config_observations_after_source'] = check_cargo_ancestors()
        results = []
        # Four at a time. A failed batch prevents admission of later batches.
        # Already admitted sibling transfers finish or fail under their timeout.
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            for start in range(0, len(downloads), 4):
                batch = downloads[start:start+4]
                futures = [(x, pool.submit(download_one, x)) for x in batch]
                failures = []
                for row, future in futures:
                    try:
                        result = future.result(timeout=60); results.append(result)
                        COUNTS['downloads'] += 1; COUNTS['download_bytes'] += result['bytes']
                        need(COUNTS['download_bytes'] <= 64 * MiB, 'actual complete-download aggregate')
                    except Exception as exc:
                        failures.append({'archive':row['archive'], 'type':type(exc).__name__, 'message':str(exc)[:512]})
                if failures:
                    report['download_failures'] = failures
                    raise RuntimeError('frozen official download batch failed; later batches not started')
                guard()
        download_pin = save('DOWNLOAD_RECEIPTS.json', sorted(results,key=lambda x:x['archive']))
        packages = [extract_package(x) for x in protocol['packages']]
        package_pin = save('VENDOR_PACKAGE_MANIFEST.json', packages)
        config = ('[net]' + chr(10) + 'offline = true' + chr(10) +
                  '[source.crates-io]' + chr(10) + 'replace-with = "wsp-pinned"' + chr(10) +
                  '[source.wsp-pinned]' + chr(10) + 'directory = "' + str(OUT/'vendor_registry') + '"' + chr(10)).encode()
        write_new(OUT / 'cargo_home/config.toml', config)
        report['cargo_ancestor_config_observations_after'] = check_cargo_ancestors()
        # These are this event's verified temporary archive copies only.
        for x in results:
            file = OUT / 'downloads' / x['archive']
            need(digest(read_bound(file, 16*MiB)) == x['sha256'], 'download cleanup identity')
            file.unlink()
        report.update(completed=True, downloads=download_pin, vendor_packages=package_pin,
                      cargo_config={'bytes':len(config),'sha256':digest(config)},
                      source_archive=protocol['source_archive'], source_manifest=protocol['source_manifest'])
        code = 0
    except BaseException as exc:
        report['error'] = {'type':type(exc).__name__, 'message':str(exc)[:1024]}
    report.update(counts=dict(COUNTS), cpu_seconds_before_receipt=resource.getrusage(resource.RUSAGE_SELF).ru_utime + resource.getrusage(resource.RUSAGE_SELF).ru_stime,
                  wall_seconds_before_receipt=time.monotonic()-START)
    receipt = save('RESULT.json',report)
    for directory in sorted(DIRECTORIES, key=lambda p: (-len(p.parts), str(p))):
        fd = os.open(directory, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    terminal = {'result':receipt, 'completed':report['completed'], 'post_tree_fsync':True,
                'counts':COUNTS, 'wall_seconds':time.monotonic()-START,
                'cpu_seconds':sum(resource.getrusage(resource.RUSAGE_SELF)[:2]),
                'max_rss_KiB':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
    print(json.dumps(terminal,sort_keys=True));sys.stdout.flush()
    need(time.monotonic()-START < 290 and sum(resource.getrusage(resource.RUSAGE_SELF)[:2]) < 60,
         'post-fsync preparation resource gate')
    signal.alarm(0)
    return code

if __name__ == '__main__':
    sys.exit(main())
