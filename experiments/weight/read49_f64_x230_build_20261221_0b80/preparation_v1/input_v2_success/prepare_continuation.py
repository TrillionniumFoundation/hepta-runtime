"""Verify a failed owned input tree and add only its missing locked payloads.

No download, Cargo, compiler, model, original-record replacement or deletion.
The earlier failed event remains failed; this is a separately reviewed event.
"""
import hashlib, io, json, os, resource, signal, stat, sys, tarfile, time, tomllib
from pathlib import Path, PurePosixPath

START = time.monotonic()
MiB = 1024**2
BASE = Path('/home/qian/HeptaWspRead49X230Inputs0b80V1')
VENDOR = BASE / 'vendor_registry'
OUT = Path('/home/qian/HeptaWspRead49X230InputContinuation0b80V2')
CACHE = Path('/home/qian/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f')
WINDOWS_ARCHIVE = 'windows-0.62.2.crate'
WINDOWS_SHA = '527fadee13e0c05939a6a05d5bd6eec6cd2e3dbd648b9f8e447c6518133d8580'
WINDOWS_EXTENT = 114212919
RESOURCE_CONTRACT = {
    'CPU_soft_hard':[60,62], 'AS_bytes':768*MiB,
    'H_memory_max_bytes':768*MiB, 'H_CPU_quota_percent':100, 'H_wall_seconds':300,
    'internal_alarm_seconds':280, 'post_flush_wall_seconds':290,
    'max_new_download_bytes':0, 'max_compressed_archive_read_bytes':96*MiB,
    'max_vendor_bytes':500*MiB, 'max_vendor_payload_files':30000,
    'max_source_bytes':40*MiB, 'max_source_files':4096,
    'max_directories':12000, 'max_depth':32, 'max_member_bytes':32*MiB,
    'default_package_bytes':64*MiB, 'windows_exact_package_bytes':WINDOWS_EXTENT,
    'metadata_file_bytes':4*MiB, 'metadata_total_bytes':16*MiB,
    'disk_free_initial_bytes':3840*MiB, 'disk_free_floor_bytes':3*1024**3,
    'disk_free_complete_bytes':3584*MiB,
}
COUNTS = {
    'archive_passes':0, 'compressed_archive_read_bytes':0,
    'source_files_verified':0, 'source_bytes_verified':0,
    'existing_payload_files_verified':0, 'existing_payload_bytes_verified':0,
    'existing_checksum_files_verified':0, 'new_payload_files':0,
    'new_payload_bytes':0, 'new_checksum_files':0, 'final_vendor_files_verified':0,
    'final_vendor_bytes_verified':0, 'network_attempts':0, 'subprocess_attempts':0,
    'cargo_calls':0, 'compiler_calls':0, 'model_calls':0,
}
TOUCHED_DIRS = set()
METADATA_BYTES = 0
DIRECTORY_COUNT = 0

def need(ok, message):
    if not ok:
        raise RuntimeError(message)

def digest(body):
    return hashlib.sha256(body).hexdigest()

def stable(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size,
            st.st_mtime_ns, st.st_ctime_ns, st.st_nlink, st.st_uid, st.st_gid)

def read_bound(path, cap, expected_mode=None):
    path = Path(path)
    need(path.resolve() == path, 'read path symlink')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
             and 0 <= before.st_size <= cap, 'regular single-link input extent')
        if expected_mode is not None:
            need(stat.S_IMODE(before.st_mode) == expected_mode and before.st_uid == os.geteuid(),
                 'owned payload mode/owner')
        result = bytearray()
        while True:
            part = os.read(fd, min(65536, cap + 1 - len(result)))
            if not part:
                break
            result.extend(part)
            need(len(result) <= cap, 'read cap')
        need(stable(os.fstat(fd)) == stable(before) and len(result) == before.st_size,
             'input changed while reading')
        return bytes(result)
    finally:
        os.close(fd)

def read_pin(row, cap):
    body = read_bound(row['path'], cap)
    need(len(body) == row['bytes'] and digest(body) == row['sha256'], 'fixed input identity')
    return body

def original_record_check(protocol):
    saved = {}
    for name, row in protocol['original_records'].items():
        saved[name] = read_pin(row, MiB)
    old = json.loads(saved['result'])
    need(old['completed'] is False and old['error'] == {'type':'RuntimeError','message':'package extent'}
         and old['counts']['packages'] == 325 and old['counts']['downloads'] == 221
         and old['counts']['cargo_calls'] == 0, 'original failed event preserved')
    call = json.loads(saved['durable_status'])
    status = json.loads(next(x['text'] for x in call['content'] if x['type'] == 'text'))
    need(status['job_id'] == '1a29cee7918-d253-8fbc' and status['state'] == 'failed'
         and status['exit_code'] == 1 and status['output_durable'] is True
         and status['output_complete'] is True and status['terminal_publication_confirmed'] is True,
         'original durable failed identity')
    launch_call = json.loads(saved['launch'])
    launch = json.loads(next(x['text'] for x in launch_call['content'] if x['type'] == 'text'))
    need(launch['job']['id'] == status['job_id']
         and launch['job']['idempotency_key'] == 'wsp0b80-x230-fixed-input-preparation-reviewed-once-v1'
         and launch['job']['request_digest'] == '4314a5329e9a3e71dc75f752eda9a27c226f391297f44fb2b39277b97e892162',
         'original failed request identity')
    downloads = json.loads(saved['downloads'])
    need(len(downloads) == 221 and len({x['archive'] for x in downloads}) == 221
         and sum(x['bytes'] for x in downloads) == 40799857, 'original complete downloads')
    return saved

def no_ancestor_configs():
    roots = (BASE/'project', BASE, Path('/home/qian'), Path('/home'), Path('/'))
    observations = []
    for root in roots:
        for name in ('config', 'config.toml'):
            path = root / '.cargo' / name
            need(not os.path.lexists(path), 'unreviewed Cargo ancestor configuration')
            observations.append({'path':str(path), 'exists':False, 'body_bytes_read':0})
    return observations

def safe_relative(name):
    p = PurePosixPath(name)
    need(name and not p.is_absolute() and '..' not in p.parts and '.' not in p.parts
         and len(p.parts) <= 32 and len(name.encode()) <= 4096 and '\\' not in name,
         'bounded relative archive path')
    return p

def guard():
    need(time.monotonic() - START < 270, 'continuation wall guard')
    fs = os.statvfs(BASE)
    need(fs.f_bavail * fs.f_frsize >= RESOURCE_CONTRACT['disk_free_floor_bytes'],
         'continuation free-space floor')

def inventory_names(root, file_cap):
    result = set()
    directories = 1
    need(root.resolve() == root, 'inventory root symlink')
    def visit(fd, prefix, depth):
        nonlocal directories
        need(depth <= 32, 'inventory depth cap')
        with os.scandir(fd) as entries:
            for entry in entries:
                relative = prefix + entry.name
                need(len(relative.encode()) <= 4096, 'inventory path cap')
                st = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    directories += 1
                    need(directories <= 12000 and depth < 32, 'directory inventory cap')
                    child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                    try:
                        visit(child, relative+'/', depth+1)
                    finally:
                        os.close(child)
                else:
                    need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1
                         and len(result) < file_cap, 'file inventory cap/type')
                    result.add(relative)
                guard()
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        visit(fd, '', 0)
    finally:
        os.close(fd)
    return result, directories

def source_check(protocol, old_protocol):
    raw = read_pin(protocol['source_manifest'], MiB)
    manifest = json.loads(raw)
    need(manifest['source_commit'] == old_protocol['source_commit']
         and manifest['source_tree'] == old_protocol['source_tree'], 'source commit/tree')
    expected = {}
    total = 0
    for row in manifest['selected_files']:
        name = row['path']; safe_relative(name)
        need(name not in expected and len(expected) < 4096 and row['bytes'] <= 8*MiB, 'source inventory')
        mode = 0o700 if row['mode'] == '100755' else 0o600
        body = read_bound(BASE/'project'/name, 8*MiB, mode)
        need(len(body) == row['bytes'] and digest(body) == row['sha256'], 'source bytes')
        need(hashlib.sha1(b'blob '+str(len(body)).encode()+bytes([0])+body).hexdigest() == row['git_blob'],
             'source original Git identity')
        total += len(body); need(total <= 40*MiB, 'source aggregate')
        expected[name] = row
        COUNTS['source_files_verified'] += 1; COUNTS['source_bytes_verified'] += len(body)
        guard()
    actual, dirs = inventory_names(BASE/'project', 4096)
    need(actual == set(expected) and len(expected) == 1137 and total == 27382626, 'complete source inventory')
    lock = read_bound(BASE/'project/Cargo.lock', MiB)
    need(digest(lock) == old_protocol['cargo_lock_sha256'], 'original lockfile')
    locked = {(x['name'],x['version']):x['checksum'] for x in tomllib.loads(lock.decode())['package']
              if str(x.get('source','')).startswith('registry+')}
    declared = {(x['name'],x['version']):x['checksum'] for x in old_protocol['packages']}
    need(locked == declared and len(locked) == len(old_protocol['packages']) == 360, 'full locked registry map')
    return {'files':len(expected), 'bytes':total, 'directories':dirs,
            'manifest':{k:protocol['source_manifest'][k] for k in ('bytes','sha256')}}

def archive_bytes(row):
    need(row['archive'] == row['name']+'-'+row['version']+'.crate', 'archive spelling')
    need(row['source'] in ('existing_cache','official_download'), 'original archive source')
    path = (CACHE if row['source'] == 'existing_cache' else BASE/'downloads')/row['archive']
    announced = path.lstat().st_size
    need(0 <= announced <= 16*MiB
         and COUNTS['compressed_archive_read_bytes'] + announced <= 96*MiB, 'pre-read compressed archive budget')
    body = read_bound(path, announced)
    need(digest(body) == row['checksum'], 'locked archive checksum')
    if row.get('exact_archive_bytes') is not None:
        need(len(body) == row['exact_archive_bytes'], 'original exact archive extent')
    COUNTS['archive_passes'] += 1
    COUNTS['compressed_archive_read_bytes'] += len(body)
    need(COUNTS['compressed_archive_read_bytes'] <= 96*MiB, 'total compressed archive read cap')
    return body

def package_items(row, raw):
    prefix = row['name']+'-'+row['version']
    special = row['archive'] == WINDOWS_ARCHIVE
    need(not special or row['checksum'] == WINDOWS_SHA, 'only exact windows archive has special extent')
    cap = WINDOWS_EXTENT if special else 64*MiB
    seen = set(); total = 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r|gz') as tar:
        for item in tar:
            path = safe_relative(item.name)
            need(item.name not in seen and len(seen) < 30000, 'unique bounded package headers')
            seen.add(item.name)
            need(path.parts[0] == prefix and len(path.parts) > 1 and item.isfile()
                 and not item.issym() and not item.islnk(), 'regular package root member')
            name = PurePosixPath(*path.parts[1:]).as_posix()
            need(name != '.cargo-checksum.json', 'archive checksum file forbidden')
            need(0 <= item.size <= 32*MiB and total + item.size <= cap, 'locked package extent')
            total += item.size
            f = tar.extractfile(item)
            try:
                payload = f.read(item.size+1)
            finally:
                f.close()
            need(len(payload) == item.size, 'exact member body extent')
            yield name, payload, (0o700 if item.mode & 0o111 else 0o600)
            guard()
    need(not special or (total == WINDOWS_EXTENT and len(seen) == 701), 'exact windows expanded identity')

def optional_existing(path, cap, mode):
    try:
        os.lstat(path)
    except FileNotFoundError:
        return None
    return read_bound(path, cap, mode)

def compare_archives_before_write(old_protocol):
    expected = {}; existing = {}; missing = {}; packages = []; checksum_bodies = {}
    total = 0; payload_files = 0
    for row in old_protocol['packages']:
        raw = archive_bytes(row)
        prefix = row['name']+'-'+row['version']
        hashes = {}; package_bytes = 0
        for name, payload, mode in package_items(row, raw):
            key = prefix+'/'+name
            need(key not in expected, 'unique vendor file')
            total += len(payload); payload_files += 1; package_bytes += len(payload)
            need(total <= 500*MiB and payload_files <= 30000, 'original vendor aggregate cap')
            record = {'path':key, 'bytes':len(payload), 'sha256':digest(payload), 'mode':mode}
            expected[key] = record; hashes[name] = record['sha256']
            observed = optional_existing(VENDOR/key, 32*MiB, mode)
            if observed is None:
                missing[key] = record
            else:
                need(observed == payload, 'pre-existing payload differs from locked archive')
                existing[key] = record
                COUNTS['existing_payload_files_verified'] += 1
                COUNTS['existing_payload_bytes_verified'] += len(payload)
        checksum = (json.dumps({'package':row['checksum'],'files':hashes},sort_keys=True,separators=(',',':'))+'\n').encode()
        need(len(checksum) <= 4*MiB, 'checksum extent')
        key = prefix+'/.cargo-checksum.json'
        record = {'path':key, 'bytes':len(checksum), 'sha256':digest(checksum), 'mode':0o600}
        expected[key] = record
        observed = optional_existing(VENDOR/key, 4*MiB, 0o600)
        if observed is None:
            missing[key] = record; checksum_bodies[key] = checksum
        else:
            need(observed == checksum, 'pre-existing checksum metadata differs from locked archive')
            existing[key] = record; COUNTS['existing_checksum_files_verified'] += 1
        packages.append({'package':prefix, 'archive_sha256':row['checksum'], 'archive_bytes':len(raw),
                         'payload_bytes':package_bytes, 'files':len(hashes),
                         'checksum_file':{'bytes':len(checksum),'sha256':digest(checksum)}})
    actual, directories = inventory_names(VENDOR, 30360)
    need(actual == set(existing), 'no unbound pre-existing vendor files')
    need(payload_files == 14157 and total == 384531812, 'exact full locked payload extent')
    need(COUNTS['existing_payload_files_verified'] == 12829
         and COUNTS['existing_payload_bytes_verified'] == 239527803
         and COUNTS['existing_checksum_files_verified'] == 325, 'exact original failed partial extent')
    missing_payloads = [v for k,v in missing.items() if not k.endswith('/.cargo-checksum.json')]
    need(len(missing_payloads) == 1328 and sum(x['bytes'] for x in missing_payloads) == 145004009
         and len(checksum_bodies) == 35, 'exact additive continuation extent')
    return expected, existing, missing, packages, checksum_bodies, directories

def create_parents(path):
    global DIRECTORY_COUNT
    boundary = OUT if OUT in path.parents else VENDOR
    need(boundary in path.parents, 'owned append boundary')
    parents = []; parent = path.parent
    while parent != boundary:
        need(boundary in parent.parents and len(parents) < 32, 'write parent depth/boundary')
        parents.append(parent); parent = parent.parent
    for directory in reversed(parents):
        if not os.path.lexists(directory):
            need(DIRECTORY_COUNT + 1 <= 12000
                 and len(TOUCHED_DIRS | {directory,directory.parent}) <= 12000, 'new directory bound')
            directory.mkdir(mode=0o700); DIRECTORY_COUNT += 1
            TOUCHED_DIRS.update((directory,directory.parent))
        need(directory.resolve() == directory and stat.S_ISDIR(directory.lstat().st_mode), 'write parent type')
    TOUCHED_DIRS.add(path.parent)
    need(len(TOUCHED_DIRS) <= 12000, 'touched directory bound')

def write_new(path, body, mode=0o600):
    need((OUT in path.parents or VENDOR in path.parents) and len(body) <= 32*MiB, 'append-only bounded write')
    create_parents(path)
    fd = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC, mode)
    try:
        with os.fdopen(fd,'wb',closefd=False) as f:
            f.write(body); f.flush(); os.fsync(f.fileno())
    finally:
        os.close(fd)
    need(read_bound(path,32*MiB,mode) == body, 'new file full readback')

def save(name, value):
    global METADATA_BYTES
    body = (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
    need(len(body) <= 4*MiB and METADATA_BYTES + len(body) <= 16*MiB, 'prewrite metadata budget')
    METADATA_BYTES += len(body)
    write_new(OUT/name,body)
    return {'bytes':len(body),'sha256':digest(body)}

def add_missing(old_protocol, expected, missing, checksum_bodies):
    changed_packages = {key.split('/',1)[0] for key in missing}
    need(len(changed_packages) == 35, 'exact continuation package count')
    written = set()
    for row in old_protocol['packages']:
        prefix = row['name']+'-'+row['version']
        if prefix not in changed_packages:
            continue
        raw = archive_bytes(row)
        for name, payload, mode in package_items(row,raw):
            key = prefix+'/'+name; record = expected[key]
            need(record['bytes'] == len(payload) and record['sha256'] == digest(payload)
                 and record['mode'] == mode, 'second archive pass identical')
            if key in missing:
                need(key not in written, 'no repeated append')
                write_new(VENDOR/key,payload,mode); written.add(key)
                COUNTS['new_payload_files'] += 1; COUNTS['new_payload_bytes'] += len(payload)
        key = prefix+'/.cargo-checksum.json'
        if key in checksum_bodies:
            write_new(VENDOR/key,checksum_bodies[key]); written.add(key)
            COUNTS['new_checksum_files'] += 1
    need(written == set(missing), 'all and only declared missing members appended')
    return written

def final_vendor_check(expected):
    actual, directories = inventory_names(VENDOR,30360)
    need(actual == set(expected), 'final complete vendor names')
    for key,row in expected.items():
        body = read_bound(VENDOR/key,32*MiB,row['mode'])
        need(len(body) == row['bytes'] and digest(body) == row['sha256'], 'final vendor bytes')
        COUNTS['final_vendor_files_verified'] += 1; COUNTS['final_vendor_bytes_verified'] += len(body)
        guard()
    return {'files':len(actual), 'directories':directories,
            'bytes_including_checksum_files':COUNTS['final_vendor_bytes_verified']}

def timeout_signal(*args):
    raise RuntimeError('continuation wall timeout')

def deny_external(event, args):
    if event in ('subprocess.Popen','os.system','os.posix_spawn','os.exec','os.spawn'):
        COUNTS['subprocess_attempts'] += 1
        raise RuntimeError('no subprocess authority in input continuation')
    if event in ('socket.connect','socket.connect_ex','socket.getaddrinfo'):
        COUNTS['network_attempts'] += 1
        raise RuntimeError('no network authority in input continuation')

def main():
    global DIRECTORY_COUNT, METADATA_BYTES
    resource.setrlimit(resource.RLIMIT_CPU,(60,62))
    resource.setrlimit(resource.RLIMIT_AS,(768*MiB,)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(32*MiB,)*2)
    resource.setrlimit(resource.RLIMIT_NOFILE,(128,128))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    need(len(sys.argv) == 4 and sys.argv[3] == '--reviewed-input-continuation', 'explicit invocation')
    body = read_bound(sys.argv[1],MiB); need(digest(body) == sys.argv[2], 'protocol pin')
    protocol = json.loads(body)
    need(protocol['schema'] == 'wsp.x230-fixed-input-continuation.v2'
         and protocol['status'] == 'FROZEN'
         and protocol['input_continuation_authorized'] is True
         and protocol['build_authorized'] is False, 'continuation-only authorization')
    need(protocol['resources'] == RESOURCE_CONTRACT and protocol['output'] == str(OUT)
         and protocol['existing_input_root'] == str(BASE), 'literal contract and roots')
    need(digest(read_bound(__file__,MiB)) == protocol['driver_sha256'], 'driver identity')
    need(not os.path.lexists(OUT), 'new continuation metadata root')
    fs = os.statvfs(BASE)
    need(fs.f_bavail*fs.f_frsize >= RESOURCE_CONTRACT['disk_free_initial_bytes'], 'initial continuation space')
    OUT.mkdir(mode=0o700); TOUCHED_DIRS.update((OUT,OUT.parent))
    sys.addaudithook(deny_external)
    signal.signal(signal.SIGALRM,timeout_signal); signal.alarm(280)
    report = {'schema':'wsp.x230-fixed-input-continuation-result.v2', 'completed':False,
              'protocol_sha256':digest(body), 'original_event_remains_failed':True,
              'automatic_retry':False, 'old_records_replaced':False,
              'old_payloads_replaced':False, 'deletions':0, 'new_downloads':0,
              'scope':'locked dependency preparation only; no Cargo/build/model/native transaction'}
    code = 1
    try:
        old_records = original_record_check(protocol)
        old_raw = read_pin(protocol['original_protocol'],MiB); old = json.loads(old_raw)
        need(old['status'] == 'FROZEN' and old['build_authorized'] is False
             and len(old['packages']) == 360, 'original preparation identity')
        read_pin(protocol['original_driver'],MiB)
        ext = json.loads(read_pin(protocol['extent_diagnosis'],MiB))
        need(ext['completed'] is True and ext['protocol_sha256'] == digest(old_raw)
             and ext['total_header_payload_bytes'] == 211404892, 'exact header diagnosis binding')
        ext_call = json.loads(read_pin(protocol['extent_durable_status'],MiB))
        ext_status = json.loads(next(x['text'] for x in ext_call['content'] if x['type'] == 'text'))
        need(ext_status['job_id'] == '1a29cf67efb-d253-907a' and ext_status['exit_code'] == 0
             and ext_status['output_durable'] is True and ext_status['terminal_publication_confirmed'] is True,
             'header diagnosis durable identity')
        report['ancestor_configs_before'] = no_ancestor_configs()
        report['source_before'] = source_check(protocol,old)
        expected,existing,missing,packages,checksum_bodies,dirs = compare_archives_before_write(old)
        # project/vendor counts include their roots. Add BASE, old downloads,
        # and this event's OUT; absent old cargo_home is not silently reused.
        need(not os.path.lexists(BASE/'cargo_home'), 'original event did not create Cargo configuration')
        DIRECTORY_COUNT = report['source_before']['directories'] + dirs + 3
        need(DIRECTORY_COUNT <= 12000, 'initial combined owned directory count')
        before_pin = save('PRE_EXISTING_VENDOR_MANIFEST.json',[existing[x] for x in sorted(existing)])
        missing_pin = save('MISSING_VENDOR_MANIFEST.json',[missing[x] for x in sorted(missing)])
        save('PREWRITE_SEAL.json',{'original_failed_result':protocol['original_records']['result'],
                                 'existing':before_pin,'missing':missing_pin,'existing_directories':dirs,
                                 'counts_before_append':dict(COUNTS),'original_records_verified':True})
        written = add_missing(old,expected,missing,checksum_bodies)
        report['vendor_final'] = final_vendor_check(expected)
        package_pin = save('VENDOR_PACKAGE_MANIFEST.json',packages)
        full_pin = save('COMPLETE_VENDOR_FILE_MANIFEST.json',[expected[x] for x in sorted(expected)])
        added_pin = save('ADDED_VENDOR_MANIFEST.json',[expected[x] for x in sorted(written)])
        config = ('[net]\noffline = true\n[source.crates-io]\nreplace-with = "wsp-pinned"\n'
                  '[source.wsp-pinned]\ndirectory = "'+str(VENDOR)+'"\n').encode()
        need(len(config) <= 4*MiB and METADATA_BYTES + len(config) <= 16*MiB,
             'prewrite Cargo configuration metadata budget')
        METADATA_BYTES += len(config)
        write_new(OUT/'cargo_home/config.toml',config)
        report['source_after'] = source_check(protocol,old)
        need(report['source_before'] == report['source_after'], 'source unchanged')
        need(original_record_check(protocol) == old_records, 'original failed records unchanged')
        report['ancestor_configs_after'] = no_ancestor_configs()
        fs = os.statvfs(BASE)
        report['free_bytes_after_append_before_receipts'] = fs.f_bavail*fs.f_frsize
        need(report['free_bytes_after_append_before_receipts'] >= 3584*MiB,
             'completed inputs retain the reviewed build free-space floor')
        need(COUNTS['new_payload_files'] == 1328 and COUNTS['new_payload_bytes'] == 145004009
             and COUNTS['new_checksum_files'] == 35 and COUNTS['final_vendor_files_verified'] == 14517,
             'exact continuation final counts')
        need(COUNTS['archive_passes'] == 395 and COUNTS['network_attempts'] == 0
             and COUNTS['subprocess_attempts'] == 0, 'fixed read-only archive passes/no external calls')
        report.update(completed=True, source_root=str(BASE/'project'),vendor_root=str(VENDOR),
                      cargo_home=str(OUT/'cargo_home'),vendor_packages=package_pin,
                      complete_vendor_manifest=full_pin,added_vendor_manifest=added_pin,
                      cargo_config={'bytes':len(config),'sha256':digest(config)},
                      existing_manifest=before_pin,missing_manifest=missing_pin)
        code = 0
    except BaseException as exc:
        report['error'] = {'type':type(exc).__name__,'message':str(exc)[:1024]}
    report.update(counts=dict(COUNTS),cpu_seconds_before_receipt=sum(resource.getrusage(resource.RUSAGE_SELF)[:2]),
                  wall_seconds_before_receipt=time.monotonic()-START,metadata_bytes_before_receipt=METADATA_BYTES,
                  combined_owned_directory_count=DIRECTORY_COUNT)
    receipt = save('RESULT.json',report)
    for directory in sorted(TOUCHED_DIRS,key=lambda p:(-len(p.parts),str(p))):
        fd = os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    terminal = {'result':receipt,'completed':report['completed'],'post_tree_fsync':True,
                'counts':COUNTS,'cpu_seconds':sum(resource.getrusage(resource.RUSAGE_SELF)[:2]),
                'wall_seconds':time.monotonic()-START,'max_rss_KiB':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                'metadata_bytes':METADATA_BYTES}
    print(json.dumps(terminal,sort_keys=True),flush=True)
    need(time.monotonic()-START < 290 and sum(resource.getrusage(resource.RUSAGE_SELF)[:2]) < 60,
         'post-fsync continuation resource gate')
    fs = os.statvfs(BASE)
    need(fs.f_bavail*fs.f_frsize >= (3584*MiB if report['completed'] else 3*1024**3),
         'post-fsync free-space acceptance')
    signal.alarm(0)
    return code

if __name__ == '__main__':
    sys.exit(main())
