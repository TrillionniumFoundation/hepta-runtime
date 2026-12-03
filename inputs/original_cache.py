"""Populate one private Cargo cache from exact checksums and official archives."""
from pathlib import Path
import hashlib
import contextlib
import json
import os
import re
import stat
import sys
import time
import tomllib
import traceback
import types

ROOT = Path('/var/tmp/hia-prepare-perf-a0c846c577cc')
SOURCE = ROOT / 'source-Re0a7-native-current-v1'
OUTPUT = ROOT / 'runtime-Re0a7-cargo-cache-v2'
CARGO_HOME = OUTPUT / 'cargo-home'
CONFIG = ROOT / 'rog_build_Re0a7_config_v2.py'
CONFIG_SHA = 'c10d6b7353856a777405127ec66b12ae993172deb1d38e698b98edcbe55e264a'
HEAD = 'e0a7312fbab4aa29a1af39f446678579ebb0a139'
EXPECTED = {'commit': HEAD, 'tree': '4dfd583e21d818586e7043b200561408f9666146',
            'files': 29895, 'bytes': 1185806588,
            'inventory_sha256': '8ad68065c07246d2dbc1c58b23a5119a30ac84c586be15c27e4e2694b881fb3c',
            'full_gitblob_sha256_mode_readback': True}
START = time.monotonic()
DEADLINE = START + 600


def require(value, message):
    if not value:
        raise ValueError(message)


def remaining():
    left = DEADLINE - time.monotonic()
    require(left > 0, 'cache preparation exceeded its independent 600-second bound')
    return left


def stamp(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_nlink,
            value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def read_bootstrap(path):
    """Read the fixed original helper through held parent directory descriptors."""
    require(path.is_absolute() and '..' not in path.parts, 'absolute ordinary helper required')
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    descriptors, parents, leaf = [], [], None
    try:
        descriptors.append(os.open('/', flags | os.O_DIRECTORY))
        for name in path.parts[1:-1]:
            parent = descriptors[-1]
            fd = os.open(name, flags | os.O_DIRECTORY, dir_fd=parent)
            value = os.fstat(fd)
            parents.append((parent, name, fd, (value.st_dev, value.st_ino, value.st_mode)))
            descriptors.append(fd)
        leaf = os.open(path.name, flags, dir_fd=descriptors[-1])
        before = os.fstat(leaf)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid == os.getuid() and before.st_size == 19648,
                'original config observer identity differs')
        blocks, total = [], 0
        while block := os.read(leaf, 16384):
            total += len(block)
            require(total <= 19648, 'original observer grew')
            blocks.append(block)
        raw = b''.join(blocks)
        require(total == 19648 and hashlib.sha256(raw).hexdigest() == CONFIG_SHA,
                'original observer complete bytes differ')
        require(stamp(os.fstat(leaf)) == stamp(before)
                and stamp(os.stat(path.name, dir_fd=descriptors[-1], follow_symlinks=False)) == stamp(before),
                'original observer leaf changed')
        for parent, name, fd, expected in parents:
            for value in (os.fstat(fd), os.stat(name, dir_fd=parent, follow_symlinks=False)):
                require((value.st_dev, value.st_ino, value.st_mode) == expected,
                        'original observer parent changed')
        return raw
    finally:
        if leaf is not None:
            os.close(leaf)
        for fd in reversed(descriptors):
            os.close(fd)


REGISTRY = 'index.crates.io-1949cf8c6b5b557f'
PREVIOUS_HOME = Path('/home/qian-qi/.cargo')
SHARED_HOME = Path('/home/qian-qi/.cargo')
EXPECTED_INDEX_CONFIG = {'bytes': 76, 'sha256': '5b943a2c6f7eb743f7308aba07bdbb47d9ae44aafecd832d7f15df186afbafb3'}


@contextlib.contextmanager
def private_directory(path):
    """Create only declared descendants, retaining every actual parent descriptor."""
    require(path.is_absolute() and '..' not in path.parts and path.is_relative_to(CARGO_HOME),
            'private cache directory is outside the fresh owned home')
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_DIRECTORY
    descriptors, entries = [], []
    try:
        descriptors.append(os.open('/', flags))
        current = Path('/')
        for name in path.parts[1:]:
            parent = descriptors[-1]
            current = current / name
            try:
                fd = os.open(name, flags, dir_fd=parent)
            except FileNotFoundError:
                require(current != CARGO_HOME and current.is_relative_to(CARGO_HOME),
                        'an original cache ancestor disappeared')
                os.mkdir(name, 0o700, dir_fd=parent)
                fd = os.open(name, flags, dir_fd=parent)
            value = os.fstat(fd)
            require(stat.S_ISDIR(value.st_mode), 'cache ancestor is not a directory')
            if current.is_relative_to(CARGO_HOME):
                require(value.st_uid == os.getuid() and stat.S_IMODE(value.st_mode) == 0o700,
                        'private cache directory identity differs')
            expected = (value.st_dev, value.st_ino, value.st_mode, value.st_uid)
            descriptors.append(fd)
            entries.append((parent, name, fd, expected))
        yield descriptors[-1]
        for parent, name, fd, expected in entries:
            for value in (os.fstat(fd), os.stat(name, dir_fd=parent, follow_symlinks=False)):
                require((value.st_dev, value.st_ino, value.st_mode, value.st_uid) == expected,
                        'private cache directory changed')
    finally:
        for fd in reversed(descriptors):
            os.close(fd)


def private_write(path, raw, mode):
    """Create only through held parents; never alter an input or existing leaf."""
    with private_directory(path.parent) as parent:
        fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | os.O_CLOEXEC | os.O_NOFOLLOW, mode, dir_fd=parent)
        try:
            view = memoryview(raw)
            while view:
                count = os.write(fd, view)
                require(count > 0, 'private cache publication made no progress')
                view = view[count:]
            os.fchmod(fd, mode)
            os.fsync(fd)
            value = os.fstat(fd)
            require(stat.S_ISREG(value.st_mode) and value.st_uid == os.getuid() and value.st_nlink == 1
                    and value.st_size == len(raw) and stat.S_IMODE(value.st_mode) == mode
                    and stamp(os.stat(path.name, dir_fd=parent, follow_symlinks=False)) == stamp(value),
                    'private cache publication identity differs')
            os.fsync(parent)
        finally:
            os.close(fd)


def registry_packages(lock):
    rows = []
    for package in lock['package']:
        source = package.get('source')
        if source is None:
            continue
        require(source == 'registry+https://github.com/rust-lang/crates.io-index',
                'new dependency source is outside the original Cargo.lock domain')
        name, version, checksum = package['name'], package['version'], package['checksum']
        require(type(name) is str and re.fullmatch(r'[A-Za-z0-9_-]+', name) is not None
                and type(version) is str and re.fullmatch(r'[0-9A-Za-z.+-]+', version) is not None
                and type(checksum) is str and re.fullmatch(r'[0-9a-f]{64}', checksum) is not None,
                'locked registry package identity differs')
        rows.append({'name': name, 'version': version, 'checksum': checksum})
    require(len(rows) == 360 and len({(r['name'], r['version']) for r in rows}) == 360,
            'original complete locked registry package set differs')
    return rows


def index_path(name):
    name = name.lower()
    if len(name) == 1:
        return Path('1') / name
    if len(name) == 2:
        return Path('2') / name
    if len(name) == 3:
        return Path('3') / name[0] / name
    return Path(name[:2]) / name[2:4] / name


def fill_private_cache(config, packages, report):
    index = CARGO_HOME / 'registry/index' / REGISTRY
    cache = CARGO_HOME / 'registry/cache' / REGISTRY
    with private_directory(index):
        pass
    with private_directory(cache):
        pass
    old_index = PREVIOUS_HOME / 'registry/index' / REGISTRY
    pin, raw = config.read_or_snapshot(old_index / 'config.json', 65536)
    require({k: pin[k] for k in EXPECTED_INDEX_CONFIG} == EXPECTED_INDEX_CONFIG,
            'actual official index configuration changed')
    require(json.loads(raw) == {'dl': 'https://static.crates.io/crates', 'api': 'https://crates.io'},
            'official index download endpoint differs')
    private_write(index / 'config.json', raw, 0o600)
    pins = [{'path': 'config.json', 'source': str(old_index / 'config.json'), 'input': pin,
             'private': config.read_or_snapshot(index / 'config.json', 65536)[0]}]
    by_name = {}
    for package in packages:
        by_name.setdefault(package['name'], []).append(package)
    for name, versions in sorted(by_name.items()):
        rel = Path('.cache') / index_path(name)
        original_pin, raw = config.read_or_snapshot(old_index / rel, 64 << 20)
        entries = {}
        for field in raw.split(b'\x00'):
            if field.startswith(b'{'):
                entry = json.loads(field)
                require(type(entry) is dict and entry.get('name') == name
                        and type(entry.get('vers')) is str and entry['vers'] not in entries,
                        'sparse index name or duplicate version differs')
                entries[entry['vers']] = entry
        for package in versions:
            entry = entries.get(package['version'])
            require(entry is not None and entry.get('cksum') == package['checksum'],
                    'existing official index does not bind the original locked package')
        private_write(index / rel, raw, 0o600)
        private_pin, private_raw = config.read_or_snapshot(index / rel, 64 << 20)
        require(private_raw == raw, 'complete private index copy differs')
        pins.append({'path': rel.as_posix(), 'source': str(old_index / rel),
                     'input': original_pin, 'private': private_pin})
        remaining()
    report['official_index'] = {'source_home': str(PREVIOUS_HOME), 'private_root': str(index),
                                'locked_package_count': len(packages), 'unique_name_count': len(by_name),
                                'entries': pins}
    reused, missing = [], []
    for package in packages:
        filename = package['name'] + '-' + package['version'] + '.crate'
        selected = None
        for home in (PREVIOUS_HOME, SHARED_HOME):
            source = home / 'registry/cache' / REGISTRY / filename
            try:
                pin, raw = config.read_or_snapshot(source, 64 << 20)
            except FileNotFoundError:
                continue
            require(pin['sha256'] == package['checksum'],
                    'existing whole crate differs from original lock: ' + filename)
            selected = (source, pin, raw)
            break
        if selected is None:
            missing.append(package)
        else:
            source, pin, raw = selected
            private_write(cache / filename, raw, 0o400)
            copied, copied_raw = config.read_or_snapshot(cache / filename, 64 << 20)
            require(copied_raw == raw and copied['sha256'] == package['checksum'],
                    'private whole crate copy differs from locked original')
            reused.append({'name': package['name'], 'version': package['version'],
                           'source': str(source), 'input': pin, 'private': copied})
        remaining()
    report['reused_crates'] = reused
    report['missing_crates_before_download'] = missing
    return cache, pins, missing

DOWNLOADER = "import concurrent.futures\nimport hashlib\nimport json\nimport os\nfrom pathlib import Path\nimport re\nimport stat\nimport sys\nimport threading\nimport time\nimport urllib.parse\nimport urllib.request\n\nPLAN = json.loads(sys.argv[1])\nif set(PLAN) != {'schema', 'cache_dir', 'deadline_ns', 'packages'} or PLAN['schema'] != 'hia.locked-crates.download.v1':\n    raise ValueError('exact locked archive download plan required')\nDEADLINE_NS = int(PLAN['deadline_ns'])\nCACHE = Path(PLAN['cache_dir'])\nPACKAGES = PLAN['packages']\nif not isinstance(PACKAGES, list) or not 0 < len(PACKAGES) <= 360 or not CACHE.is_absolute():\n    raise ValueError('bounded private archive list required')\nSTOP = threading.Event()\nFLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK\nDESCRIPTORS = []\nPARENTS = []\n\n\ndef need(value, message):\n    if not value:\n        raise ValueError(message)\n\n\ndef remaining():\n    value = (DEADLINE_NS - time.monotonic_ns()) / 1_000_000_000\n    if value <= 0:\n        raise TimeoutError('shared archive-download deadline expired')\n    return value\n\n\ndef identity(s):\n    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid)\n\n\ndef load_cache():\n    need('..' not in CACHE.parts, 'ordinary absolute private cache path required')\n    DESCRIPTORS.append(os.open('/', FLAGS | os.O_DIRECTORY))\n    for part in CACHE.parts[1:]:\n        parent = DESCRIPTORS[-1]\n        fd = os.open(part, FLAGS | os.O_DIRECTORY, dir_fd=parent)\n        before = os.fstat(fd)\n        need(stat.S_ISDIR(before.st_mode), 'cache parent is not a directory')\n        DESCRIPTORS.append(fd)\n        PARENTS.append((parent, part, fd, identity(before)))\n    s = os.fstat(DESCRIPTORS[-1])\n    need(s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o700, 'owned private cache mode differs')\n    return DESCRIPTORS[-1]\n\n\ndef fence():\n    for parent, name, fd, expected in PARENTS:\n        need(identity(os.fstat(fd)) == expected\n             and identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) == expected,\n             'download cache ancestor changed')\n\n\ndef download(package):\n    need(set(package) == {'name', 'version', 'checksum'}, 'locked package fields differ')\n    name, version, checksum = package['name'], package['version'], package['checksum']\n    need(type(name) is str and re.fullmatch(r'[A-Za-z0-9_-]+', name) is not None\n         and type(version) is str and re.fullmatch(r'[0-9A-Za-z.+-]+', version) is not None\n         and type(checksum) is str and re.fullmatch(r'[0-9a-f]{64}', checksum) is not None,\n         'locked package identity invalid')\n    if STOP.is_set():\n        return {'name': name, 'version': version, 'status': 'NOT_STARTED_AFTER_ERROR'}\n    remaining()\n    filename = name + '-' + version + '.crate'\n    temporary = filename + '.download-part'\n    url = 'https://static.crates.io/crates/' + name + '/' + filename\n    row = {'name': name, 'version': version, 'checksum': checksum, 'url': url, 'status': 'HOLD'}\n    began = time.monotonic()\n    fd = None\n    try:\n        request = urllib.request.Request(url, headers={\n            'Accept': 'application/octet-stream', 'Accept-Encoding': 'identity',\n            'User-Agent': 'hia-locked-cargo-cache/1'})\n        with urllib.request.urlopen(request, timeout=min(30.0, remaining())) as response:\n            final = urllib.parse.urlsplit(response.geturl())\n            need(response.status == 200 and final.scheme == 'https' and final.hostname == 'static.crates.io'\n                 and final.port in (None, 443) and final.username is None and final.password is None,\n                 'official crate response origin or status differs')\n            need(response.headers.get('Content-Encoding', 'identity') == 'identity',\n                 'unexpected encoded crate response')\n            declared = response.headers.get('Content-Length')\n            if declared is not None:\n                need(declared.isdecimal() and 0 < int(declared) <= 64 << 20,\n                     'bounded exact crate length required')\n                declared = int(declared)\n            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL\n                         | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600, dir_fd=CACHE_FD)\n            digest, total = hashlib.sha256(), 0\n            while True:\n                remaining()\n                block = response.read(65536)\n                if not block:\n                    break\n                total += len(block)\n                need(total <= 64 << 20, 'crate exceeded fixed complete-byte capture bound')\n                digest.update(block)\n                view = memoryview(block)\n                while view:\n                    count = os.write(fd, view)\n                    need(count > 0, 'crate write made no progress')\n                    view = view[count:]\n            need(total > 0 and (declared is None or declared == total)\n                 and digest.hexdigest() == checksum, 'complete official crate differs from Cargo.lock')\n            os.fchmod(fd, 0o400)\n            os.fsync(fd)\n            s = os.fstat(fd)\n            need(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and s.st_nlink == 1\n                 and s.st_size == total and stat.S_IMODE(s.st_mode) == 0o400,\n                 'private completed crate identity differs')\n            need((s.st_dev, s.st_ino) == (lambda v: (v.st_dev, v.st_ino))(\n                os.stat(temporary, dir_fd=CACHE_FD, follow_symlinks=False)),\n                'private temporary crate name changed')\n            remaining()\n            fence()\n            os.link(temporary, filename, src_dir_fd=CACHE_FD, dst_dir_fd=CACHE_FD, follow_symlinks=False)\n            os.unlink(temporary, dir_fd=CACHE_FD)\n            os.fsync(CACHE_FD)\n            published = os.stat(filename, dir_fd=CACHE_FD, follow_symlinks=False)\n            final_held = os.fstat(fd)\n            need((published.st_dev, published.st_ino, published.st_nlink, published.st_size, published.st_mode)\n                 == (final_held.st_dev, final_held.st_ino, 1, total, stat.S_IFREG | 0o400),\n                 'published crate name does not retain the completed descriptor')\n            fence()\n            remaining()\n            row.update(status='LOCKED_ARCHIVE_COMPLETE', bytes=total, sha256=digest.hexdigest(),\n                       elapsed_seconds=time.monotonic()-began)\n    except BaseException as error:\n        STOP.set()\n        row.update(error_type=type(error).__name__, error=str(error),\n                   elapsed_seconds=time.monotonic()-began)\n    finally:\n        if fd is not None:\n            os.close(fd)\n    print(json.dumps(row, sort_keys=True), flush=True)\n    return row\n\n\ntry:\n    CACHE_FD = load_cache()\n    names = [p.get('name', '') + '-' + p.get('version', '') + '.crate' for p in PACKAGES]\n    need(len(names) == len(set(names)), 'duplicate locked download names')\n    need(not (set(names) & set(os.listdir(CACHE_FD))), 'download would replace a private cached crate')\n    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:\n        results = list(pool.map(download, PACKAGES))\n    fence()\n    remaining()\n    need(len(results) == len(PACKAGES)\n         and all(r['status'] == 'LOCKED_ARCHIVE_COMPLETE' for r in results),\n         'one or more locked official archives did not complete')\n    print(json.dumps({'status': 'ALL_LOCKED_ARCHIVES_COMPLETE', 'count': len(results),\n                      'bytes': sum(r['bytes'] for r in results)}, sort_keys=True), flush=True)\n    remaining()\nfinally:\n    for fd in reversed(DESCRIPTORS):\n        os.close(fd)\n"

def main():
    require(sys.platform == 'linux' and sys.flags.isolated and sys.dont_write_bytecode
            and not sys.flags.optimize, 'Linux Python -I -B required')
    os.umask(0o077)
    require(ROOT.resolve(strict=True) == ROOT and not OUTPUT.exists(), 'fresh private output required')
    OUTPUT.mkdir(mode=0o700)
    (OUTPUT / 'temporary').mkdir(mode=0o700)
    CARGO_HOME.mkdir(mode=0o700)
    original = read_bootstrap(CONFIG)
    config = types.ModuleType('fixed_original_Re0a7_config_helper')
    config.__file__ = str(CONFIG)
    exec(compile(original, str(CONFIG), 'exec'), config.__dict__)
    reader_pin, reader_raw = config.read_or_snapshot(SOURCE / config.READER, 65536)
    require(reader_pin['bytes'] == 23814 and reader_pin['sha256'] == config.READER_SHA,
            'exact R source reader differs')
    ci = config.module_from_bytes('Re0a7_cache_source_admission', SOURCE / config.READER, reader_raw)
    report = {'schema': 'hepta.runtime.locked-cargo-cache-repair.v1', 'status': 'HOLD',
              'runtime_source': HEAD, 'source': str(SOURCE), 'observation_budget_seconds': 600,
              'cache_home': str(CARGO_HOME), 'shared_cache_modified': False,
              'cache_preparation_profile': 'exact-lock-private-official-archives-v1',
              'scope': 'locked dependency download and complete crate checksums, no compilation',
              'configuration_qualified': False, 'native_qualified': False,
              'original_configuration_hold_preserved': True, 'commands': []}
    owner, before_rows = None, None
    def save():
        return ci.save(OUTPUT / 'report.json', report)
    try:
        before, before_rows = ci.complete_source(SOURCE, HEAD)
        require(before == EXPECTED, 'source does not equal actual Re0a7 admission')
        report['source_before'] = before
        lock_pin, lock_raw = ci.read_file(SOURCE / 'Cargo.lock', 1 << 20)
        require(lock_pin == before_rows['Cargo.lock'], 'Cargo.lock pin differs from full source')
        lock = tomllib.loads(lock_raw.decode('utf-8'))
        require(lock_pin['bytes'] == 90202 and lock_pin['sha256'] == 'b868d2529f17dfb78ba390e078eb281a98d9850e4eaa12245739fec43ec97823',
                'actual frozen Cargo.lock differs')
        packages = registry_packages(lock)
        report['cargo_lock'] = lock_pin
        owner_path = SOURCE / '.github/scripts/hia_native_prepare.py'
        owner_pin, owner_raw = ci.read_file(owner_path, 1 << 20)
        require(owner_pin == before_rows['.github/scripts/hia_native_prepare.py'], 'original owner differs')
        owner = config.module_from_bytes('Re0a7_original_cache_owner', owner_path, owner_raw).Owner()
        report['owner_source'] = owner_pin
        env = {key: os.environ[key] for key in ('HOME', 'USER', 'LOGNAME') if key in os.environ}
        env.update(PATH='/home/qian-qi/.cargo/bin:/usr/bin:/bin', LANG='C.UTF-8', LC_ALL='C.UTF-8',
                   PYTHONDONTWRITEBYTECODE='1', TMPDIR=str(OUTPUT / 'temporary'), CARGO_HOME=str(CARGO_HOME))
        def command(name, argv, seconds):
            limit = time.monotonic() + min(float(seconds), remaining())
            row = {'name': name, 'argv': list(map(str, argv)), 'status': 'HOLD',
                   'budget_seconds': max(0.0, limit - time.monotonic())}
            report['commands'].append(row)
            save()
            began = time.monotonic()
            child = owner.launch(name, row['argv'], OUTPUT, cwd=SOURCE, env=env)
            row['pid'] = child.pid
            while child.returncode is None and not owner.interrupted and time.monotonic() < limit:
                owner.tick()
                if child.returncode is None:
                    time.sleep(0.025)
            owner.tick()
            row.update(exit_code=child.returncode, elapsed_seconds=time.monotonic()-began,
                       observed_echild=owner.observed_echild, interrupted=owner.interrupted)
            for stream in ('stdout', 'stderr'):
                row[stream] = ci.read_file(OUTPUT / (name + '.' + stream), 64 << 20, keep=False)[0]
            require(child.returncode == 0 and owner.observed_echild and not owner.interrupted
                    and time.monotonic() < limit, 'cache command failed, left children, or returned late: ' + name)
            row['status'] = 'PASS'
            save()
            require(time.monotonic() < limit, 'cache command receipt returned late: ' + name)
            remaining()
        cargo = ['/home/qian-qi/.cargo/bin/cargo', '+1.95.0']
        command('cargo-version', cargo + ['--version'], 15)
        version = ci.read_file(OUTPUT / 'cargo-version.stdout', 65536)[1].decode()
        require(version == 'cargo 1.95.0 (f2d3ce0bd 2026-03-21)\n', 'original Cargo version differs')
        report['cargo_version'] = version
        cache, index_pins, missing = fill_private_cache(config, packages, report)
        report['download_profile'] = {'origin': 'https://static.crates.io', 'workers': 8,
                                      'owned_process_budget_seconds': 450, 'retries': 0,
                                      'checksums_from_original_lock': True}
        save()
        if missing:
            plan = {'schema': 'hia.locked-crates.download.v1', 'cache_dir': str(cache),
                    'deadline_ns': str(time.monotonic_ns() + int(min(450.0, remaining()) * 1_000_000_000)),
                    'packages': missing}
            plan_raw = json.dumps(plan, sort_keys=True, separators=(',', ':'), allow_nan=False)
            report['download_plan_sha256'] = hashlib.sha256(plan_raw.encode()).hexdigest()
            report['downloader_sha256'] = hashlib.sha256(DOWNLOADER.encode()).hexdigest()
            command('locked-official-archives', [sys.executable, '-I', '-B', '-c', DOWNLOADER, plan_raw], 450)
        else:
            report['download_not_needed'] = True
        command('locked-offline-fetch', cargo + ['fetch', '--locked', '--offline'], 30)
        cache = CARGO_HOME / 'registry/cache'
        require(cache.resolve(strict=True) == cache, 'Cargo cache root is not canonical')
        directories = []
        for entry in os.scandir(cache):
            require(entry.is_dir(follow_symlinks=False), 'unexpected Cargo cache root member')
            directories.append(Path(entry.path))
        require(0 < len(directories) <= 32, 'bounded registry cache directory set required')
        rows = []
        for package in lock['package']:
            source = package.get('source')
            if source is None:
                continue
            require(source == 'registry+https://github.com/rust-lang/crates.io-index',
                    'cache repair does not admit a new package source')
            name, version, digest = package['name'], package['version'], package['checksum']
            require(all(isinstance(value, str) and value for value in (name, version, digest))
                    and '/' not in name and '/' not in version and len(digest) == 64,
                    'invalid locked package identity')
            filename = name + '-' + version + '.crate'
            paths = [directory / filename for directory in directories if (directory / filename).exists()]
            require(paths, 'a locked package is absent after complete fetch: ' + filename)
            for path in paths:
                pin, _ = config.read_or_snapshot(path, 64 << 20)
                require(pin['sha256'] == digest, 'cached crate checksum differs from locked source: ' + filename)
                rows.append({'name': name, 'version': version, 'source': source, 'path': str(path), **pin})
                remaining()
        report['registry_crates'] = rows
        require(len(rows) == 360, 'not every locked registry crate was checked exactly once')
        expected_files = {p['name'] + '-' + p['version'] + '.crate' for p in packages}
        require(set(os.listdir(CARGO_HOME / 'registry/cache' / REGISTRY)) == expected_files,
                'private registry archive set differs from exact original lock')
        for row in index_pins:
            current, _ = config.read_or_snapshot(CARGO_HOME / 'registry/index' / REGISTRY / row['path'], 64 << 20)
            require(current == row['private'], 'private official index changed during offline verification')
            remaining()
        after, after_rows = ci.complete_source(SOURCE, HEAD)
        require(after == before and after_rows == before_rows, 'complete Runtime source changed during cache repair')
        require(read_bootstrap(CONFIG) == original, 'original config observer changed')
        report['source_after'] = after
        remaining()
        report['status'] = 'LOCKED_CARGO_CACHE_READY_NOT_QUALIFIED'
    except BaseException as error:
        report['error'] = {'type': type(error).__name__, 'message': str(error), 'traceback': traceback.format_exc()}
    finally:
        if owner is not None:
            try:
                report['cleanup'] = owner.cleanup()
                report['owner_events'] = owner.events
                if report['cleanup']['complete'] is not True or report['cleanup']['remaining_children'] != []:
                    report['status'] = 'HOLD'
            finally:
                owner.close()
        report['elapsed_seconds'] = time.monotonic() - START
        if report['elapsed_seconds'] >= 600:
            report['status'] = 'HOLD'
            report['final_deadline_exceeded'] = True
        receipt = save()
        if report['status'] != 'HOLD' and time.monotonic() >= DEADLINE:
            report['status'] = 'HOLD'
            report['final_deadline_exceeded'] = True
            receipt = save()
    print(json.dumps({'status': report['status'], 'report': str(OUTPUT / 'report.json'), **receipt,
                      'seconds': time.monotonic() - START}), flush=True)
    if report['status'] != 'HOLD' and time.monotonic() >= DEADLINE:
        report['status'] = 'HOLD'
        report['final_output_deadline_exceeded'] = True
        save()
    return int(report['status'] != 'LOCKED_CARGO_CACHE_READY_NOT_QUALIFIED')


if __name__ == '__main__':
    raise SystemExit(main())
