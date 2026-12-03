"""Build exact R offline with its verified private cache and run original config controls."""
from pathlib import Path
import hashlib
import json
import os
import re
import tomllib
import stat
import struct
import sys
import time
import traceback
import types

ROOT = Path('/var/tmp/hia-prepare-perf-a0c846c577cc')
SOURCE = ROOT / 'source-Re0a7-native-current-v1'
OUTPUT = ROOT / 'runtime-Re0a7-config-build-v2'
PYTHON = ROOT / 'current-native-consumer-python314-environment-v1/venv/bin/python3'
HEAD = 'e0a7312fbab4aa29a1af39f446678579ebb0a139'
TREE = '4dfd583e21d818586e7043b200561408f9666146'
INVENTORY = '8ad68065c07246d2dbc1c58b23a5119a30ac84c586be15c27e4e2694b881fb3c'  # Freeze from exact Git inventory after complete ROG source custody.
SOURCE_BYTES = 1185806588
READER = '.github/scripts/hia_current_native_ci.py'
READER_SHA = '78157f454806717f7dcd5edf2113e7714355eec1c1daa9423560d288120a47a9'
START = time.monotonic()
DEADLINE = START + 1200


def require(value, message):
    if not value:
        raise ValueError(message)


def deadline():
    left = DEADLINE-time.monotonic()
    require(left > 0, 'private build/config observation exceeded 1200 seconds')
    return left


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read_or_snapshot(path, maximum, destination=None, allowed_links=(1,)):
    """Cargo may hardlink its new owned output; snapshot complete held-FD bytes.

    The one explicit hardlink allowance is scoped to Cargo's fresh target image,
    before copying it to the single-link 0500 image required by the original gate.
    """
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts, 'absolute ordinary path required')
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    parents, descriptors, leaf, target = [], [], None, None
    stamp = lambda s: (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    try:
        descriptors.append(os.open('/', flags | os.O_DIRECTORY))
        for part in path.parts[1:-1]:
            fd = os.open(part, flags | os.O_DIRECTORY, dir_fd=descriptors[-1])
            s = os.fstat(fd)
            parents.append((descriptors[-1],part,fd,(s.st_dev,s.st_ino,s.st_mode)))
            descriptors.append(fd)
        leaf = os.open(path.name, flags, dir_fd=descriptors[-1])
        before = os.fstat(leaf)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                and before.st_nlink in allowed_links and 0 < before.st_size <= maximum,
                'unexpected owned file kind, size or links')
        if destination is not None:
            require(path == OUTPUT/'target/debug/hepta-runtime'
                    and destination == OUTPUT/'runtime-image' and destination.parent.resolve(strict=True) == OUTPUT,
                    'Cargo snapshot is outside its sole owned image path')
            target = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o500)
        pieces, digest, size = [], hashlib.sha256(), 0
        while block := os.read(leaf, 262144):
            size += len(block)
            require(size <= maximum, 'file grew beyond complete-byte bound')
            digest.update(block)
            if target is None:
                pieces.append(block)
            else:
                view = memoryview(block)
                while view:
                    written = os.write(target,view)
                    require(written > 0, 'image snapshot write made no progress')
                    view = view[written:]
        require(size == before.st_size and stamp(os.fstat(leaf)) == stamp(before)
                and stamp(os.stat(path.name,dir_fd=descriptors[-1],follow_symlinks=False)) == stamp(before),
                'input changed during complete same-FD read')
        for parent,name,held,expected in parents:
            for s in (os.fstat(held),os.stat(name,dir_fd=parent,follow_symlinks=False)):
                require((s.st_dev,s.st_ino,s.st_mode) == expected,'input parent changed during read')
        if target is not None:
            os.fsync(target)
            s = os.fstat(target)
            require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and s.st_nlink == 1
                    and s.st_size == size and stat.S_IMODE(s.st_mode) == 0o500,'private image publication differs')
        return {'bytes':size,'sha256':digest.hexdigest(),'mode':stat.S_IMODE(before.st_mode),
                'link_count':before.st_nlink}, b''.join(pieces) if target is None else None
    finally:
        if target is not None:
            os.close(target)
        if leaf is not None:
            os.close(leaf)
        for fd in reversed(descriptors):
            os.close(fd)


def module_from_bytes(name, path, raw):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw,str(path),'exec'),module.__dict__)
    return module


CARGO_HOME = ROOT / 'runtime-Re0a7-cargo-cache-v2/cargo-home'
CACHE_RECEIPT = CARGO_HOME.parent / 'report.json'
REGISTRY = 'index.crates.io-1949cf8c6b5b557f'


def cache_index_path(name):
    name = name.lower()
    if len(name) == 1:
        return '1/' + name
    if len(name) == 2:
        return '2/' + name
    if len(name) == 3:
        return '3/' + name[0] + '/' + name
    return name[:2] + '/' + name[2:4] + '/' + name


def exact_private_cache(ci, source_rows, expected_receipt):
    """Bind every original locked archive and copied index through the fixed reader."""
    receipt_pin, receipt_raw = read_or_snapshot(CACHE_RECEIPT, 2 << 20)
    require(receipt_pin['sha256'] == expected_receipt, 'actual successful private-cache receipt differs')
    receipt = ci.strict_json(receipt_raw)
    require(receipt['schema'] == 'hepta.runtime.locked-cargo-cache-repair.v1'
            and receipt['status'] == 'LOCKED_CARGO_CACHE_READY_NOT_QUALIFIED'
            and receipt['cache_preparation_profile'] == 'exact-lock-private-official-archives-v1'
            and receipt['runtime_source'] == HEAD and receipt['source'] == str(SOURCE)
            and receipt['cache_home'] == str(CARGO_HOME) and receipt['shared_cache_modified'] is False
            and receipt['configuration_qualified'] is False and receipt['native_qualified'] is False
            and receipt['cleanup']['complete'] is True and receipt['cleanup']['remaining_children'] == []
            and not receipt.get('final_deadline_exceeded')
            and not receipt.get('final_output_deadline_exceeded'),
            'private cache preparation did not complete its exact bounded scope')
    expected_source = {'commit': HEAD, 'tree': TREE, 'files': 29895, 'bytes': SOURCE_BYTES,
                       'inventory_sha256': INVENTORY, 'full_gitblob_sha256_mode_readback': True}
    require(receipt['source_before'] == expected_source and receipt['source_after'] == expected_source,
            'private cache receipt is not bound to this complete Runtime source')
    lock_pin, lock_raw = ci.read_file(SOURCE / 'Cargo.lock', 1 << 20)
    require(lock_pin == source_rows['Cargo.lock'] and lock_pin == receipt['cargo_lock']
            and lock_pin['bytes'] == 90202
            and lock_pin['sha256'] == 'b868d2529f17dfb78ba390e078eb281a98d9850e4eaa12245739fec43ec97823',
            'actual locked dependency source differs')
    packages = {}
    for package in tomllib.loads(lock_raw.decode())['package']:
        if package.get('source') is None:
            continue
        require(package['source'] == 'registry+https://github.com/rust-lang/crates.io-index',
                'configuration may not introduce a dependency source')
        key = (package['name'], package['version'])
        require(key not in packages, 'duplicate locked dependency identity')
        packages[key] = package['checksum']
    require(len(packages) == 360, 'complete original locked package count differs')
    recorded = {}
    for row in receipt['registry_crates']:
        key = (row['name'], row['version'])
        require(key in packages and key not in recorded
                and row['source'] == 'registry+https://github.com/rust-lang/crates.io-index',
                'private cache receipt archive set differs')
        path = CARGO_HOME / 'registry/cache' / REGISTRY / (key[0] + '-' + key[1] + '.crate')
        require(row['path'] == str(path) and row['sha256'] == packages[key]
                and row['mode'] == 0o400 and row['link_count'] == 1,
                'private cache archive identity differs')
        current, _ = read_or_snapshot(path, 64 << 20)
        require(current == {field: row[field] for field in ('bytes', 'sha256', 'mode', 'link_count')},
                'complete private archive bytes changed')
        recorded[key] = {'name': key[0], 'version': key[1], 'path': str(path), **current}
        deadline()
    require(set(recorded) == set(packages), 'a locked dependency archive is absent')
    expected_index = {'config.json'} | {'.cache/' + cache_index_path(name) for name, _ in packages}
    index = CARGO_HOME / 'registry/index' / REGISTRY
    require(receipt['official_index']['private_root'] == str(index)
            and receipt['official_index']['locked_package_count'] == 360,
            'private registry source is not the admitted official index')
    indexed = {}
    for row in receipt['official_index']['entries']:
        path = row['path']
        require(path in expected_index and path not in indexed, 'private index entry set differs')
        current, _ = read_or_snapshot(index / path, 64 << 20)
        require(current == row['private'] and current['mode'] == 0o600 and current['link_count'] == 1,
                'complete private official index bytes changed')
        indexed[path] = current
        deadline()
    require(set(indexed) == expected_index, 'a complete official index entry is absent')
    require(read_or_snapshot(CACHE_RECEIPT, 2 << 20)[0] == receipt_pin,
            'private cache receipt changed during complete input readback')
    return {'profile': 'exact-lock-private-official-archives-v1', 'cargo_home': str(CARGO_HOME),
            'receipt': receipt_pin, 'lock': lock_pin, 'archive_count': len(recorded),
            'archives': [recorded[key] for key in sorted(recorded)], 'official_index': indexed,
            'cache_preparation_elapsed_seconds': receipt['elapsed_seconds'],
            'cache_is_not_a_runtime_qualification': True}

def main():
    require(sys.platform == 'linux' and sys.flags.isolated and sys.dont_write_bytecode
            and not sys.flags.optimize,'Linux Python -I -B without optimized assertions required')
    require(len(sys.argv) == 2 and re.fullmatch(r'[0-9a-f]{64}', sys.argv[1]) is not None,
            'one exact successful private-cache receipt SHA256 is required')
    expected_cache_receipt = sys.argv[1]
    os.umask(0o022)
    require(ROOT.resolve(strict=True) == ROOT and not OUTPUT.exists(),'new canonical private output required')
    OUTPUT.mkdir(mode=0o700)
    (OUTPUT/'temporary').mkdir(mode=0o700)
    reader_pin, reader_raw = read_or_snapshot(SOURCE/READER,65536)
    require(reader_pin['bytes'] == 23814 and reader_pin['sha256'] == READER_SHA,'published source reader differs')
    ci = module_from_bytes('Re0a7_source_admission',SOURCE/READER,reader_raw)
    report = {'schema':'hepta.runtime.actual-config-build-observer.v1','status':'HOLD','source':str(SOURCE),
              'runtime_source':HEAD,'observation_budget_seconds':1200,'config_case_budget_seconds':15,
              'scope':'private exact-source debug image and four actual config controls',
              'full_rust_test_suite_qualified':False,'native_worker_qualified':False,
              'production_modified':False,'commands':[]}
    owner = None
    def save():
        return ci.save(OUTPUT/'report.json',report)
    try:
        free = os.statvfs(ROOT).f_bavail * os.statvfs(ROOT).f_frsize
        report['free_bytes_before'] = free
        require(free >= 4 << 30,'private Rust target needs four GiB physical free space')
        summary, source_rows = ci.complete_source(SOURCE,HEAD)
        expected = {'commit':HEAD,'tree':TREE,'files':29895,'bytes':SOURCE_BYTES,
                    'inventory_sha256':INVENTORY,'full_gitblob_sha256_mode_readback':True}
        require(summary == expected,'actual complete source is not the admitted R')
        report['source_before'] = summary
        cache_before = exact_private_cache(ci, source_rows, expected_cache_receipt)
        report['private_dependency_inputs_before'] = cache_before
        owner_path = SOURCE/'.github/scripts/hia_native_prepare.py'
        owner_pin, owner_raw = ci.read_file(owner_path,1<<20)
        require(owner_pin == source_rows['.github/scripts/hia_native_prepare.py'],'owned-process source differs')
        owner_module = module_from_bytes('Re0a7_original_native_owner',owner_path,owner_raw)
        owner = owner_module.Owner()
        report['original_owner_source'] = owner_pin
        env = {k:os.environ[k] for k in ('HOME','USER','LOGNAME') if k in os.environ}
        env.update(PATH='/home/qian-qi/.cargo/bin:/usr/bin:/bin',LANG='C.UTF-8',LC_ALL='C.UTF-8',
                   CARGO_INCREMENTAL='0',CARGO_PROFILE_DEV_DEBUG='0',CARGO_PROFILE_TEST_DEBUG='0',
                   PYTHONDONTWRITEBYTECODE='1',CARGO_BUILD_JOBS='2',CARGO_TARGET_DIR=str(OUTPUT/'target'),
                   TMPDIR=str(OUTPUT/'temporary'),CARGO_HOME=str(CARGO_HOME))
        report['build_environment'] = {k:v for k,v in env.items() if k not in ('HOME','USER','LOGNAME')}
        def command(name, argv, seconds):
            seconds = min(float(seconds),deadline())
            began = time.monotonic()
            limit = began+seconds
            row = {'name':name,'argv':list(map(str,argv)),'budget_seconds':seconds,'status':'HOLD'}
            report['commands'].append(row)
            save()
            child = owner.launch(name,row['argv'],OUTPUT,cwd=SOURCE,env=env)
            row['pid'] = child.pid
            while child.returncode is None and not owner.interrupted and time.monotonic() < limit:
                owner.tick()
                if child.returncode is None:
                    time.sleep(0.025)
            owner.tick()
            row.update(exit_code=child.returncode,elapsed_seconds=time.monotonic()-began,
                       observed_echild=owner.observed_echild,interrupted=owner.interrupted)
            for stream in ('stdout','stderr'):
                row[stream] = ci.read_file(OUTPUT/(name+'.'+stream),64<<20,keep=False)[0]
            require(child.returncode == 0 and owner.observed_echild and not owner.interrupted
                    and time.monotonic() < limit,'command failed, left descendants, or returned late: '+name)
            row['status'] = 'PASS'
            save()
            require(time.monotonic() < limit,'command final receipt exceeded same deadline: '+name)
            deadline()
            return row
        command('rustc-version',['/home/qian-qi/.cargo/bin/rustc','+1.95.0','--version','--verbose'],15)
        command('cargo-version',['/home/qian-qi/.cargo/bin/cargo','+1.95.0','--version'],15)
        rustc = ci.read_file(OUTPUT/'rustc-version.stdout',65536)[1].decode()
        cargo = ci.read_file(OUTPUT/'cargo-version.stdout',65536)[1].decode()
        require(rustc.startswith('rustc 1.95.0 ') and 'commit-hash: 59807616e' in rustc
                and cargo.startswith('cargo 1.95.0 '),'actual original Rust 1.95 toolchain differs')
        report['rustc_version'],report['cargo_version'] = rustc,cargo
        command('cargo-build',['/home/qian-qi/.cargo/bin/cargo','+1.95.0','build','--locked','--offline',
                               '--all-features','--bin','hepta-runtime'],1200)
        cargo_image,_ = read_or_snapshot(OUTPUT/'target/debug/hepta-runtime',512<<20,
                                        OUTPUT/'runtime-image',allowed_links=(1,2))
        image_pin,image = ci.read_file(OUTPUT/'runtime-image',512<<20)
        require(image_pin['bytes'] == cargo_image['bytes'] and image_pin['sha256'] == cargo_image['sha256']
                and image_pin['mode'] == 0o500 and image[:7] == b'\x7fELF\x02\x01\x01'
                and struct.unpack_from('<H',image,18)[0] == 62,'complete Cargo/image ELF snapshot differs')
        report['cargo_image'],report['runtime_image'] = cargo_image,image_pin
        command('actual-config-controls',[str(PYTHON),'-I','-B',str(SOURCE/'tests/check_hia_operator_acceptance_config.py'),
                '--runtime-source',str(SOURCE),'--expected-runtime-source',HEAD,'--runtime',str(OUTPUT/'runtime-image'),
                '--runtime-sha256',image_pin['sha256'],'--output',str(OUTPUT/'configuration-controls')],90)
        config_pin,config_raw = ci.read_file(OUTPUT/'configuration-controls/report.json',2<<20)
        config = ci.strict_json(config_raw)
        require(config.get('status') == 'PASS' and len(config.get('cases',[])) == 4
                and all(r.get('status') == 'PASS' and type(r.get('elapsed_ns')) is int
                        and 0 <= r['elapsed_ns'] < 15_000_000_000 for r in config['cases']),
                'four actual original-budget config controls did not pass')
        require(config['source'] == {'commit':HEAD,'tree':TREE} and config['runtime_image'] == image_pin,
                'actual config report source/image binding differs')
        report['configuration_report'] = config_pin
        report['configuration_cases'] = [{k:r[k] for k in ('constructor','status','elapsed_ns')} for r in config['cases']]
        after,rows_after = ci.complete_source(SOURCE,HEAD)
        require(after == summary and rows_after == source_rows,'full source changed during actual build/config controls')
        require(ci.read_file(OUTPUT/'runtime-image',512<<20,keep=False)[0] == image_pin,'actual Runtime image changed')
        report['source_after'] = after
        cache_after = exact_private_cache(ci, rows_after, expected_cache_receipt)
        require(cache_after == cache_before, 'original locked private cache inputs changed during offline configuration')
        report['private_dependency_inputs_after'] = cache_after
        deadline()
        report['status'] = 'ACTUAL_CONFIGURATION_PASS_NOT_NATIVE_QUALIFIED'
    except BaseException as error:
        report['error'] = {'type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc()}
    finally:
        if owner is not None:
            try:
                report['cleanup'] = owner.cleanup()
                report['owner_events'] = owner.events
                if report['cleanup']['complete'] is not True or report['cleanup']['remaining_children'] != []:
                    report['status'] = 'HOLD'
            finally:
                owner.close()
        report['elapsed_seconds'] = time.monotonic()-START
        if report['elapsed_seconds'] >= 1200:
            report['status'] = 'HOLD'
            report['final_deadline_exceeded'] = True
        receipt = save()
        if report['status'] != 'HOLD' and time.monotonic() >= DEADLINE:
            report['status'] = 'HOLD'
            report['final_deadline_exceeded'] = True
            receipt = save()
    print(json.dumps({'status':report['status'],'report':str(OUTPUT/'report.json'),**receipt,
                      'seconds':time.monotonic()-START}),flush=True)
    if report['status'] != 'HOLD' and time.monotonic() >= DEADLINE:
        report['status'] = 'HOLD'
        report['final_output_deadline_exceeded'] = True
        save()
    return int(report['status'] != 'ACTUAL_CONFIGURATION_PASS_NOT_NATIVE_QUALIFIED')


if __name__ == '__main__':
    raise SystemExit(main())
