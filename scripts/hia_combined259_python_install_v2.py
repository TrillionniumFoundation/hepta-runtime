"""Install the fixed CPython archive at its compiled canonical RUNPATH.

This is a bootstrap installer, never a substitute business interpreter. Existing
prefixes must be byte-for-byte complete archive realizations; they are never
repaired or overwritten. The same original CPython runs every business child.
"""
from pathlib import Path, PurePosixPath
import argparse
import ctypes
import errno
import hashlib
import json
import os
import platform
import posixpath
import stat
import subprocess
import tarfile
import tempfile
import traceback

ARCHIVE_SHA256 = '2fda58ccb07f75bd70eb104106814234bcd9106576a64a371708e7cff3abb9f2'
ARCHIVE_URL = 'https://github.com/actions/python-versions/releases/download/3.14.4-25113653268/python-3.14.4-linux-24.04-x64.tar.gz'
PREFIX = Path('/opt/hostedtoolcache/Python/3.14.4/x64')
COUNTS = dict(regular=9197, directory=492, symlink=8)
EXPECTED_MEMBERS = 9697


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(stream):
    value = hashlib.sha256()
    count = 0
    while block := stream.read(1024 * 1024):
        value.update(block)
        count += len(block)
    return dict(bytes=count, sha256=value.hexdigest())


def regular_pin(path):
    path = Path(path).absolute()
    require(not any(p.is_symlink() for p in (path, *path.parents)), 'redirected regular input: ' + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, 'regular unique input required')
        result = digest(stream)
        after = os.fstat(stream.fileno())
        require(result['bytes'] == before.st_size and
                all(getattr(before, k) == getattr(after, k) for k in
                    ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')),
                'regular input changed during complete read')
        return result


def name_of(name):
    require(type(name) is str and name and '\0' not in name and not name.startswith('/'),
            'absolute or empty archive path')
    parts = name.rstrip('/').split('/')
    while parts and parts[0] == '.':
        parts.pop(0)
    require(all(p not in ('', '.', '..') for p in parts), 'noncanonical archive path')
    return '/'.join(parts)


def link_target(name, value, prefix):
    require(type(value) is str and value and '\0' not in value, 'empty archive link')
    if value.startswith('/'):
        absolute = PurePosixPath(posixpath.normpath(value))
        require(absolute == PurePosixPath(prefix) or PurePosixPath(prefix) in absolute.parents,
                'absolute archive link escapes canonical prefix')
        return
    target = posixpath.normpath(posixpath.join(posixpath.dirname(name), value))
    require(target != '..' and not target.startswith('../') and not target.startswith('/'),
            'archive link escapes prefix')


def archive_inventory(path, prefix=PREFIX, expected_counts=None):
    """Read every archive member; this does not execute setup.sh or extracted code."""
    rows, counts, raw_count = {}, dict(regular=0, directory=0, symlink=0), 0
    root_mode = 0o755
    with tarfile.open(path, 'r:gz') as archive:
        for member in archive:
            raw_count += 1
            name = name_of(member.name)
            mode = member.mode & 0o7777
            require(mode & 0o7000 == 0, 'special execution bits in archive')
            require(name not in rows, 'duplicate normalized archive member')
            if member.isdir():
                counts['directory'] += 1
                if not name:
                    require(raw_count == 1, 'ambiguous archive root')
                    root_mode = mode
                    continue
                row = dict(kind='directory', mode=mode)
            elif member.isreg():
                require(name, 'regular archive root')
                counts['regular'] += 1
                stream = archive.extractfile(member)
                require(stream is not None, 'regular archive member has no bytes')
                with stream:
                    identity = digest(stream)
                require(identity['bytes'] == member.size, 'incomplete archive member')
                row = dict(kind='regular', mode=mode, **identity)
            elif member.issym():
                require(name, 'symlink archive root')
                counts['symlink'] += 1
                link_target(name, member.linkname, prefix)
                row = dict(kind='symlink', mode=mode, target=member.linkname)
            else:
                raise ValueError('archive hard link or special member: ' + name)
            rows[name] = row
    for name in rows:
        for parent in PurePosixPath(name).parents:
            if str(parent) == '.':
                break
            require(str(parent) in rows and rows[str(parent)]['kind'] == 'directory',
                    'archive parent is missing or redirected: ' + name)
    if expected_counts is not None:
        require(counts == expected_counts and raw_count == sum(expected_counts.values()),
                'complete official archive membership differs')
    return rows, dict(raw_members=raw_count, counts=counts, root_mode=root_mode)


def physical_inventory(root):
    root = Path(root).absolute()
    require(not any(p.is_symlink() for p in (root, *root.parents)) and root.is_dir(),
            'canonical prefix must be a physical directory')
    result = {}
    for parent, directories, files in os.walk(root, followlinks=False):
        for name in sorted([*directories, *files]):
            path = Path(parent) / name
            relative = path.relative_to(root).as_posix()
            before = path.lstat()
            mode = stat.S_IMODE(before.st_mode)
            if stat.S_ISLNK(before.st_mode):
                result[relative] = dict(kind='symlink', mode=mode, target=os.readlink(path))
            elif stat.S_ISDIR(before.st_mode):
                result[relative] = dict(kind='directory', mode=mode)
            else:
                require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                        'prefix has a hard link or special member: ' + relative)
                result[relative] = dict(kind='regular', mode=mode, **regular_pin(path))
    return result


def verify_prefix(root, expected, root_mode):
    actual = physical_inventory(root)
    require(actual == expected, 'complete canonical prefix bytes, modes, links or membership differ')
    require(stat.S_IMODE(Path(root).stat().st_mode) == root_mode, 'canonical prefix root mode differs')
    raw = (json.dumps(actual, sort_keys=True, separators=(',', ':')) + '\n').encode()
    return dict(members=len(actual), inventory_bytes=len(raw),
                inventory_sha256=hashlib.sha256(raw).hexdigest())


def extract_exact(archive_path, stage, expected, root_mode):
    stage = Path(stage)
    require(stage.is_dir() and not stage.is_symlink() and not list(stage.iterdir()),
            'extraction requires an owned empty physical stage')
    for name, row in sorted(expected.items(), key=lambda item: (item[0].count('/'), item[0])):
        if row['kind'] == 'directory':
            (stage / name).mkdir()
    with tarfile.open(archive_path, 'r:gz') as archive:
        for member in archive:
            name = name_of(member.name)
            if not name or member.isdir():
                continue
            row, path = expected[name], stage / name
            if member.issym():
                require(row['kind'] == 'symlink' and member.linkname == row['target'], 'archive link changed')
                os.symlink(member.linkname, path)
                if stat.S_IMODE(path.lstat().st_mode) != row['mode']:
                    require(os.chmod in os.supports_follow_symlinks,
                            'platform cannot restore the archive symlink mode without following it')
                    os.chmod(path, row['mode'], follow_symlinks=False)
            else:
                require(member.isreg() and row['kind'] == 'regular', 'archive type changed')
                stream = archive.extractfile(member)
                require(stream is not None, 'archive bytes absent during extraction')
                with stream, path.open('xb') as output:
                    while block := stream.read(1024 * 1024):
                        output.write(block)
                path.chmod(row['mode'])
    for name, row in sorted(expected.items(), key=lambda item: (-item[0].count('/'), item[0])):
        if row['kind'] == 'directory':
            (stage / name).chmod(row['mode'])
    stage.chmod(root_mode)
    return verify_prefix(stage, expected, root_mode)


def publish_absent(stage, prefix):
    """Linux atomic no-replace publication; never replace a pre-existing prefix."""
    library = ctypes.CDLL(None, use_errno=True)
    require(hasattr(library, 'renameat2'), 'atomic no-replace rename is unavailable')
    rename = library.renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    result = rename(-100, os.fsencode(stage), -100, os.fsencode(prefix), 1)
    if result:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), str(prefix))


def save(path, report):
    raw = (json.dumps(report, sort_keys=True, indent=2) + '\n').encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    with os.fdopen(fd, 'wb') as stream:
        os.fchmod(stream.fileno(), 0o644)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    archive, output = args.archive.absolute(), args.output.absolute()
    require(platform.system() == 'Linux' and platform.machine() == 'x86_64', 'official archive requires Linux x86-64')
    require(sys_flags(), 'bootstrap installer requires isolated assertions')
    require(not output.exists() and not output.is_symlink()
            and not output.is_relative_to(PREFIX) and output.parent.is_dir()
            and not any(p.is_symlink() for p in output.parents), 'fresh independent installation receipt required')
    report = dict(schema='hepta.runtime.combined259.canonical-python-installation.v2', status='RUNNING',
                  prefix=str(PREFIX), archive_url=ARCHIVE_URL, business_executed=False,
                  system_python_used_as_business_reference=False, existing_prefix_overwritten=False)
    try:
        before = regular_pin(archive)
        require(before['sha256'] == ARCHIVE_SHA256, 'fixed complete official Python archive differs')
        expected, inventory = archive_inventory(archive, expected_counts=COUNTS)
        require(inventory['raw_members'] == EXPECTED_MEMBERS, 'official complete member count differs')
        report.update(archive=before, archive_members=inventory, expected_inventory=expected)
        require(regular_pin(archive) == before, 'official archive changed while reading')
        if os.path.lexists(PREFIX):
            report['installation'] = 'verified_existing_complete_prefix'
            report['prefix_before'] = verify_prefix(PREFIX, expected, inventory['root_mode'])
        else:
            require(not any(p.is_symlink() for p in PREFIX.parents), 'canonical parent is redirected')
            PREFIX.parent.mkdir(parents=True, exist_ok=True)
            stage = Path(tempfile.mkdtemp(prefix='.hia-combined259-python-v2-', dir=PREFIX.parent))
            report['owned_stage'] = str(stage)
            report['staged_prefix'] = extract_exact(archive, stage, expected, inventory['root_mode'])
            require(regular_pin(archive) == before, 'official archive changed during extraction')
            publish_absent(stage, PREFIX)
            report['installation'] = 'published_complete_absent_prefix'
            report['prefix_before'] = verify_prefix(PREFIX, expected, inventory['root_mode'])
        executable = PREFIX / 'bin/python3.14'
        executable_pin = regular_pin(executable)
        command = [str(executable), '-I', '-B', '-c',
                   'import json,sys; print(json.dumps({"version":list(sys.version_info),"prefix":sys.prefix,"executable":sys.executable},sort_keys=True))']
        environment = {'PATH': '/usr/bin:/bin', 'HOME': str(output.parent), 'LC_ALL': 'C'}
        probe = subprocess.run(command, env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, check=False)
        report['clean_environment_probe'] = dict(argv=command, environment=environment, returncode=probe.returncode,
                                                 stdout=probe.stdout.decode('utf-8', 'strict'),
                                                 stderr=probe.stderr.decode('utf-8', 'strict'))
        require(probe.returncode == 0 and not probe.stderr, 'canonical CPython cannot start after LD_LIBRARY_PATH is cleared')
        value = json.loads(probe.stdout)
        require(value['version'] == [3, 14, 4, 'final', 0]
                and Path(value['prefix']) == PREFIX and Path(value['executable']) == executable,
                'canonical exact reference interpreter differs')
        report['executable'] = executable_pin
        report['prefix_after'] = verify_prefix(PREFIX, expected, inventory['root_mode'])
        require(report['prefix_before'] == report['prefix_after']
                and regular_pin(archive) == before and regular_pin(executable) == executable_pin,
                'canonical installation changed during its original clean-environment launch')
        report['status'] = 'CANONICAL_CPYTHON_3_14_4_PASS'
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), traceback=traceback.format_exc())
        save(output, report)
        raise
    save(output, report)
    print(json.dumps({key: report[key] for key in ('status', 'prefix', 'installation', 'business_executed')}, sort_keys=True))


def sys_flags():
    import sys
    return sys.flags.isolated == 1 and sys.flags.optimize == 0


if __name__ == '__main__':
    main()
