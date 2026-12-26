"""Read only two protocol-pinned system binaries; task-source policy is unchanged."""
import os
from pathlib import Path
import stat
import COMMON as C

PATHS = {
    'python': '/opt/codex/runtimes/codex-primary-runtime/dependencies/python/bin/python3.12',
    'linker': '/usr/bin/x86_64-linux-gnu-ld.bfd',
}
STAT_FIELDS = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink',
               'st_size', 'st_mtime_ns', 'st_ctime_ns')

def _same(before, after):
    return all(getattr(before, k) == getattr(after, k) for k in STAT_FIELDS)

def _metadata(info, expected):
    C.need(type(expected) is dict and set(expected) == {'uid', 'gid', 'mode', 'nlink'},
           'explicit complete system-binary metadata')
    C.need(all(type(x) is int and x >= 0 for x in expected.values()),
           'integer system-binary metadata')
    actual = {'uid': info.st_uid, 'gid': info.st_gid,
              'mode': stat.S_IMODE(info.st_mode), 'nlink': info.st_nlink}
    C.need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
           not info.st_mode & 0o022 and info.st_mode & 0o111 and actual == expected,
           'exact nonwritable regular executable system-binary metadata')

def read(p, role):
    C.need(type(role) is str and role in PATHS, 'two fixed system-binary roles')
    registered = p['system_binaries']
    C.need(type(registered) is dict and set(registered) == set(PATHS),
           'exact system-binary registration set')
    item = registered[role]
    C.need(type(item) is dict and set(item) == {'path', 'identity', 'metadata'},
           'closed system-binary descriptor')
    C.need(item['path'] == PATHS[role], 'fixed protocol system-binary path')
    identity = p['python']['identity'] if role == 'python' else {
        k: p['linker'][k] for k in ('bytes', 'sha256')}
    expected_path = p['python']['executable'] if role == 'python' else p['linker']['path']
    C.need(item['path'] == expected_path and item['identity'] == identity,
           'system binary bound to interpreter/linker identity')
    C.need(type(identity) is dict and set(identity) == {'bytes', 'sha256'} and
           type(identity['bytes']) is int and 0 < identity['bytes'] <= 32 * 1024 * 1024,
           'bounded explicit system-binary identity')
    path = Path(item['path'])
    C.need(path.is_absolute() and path.resolve(strict=True) == path,
           'canonical absolute system binary')
    before = path.lstat(); _metadata(before, item['metadata'])
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        opened = os.fstat(stream.fileno())
        C.need(_same(before, opened), 'system binary replaced before read')
        raw = stream.read(identity['bytes'] + 1)
        C.need(_same(before, os.fstat(stream.fileno())), 'system binary changed during read')
    C.need(_same(before, path.lstat()), 'system binary pathname changed during read')
    C.need(C.pin(raw) == identity, 'complete pinned system-binary bytes')
    return raw
