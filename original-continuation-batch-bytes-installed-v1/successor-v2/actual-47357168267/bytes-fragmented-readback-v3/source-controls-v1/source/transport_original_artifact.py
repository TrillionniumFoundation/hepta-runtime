"""Transport one fixed original Actions artifact without executing its contents.

The new run receives byte-identical payloads from the completed collector run.
Its failed overall API label and both failed groups remain unchanged. The six
successful original groups are transported, never reexecuted or relabelled.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time
import zipfile
import zlib

REPOSITORY = 'TrillionniumFoundation/hepta-runtime'
RUNTIME = '6f91f697f1025281f428267b1a871d46bc71fdec'
ORIGINAL_RUN = 47315807199
ORIGINAL_HEAD = 'a02ac3c02af21e49dd51cbb7d577b70fd86a5c38'
ORIGINAL_CONCLUSION = 'failure'
ORIGINAL_ATTEMPT = 1
INVOCATION = '47239181793-1'
LIMIT = 300
CLEANUP = 3
MAX_LOGICAL = 16 << 30
MAX_API = 4 << 20
MAX_STDERR = 1 << 20
KEYS = {'build', 'prepared-source', 'toolchain', 'source', 'complete-transport', 'reader-seal',
        *('shard-' + g for g in ('storage', 'batch_planning', 'batch_effects', 'text', 'shell',
                                'view_components', 'view', 'json', 'execution', 'config', 'system')),
        *('original-' + g for g in ('config', 'state', 'system', 'json', 'storage', 'services'))}


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_uid, st.st_gid,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def directory_identity(st):
    require(stat.S_ISDIR(st.st_mode), 'directory identity is not a directory')
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid)


def strict_json(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            require(key not in out, 'duplicate JSON key')
            out[key] = value
        return out
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError('nonfinite JSON')))


class Budget:
    def __init__(self, seconds=LIMIT, clock=time.monotonic_ns):
        self.clock = clock
        self.started = clock()
        self.deadline = self.started + int(seconds * 1000000000)

    def remaining(self):
        left = (self.deadline - self.clock()) / 1000000000
        if left <= 0:
            raise TimeoutError('fixed original artifact transport wall deadline')
        return left


def member_parts(name):
    require(isinstance(name, str) and name and '\\' not in name and '\0' not in name,
            'invalid ZIP member path')
    parts = tuple(name.split('/'))
    require(all(part not in ('', '.', '..') for part in parts), 'noncanonical ZIP member path')
    return parts


class AnchoredDirectory:
    """Hold every absolute parent, create one owned leaf, and fence named edges."""
    def __init__(self, path, create=False):
        self.path = Path(path).absolute()
        self.edges = []
        self.fds = []
        self.root = None
        try:
            parts = self.path.parts
            require(parts[0] == '/' and all(x not in ('', '.', '..') for x in parts[1:]),
                    'noncanonical absolute output path')
            fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            self.fds.append(fd)
            for index, name in enumerate(parts[1:]):
                parent = fd
                if create and index == len(parts[1:]) - 1:
                    os.mkdir(name, 0o700, dir_fd=parent)
                named = os.stat(name, dir_fd=parent, follow_symlinks=False)
                expected = directory_identity(named)
                fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                self.fds.append(fd)
                require(directory_identity(os.fstat(fd)) == expected, 'output ancestor changed on open')
                self.edges.append((parent, name, fd, expected))
            self.root = fd
            self.fence()
        except BaseException:
            self.close()
            raise

    def fence(self):
        for parent, name, fd, expected in self.edges:
            require(directory_identity(os.fstat(fd)) == expected
                    and directory_identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) == expected,
                    'output ancestor is no longer the original named directory')

    def close(self):
        for fd in reversed(self.fds):
            os.close(fd)
        self.fds.clear()

    def __enter__(self):
        return self

    def __exit__(self, kind, value, traceback):
        try:
            self.fence()
        finally:
            self.close()


class Payload:
    """Use held no-follow parent FDs for writes and independent complete rereads."""
    def __init__(self, anchor, budget):
        self.anchor, self.budget = anchor, budget
        self.directories = {(): directory_identity(os.fstat(anchor.root))}
        self.files = {}

    @contextlib.contextmanager
    def parent(self, parts, create=False):
        opened = []
        edges = []
        current = self.anchor.root
        prefix = ()
        try:
            self.anchor.fence()
            for name in parts:
                self.budget.remaining()
                prefix += (name,)
                if create and prefix not in self.directories:
                    os.mkdir(name, 0o755, dir_fd=current)
                    expected = directory_identity(os.stat(name, dir_fd=current, follow_symlinks=False))
                    self.directories[prefix] = expected
                require(prefix in self.directories, 'unrecorded payload directory')
                expected = self.directories[prefix]
                named = os.stat(name, dir_fd=current, follow_symlinks=False)
                require(directory_identity(named) == expected, 'payload parent changed before open')
                fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
                opened.append(fd)
                require(directory_identity(os.fstat(fd)) == expected, 'payload parent changed on open')
                edges.append((current, name, fd, expected))
                current = fd
            yield current
        finally:
            try:
                for parent, name, fd, expected in edges:
                    require(directory_identity(os.fstat(fd)) == expected
                            and directory_identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) == expected,
                            'payload parent changed before close')
                self.anchor.fence()
            finally:
                for fd in reversed(opened):
                    os.close(fd)

    def write(self, parts, source, declared_size, declared_crc):
        require(parts not in self.files and parts not in self.directories, 'duplicate payload member')
        digest, crc, size = hashlib.sha256(), 0, 0
        with self.parent(parts[:-1], create=True) as parent:
            fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
            with os.fdopen(fd, 'wb') as target:
                initial = os.fstat(target.fileno())
                require(stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1, 'new payload leaf differs')
                while True:
                    self.budget.remaining()
                    raw = source.read(1 << 20)
                    if not raw:
                        break
                    size += len(raw)
                    require(size <= declared_size, 'decoded member exceeds declared byte length')
                    digest.update(raw)
                    crc = zlib.crc32(raw, crc)
                    target.write(raw)
                require(size == declared_size and (crc & 0xffffffff) == declared_crc,
                        'incomplete ZIP member or CRC mismatch')
                target.flush()
                os.fchmod(target.fileno(), 0o644)
                os.fsync(target.fileno())
                final = os.fstat(target.fileno())
                require(stat.S_ISREG(final.st_mode) and final.st_nlink == 1 and final.st_size == size,
                        'payload leaf type, links or length changed')
                require(stamp(final) == stamp(os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)),
                        'payload leaf replaced before closing writer')
                self.files[parts] = {'bytes': size, 'sha256': digest.hexdigest(),
                                     'crc32': '%08x' % (crc & 0xffffffff), 'stamp': stamp(final)}
            os.fsync(parent)
        return {key: value for key, value in self.files[parts].items() if key != 'stamp'}

    def verify(self):
        actual_files, actual_dirs = set(), {()}
        for parts, expected in sorted(self.directories.items()):
            with self.parent(parts) as directory:
                require(directory_identity(os.fstat(directory)) == expected, 'payload directory identity changed')
                for name in os.listdir(directory):
                    self.budget.remaining()
                    entry = os.stat(name, dir_fd=directory, follow_symlinks=False)
                    path = parts + (name,)
                    if stat.S_ISDIR(entry.st_mode):
                        require(path in self.directories, 'additional payload directory')
                        actual_dirs.add(path)
                    else:
                        require(stat.S_ISREG(entry.st_mode) and path in self.files, 'additional or special payload leaf')
                        actual_files.add(path)
        require(actual_files == set(self.files) and actual_dirs == set(self.directories),
                'payload namespace is incomplete')
        for parts, expected in sorted(self.files.items()):
            with self.parent(parts[:-1]) as parent:
                fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
                with os.fdopen(fd, 'rb') as stream:
                    before = os.fstat(stream.fileno())
                    require(stamp(before) == expected['stamp'], 'payload leaf identity changed since write')
                    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                            and stat.S_IMODE(before.st_mode) == 0o644, 'payload mode or links changed')
                    digest, size = hashlib.sha256(), 0
                    while True:
                        self.budget.remaining()
                        raw = stream.read(1 << 20)
                        if not raw:
                            break
                        size += len(raw)
                        digest.update(raw)
                    require(size == expected['bytes'] and digest.hexdigest() == expected['sha256'],
                            'written payload bytes changed')
                    require(stamp(before) == stamp(os.fstat(stream.fileno()))
                            == stamp(os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)),
                            'payload leaf changed during independent readback')
        self.anchor.fence()
        self.budget.remaining()
        return {'files': len(self.files), 'directories': len(self.directories),
                'bytes': sum(value['bytes'] for value in self.files.values()),
                'independent_complete_leaf_sha_and_exact_namespace': True}


def read_regular(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as source:
        before = os.fstat(source.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= limit,
                'input is not a bounded single-link regular file')
        raw = source.read(limit + 1)
        require(len(raw) == before.st_size, 'bounded input length differs')
        require(stamp(before) == stamp(os.fstat(source.fileno())) == stamp(Path(path).lstat()),
                'input changed during complete read')
    return raw


def durable_json(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as target:
        target.write(raw)
        target.flush()
        os.fsync(target.fileno())
    parent = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    require(read_regular(path, len(raw)) == raw, 'retained report differs')
    return pin(raw)


def command_to_file(command, path, limit, budget, rows):
    stderr_path = path.with_suffix(path.suffix + '.stderr')
    row = {'argv': command, 'returncode': None, 'cleanup_limit_seconds': CLEANUP}
    rows.append(row)
    process = None
    cleanup_deadline = None
    digest, size = hashlib.sha256(), 0
    with path.open('xb') as output, stderr_path.open('xb') as stderr:
        try:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=stderr, start_new_session=True)
            row['pid'] = process.pid
            while True:
                budget.remaining()
                raw = process.stdout.read1(1 << 20)
                if not raw:
                    break
                size += len(raw)
                require(size <= limit, 'fixed network response exceeds original bound')
                digest.update(raw)
                output.write(raw)
            row['returncode'] = process.wait(timeout=budget.remaining())
            require(row['returncode'] == 0, 'official API transport exited nonzero')
            output.flush(); os.fsync(output.fileno())
            stderr.flush(); os.fsync(stderr.fileno())
        except BaseException as error:
            row['first_error'] = {'type': type(error).__name__, 'message': str(error)}
            raise
        finally:
            if process is not None:
                first_error = sys.exc_info()[1]
                try:
                    if process.poll() is None:
                        cleanup_deadline = time.monotonic() + CLEANUP
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        process.wait(timeout=max(0.001, cleanup_deadline - time.monotonic()))
                except BaseException as cleanup_error:
                    row['cleanup_error'] = {'type': type(cleanup_error).__name__, 'message': str(cleanup_error)}
                    if first_error is None:
                        raise
                    first_error.add_note('Owned transport cleanup: ' + repr(cleanup_error))
                finally:
                    row['returncode'] = process.returncode
                    row['reaped'] = process.returncode is not None
                    process.stdout.close()
    row['stdout'] = {'bytes': size, 'sha256': digest.hexdigest()}
    row['stderr'] = pin(read_regular(stderr_path, MAX_STDERR))
    budget.remaining()
    return row['stdout']


def api(path, out, budget, commands):
    command_to_file(['gh', 'api', 'repos/' + REPOSITORY + '/' + path], out, MAX_API, budget, commands)
    return strict_json(read_regular(out, MAX_API))


def verify_manifest(value):
    require(value['schema'] == 'hepta.runtime.r8-completed-collector-continuation.v1'
            and value['repository'] == REPOSITORY and value['runtime_source'] == RUNTIME
            and value['original_run'] == ORIGINAL_RUN and value['original_attempt'] == ORIGINAL_ATTEMPT
            and value['original_invocation'] == INVOCATION and value['original_run_api_conclusion'] == ORIGINAL_CONCLUSION,
            'fixed original workflow binding differs')
    require(value['transport_wall_seconds'] == LIMIT and value['transport_cleanup_seconds'] == CLEANUP
            and value['max_zip_decoded_bytes'] == MAX_LOGICAL, 'transport bounds differ')
    items = value['artifacts']
    require(len(items) == len(KEYS) == 23 and {x['key'] for x in items} == KEYS
            and len({x['id'] for x in items}) == 23 and len({x['name'] for x in items}) == 23,
            'original artifact domain is incomplete or duplicated')
    for item in items:
        require(type(item['id']) is int and item['id'] > 0 and type(item['bytes']) is int and item['bytes'] > 0
                and re.fullmatch('[0-9a-f]{64}', item['sha256']) is not None
                and re.fullmatch('[a-zA-Z0-9_.-]+', item['name']) is not None
                and ((item['key'] != 'reader-seal' and RUNTIME + '-' + INVOCATION in item['name'])
                     or (item['key'] == 'reader-seal' and item['name'] ==
                         'hia-r8-original-reader-job900-' + ORIGINAL_HEAD + '-' + str(ORIGINAL_RUN) + '-1')),
                'invalid fixed artifact entry')
    return {x['key']: x for x in items}


def verify_api(run, artifact, item):
    require(run['id'] == ORIGINAL_RUN and run['head_sha'] == ORIGINAL_HEAD and run['run_attempt'] == 1
            and run['status'] == 'completed' and run['conclusion'] == ORIGINAL_CONCLUSION,
            'original completed collector run identity changed')
    require(run['repository']['full_name'] == REPOSITORY, 'original repository differs')
    require(artifact['id'] == item['id'] and artifact['name'] == item['name']
            and artifact['size_in_bytes'] == item['bytes'] and artifact['digest'] == 'sha256:' + item['sha256']
            and artifact['expired'] is False and artifact['workflow_run']['id'] == ORIGINAL_RUN
            and artifact['workflow_run']['head_sha'] == ORIGINAL_HEAD, 'original artifact identity differs')


def extract_payload(archive, expected, output, budget):
    inventory = []
    fd = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as held:
        before = os.fstat(held.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size == expected['bytes'],
                'original ZIP size or identity differs')
        def hash_original():
            held.seek(0)
            digest = hashlib.sha256()
            while True:
                budget.remaining()
                raw = held.read(1 << 20)
                if not raw:
                    break
                digest.update(raw)
            require(digest.hexdigest() == expected['sha256'], 'original full ZIP SHA differs')
        hash_original()
        with AnchoredDirectory(output, create=True) as anchor:
            payload = Payload(anchor, budget)
            held.seek(0)
            with zipfile.ZipFile(held) as zipped:
                entries = zipped.infolist()
                require(0 < len(entries) <= 1000000 and len({x.filename for x in entries}) == len(entries),
                        'empty, oversized or duplicate ZIP member inventory')
                require(sum(x.file_size for x in entries) <= MAX_LOGICAL, 'original decoded byte bound exceeded')
                for entry in entries:
                    budget.remaining()
                    require(not entry.is_dir(), 'outer Actions payload has a directory entry that upload cannot preserve')
                    require(not entry.flag_bits & 1 and stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG),
                            'encrypted or special outer Actions payload member')
                    parts = member_parts(entry.filename)
                    with zipped.open(entry) as source:
                        result = payload.write(parts, source, entry.file_size, entry.CRC)
                    inventory.append({'name': entry.filename, **result, 'compressed_bytes': entry.compress_size,
                                      'original_external_attr': entry.external_attr,
                                      'staging_mode': 0o644})
            readback = payload.verify()
            hash_original()
            require(stamp(before) == stamp(os.fstat(held.fileno())) == stamp(Path(archive).lstat()),
                    'original ZIP changed during complete payload transport')
            anchor.fence()
        budget.remaining()
    return inventory, readback


def finalize(root, report, budget, publish):
    """Only the same absolute deadline after durable save and flush permits success."""
    saved = None
    try:
        budget.remaining()
        saved = durable_json(root / 'report.json', report)
        publish(saved)
        budget.remaining()
    except BaseException as error:
        late = {'schema': 'hepta.runtime.r8-original-transport-terminal-hold.v1', 'status': 'HOLD',
                'first_report': saved, 'first_error': report.get('error'), 'terminal_error': repr(error),
                'transport_wall_seconds': LIMIT, 'same_deadline_ns': budget.deadline,
                'completed_within_budget': False}
        durable_json(root / 'terminal-hold.json', late)
        return False
    return report['status'] == 'COMPLETE_ORIGINAL_PAYLOAD_TRANSPORT'


def main():
    budget = Budget()
    parser = argparse.ArgumentParser()
    parser.add_argument('--manifest', required=True)
    parser.add_argument('--manifest-sha256', required=True)
    parser.add_argument('--artifact-key', required=True, choices=sorted(KEYS))
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            'transport requires Python -I -B without optimization')
    require(os.environ.get('GITHUB_REPOSITORY') == REPOSITORY, 'unexpected execution repository')
    raw = read_regular(Path(args.manifest), 128 << 10)
    require(pin(raw)['sha256'] == args.manifest_sha256, 'frozen whole manifest SHA differs')
    manifest = strict_json(raw)
    item = verify_manifest(manifest)[args.artifact_key]
    root = Path(os.environ['RUNNER_TEMP']) / ('hia-r8-continue-' + args.artifact_key)
    root.mkdir(mode=0o700)
    commands = []
    report = {'schema': 'hepta.runtime.r8-original-payload-transport.v1', 'status': 'HOLD',
        'original': item, 'original_run': ORIGINAL_RUN, 'original_attempt': 1,
        'original_api_conclusion': ORIGINAL_CONCLUSION, 'manifest': pin(raw), 'commands': commands,
        'transport_wall_seconds': LIMIT, 'cleanup_seconds': CLEANUP,
        'new_run': os.environ.get('GITHUB_RUN_ID'), 'new_attempt': os.environ.get('GITHUB_RUN_ATTEMPT'),
        'artifact_code_executed': False, 'original_native_result_reclassified': False,
        'native_qualification_inherited': False, 'error': None}
    def alarm(*_):
        raise TimeoutError('fixed original artifact transport wall deadline')
    previous_handler = signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(signal.ITIMER_REAL, budget.remaining())
    try:
        run = api('actions/runs/' + str(ORIGINAL_RUN), root / 'original-run.json', budget, commands)
        artifact = api('actions/artifacts/' + str(item['id']), root / 'original-artifact.json', budget, commands)
        verify_api(run, artifact, item)
        archive = root / 'original.zip'
        downloaded = command_to_file(['gh', 'api', 'repos/' + REPOSITORY + '/actions/artifacts/'
            + str(item['id']) + '/zip'], archive, item['bytes'], budget, commands)
        require(downloaded == {'bytes': item['bytes'], 'sha256': item['sha256']}, 'downloaded original ZIP differs')
        inventory, readback = extract_payload(archive, item, root / 'payload', budget)
        report['inventory'] = inventory
        report['readback'] = readback
        report['original_zip'] = downloaded
        report['status'] = 'COMPLETE_ORIGINAL_PAYLOAD_TRANSPORT'
        report['elapsed_ns'] = budget.clock() - budget.started
    except BaseException as error:
        report['error'] = {'type': type(error).__name__, 'message': str(error)}
        report['status'] = 'HOLD'
    def publish(saved):
        output = Path(os.environ['GITHUB_OUTPUT'])
        with output.open('a', encoding='utf-8') as stream:
            stream.write('artifact_name=' + item['name'] + '\n')
            stream.write('payload_path=' + str(root / 'payload') + '\n')
            stream.write('report_path=' + str(root) + '\n')
            stream.flush(); os.fsync(stream.fileno())
        print(json.dumps({'status': report['status'], 'key': item['key'], 'original_artifact': item['id'],
            'report': saved, 'elapsed_ns': budget.clock() - budget.started}), flush=True)
    try:
        good = finalize(root, report, budget, publish)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)
    return 0 if good else 1


if __name__ == '__main__':
    raise SystemExit(main())
