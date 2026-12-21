"""Extract one pinned package, use one bounded user unit, preserve terminal evidence."""
from pathlib import Path, PurePosixPath
import hashlib
import json
import os
import resource
import subprocess
import sys
import time
import zipfile

ROOT = Path('/home/qian-qi/.local/state/hepta-research/wsp4e1f-hcsn-seven-group-attribution-20261221-r1')
UNIT = 'hepta-wsp4e1f-hcsn-seven-group-attribution-20261221-r1.service'


def main():
    start = time.monotonic()
    cpu = time.process_time()
    if len(sys.argv) != 4:
        raise ValueError('archive, archive SHA and protocol SHA required')
    archive = Path(sys.argv[1])
    raw = archive.read_bytes()
    if len(raw) > 4194304 or hashlib.sha256(raw).hexdigest() != sys.argv[2]:
        raise ValueError('prelaunch archive identity')
    ROOT.mkdir()
    with zipfile.ZipFile(archive) as bundle:
        members = bundle.infolist()
        if len(members) > 64 or len({x.filename for x in members}) != len(members) or sum(item.file_size for item in members) > 8388608:
            raise ValueError('prelaunch archive bounds')
        for item in members:
            path = PurePosixPath(item.filename)
            if path.is_absolute() or any(part in ('..', '.') for part in path.parts) or item.is_dir() or (item.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError('unexpected archive entry')
            destination = ROOT.joinpath(*path.parts)
            destination.parent.mkdir(parents=True, exist_ok=True)
            with destination.open('xb') as stream:
                stream.write(bundle.read(item))
    (ROOT / 'build').mkdir()
    protocol = ROOT / 'preparation/PROTOCOL_FROZEN.private.json'
    if hashlib.sha256(protocol.read_bytes()).hexdigest() != sys.argv[3]:
        raise ValueError('frozen protocol identity')
    args = ['/usr/bin/systemd-run', '--user', '--quiet', '--wait', '--pipe', '--collect',
            '--unit=' + UNIT, '-p', 'CPUQuota=100%', '-p', 'MemoryMax=1073741824',
            '-p', 'RuntimeMaxSec=210s', '-p', 'KillMode=control-group',
            '-p', 'KillSignal=SIGKILL', '-p', 'TimeoutStopSec=5s', '-p', 'Restart=no',
            '/usr/bin/python3.12', '-I', '-B', str(ROOT / 'source/run_once.py'),
            str(protocol), sys.argv[3]]
    env = dict(os.environ)
    env['XDG_RUNTIME_DIR'] = '/run/user/' + str(os.getuid())
    env['DBUS_SESSION_BUS_ADDRESS'] = 'unix:path=' + env['XDG_RUNTIME_DIR'] + '/bus'
    receipt = {'event_key': 'wsp4e1f-hcsn-seven-group-attribution-20261221-r1',
               'unit': UNIT, 'argv': args, 'archive_sha256': sys.argv[2],
               'protocol_sha256': sys.argv[3], 'automatic_retry': False}
    (ROOT / 'OUTER_STARTED.json').write_text(json.dumps(receipt, indent=2) + '\n')
    try:
        result = subprocess.run(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=225, check=False)
        receipt.update(returncode=result.returncode, stdout=result.stdout.decode('utf8', 'replace'),
                       stderr=result.stderr.decode('utf8', 'replace'))
    except subprocess.TimeoutExpired as error:
        receipt.update(returncode=None, error='outer systemd wait deadline',
                       stdout=(error.stdout or b'').decode('utf8', 'replace'),
                       stderr=(error.stderr or b'').decode('utf8', 'replace'))
        stopped = subprocess.run(['/usr/bin/systemctl', '--user', 'kill', '--kill-whom=all',
                                  '--signal=SIGKILL', UNIT], env=env, capture_output=True, timeout=5)
        receipt['own_unit_kill_returncode'] = stopped.returncode
    status = subprocess.run(['/usr/bin/systemctl', '--user', 'show', UNIT,
                              '-p', 'LoadState', '-p', 'ActiveState', '-p', 'SubState', '-p', 'Result'],
                            env=env, capture_output=True, timeout=5)
    receipt['unit_terminal_observation'] = {'returncode': status.returncode,
                                           'stdout': status.stdout.decode('utf8', 'replace'),
                                           'stderr': status.stderr.decode('utf8', 'replace')}
    receipt['outer_wrapper_CPU_seconds'] = time.process_time() - cpu
    receipt['outer_wall_seconds_before_artifact'] = time.monotonic() - start
    receipt['outer_timing_scope'] = 'wrapper only; service CPU is separately reported by owner; artifact compression excluded'
    (ROOT / 'OUTER_TERMINAL.json').write_text(json.dumps(receipt, indent=2) + '\n')
    artifact = ROOT.parent / 'wsp4e1f-hcsn-seven-group-attribution-20261221-r1-complete.zip'
    files = [path for path in sorted(ROOT.rglob('*')) if path.is_file()]
    if sum(path.stat().st_size for path in files) > 33554432:
        raise ValueError('complete payload exceeds declared artifact cap')
    with zipfile.ZipFile(artifact, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as bundle:
        for path in files:
            bundle.write(path, path.relative_to(ROOT).as_posix())
    raw = artifact.read_bytes()
    print(json.dumps({'outer': receipt, 'artifact': {'path': str(artifact), 'bytes': len(raw),
                      'sha256': hashlib.sha256(raw).hexdigest(), 'files': len(files)}}))
    return 0 if receipt.get('returncode') == 0 else 1


if __name__ == '__main__':
    raise SystemExit(main())
