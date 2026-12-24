#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Install a separate loopback-only operator controller as the current user.
Never alters Desktop Commander, sudoers, existing runtime units or SSH credentials.
Refuses to overwrite an existing installation; preserve it for explicit upgrades.
"""
import argparse
import fcntl
import hashlib
import json
import os
import pathlib
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import time
import types

ROOT = pathlib.Path(__file__).resolve().parents[1]
# Consume the selected source bytes, never an adjacent or cached .pyc module.
_release_package = types.ModuleType("_operator_release_package")
_release_package.__file__ = str(ROOT / "deploy/release_package.py")
exec(compile((ROOT / "deploy/release_package.py").read_bytes(),
             _release_package.__file__, "exec", dont_inherit=True),
     _release_package.__dict__)
SERVICE = 'hepta-runtime-operator.service'

# Read-only remote intake. The runtime still owns all directory creation and
# repeats its strict no-follow, account-owned 0700 admission at actual use.
REMOTE_STATE_INSPECTION = r"""
import json, os, pathlib, platform, re, stat, sys

def inspect_remote_state(raw):
    if not isinstance(raw, str) or not raw.startswith("/") or any(
            part in (".", "..") for part in raw.split("/")):
        raise RuntimeError("unsafe remote state path")
    parts = [part for part in (raw + "/jobs").split("/") if part]
    if len(parts) < 3:
        raise RuntimeError("remote state must name a dedicated directory")
    shared = getattr(os, "O_PATH", os.O_RDONLY) if sys.platform == "linux" else os.O_RDONLY
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    handles = []
    result = {}
    try:
        descriptor = os.open("/", shared | flags)
        handles.append(descriptor)
        for offset, part in enumerate(parts):
            private = offset >= len(parts) - 2
            role = "root" if offset == len(parts) - 2 else "jobs"
            try:
                child = os.open(part, (os.O_RDONLY if private else shared) | flags,
                                dir_fd=descriptor)
            except FileNotFoundError:
                if not private:
                    raise RuntimeError("remote state shared parent is missing; nothing created") from None
                # The original creator needs a readable parent for its fsync
                # barrier. Inspect the same parent without creating any member.
                readable = os.open(".", os.O_RDONLY | flags, dir_fd=descriptor)
                handles.append(readable)
                before, after = os.fstat(descriptor), os.fstat(readable)
                if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
                    raise RuntimeError("remote state parent identity changed")
                result[role] = {"exists": False}
                if role == "root":
                    result["jobs"] = {"exists": False}
                break
            handles.append(child)
            info = os.fstat(child)
            if private:
                if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                    raise RuntimeError("unsafe remote state/" + role +
                                       " directory; existing permissions are never repaired")
                result[role] = {"exists": True, "uid": info.st_uid,
                                "mode": format(stat.S_IMODE(info.st_mode), "04o"),
                                "device": info.st_dev, "inode": info.st_ino}
            descriptor = child
        return {"schema": "hepta.operator.remote-state-readiness.v1", "status": "READY",
                "path": raw, "read_only": True, **result}
    finally:
        for descriptor in reversed(handles):
            os.close(descriptor)

def observe(namespace):
    if namespace is not None and (not isinstance(namespace, str) or
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", namespace) is None):
        raise RuntimeError("remote state namespace must be one bounded simple component")
    home = str(pathlib.Path.home())
    if not home.startswith("/"):
        raise RuntimeError("unresolved target home")
    name = "hepta-runtime-operator-host" + ("-" + namespace if namespace is not None else "")
    state = str(pathlib.Path(home) / ".local" / "state" / name)
    return {"hostname": platform.node(), "uid": os.getuid(), "home": home,
            "platform": "linux" if sys.platform == "linux" else "macos" if sys.platform == "darwin" else sys.platform,
            "remote_state_dir": state, "remote_state_check": inspect_remote_state(state)}

if __name__ == "__main__":
    print(json.dumps(observe(json.loads(sys.argv[1]))))
"""


def run(args, **kwargs):
    try:
        return subprocess.run(args, check=True, text=True, capture_output=True, timeout=40, **kwargs)
    except subprocess.CalledProcessError as error:
        raise RuntimeError(f"{args[0]} exited {error.returncode}: {error.stderr.strip()}") from None


def digest(path):
    with pathlib.Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def atomic_write(path, content, mode=0o600):
    path = pathlib.Path(path)
    tmp = path.with_name(path.name + '.new-' + secrets.token_hex(6))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        # A first installation never replaces a named object, including a
        # dangling link or one created after the initial lock-protected check.
        os.link(tmp, path, follow_symlinks=False)
    finally:
        tmp.unlink()


def unit_quote(value):
    return '"' + str(value).replace('\\', '\\\\').replace('"', '\\"').replace('%', '%%') + '"'


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--binary')
    ap.add_argument('--host', action='append', required=True, help='runtime-name=existing-SSH-alias; repeat for each explicitly trusted host')
    ap.add_argument('--port', type=int, default=8790)
    ap.add_argument('--remote-state-namespace', help='Optional stable suffix for a dedicated remote state directory; existing permissions are never repaired')
    ap.add_argument('--check-only', action='store_true')
    ap.add_argument('--out', required=True, help='Non-secret installation/inspection report')
    _release_package.add_selection_arguments(ap)
    a = ap.parse_args()
    if a.remote_state_namespace is not None and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', a.remote_state_namespace):
        ap.error('remote state namespace must be one simple component of 1..64 characters')
    release_selection = _release_package.select_for_installer(a, ROOT)
    Client = _release_package.load_http_client(ROOT, release_selection)
    if not a.check_only and os.geteuid() == 0:
        raise RuntimeError("install this controller as the normal desktop login, not root")
    os.environ.setdefault('XDG_RUNTIME_DIR', f'/run/user/{os.getuid()}')
    os.environ.setdefault('DBUS_SESSION_BUS_ADDRESS', f"unix:path=/run/user/{os.getuid()}/bus")
    if not 1024 <= a.port <= 65535:
        ap.error('use an unprivileged port in 1024..65535')
    hosts, meta = {}, {}
    for item in a.host:
        name, sep, alias = item.partition('=')
        if not sep or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', name) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', alias) or name.startswith('-') or alias.startswith('-'):
            ap.error('host must be a simple name=existing-SSH-alias, not a raw user/port override')
        if name in hosts:
            ap.error('duplicate host name')
        command = '/usr/bin/python3 -I -B -c ' + shlex.quote(REMOTE_STATE_INSPECTION) + ' ' + shlex.quote(json.dumps(a.remote_state_namespace))
        p = run(['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ForwardAgent=no', '-o', 'ConnectTimeout=8', alias, command])
        m = json.loads(p.stdout)
        if m['platform'] not in ('linux', 'macos') or not m['home'].startswith('/'):
            raise RuntimeError('unsupported or unresolved target platform/home: ' + name)
        state_name = 'hepta-runtime-operator-host' + ('-' + a.remote_state_namespace if a.remote_state_namespace is not None else '')
        expected_state = str(pathlib.Path(m['home']) / '.local' / 'state' / state_name)
        check = m.get('remote_state_check', {})
        if m.get('remote_state_dir') != expected_state or check.get('schema') != 'hepta.operator.remote-state-readiness.v1' or check.get('status') != 'READY' or check.get('path') != expected_state or check.get('read_only') is not True:
            raise RuntimeError('remote state inspection differs from the explicit selection: ' + name)
        meta[name] = m
        hosts[name] = {'ssh_target': alias, 'platform': m['platform'], 'execution_mode': 'operator',
                       'remote_state_dir': expected_state,
                       'allow_execute': True, 'allow_pty': True, 'allow_write': True,
                       'allow_job_network': True, 'allow_detached_fallback': True,
                       'allowed_read_path_prefixes': ['/'], 'allowed_write_path_prefixes': ['/']}
    probe_attempt = secrets.token_hex(16)
    report = {'hosts': meta, 'operator_authority': 'configured SSH login and its existing OS/sudo permissions', 'installed': False,
              'remote_state_namespace': a.remote_state_namespace,
              'probe_attempt': probe_attempt,
              'uid_probe_keys': {name: 'operator-install-uid-' + probe_attempt + '-' + name for name in hosts}}
    if release_selection is not None:
        report['release_selection'] = release_selection
    if a.check_only:
        pathlib.Path(a.out).write_text(json.dumps(report, indent=2))
        print(json.dumps(report, indent=2))
        return
    if not a.binary:
        ap.error('--binary is required to install')
    binary = pathlib.Path(a.binary).resolve(strict=True)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise RuntimeError('binary is not an executable file')
    if release_selection is None:
        revision = run(['git', 'rev-parse', 'HEAD'], cwd=ROOT).stdout.strip()
        run(['git', 'diff', '--quiet', 'HEAD', '--'], cwd=ROOT)
    else:
        revision = release_selection['source_commit']
    sha = digest(binary)
    if release_selection is not None and sha != release_selection['binary_sha256']:
        raise RuntimeError('selected package runtime binary changed')
    home = pathlib.Path.home()
    conf = home / '.config/hepta-runtime-operator'
    state = home / '.local/state/hepta-runtime-operator'
    workspace = home / '.local/share/hepta-runtime-operator/workspace'
    unit = home / '.config/systemd/user' / SERVICE
    release = home / '.local/lib/hepta-runtime/releases' / ('operator-' + sha[:16])
    for folder in [conf, state, workspace]:
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (conf / 'install.lock').open('a') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        if any(os.path.lexists(path) for path in (unit, conf / 'runtime.json', conf / 'token')):
            raise RuntimeError('operator installation already exists; nothing overwritten; use a reviewed explicit upgrade')
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', a.port))
        release.mkdir(parents=True, exist_ok=True)
        installed = release / 'hepta-runtime'
        if installed.exists():
            if digest(installed) != sha:
                raise RuntimeError('existing immutable release hash mismatch')
        else:
            shutil.copy2(binary, installed)
            installed.chmod(0o755)
        if digest(installed) != sha:
            raise RuntimeError('installed binary verification failed')
        _release_package.recheck_selection(release_selection)
        token = secrets.token_hex(32)
        atomic_write(conf / 'token', token + '\n', 0o600)
        cfg = {'state_dir': str(state), 'controller_workspace_roots': ['/'], 'hosts': hosts}
        atomic_write(conf / 'runtime.json', json.dumps(cfg, indent=2) + '\n')
        unit.parent.mkdir(parents=True, exist_ok=True)
        command = [installed, 'mcp', '--path', workspace, '--bind', f'127.0.0.1:{a.port}', '--runtime-config', conf / 'runtime.json', '--auth-token-file', conf / 'token']
        content = '[Unit]\nDescription=Hepta Runtime trusted operator controller\nStartLimitIntervalSec=60\nStartLimitBurst=5\n\n[Service]\nType=simple\nExecStart=' + ' '.join(map(unit_quote, command)) + '\nWorkingDirectory=' + str(workspace).replace('%', '%%') + '\nEnvironment=PATH=/usr/local/bin:/usr/bin:/bin\nNoNewPrivileges=yes\nUMask=0077\nRestart=on-failure\nRestartSec=3\nTimeoutStopSec=15\nKillMode=control-group\n\n[Install]\nWantedBy=default.target\n'
        atomic_write(unit, content)
        url = f'http://127.0.0.1:{a.port}/mcp'
        try:
            run(['systemd-analyze', '--user', 'verify', str(unit)])
            run(['systemctl', '--user', 'daemon-reload'])
            run(['systemctl', '--user', 'enable', '--now', SERVICE])
            client = None
            for _ in range(60):
                try:
                    client = Client(url, token)
                    break
                except (OSError, RuntimeError):
                    time.sleep(.2)
            if client is None:
                raise RuntimeError('installed endpoint did not become ready')
            # Retain the original probe keys before any remote validation job.
            atomic_write(pathlib.Path(a.out), json.dumps(report, indent=2) + '\n')
            listed = client.call('host_list', {})['hosts']
            assert {h['name'] for h in listed} == set(hosts)
            assert all(h['execution_mode'] == 'operator' for h in listed)
            for name in hosts:
                j = client.call('process_start', {'host': name, 'executable': '/usr/bin/id', 'args': ['-u'], 'timeout_seconds': 15, 'idempotency_key': report['uid_probe_keys'][name]})['job']['id']
                status = client.call('process_wait', {'host': name, 'job_id': j, 'timeout_seconds': 20})
                assert status['state'] == 'succeeded', (name, status)
                value = client.call('process_read', {'host': name, 'job_id': j})['stdout']['text'].strip()
                assert value == str(meta[name]['uid']), (name, value)
            run(['systemctl', '--user', 'is-active', SERVICE])
            _release_package.recheck_selection(release_selection)
            report.update({'installed': True, 'source_revision': revision, 'binary_sha256': sha,
                           'binary': str(installed), 'service': SERVICE, 'endpoint': url,
                           'token_file': str(conf / 'token'), 'config_file': str(conf / 'runtime.json'),
                           'chatgpt_tunnel_verified': False, 'desktop_commander_changed': False})
            atomic_write(conf / 'manifest.json', json.dumps(report, indent=2) + '\n')
            pathlib.Path(a.out).write_text(json.dumps(report, indent=2))
            print(json.dumps(report, indent=2))
        except Exception:
            # Roll back only the new unit created by this invocation. Preserve
            # immutable binary, config and evidence; never touch another service.
            subprocess.run(['systemctl', '--user', 'disable', '--now', SERVICE], capture_output=True, timeout=30)
            raise


if __name__ == '__main__':
    main()
