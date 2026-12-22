#!/usr/bin/env python3
"""Publish one reviewed additive release; no task, credential or old-code writes.

The manifest is a fixed local source document whose digest must be supplied by
the reviewer. Inspect is read-only. Stage creates three new release directories.
Activate changes the operator release map, then the ordinary compute entry.
Every effect is journalled. An interrupted operation is not retried implicitly.
"""
from __future__ import annotations
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time

ROOT = Path('/home/qian-qi/.local/share/hepta-research/wsp601614-public-ml-resource-contract-v72')
DEPLOY = ROOT / 'deployment'
HOME_ROOT = Path('/home/qian-qi')
MAP = HOME_ROOT / '.config/hepta-colab/release-map.json'
CLI = HOME_ROOT / '.local/bin/hepta-compute'
UNCHANGED_ACCOUNT_CLI = HOME_ROOT / '.local/bin/hepta-colab-account'
DESTINATIONS = {
    'job': HOME_ROOT / '.hepta-colab-releases/public-ml-workfiles-v1',
    'control': HOME_ROOT / '.hepta-colab-releases/public-ml-complete-stage-control-v1',
    'router': HOME_ROOT / '.hepta-kaggle-adoption-releases/v15-public-ml-workfiles-v1',
}
OLD_MAP_SHA = 'f21a77fe04f205897b59ae18de266b5b238c51f8d33f80b89990f7673801dce2'
OLD_CLI_SHA = '0bef35e8979494b225d2524eb262d3768e8377b33eea10d20bce80c996eedefe'
ACCOUNT_CLI_SHA = '783869c4188386b38a798d1eadf37dfb55fd56a921cb154934ae91592849d95a'
INTERPRETER_SHA = '52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41'
DISPATCHER_SHA = 'e9b28803bd7a83dcbc9524fb98dbdc5c586c0d9c7f84a8ff9bffe1f3f471dbba'
CONTROL_BINDING = {'account_launcher.py','hepta_colab.py','remote_runner.py',
                   'authorize_colab.py','launch_authorization.py','resource_profiles.py'}

def require(ok, code):
    if not ok:
        raise RuntimeError(code)

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def stable_read(path, expected=None, *, private=True, maximum=4<<20):
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts, 'READ_PATH_INVALID')
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, 'READ_NOT_REGULAR')
        require(before.st_uid in ((os.geteuid(),) if private else (0, os.geteuid())), 'READ_OWNER')
        require(not before.st_mode & (0o077 if private else 0o022), 'READ_MODE')
        require(before.st_size <= maximum, 'READ_SIZE')
        parts = []
        while True:
            b = os.read(fd, min(65536, maximum + 1 - sum(map(len, parts))))
            if not b:
                break
            parts.append(b)
            require(sum(map(len, parts)) <= maximum, 'READ_SIZE')
        raw = b''.join(parts)
        after = os.fstat(fd)
        current = path.lstat()
        identity = lambda x: (x.st_dev, x.st_ino, x.st_size, x.st_mtime_ns, x.st_ctime_ns)
        require(identity(before) == identity(after) == identity(current), 'READ_CHANGED')
        require(expected is None or sha(raw) == expected, 'READ_SHA_MISMATCH')
        return raw
    finally:
        os.close(fd)

def checked_parent(path):
    """Open a writable destination parent without writable/symlink ancestors."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open('/', flags)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd); fd = child
            st = os.fstat(fd)
            require(st.st_uid in (0, os.geteuid()) and not st.st_mode & 0o022,
                    'DESTINATION_ANCESTOR_UNSAFE')
        require(os.fstat(fd).st_uid == os.geteuid(), 'DESTINATION_PARENT_OWNER')
        return fd
    except BaseException:
        os.close(fd)
        raise

def relative_name(value):
    require(type(value) is str and value and not value.startswith('/'), 'RELATIVE_NAME')
    p = Path(value)
    require(str(p) == value and all(x not in ('.','..','') for x in p.parts), 'RELATIVE_NAME')
    require(len(p.parts) <= 2 and all(not x.startswith('.') for x in p.parts), 'RELATIVE_NAME')
    return p

def source_bytes(item):
    rel = relative_name(item['source']) if '/' not in item['source'] else Path(item['source'])
    require(not rel.is_absolute() and '..' not in rel.parts, 'SOURCE_PATH')
    require(rel.parts[0] in ('proposed','integration','review'), 'SOURCE_ROOT')
    raw = stable_read(ROOT / rel, item['sha256'])
    require(len(raw) == item['bytes'], 'SOURCE_SIZE')
    return raw

def write_fresh(path, raw, mode=0o600, *, strict_parent=False):
    if strict_parent:
        parent = checked_parent(path)
        try:
            fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         mode, dir_fd=parent)
        finally:
            os.close(parent)
    else:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    require(stable_read(path) == raw, 'WRITE_READBACK')

def event(name, value):
    # The one attempt owns this journal; no retry or overwrite is implicit.
    path = DEPLOY / 'PUBLICATION_EVENTS.jsonl'
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'ab') as stream:
        stream.write(canonical({'event':name,'time_unix_ns':time.time_ns(),**value})+b'\n')
        stream.flush(); os.fsync(stream.fileno())

def descriptor_digest(domain, obj):
    return sha(domain.encode('ascii') + b'\0' + canonical(obj))

def load_review(digest):
    require(len(digest) == 64 and all(c in '0123456789abcdef' for c in digest), 'MANIFEST_SHA')
    manifest = json.loads(stable_read(DEPLOY/'RELEASE_MANIFEST_FROZEN.json', digest))
    require(manifest['schema'] == 'hepta-public-ml-additive-release-v72', 'MANIFEST_SCHEMA')
    require(set(manifest['releases']) == set(DESTINATIONS), 'DESTINATION_SET')
    old = json.loads(stable_read(ROOT/'review/ORIGINAL_RELEASE_MAP.private.json', OLD_MAP_SHA))
    candidate_bytes = source_bytes(manifest['release_map'])
    candidate = json.loads(candidate_bytes)
    require(candidate['schema'] == 2, 'MAP_SCHEMA')
    releases = candidate['job_registry']['releases']
    previous = old['job_registry']['releases']
    require(len(previous) == 10 and len(releases) == 11, 'RELEASE_COUNT')
    require(all(releases.get(k) == v for k,v in previous.items()), 'OLD_RELEASE_CHANGED')
    require(set(releases)-set(previous) == {'public-ml-workfiles-v1'}, 'NEW_RELEASE_SET')
    require(candidate['job_registry']['current'] == 'public-ml-workfiles-v1', 'CURRENT_RELEASE')
    job = releases['public-ml-workfiles-v1']; control = candidate['control']
    require(control['label'] == 'public-ml-complete-stage-control-v1', 'CONTROL_LABEL')
    require(control['base_job_release'] == 'public-ml-workfiles-v1', 'CONTROL_BASE')
    require(control['base_job_release_sha256'] == descriptor_digest('hepta.colab.job-release.v1',job),
            'CONTROL_BASE_SHA')
    unsigned = {k:v for k,v in control.items() if k != 'sha256'}
    require(control['sha256'] == descriptor_digest('hepta.colab.control-closure.v1',unsigned), 'CONTROL_SHA')
    for role, desc in [('job',job),('control',control)]:
        require(desc['directory'] == str(DESTINATIONS[role]), 'RELEASE_DIRECTORY')
        declared = manifest['releases'][role]
        require(set(declared) == set(desc['files']), 'RELEASE_FILE_SET')
        for name, pin in declared.items():
            require(relative_name(name).suffix == '.py' and pin['sha256'] == desc['files'][name], 'RELEASE_PIN')
            source_bytes(pin)
        require(desc['runner_sha256'] == desc['files']['remote_runner.py'], 'RUNNER_PIN')
        require(desc['python_sha256'] == INTERPRETER_SHA, 'INTERPRETER_PIN')
        require(desc['files']['release_dispatcher.py'] == DISPATCHER_SHA, 'DISPATCHER_CHANGED')
    require(all(control['files'][n] == job['files'][n] for n in CONTROL_BINDING), 'CONTROL_BINDING')
    require(control['python'] == job['python'] and control['runner_sha256'] == job['runner_sha256'],
            'CONTROL_RUNTIME_BINDING')
    router = manifest['releases']['router']
    require(len(router) == 19 and {'bootstrap_fixed.py','runtime-files.json'} <= router.keys(), 'ROUTER_FILES')
    for name, pin in router.items():
        relative_name(name); source_bytes(pin)
    router_manifest = json.loads(source_bytes(router['runtime-files.json']))
    require(router_manifest['schema'] == 'hepta-kaggle-adoption-runtime-files-v1', 'ROUTER_SCHEMA')
    require(set(router_manifest['files']) == set(router)-{'bootstrap_fixed.py','runtime-files.json'}, 'ROUTER_CLOSURE')
    require(all(router[n]['sha256'] == s for n,s in router_manifest['files'].items()), 'ROUTER_CLOSURE_SHA')
    require(manifest['cli']['source'] == 'proposed/hepta-compute', 'CLI_SOURCE')
    source_bytes(manifest['cli'])
    stable_read(UNCHANGED_ACCOUNT_CLI, ACCOUNT_CLI_SHA)
    stable_read(Path('/usr/bin/python3.14'), INTERPRETER_SHA, private=False, maximum=16<<20)
    return manifest, old, candidate_bytes

def verify_old_files(old):
    count = 0
    for desc in old['job_registry']['releases'].values():
        base = Path(desc['directory'])
        require(base.parent == HOME_ROOT/'.hepta-colab-releases', 'OLD_RELEASE_PATH')
        for name, digest in desc['files'].items():
            relative_name(name)
            stable_read(base/name, digest, private=False)
            count += 1
    return count

def verify_staged(manifest):
    count = 0
    for role, files in manifest['releases'].items():
        root = DESTINATIONS[role]
        present = {str(p.relative_to(root)) for p in root.rglob('*') if p.is_file()}
        require(present == set(files), 'STAGED_FILE_SET')
        for name, pin in files.items():
            fd = checked_parent(root/name); os.close(fd)
            stable_read(root/name, pin['sha256']); count += 1
    return count

def main():
    os.umask(0o077)
    require(sys.flags.isolated and sys.dont_write_bytecode, 'ISOLATED_INTERPRETER_REQUIRED')
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('action', choices=('inspect','stage','activate'))
    parser.add_argument('--manifest-sha256', required=True)
    args = parser.parse_args()
    manifest, old, candidate = load_review(args.manifest_sha256)
    old_count = verify_old_files(old)
    stable_read(MAP, OLD_MAP_SHA)
    stable_read(CLI, OLD_CLI_SHA)
    report = {'manifest_sha256':args.manifest_sha256,'old_release_files_verified':old_count,
              'source_files_verified':sum(map(len,manifest['releases'].values())),
              'cloud_calls':0,'job_ledger_writes':0,'credential_writes':0}
    if args.action == 'inspect':
        report.update(action='inspect',installed_mutations=0,
                      destinations={k: {'path':str(p),'exists':p.exists()} for k,p in DESTINATIONS.items()})
        print(json.dumps(report,sort_keys=True)); return
    lock_path = MAP.parent/'release-map.operator-update.lock'
    fd = checked_parent(lock_path); os.close(fd)
    lock = os.open(lock_path,os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        st=os.fstat(lock)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1
                and not st.st_mode&0o077,'LOCK_IDENTITY')
        stable_read(MAP,OLD_MAP_SHA); stable_read(CLI,OLD_CLI_SHA)
        if args.action == 'stage':
            require(not (DEPLOY/'STAGE_CLAIM.json').exists(),'STAGE_ALREADY_ATTEMPTED')
            require(not any(p.exists() for p in DESTINATIONS.values()),'DESTINATION_EXISTS')
            write_fresh(DEPLOY/'STAGE_CLAIM.json',canonical(report)+b'\n')
            event('STAGE_BEGIN',report)
            for role, files in manifest['releases'].items():
                root=DESTINATIONS[role]
                parent=checked_parent(root)
                try: os.mkdir(root.name,0o700,dir_fd=parent); os.fsync(parent)
                finally: os.close(parent)
                for name,pin in files.items():
                    target=root/relative_name(name)
                    if target.parent!=root: target.parent.mkdir(mode=0o700,exist_ok=True)
                    write_fresh(target,source_bytes(pin),strict_parent=True)
                directory=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
                try: os.fsync(directory)
                finally: os.close(directory)
                event('RELEASE_STAGED',{'role':role,'files':len(files)})
            report.update(action='stage',files_read_back=verify_staged(manifest))
            write_fresh(DEPLOY/'STAGED.json',canonical(report)+b'\n')
            event('STAGE_COMPLETE',report)
        else:
            prior=json.loads(stable_read(DEPLOY/'STAGED.json'))
            require(prior['manifest_sha256']==args.manifest_sha256,'STAGE_MANIFEST_MISMATCH')
            require(not (DEPLOY/'ACTIVATE_CLAIM.json').exists(),'ACTIVATION_ALREADY_ATTEMPTED')
            report['files_read_back']=verify_staged(manifest)
            write_fresh(DEPLOY/'ACTIVATE_CLAIM.json',canonical(report)+b'\n')
            event('ACTIVATE_BEGIN',report)
            cli=source_bytes(manifest['cli'])
            replacements=[(MAP,candidate,0o600,OLD_MAP_SHA),(CLI,cli,0o700,OLD_CLI_SHA)]
            pending=[]
            for target,raw,mode,digest in replacements:
                tmp=target.with_name('.'+target.name+'.public-ml-v72.pending')
                write_fresh(tmp,raw,mode,strict_parent=True); pending.append((target,tmp,raw,digest))
            stable_read(MAP,OLD_MAP_SHA); stable_read(CLI,OLD_CLI_SHA)
            for target,tmp,raw,digest in pending:
                stable_read(target,digest)
                parent=checked_parent(target)
                try: os.replace(tmp.name,target.name,src_dir_fd=parent,dst_dir_fd=parent); os.fsync(parent)
                finally: os.close(parent)
                require(stable_read(target)==raw,'ACTIVATION_READBACK')
                event('POINTER_REPLACED',{'path':str(target),'before_sha256':digest,'after_sha256':sha(raw)})
            report.update(action='activate',release_map_sha256=sha(candidate),compute_entry_sha256=sha(cli))
            write_fresh(DEPLOY/'ACTIVATED.json',canonical(report)+b'\n')
            event('ACTIVATE_COMPLETE',report)
        print(json.dumps(report,sort_keys=True))
    finally:
        os.close(lock)

if __name__=='__main__':
    try:
        main()
    except BaseException as exc:
        if isinstance(exc,SystemExit): raise
        print(json.dumps({'status':'STOPPED','error_type':type(exc).__name__,
                          'error_code':str(exc) if isinstance(exc,RuntimeError) else 'IO_OR_INPUT_FAILURE',
                          'automatic_retry':False}),file=sys.stderr)
        raise SystemExit(2)
