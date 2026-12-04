"""Prepare the exact completed first-start diagnostic's original public roles.

This is transport and full byte verification only. It executes no role, creates
no systemd/SSH service, and makes no qualification claim about the old job.
"""
from __future__ import annotations

import argparse
from hashlib import sha256, sha1
import json
import os
from pathlib import Path, PurePosixPath
import stat
import zipfile

ARCHIVE_BYTES = 1705937
ARCHIVE_SHA256 = '26eb9021af59ef2e02dfd10993b66bee94ad8172cb0d1aa28c21c545745fbbfb'
OWNER_SHA256 = '36946082b3345f45ee2b28f1f810a22936d182a586cd0404154dfb01b3bd53a2'
OBSERVER_SHA256 = 'a25f41caa23390dc4557539e41216bf1dbaf4215645c3eb3a0a50532aead214f'
ROLE_PREFIX = 'hia-original-entry-diagnostic/roles/'
ROLES = {
    'hia-job-entry': (166035, 'a8acb7e0c4c86ba85c19b73e85ad80711a59f011d6da705d19af26492f74c3a7'),
    'hia-job-launch': (600557, 'b17454f57893e5dcfada68309251dc95c9c69b1e3d58195231a0652d1aafd86b'),
    'hia-worker-prepare': (321288, '9f225ac172ca158621efc5bd26ef4e9358bc2920a53925f52cdc447c68404e3d'),
    'hia-job-receipt': (187327, '8e1a74c42f54ebe24dbddc4476e33eb4a11b7e178899142ff1c86754ea4c24d2'),
    'hia-job-supervisor': (443564, '2a5a14a31ada0092ea57030c7605b11541d43ac9facbf88fcb295edc44ae1126'),
}


def stamp(st):
    return [st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns]


def read(path):
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and not path.is_symlink()
    with path.open('rb') as stream:
        assert stamp(os.fstat(stream.fileno())) == stamp(before)
        raw = stream.read()
        assert stamp(os.fstat(stream.fileno())) == stamp(before)
    assert stamp(path.lstat()) == stamp(before) and len(raw) == before.st_size
    return raw, {'bytes': len(raw), 'sha256': sha256(raw).hexdigest(), 'physical': stamp(before)}


def create(path, raw):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    try:
        data = memoryview(raw)
        while data:
            n = os.write(fd, data)
            assert n > 0
            data = data[n:]
        os.fchmod(fd, 0o400)
        os.fsync(fd)
    finally:
        os.close(fd)
    assert read(path)[0] == raw


def prepare(archive, metadata, observer, owner, output):
    archive_raw, archive_pin = read(archive)
    assert (len(archive_raw), sha256(archive_raw).hexdigest()) == (ARCHIVE_BYTES, ARCHIVE_SHA256)
    meta_raw, metadata_pin = read(metadata)
    meta = json.loads(meta_raw)
    assert meta['id'] == 15868533583 and meta['size_in_bytes'] == ARCHIVE_BYTES
    assert meta['workflow_run']['id'] == 47383641939
    assert meta['workflow_run']['head_sha'] == '78f19744a8be06072e8f2b490a5c5f66e07b350d'
    assert meta.get('digest') in (None, 'sha256:' + ARCHIVE_SHA256)
    observer_raw, observer_pin = read(observer)
    owner_raw, owner_pin = read(owner)
    assert sha256(observer_raw).hexdigest() == OBSERVER_SHA256
    assert sha256(owner_raw).hexdigest() == OWNER_SHA256
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    rows = []
    selected = {}
    with zipfile.ZipFile(archive) as z:
        entries = z.infolist()
        assert len(entries) == 69 and len({x.filename for x in entries}) == len(entries)
        assert sum(x.file_size for x in entries) == 7948599
        for info in entries:
            relative = PurePosixPath(info.filename)
            assert not relative.is_absolute() and str(relative) == info.filename
            assert all(part not in ('', '.', '..') for part in relative.parts)
            mode = info.external_attr >> 16
            assert not stat.S_ISLNK(mode) and not info.is_dir()
            raw = z.read(info)
            assert len(raw) == info.file_size
            rows.append({'path': info.filename, 'bytes': len(raw), 'crc32': info.CRC,
                         'mode': mode, 'sha256': sha256(raw).hexdigest(),
                         'git_blob': sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()})
            if info.filename.startswith(ROLE_PREFIX):
                name = info.filename[len(ROLE_PREFIX):]
                if name in ROLES:
                    assert (len(raw), sha256(raw).hexdigest()) == ROLES[name]
                    selected[name] = raw
        assert z.testzip() is None
    assert set(selected) == set(ROLES)
    for name, raw in selected.items():
        create(output / 'runtime-gha-entry-firststart-readback-v1/members/hia-original-entry-diagnostic/roles' / name, raw)
    create(output / 'runtime-entry-environment-controls-v1/observe_original_environment.py', observer_raw)
    create(output / 'runtime-gha-entry-firststart-v1/original/hia_selfhost_process_owner.py', owner_raw)
    assert read(archive) == (archive_raw, archive_pin)
    assert read(metadata) == (meta_raw, metadata_pin)
    assert read(observer) == (observer_raw, observer_pin)
    assert read(owner) == (owner_raw, owner_pin)
    report = {'schema': 'hepta.hia.original-entry-environment-transport.v1', 'passed': True,
              'original_artifact_id': 15868533583, 'original_run_id': 47383641939,
              'archive': archive_pin, 'metadata': metadata_pin, 'observer': observer_pin,
              'owner': owner_pin, 'inventory': rows, 'selected_original_roles': sorted(selected),
              'native_executions': 0, 'business_mcp_requests': 0, 'product_qualification_passed': False}
    create(output / 'PREPARATION.json', json.dumps(report, sort_keys=True, indent=2).encode() + b'\n')
    print(json.dumps({'transport_complete': True, 'members': len(rows), 'selected_roles': len(selected),
                      'native_executions': 0, 'product_qualification_passed': False}))


def main():
    p = argparse.ArgumentParser()
    for name in ('archive', 'metadata', 'observer', 'owner', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    prepare(a.archive.resolve(), a.metadata.resolve(), a.observer.resolve(), a.owner.resolve(), a.output.resolve())


if __name__ == '__main__':
    main()
