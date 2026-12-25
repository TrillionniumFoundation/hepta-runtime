# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Durable constructor boundary, appended after the frozen v1 matrix.

The original v1 owner is unchanged. Future integrations enter through this
factory so a missing old database is never implicitly created, and a newly
created owner directory is acknowledged only after its parent entry is synced.
"""
import os
from pathlib import Path
import stat
from lottery_owner import RootLotteryOwner, Refusal


def _fsync_directory(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def _fsync_regular(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):raise Refusal('owner metadata is not a regular file')
        os.fsync(fd)
    finally:os.close(fd)


def open_owner(root,bundle,quality,native,implementation,save,*,create=False,fault=None):
    path=Path(root).absolute()
    if path!=path.resolve(strict=False):raise Refusal('owner path must be canonical without aliases')
    if create:
        if path.exists()or path.is_symlink():raise Refusal('new owner path is already occupied')
        if not path.parent.is_dir()or path.parent.is_symlink():raise Refusal('existing canonical parent required')
    else:
        if not path.is_dir()or path.is_symlink():raise Refusal('original owner directory missing')
        for name in ('owner.sqlite','OWNER.json','owner.lock'):
            p=path/name
            if not p.is_file()or p.is_symlink():raise Refusal('original metadata missing; no implicit database creation')
    owner=RootLotteryOwner(path,bundle,quality,native,implementation,save,create=create,fault=fault)
    try:
        for name in ('owner.lock','OWNER.json','owner.sqlite','owner.sqlite-wal'):
            p=path/name
            if p.exists():_fsync_regular(p)
        _fsync_directory(path/'objects')
        _fsync_directory(path)
        _fsync_directory(path.parent)
        return owner
    except BaseException:
        owner.close()
        # Neither remove nor silently reconstruct this possibly durable owner.
        # A later explicit open must validate its original physical identity.
        raise
