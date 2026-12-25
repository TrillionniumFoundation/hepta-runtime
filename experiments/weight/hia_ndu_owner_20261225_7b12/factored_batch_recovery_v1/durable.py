# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Immutable atomic publication with a task-owned emergency metadata reserve."""
import errno
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile


class DurableWriter:
    RESERVE_BYTES = 2 * 1024 * 1024

    def __init__(self, root, minimum_free_bytes=256 * 1024 * 1024):
        self.root = Path(root).resolve(strict=True)
        if shutil.disk_usage(self.root).free < minimum_free_bytes:
            raise OSError(errno.ENOSPC, 'workspace storage preflight rejected')
        self.reserve = self.root / 'EMERGENCY_METADATA_RESERVE.bin'
        fd = os.open(self.reserve, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.posix_fallocate(fd, 0, self.RESERVE_BYTES)
            os.fsync(fd)
        finally:
            os.close(fd)

    def release_reserve(self):
        try:
            self.reserve.unlink()
        except FileNotFoundError:
            pass

    def _publish(self, path, raw):
        fd, temporary = tempfile.mkstemp(prefix='.unpublished-', dir=path.parent)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            # link is atomic and refuses an existing immutable destination.
            os.link(temporary, path)
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            os.unlink(temporary)

    def save(self, path, value):
        path = Path(path)
        if self.root not in path.resolve().parents:
            raise ValueError('publication outside task-owned root')
        raw = value if type(value) is bytes else (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
        try:
            self._publish(path, raw)
        except OSError as error:
            if error.errno != errno.ENOSPC or path.exists():
                raise
            # Only our own allocated reserve is released; no foreign files,
            # locks, pending requests, or immutable evidence are removed.
            self.release_reserve()
            self._publish(path, raw)
        return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
