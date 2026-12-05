# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Separate trusted Apple loader; reuse only the pinned byte-call transport.

No original Linux admission is widened. Mach-O is admitted by its own format,
source and link checks, then dyld maps the read-only owned artifact. This is not
Linux memfd sealing: the manifest records that boundary precisely.
"""
from pathlib import Path
import ctypes
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import threading

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('hia_macho_boundary', HERE / 'macho_boundary.py')
boundary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boundary)
require, SHA, read = boundary.require, boundary.SHA, boundary.read_regular
RETAINED_LOADER_SHA = '367d600d808eaf95fe4e76d8d999b29ba46f1a3969e79fe20b70e23f79a48e96'


def loader_class(runtime):
    loader_path = Path(runtime) / 'scripts/hia_native_loader.py'
    require(SHA(read(loader_path, 65536)) == RETAINED_LOADER_SHA, 'retained borrowed transport differs')
    spec = importlib.util.spec_from_file_location('retained_linux_borrowed_transport', loader_path)
    retained = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(retained)

    class MachOModule(retained.NativeModule):
        def __init__(self, manifest_path, *, manifest_sha256):
            self.host = boundary.host_profile()
            require(type(manifest_sha256) is str and re.fullmatch('[0-9a-f]{64}', manifest_sha256),
                'exact manifest pin required')
            self.manifest_path = Path(manifest_path).absolute()
            raw = read(self.manifest_path, 65536)
            require(SHA(raw) == manifest_sha256, 'Mach-O manifest pin differs')
            metadata = json.loads(raw, object_pairs_hook=retained._pairs)
            require(metadata.get('schema') == 'hepta.runtime.macho-borrowed-module.experimental.v1'
                and metadata.get('abi') == boundary.ABI and metadata.get('target') == boundary.TARGET
                and metadata.get('buffer_profile') == 'history.v1', 'Mach-O admission profile differs')
            for name, capacity in zip(('input_capacity', 'output_capacity', 'workspace_capacity'),
                    retained.BUFFER_PROFILES['history.v1']):
                require(type(metadata.get(name)) is int and metadata[name] == capacity,
                    'original buffer capacity profile differs')
            require(metadata.get('source') == 'source.hepta' and metadata.get('image') == 'component.dylib',
                'member basename differs')
            self.source_path = self.manifest_path.parent / metadata['source']
            self.image_path = self.manifest_path.parent / metadata['image']
            image = read(self.image_path)
            require(SHA(image) == metadata['image_sha256'] and SHA(read(self.source_path, 1 << 20)) ==
                metadata['source_sha256'], 'source/image pin differs')
            require(boundary.inspect_dylib(image) == metadata['inspection'], 'Mach-O link inspection differs')
            for path in (self.image_path, self.source_path):
                info = path.stat()
                require(info.st_uid == os.getuid() and info.st_nlink == 1 and info.st_mode & 0o222 == 0,
                    'native code/source must be owned read-only ordinary files')
            p = subprocess.run(['/usr/bin/codesign', '--verify', '--strict', str(self.image_path)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            require(p.returncode == 0, 'native ad-hoc code signature rejected')
            self.metadata = metadata
            self.manifest_sha256 = manifest_sha256
            self._lock = threading.RLock()
            self._address = None
            self._dylib = ctypes.CDLL(str(self.image_path), mode=os.RTLD_NOW | os.RTLD_LOCAL)
            self._entry = self._dylib.f0
            self._entry.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
            self._entry.restype = ctypes.c_uint32
            require(read(self.image_path) == image, 'image changed while dyld mapped it')
            require(SHA(read(loader_path, 65536)) == RETAINED_LOADER_SHA, 'borrowed transport changed during admission')

        def _invoke_buffers(self, *args, **kwargs):
            require(SHA(read(self.image_path)) == self.metadata['image_sha256']
                and SHA(read(self.manifest_path, 65536)) == self.manifest_sha256, 'native artifact changed after admission')
            result = super()._invoke_buffers(*args, **kwargs)
            require(SHA(read(self.image_path)) == self.metadata['image_sha256'], 'native artifact changed during call')
            return result

        def close(self):
            with self._lock:
                if self._dylib is not None:
                    import _ctypes
                    self._entry = None
                    handle = self._dylib._handle
                    self._dylib = None
                    _ctypes.dlclose(handle)

    return MachOModule
