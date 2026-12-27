"""Pinned HIA clock selector loader; no Python routing-condition fallback."""
import ctypes
import fcntl
import hashlib
import os
from pathlib import Path
import platform
import re

class NativeClock:
    def __init__(self, native_path, expected_sha256):
        if platform.system() != "Linux" or platform.machine() != "x86_64":
            raise RuntimeError("requires Linux x86-64 SysV scalar ABI")
        if not isinstance(expected_sha256, str) or re.fullmatch("[0-9a-f]{64}", expected_sha256) is None:
            raise ValueError("an exact retained ELF digest is required")
        self.path = str(Path(native_path).resolve())
        raw = Path(native_path).read_bytes()
        self.sha256 = hashlib.sha256(raw).hexdigest()
        if self.sha256 != expected_sha256:
            raise ValueError("native image identity mismatch")
        self._fd = os.memfd_create("hia-clock-selector", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        self._closed = False
        self.calls = 0
        try:
            offset = 0
            while offset < len(raw):
                offset += os.write(self._fd, raw[offset:])
            seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
            fcntl.fcntl(self._fd, fcntl.F_ADD_SEALS, seals)
            if fcntl.fcntl(self._fd, fcntl.F_GET_SEALS) != seals:
                raise RuntimeError("native image was not sealed")
            self._library = ctypes.CDLL(f"/proc/self/fd/{self._fd}")
            self._gate = self._library.wsp_clock_select
            self._gate.argtypes = [ctypes.c_uint64] * 4
            self._gate.restype = ctypes.c_uint64
        except BaseException:
            self.close()
            raise

    def select(self, parent_word, candidate_word, actual_tick, target_tick):
        if self._closed:
            raise RuntimeError("native selector is closed")
        arguments = (parent_word, candidate_word, actual_tick, target_tick)
        if any(type(value) is not int or not 0 <= value < (1 << 64) for value in arguments):
            raise ValueError("all four ABI inputs must be exact u64 words")
        result = int(self._gate(*arguments))
        self.calls += 1
        return result

    def role(self, actual_tick, target_tick=4):
        result = self.select(0, 1, actual_tick, target_tick)
        if result not in (0, 1):
            raise RuntimeError("native role selector returned an invalid role")
        return result

    def close(self):
        if not self._closed:
            os.close(self._fd)
            self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
