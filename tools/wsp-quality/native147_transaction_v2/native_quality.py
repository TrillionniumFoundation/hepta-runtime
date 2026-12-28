"""Pinned HIA quality-gate caller; statistical and deployment authority remain external."""
import ctypes
import fcntl
import hashlib
import os
from pathlib import Path
import platform
import re

class NativeQualityGate:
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
        self._fd = os.memfd_create("hia-quality-gate", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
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
            self._gate = self._library.wsp_quality_gate
            self._gate.argtypes = [ctypes.c_uint64] * 6
            self._gate.restype = ctypes.c_uint64
        except BaseException:
            self.close()
            raise

    def evaluate_words(self, arguments):
        if self._closed:
            raise RuntimeError("native gate is closed")
        arguments = tuple(arguments)
        if len(arguments) != 6 or any(type(value) is not int or not 0 <= value < (1 << 64) for value in arguments):
            raise ValueError("six exact u64 argument words are required")
        result = int(self._gate(*arguments))
        self.calls += 1
        return result

    def evaluate_packet(self, packet):
        if not isinstance(packet, dict) or packet.get("schema") != "hepta.wsp.quality-native-arguments.v1":
            raise ValueError("wrong native packet schema")
        hexadecimal = packet.get("argument_hex")
        if not isinstance(hexadecimal, list) or len(hexadecimal) != 6:
            raise ValueError("six exact hexadecimal argument words are required")
        if any(not isinstance(word, str) or re.fullmatch("[0-9a-f]{16}", word) is None for word in hexadecimal):
            raise ValueError("invalid hexadecimal word")
        words = [int(word, 16) for word in hexadecimal]
        arguments = packet.get("arguments")
        if (not isinstance(arguments, list) or len(arguments) != 6
                or any(type(value) is not int for value in arguments) or arguments != words):
            raise ValueError("integer transport disagrees with exact hexadecimal words")
        return self.evaluate_words(words)

    def close(self):
        if not self._closed:
            os.close(self._fd)
            self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
