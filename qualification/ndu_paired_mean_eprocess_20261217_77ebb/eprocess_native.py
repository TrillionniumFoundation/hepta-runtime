"""Strict Python boundary for the new, isolated HIA arithmetic kernel.

This wrapper loads the authenticated local ELF bytes from a sealed Linux memfd. It is not an
authenticated episode stream, alpha ledger, checkpoint policy or deployment.
"""
import ctypes
import errno
import fcntl
import hashlib
import os
from pathlib import Path
import platform
import sys
import threading

from eprocess_reference import DomainError, INVALID, layout

# Stable Linux x86-64 UAPI values also support CPython builds whose fcntl
# module omits the constant names. The platform check precedes every use;
# unsupported kernel operations fail closed and never load the source path.
# include/uapi/linux/fcntl.h, Linux v6.18 (F_LINUX_SPECIFIC_BASE = 1024).
_ADD_SEALS = getattr(fcntl, "F_ADD_SEALS", 1033)
_GET_SEALS = getattr(fcntl, "F_GET_SEALS", 1034)
_REQUIRED_SEALS = (getattr(fcntl, "F_SEAL_WRITE", 0x0008) |
                   getattr(fcntl, "F_SEAL_GROW", 0x0004) |
                   getattr(fcntl, "F_SEAL_SHRINK", 0x0002) |
                   getattr(fcntl, "F_SEAL_SEAL", 0x0001))

# ctypes/glibc retains loaded objects and may reuse them by loader pathname.
# Keep each successful memfd open for the process lifetime so its /proc fd name
# cannot be recycled for different bytes. Equal, freshly verified hashes share
# one library/descriptor; distinct images each consume one retained descriptor.
_PINNED_LIBRARIES = {}
_LOAD_LOCK = threading.Lock()


def _loader_path(fd, artifact_sha256):
    if (type(fd) is not int or not 0 <= fd <= 0x7FFFFFFF or
            type(artifact_sha256) is not str or len(artifact_sha256) != 64 or
            any(char not in "0123456789abcdef" for char in artifact_sha256)):
        raise DomainError("NATIVE_ARTIFACT_LOADER_PATH_DOMAIN")
    # glibc can retain a plain /proc/self/fd/N name from an unrelated loader
    # that closed N before this cache existed. Encode all 256 verified hash
    # bits with prefix-free "./" and "/./" words. Both name the same current
    # directory; no component leaves procfd or refers to a mutable disk link.
    # The spelling is at most 792 ASCII bytes including a signed-int fd.
    walk = "".join("/./" if byte & (1 << bit) else "./"
                   for byte in bytes.fromhex(artifact_sha256)
                   for bit in range(7, -1, -1))
    return "/proc/self/fd/" + walk + str(fd)


def _immutable_library(raw, artifact_sha256):
    if (sys.platform != "linux" or platform.machine() != "x86_64" or
            platform.libc_ver()[0] != "glibc"):
        raise DomainError("NATIVE_PLATFORM_REQUIRES_LINUX_X86_64_GLIBC")
    with _LOAD_LOCK:
        held = _PINNED_LIBRARIES.get(artifact_sha256)
        if held is not None:
            return held[1]
        try:
            fd = os.memfd_create(
                "ndu-eprocess-" + artifact_sha256[:16],
                os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        except (AttributeError, OSError) as error:
            raise DomainError("NATIVE_IMMUTABLE_LOAD_UNAVAILABLE") from error
        loaded = False
        try:
            remaining = memoryview(raw)
            while remaining:
                written = os.write(fd, remaining)
                if written <= 0:
                    raise OSError(errno.EIO, "native snapshot write made no progress")
                remaining = remaining[written:]
            fcntl.fcntl(fd, _ADD_SEALS, _REQUIRED_SEALS)
            if fcntl.fcntl(fd, _GET_SEALS) & _REQUIRED_SEALS != _REQUIRED_SEALS:
                raise DomainError("NATIVE_ARTIFACT_SEALS_INCOMPLETE")
            # Check the complete sealed snapshot before any loader execution.
            if os.fstat(fd).st_size != len(raw):
                raise DomainError("NATIVE_ARTIFACT_SNAPSHOT_MISMATCH")
            os.lseek(fd, 0, os.SEEK_SET)
            offset = 0
            while offset < len(raw):
                chunk = os.read(fd, min(1048576, len(raw) - offset))
                if not chunk or chunk != raw[offset:offset + len(chunk)]:
                    raise DomainError("NATIVE_ARTIFACT_SNAPSHOT_MISMATCH")
                offset += len(chunk)
            library = ctypes.CDLL(_loader_path(fd, artifact_sha256))
            loaded = True
            _PINNED_LIBRARIES[artifact_sha256] = (fd, library)
            return library
        except (AttributeError, OSError) as error:
            raise DomainError("NATIVE_IMMUTABLE_LOAD_FAILED") from error
        finally:
            # Once dlopen succeeds, retain the descriptor even if publishing
            # its cache entry fails: recycling that pathname would be unsafe.
            if not loaded:
                os.close(fd)


class NativeKernel:
    def __init__(self, artifact, expected_sha256):
        self.artifact = Path(artifact).resolve(strict=True)
        raw = self.artifact.read_bytes()
        actual = hashlib.sha256(raw).hexdigest()
        if not isinstance(expected_sha256, str) or actual != expected_sha256:
            raise DomainError("NATIVE_ARTIFACT_SHA_MISMATCH")
        self.artifact_sha256 = actual
        self.library = _immutable_library(raw, actual)
        self.raw_initial = self.library.ndu_eprocess_initial
        self.raw_initial.argtypes = [ctypes.c_uint64] * 4
        self.raw_initial.restype = ctypes.c_uint64
        self.raw_step = self.library.ndu_eprocess_step
        self.raw_step.argtypes = [ctypes.c_uint64] * 6
        self.raw_step.restype = ctypes.c_uint64
        self.raw_status = self.library.ndu_eprocess_status
        self.raw_status.argtypes = [ctypes.c_uint64] * 5
        self.raw_status.restype = ctypes.c_uint64

    def initial(self, config):
        layout(*config.arguments)
        capital = int(self.raw_initial(*config.arguments))
        if capital == INVALID:
            raise DomainError("NATIVE_REJECTED_VALID_CONFIGURATION")
        return capital

    def step(self, capital, q, config):
        _, _, cap = layout(*config.arguments)
        if type(capital) is not int or not 0 <= capital <= cap:
            raise DomainError("CAPITAL_DOMAIN")
        if type(q) is not int or not -config.bound <= q <= config.bound:
            raise DomainError("OBSERVATION_OUT_OF_BOUND")
        answer = int(self.raw_step(capital, config.bound + q, *config.arguments))
        if answer == INVALID or answer > cap:
            raise DomainError("NATIVE_INVALID_RESULT")
        return answer

    def status(self, capital, config):
        _, _, cap = layout(*config.arguments)
        if type(capital) is not int or not 0 <= capital <= cap:
            raise DomainError("CAPITAL_DOMAIN")
        code = int(self.raw_status(capital, *config.arguments))
        if code not in (0, 1):
            raise DomainError("NATIVE_INVALID_STATUS")
        return code

