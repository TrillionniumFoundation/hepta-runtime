#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind the original CPython clock conversion used by HARDWARE_CODE.

This observer invokes CPython's real C API. It is never part of an HIA runtime
image. The retained reference was captured from the official CPython 3.14.4
runtime, and each use checks all of its fixed C API vectors before and after.
"""
from __future__ import annotations
import ctypes
import json
import os
from pathlib import Path
import stat
import struct
import sys
import sysconfig

REFERENCE_PIN = {"bytes": 70813, "sha256": "59f5ca17d7d0e1934f302e792759d4e4e08e0a898dd834bb7ceb478e14c29fcd"}
REFERENCE_SCHEMA = "hepta.runtime.hardware-timestamp.original-cpython-native-reference.v1"


class DlInfo(ctypes.Structure):
    _fields_ = [("filename", ctypes.c_char_p), ("base", ctypes.c_void_p),
                ("symbol", ctypes.c_char_p), ("symbol_address", ctypes.c_void_p)]


class OriginalClock:
    def __init__(self, path, ordinary, identity, inventory):
        if sys.version_info[:3] != (3, 14, 4) or sys.platform != "linux" or os.uname().machine != "x86_64":
            raise ValueError("original CPython 3.14.4 on Linux x86-64 required")
        self.ordinary, self.identity, self.inventory = ordinary, identity, inventory
        self.path = Path(path).absolute()
        raw = ordinary(self.path)
        if identity(raw) != REFERENCE_PIN:
            raise ValueError("whole original C API timestamp reference differs")
        self.inventory[str(self.path)] = REFERENCE_PIN
        report = json.loads(raw)
        if (report.get("schema") != REFERENCE_SCHEMA or report.get("case_count") != 235
                or report.get("actual_reference_c_extension_executed") is not True
                or report.get("input_terminal_readback") is not True
                or report.get("actual_hia_execution") is not False
                or len(report.get("cases", [])) != 235):
            raise ValueError("original C API reference scope differs")
        self.cases = report["cases"]
        self.library = ctypes.PyDLL(None)
        self.function = self.library.PyTime_AsSecondsDouble
        self.function.argtypes = [ctypes.c_int64]
        self.function.restype = ctypes.c_double
        self.address = ctypes.cast(self.function, ctypes.c_void_p).value
        loader = ctypes.CDLL(None)
        loader.dladdr.argtypes = [ctypes.c_void_p, ctypes.POINTER(DlInfo)]
        loader.dladdr.restype = ctypes.c_int
        info = DlInfo()
        if loader.dladdr(ctypes.c_void_p(self.address), ctypes.byref(info)) != 1 or not info.filename:
            raise ValueError("actual CPython C API image is not identifiable")
        self.image = Path(os.fsdecode(info.filename)).resolve(strict=True)
        self.executable = Path(sys.executable).resolve(strict=True)
        allowed = {self.executable}
        library_name = sysconfig.get_config_var("LDLIBRARY")
        if isinstance(library_name, str) and Path(library_name).name == library_name:
            for directory in (Path(sys.base_prefix) / "lib", Path(sysconfig.get_config_var("LIBDIR") or "/nonexistent")):
                candidate = directory / library_name
                if candidate.exists():
                    allowed.add(candidate.resolve(strict=True))
        if self.image not in allowed:
            raise ValueError("clock C API was interposed outside the actual interpreter")
        self.image_pin = identity(ordinary(self.image))
        self.executable_pin = identity(ordinary(self.executable))
        for item, pin in ((self.image, self.image_pin), (self.executable, self.executable_pin)):
            if str(item) in inventory and inventory[str(item)] != pin:
                raise ValueError("conflicting actual interpreter identity")
            inventory[str(item)] = pin
        self.initial_mapping = self.mapping()
        self.check()

    def mapping(self):
        matches = []
        for line in Path("/proc/self/maps").read_text().splitlines():
            fields = line.split(maxsplit=5)
            low, high = (int(value, 16) for value in fields[0].split("-"))
            if low <= self.address < high:
                if len(fields) != 6 or "x" not in fields[1] or "w" in fields[1]:
                    raise ValueError("actual C API is not in a read-only executable file mapping")
                major, minor = (int(value, 16) for value in fields[3].split(":"))
                current = self.image.stat()
                if (not stat.S_ISREG(current.st_mode) or current.st_nlink != 1
                        or (major, minor, int(fields[4])) != (os.major(current.st_dev), os.minor(current.st_dev), current.st_ino)
                        or Path(fields[5]).resolve(strict=True) != self.image):
                    raise ValueError("loaded CPython C API mapping differs from the pinned physical image")
                matches.append({"range": fields[0], "permissions": fields[1], "offset": fields[2],
                                "device": fields[3], "inode": int(fields[4]), "path": fields[5]})
        if len(matches) != 1:
            raise ValueError("unique actual CPython C API mapping required")
        fd = os.open("/proc/self/exe", os.O_RDONLY | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            raw = stream.read()
            after = os.fstat(stream.fileno())
        if before != after or self.identity(raw) != self.executable_pin:
            raise ValueError("actual running interpreter differs from the named executable")
        return matches[0]

    def milliseconds(self, seconds, nanos):
        if type(seconds) is not int or type(nanos) is not int or not 0 <= seconds < 1 << 64 or not 0 <= nanos < 1000000000:
            raise ValueError("ordinary signed timespec words required")
        signed = seconds - (1 << 64) if seconds >> 63 else seconds
        value = signed * 1000000000 + nanos
        if not -(1 << 63) <= value < 1 << 63:
            raise ValueError("original PyTime_t domain exceeded")
        return int(self.function(value) * 1000)

    def check(self):
        if (self.identity(self.ordinary(self.image)) != self.image_pin
                or self.identity(self.ordinary(self.executable)) != self.executable_pin
                or self.identity(self.ordinary(self.path)) != REFERENCE_PIN
                or self.mapping() != self.initial_mapping):
            raise ValueError("original clock runtime or reference changed")
        seen = set()
        for row in self.cases:
            value = row["nanoseconds"]
            if type(value) is not int or not -(1 << 63) <= value < 1 << 63 or value in seen:
                raise ValueError("original C API vector domain or uniqueness differs")
            seen.add(value)
            seconds, nanos = divmod(value, 1000000000)
            if (seconds, nanos) != (row["seconds"], row["nanosecond_remainder"]):
                raise ValueError("original timestamp decomposition differs")
            actual = self.function(value)
            bits = struct.unpack("<Q", struct.pack("<d", actual))[0]
            if bits != row["original_seconds_bits"] or int(actual * 1000) != row["original_milliseconds"]:
                raise ValueError("actual original C API differs from its retained vector: " + str(value))

    def evidence(self):
        return {"reference": REFERENCE_PIN, "reference_case_count": 235, "python": sys.version,
                "api": "PyTime_AsSecondsDouble(int64) followed by int(result * 1000)",
                "actual_c_api_called": True, "symbol_address": self.address,
                "actual_symbol_image": {"path": str(self.image), **self.image_pin},
                "actual_running_executable": {"path": str(self.executable), **self.executable_pin},
                "actual_symbol_mapping": self.initial_mapping,
                "complete_reference_vectors_checked": True, "part_of_native_runtime": False}
