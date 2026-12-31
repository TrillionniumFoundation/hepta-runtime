# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare a fixed HIA calc(u8) Mach-O object to the inspected Linux ELF. Data only."""
from hashlib import sha256
import struct

from experiments.hia_u8_machine.check import inspect_object


_TARGETS = {"arm64-apple-macos13": (1, 13), "arm64-apple-ios16.0": (2, 16)}
_TEXT = 320
_STP_MOV = struct.pack("<II", 0xA9007BFD, 0x910003FD)
_LDP = struct.pack("<I", 0xA9407BFD)


def _need(ok, why):
    if not ok:
        raise ValueError(why)


def _layout(data, size, platform, minimum):
    # Use offsets derived solely from the checked ELF size, never pointers
    # supplied by the candidate Mach-O. The single nlist_64 has no relocations.
    end = _TEXT + size
    sym = (end + 7) & ~7
    strings = sym + 16
    _need(len(data) == strings + 8, "Mach-O extent")
    _need(struct.unpack_from("<8I", data) == (0xFEEDFACF, 0x0100000C, 0, 1, 4, 280, 0, 0),
          "expected arm64 MH_OBJECT with four commands")
    _need(struct.unpack_from("<II16s4Q4I", data, 32) ==
          (0x19, 152, bytes(16), 0, size, _TEXT, size, 7, 7, 1, 0), "LC_SEGMENT_64")
    _need(struct.unpack_from("<16s16s2Q8I", data, 104) ==
          (b"__text"+bytes(10), b"__TEXT"+bytes(10), 0, size, _TEXT, 4, sym, 0, 0x80000400, 0, 0, 0),
          "expected __TEXT,__text with zero relocations")
    _need(struct.unpack_from("<6I", data, 184) ==
          (0x32, 24, platform, minimum << 16, 0, 0), "LC_BUILD_VERSION")
    _need(struct.unpack_from("<6I", data, 208) ==
          (2, 24, sym, 1, strings, 8), "LC_SYMTAB")
    _need(struct.unpack_from("<20I", data, 232) ==
          (11, 80, 0, 0, 0, 1, 1, 0) + (0,)*12, "LC_DYSYMTAB")
    _need(data[312:_TEXT] == bytes(8) and not any(data[end:sym]), "Mach-O padding")
    _need(struct.unpack_from("<IBBHQ", data, sym) == (1, 15, 1, 0, 0), "single N_SECT | N_EXT")
    _need(data[strings:] == b"\0_calc\0\0", "Apple symbol and string table")
    return data[_TEXT:end]


def compare_apple(target: str, data: bytes, linux: bytes) -> dict:
    """Raise ValueError unless this exact Mach-O and its checked ELF agree.

    All inspect_object fields including text_sha256 describe the Linux ELF.
    apple_* fields refer to the candidate. The arithmetic, slot accesses and
    return must match. The only difference in code is the Apple frame record.
    The caller must bind the source and expected operations independently.
    """
    _need(type(target) is str and target in _TARGETS, "unsupported Apple target")
    _need(type(data) is bytes and 384 <= len(data) <= 1024, "bounded Mach-O bytes required")
    platform, minimum = _TARGETS[target]
    info = inspect_object(linux)
    size = info["text_bytes"]
    original = linux[64:64+size]
    apple = _layout(data, size+4, platform, minimum)
    # ELF SUB SP,SP,#4096 / STR LR,[SP] becomes the same SUB followed by
    # STP FP,LR,[SP] / MOV FP,SP. Slots start at SP+1024 and cannot overlap
    # either frame record. Only the fixed LDP FP,LR,[SP] may restore them.
    _need(apple[:4] == original[:4] and apple[4:12] == _STP_MOV, "Apple frame entry")
    _need(apple[12:-12] == original[8:-12], "arithmetic or result differs from ELF")
    _need(apple[-12:-8] == _LDP and apple[-8:] == original[-8:], "Apple frame exit")
    return dict(info, target=target, platform=platform, minimum_os=minimum, symbol="_calc",
                text_offset=_TEXT, apple_bytes=len(data), apple_sha256=sha256(data).hexdigest(),
                apple_instructions=len(apple)//4, apple_text_bytes=len(apple),
                apple_text_sha256=sha256(apple).hexdigest(), frame="aapcs64-fp-lr",
                body_equal=True, text_equal=apple == original)
