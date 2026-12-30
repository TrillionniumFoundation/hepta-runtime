"""One explicit offline borrowed-byte loader with sealed-file mapping custody.

The caller supplies the unchanged original verify_loaded_symbols implementation.
This is a separately reviewed adapter, not an import of the whole Agent runner.
"""
from contextlib import contextmanager
import ctypes
import fcntl
import hashlib
import os
import platform
import sys


ELF_SHA = "e9cd0b073c57d8d5635479d394cc09d83c2836041d39ec7f32664aaf9643915b"
FUNCTION = "weight_f64_scale_buffer"
REQUIRED_SEALS = 0x0008 | 0x0004 | 0x0002 | 0x0001


@contextmanager
def loaded_buffer(data, mapping_verifier, observation):
    import _ctypes
    assert type(data) is bytes and len(data) == 22264
    assert hashlib.sha256(data).hexdigest() == ELF_SHA
    assert platform.system() == "Linux" and platform.machine() == "x86_64" and sys.byteorder == "little"
    assert ctypes.sizeof(ctypes.c_void_p) == ctypes.sizeof(ctypes.c_uint64) == 8
    observation.update(sealed_file_readback=False, actual_mapping_verified=False,
                       native_signature=["pointer", "u64", "pointer", "u64", "u64", "->u64"],
                       dlclose_completed=False, descriptor_close_completed=False, cleanup_completed=False)
    descriptor = os.memfd_create("hepta-wsp-bulk-offline", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    library, function = None, None
    try:
        offset = 0
        while offset < len(data):
            count = os.write(descriptor, data[offset:])
            if count <= 0:
                raise ValueError("short sealed ELF write")
            offset += count
        os.fchmod(descriptor, 0o500)
        fcntl.fcntl(descriptor, getattr(fcntl, "F_ADD_SEALS", 1033), REQUIRED_SEALS)
        seals = fcntl.fcntl(descriptor, getattr(fcntl, "F_GET_SEALS", 1034))
        if seals & REQUIRED_SEALS != REQUIRED_SEALS or os.pread(descriptor, len(data) + 1, 0) != data:
            raise ValueError("missing seals or different ELF bytes")
        observation.update(sealed_file_readback=True, seals=seals)
        library = ctypes.CDLL("/proc/self/fd/" + str(descriptor), mode=os.RTLD_LOCAL | os.RTLD_NOW)
        function = getattr(library, FUNCTION)
        function.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64]
        function.restype = ctypes.c_uint64
        mapping = mapping_verifier.verify_loaded_symbols(descriptor, {FUNCTION: function})
        observation.update(actual_mapping_verified=True, mapping=mapping)
        yield function
    finally:
        try:
            if library is not None:
                function = None
                if isinstance(vars(library).get(FUNCTION), ctypes._CFuncPtr):
                    delattr(library, FUNCTION)
                _ctypes.dlclose(library._handle)
                observation["dlclose_completed"] = True
        finally:
            os.close(descriptor)
            observation["descriptor_close_completed"] = True
        # An exception from dlclose or close skips this assignment and propagates.
        observation["cleanup_completed"] = observation["dlclose_completed"] and observation["descriptor_close_completed"]
