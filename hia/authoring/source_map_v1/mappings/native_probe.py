#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Disposable fixture loader for one fixed pure-data source-map HIA image."""
import ctypes
import hashlib
import json
import mmap
from pathlib import Path
import resource
import sys
import time

HERE = Path(__file__).resolve().parent
IMAGE_SHA256 = "d4a71029516d08371c2833ede5c3b3208c7f4b3b6b94116b9948c0d662989604"
SOURCE_SHA256 = "488506e3f0d5879eb8f8a2ec6abefad5a6f2f2c965078565889d2729733104f4"
MAX_BYTES = 1 << 20

def require(value, message):
    if not value:
        raise ValueError(message)

def main():
    require(sys.flags.isolated and sys.dont_write_bytecode, "run with -I -B")
    request_path = Path(sys.argv[1]).resolve(strict=True)
    require(request_path.is_relative_to(HERE), "fixture request is outside this component")
    request = json.loads(request_path.read_bytes())
    image_path = HERE / "native-v1/source-map-mappings.image.bin"
    source_path = HERE / "generated-v1/source_map_mappings_v1.hepta"
    image = image_path.read_bytes()
    require(hashlib.sha256(image).hexdigest() == IMAGE_SHA256, "fixed native image changed")
    require(hashlib.sha256(source_path.read_bytes()).hexdigest() == SOURCE_SHA256,
            "fixed HIA source changed")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_STACK, (8 << 20, 8 << 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 << 20, 16 << 20))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
    libc.prctl.restype = ctypes.c_int
    if libc.prctl(4, 0, 0, 0, 0) or libc.prctl(3, 0, 0, 0, 0):
        raise OSError(ctypes.get_errno(), "disable native fixture core dumps")
    def member(key):
        path = Path(request[key]).resolve()
        require(path.is_relative_to(request_path.parent), "fixture member escaped its case")
        return path
    incoming = member("input").read_bytes()
    require(hashlib.sha256(incoming).hexdigest() == request["input_sha256"],
            "fixture input changed")
    capacity, workspace_size = request["capacity"], request["workspace_size"]
    require(type(capacity) is int and 0 <= capacity <= MAX_BYTES, "fixture output bound")
    require(type(workspace_size) is int and 0 <= workspace_size <= MAX_BYTES,
            "fixture workspace bound")
    require(len(incoming) <= MAX_BYTES, "fixture input bound")
    mapped = mmap.mmap(-1, len(image), prot=mmap.PROT_READ | mmap.PROT_WRITE)
    mapped.write(image)
    address = ctypes.addressof(ctypes.c_char.from_buffer(mapped))
    libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    libc.mprotect.restype = ctypes.c_int
    if libc.mprotect(address, len(image), mmap.PROT_READ | mmap.PROT_EXEC):
        raise OSError(ctypes.get_errno(), "seal fixed image RX")
    signature = [ctypes.c_void_p, ctypes.c_uint64] * 3
    entry = ctypes.CFUNCTYPE(ctypes.c_uint64, *signature)(address)
    input_array = ctypes.create_string_buffer(incoming, max(1, len(incoming)))
    output = ctypes.create_string_buffer(bytes([0xa5]) * capacity, max(1, capacity))
    work = ctypes.create_string_buffer(bytes([0x5a]) * workspace_size, max(1, workspace_size))
    forbidden = [name for name in sys.modules
                 if name.startswith("hepta.") or name.startswith("generate_hia_")]
    require(not forbidden, "compiler code entered fixture child")
    begin = time.monotonic_ns()
    value = entry(input_array, len(incoming), output, capacity, work, workspace_size)
    elapsed = time.monotonic_ns() - begin
    require(input_array.raw[:len(incoming)] == incoming, "native parser changed its input")
    require(value >> 32 == 0, "native entry returned a nonzero ABI status")
    output_raw, work_raw = output.raw[:capacity], work.raw[:workspace_size]
    member("output").write_bytes(output_raw)
    member("workspace").write_bytes(work_raw)
    print(json.dumps({"status":"returned", "core_u32":value, "abi_status":value >> 32,
                      "native_elapsed_ns":elapsed, "source_unchanged":True,
                      "image_sha256":IMAGE_SHA256, "hia_source_sha256":SOURCE_SHA256,
                      "input_sha256":hashlib.sha256(incoming).hexdigest(),
                      "output_sha256":hashlib.sha256(output_raw).hexdigest(),
                      "workspace_sha256":hashlib.sha256(work_raw).hexdigest(),
                      "forbidden_compiler_modules_loaded":forbidden,
                      "runner_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                      "cpu_seconds":10, "capacity":capacity, "workspace_size":workspace_size},
                     sort_keys=True))

if __name__ == "__main__":
    main()
