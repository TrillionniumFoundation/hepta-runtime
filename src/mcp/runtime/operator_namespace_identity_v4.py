# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read an existing private job root without opening any job or creating state."""
import ctypes
import json
import os
import stat
import sys
import uuid


def boot_session():
    if sys.platform == "linux":
        with open("/proc/sys/kernel/random/boot_id", "rb") as stream:
            raw = stream.read(128).strip()
    elif sys.platform == "darwin":
        library = ctypes.CDLL(None, use_errno=True)
        call = library.sysctlbyname
        call.argtypes = [ctypes.c_char_p, ctypes.c_void_p,
                         ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]
        call.restype = ctypes.c_int
        size = ctypes.c_size_t(128)
        buffer = ctypes.create_string_buffer(size.value)
        if call(b"kern.bootsessionuuid", buffer, ctypes.byref(size), None, 0) != 0:
            raise OSError(ctypes.get_errno(), "boot-session observation failed")
        raw = buffer.value
    else:
        raise ValueError("unsupported remote namespace platform")
    return str(uuid.UUID(raw.decode("ascii")))


def identity(path):
    if (type(path) is not str or not path.startswith("/") or path == "/" or len(path) > 4096
            or os.path.normpath(path) != path or "\x00" in path
            or len(path.split("/")) > 129
            or any(part in ("", ".", "..") for part in path.split("/")[1:])):
        raise ValueError("canonical absolute job-root spelling required")
    descriptors = []
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        descriptor = os.open("/", flags)
        descriptors.append(descriptor)
        ancestors = []
        for component in path.split("/")[1:]:
            parent = os.fstat(descriptor)
            if parent.st_uid not in (0, os.geteuid()) or parent.st_mode & 0o022:
                raise ValueError("untrusted namespace ancestor")
            ancestors.append({"device": parent.st_dev, "inode": parent.st_ino})
            descriptor = os.open(component, flags, dir_fd=descriptor)
            descriptors.append(descriptor)
        info = os.fstat(descriptor)
        ancestors.append({"device": info.st_dev, "inode": info.st_ino})
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("existing private owned job root required")
        # Reopen the complete path without following a substituted ancestor and
        # compare it with the held descriptor before publishing the observation.
        other = os.open("/", flags)
        descriptors.append(other)
        after_ancestors = []
        for component in path.split("/")[1:]:
            parent = os.fstat(other)
            if parent.st_uid not in (0, os.geteuid()) or parent.st_mode & 0o022:
                raise ValueError("untrusted namespace ancestor during revalidation")
            after_ancestors.append({"device": parent.st_dev, "inode": parent.st_ino})
            other = os.open(component, flags, dir_fd=other)
            descriptors.append(other)
        after = os.fstat(other)
        after_ancestors.append({"device": after.st_dev, "inode": after.st_ino})
        if (ancestors != after_ancestors or (info.st_dev, info.st_ino, info.st_uid, info.st_mode) != (
                after.st_dev, after.st_ino, after.st_uid, after.st_mode)):
            raise ValueError("remote namespace replaced")
        return {"schema": "hepta.operator.remote-namespace.v4", "platform": sys.platform,
                "boot_session": boot_session(), "path": path, "device": info.st_dev,
                "inode": info.st_ino, "uid": info.st_uid, "mode": stat.S_IMODE(info.st_mode),
                "ancestors": ancestors}
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def main():
    raw = sys.stdin.buffer.read(8193)
    if len(raw) > 8192:
        raise ValueError("namespace request exceeds its fixed bound")
    request = json.loads(raw)
    if type(request) is not dict or set(request) != {"path"}:
        raise ValueError("closed namespace observation request required")
    print(json.dumps(identity(request["path"]), sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
