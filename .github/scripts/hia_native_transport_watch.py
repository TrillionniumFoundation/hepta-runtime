"""Observe the fixed native admission publication while packing immutable inputs.

This Linux observer permits only the two original save_report transitions from
their exact pending names. All other writes, aliases, moves, path additions,
deletions, watch loss and queue overflow refuse publication. Its metadata witness
also detects a changed-and-restored file across complete byte snapshots.
"""
from __future__ import annotations

import ctypes
import os
from pathlib import Path
import stat
import struct
import sys
import time


FINAL_FILES = ("original-native-report.json", "original-native.json")
PENDING_FILES = ("original-native-report.pending.json", "original-native.pending.json")
DEFERRED_FILES = (*FINAL_FILES, *PENDING_FILES)
IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_UNMOUNT = 0x00002000
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000
IN_ONLYDIR = 0x01000000
IN_DONT_FOLLOW = 0x02000000
IN_ISDIR = 0x40000000
MASK = (IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO
        | IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF)
MAX_EVENTS = 65536


def stamp(info):
    return [info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns, info.st_uid, info.st_gid, info.st_nlink]


def directory_identity(info):
    return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid]


def ancestor_witness(root, helpers):
    """Bind each parent directory to its exact next component, not siblings."""
    root = helpers.ordinary_root(root)
    result = {}
    child = root
    while child != child.parent:
        parent = child.parent
        parent_info, child_info = parent.lstat(), child.lstat()
        helpers.require(stat.S_ISDIR(parent_info.st_mode) and stat.S_ISDIR(child_info.st_mode),
                        "native root ancestor chain must remain ordinary directories")
        result[str(parent)] = {"identity": directory_identity(parent_info), "child": child.name,
                               "child_identity": directory_identity(child_info)}
        child = parent
    return result


def metadata_witness(root, helpers):
    """Read every path's actual metadata; this does not replace any byte scan."""
    root = helpers.ordinary_root(root)
    files, directories = {}, {}
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY
    require = helpers.require

    def walk(descriptor, prefix):
        before = os.fstat(descriptor)
        require(stat.S_ISDIR(before.st_mode) and before.st_uid == os.getuid()
                and stat.S_IMODE(before.st_mode) <= 0o777, "owned ordinary native directory required")
        # Only the root's entry timestamps/extent may change when the two
        # original pending files are published. Inotify still observes root
        # moves, arbitrary temporary names and changes to root permissions.
        directories[prefix] = ([before.st_dev, before.st_ino, before.st_mode, before.st_uid, before.st_gid]
                               if not prefix else stamp(before))
        with os.scandir(descriptor) as entries:
            names = sorted(entry.name for entry in entries)
        for name in names:
            if not prefix and name in DEFERRED_FILES:
                continue
            info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            relative = prefix + "/" + name if prefix else name
            if stat.S_ISDIR(info.st_mode):
                child = os.open(name, flags, dir_fd=descriptor)
                try:
                    require(stamp(os.fstat(child)) == stamp(info), "native directory replaced during witness")
                    walk(child, relative)
                    require(stamp(os.stat(name, dir_fd=descriptor, follow_symlinks=False)) == stamp(info),
                            "native directory changed during witness")
                finally:
                    os.close(child)
            else:
                require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                        and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) <= 0o777,
                        "native evidence requires owned ordinary single-link files")
                files[relative] = stamp(info)
        after = os.fstat(descriptor)
        if prefix:
            require(stamp(after) == stamp(before), "native directory changed during witness")
        else:
            require([after.st_dev, after.st_ino, after.st_mode, after.st_uid, after.st_gid] == directories[""],
                    "native root changed during witness")

    initial = root.lstat()
    descriptor = os.open(root, flags)
    try:
        require(stamp(os.fstat(descriptor)) == stamp(initial), "native root replaced before witness")
        walk(descriptor, "")
        after = root.lstat()
        require([after.st_dev, after.st_ino, after.st_mode, after.st_uid, after.st_gid] == directories[""],
                "native root replaced during witness")
    finally:
        os.close(descriptor)
    return {"files": files, "directories": directories}


class NativeSnapshotWatch:
    def __init__(self, root, helpers):
        helpers.require(sys.platform == "linux", "native evidence overlap requires Linux observation")
        self.root, self.helpers = helpers.ordinary_root(root), helpers
        self.descriptor = None
        self.watches, self.ancestors, self.events, self.cookies = {}, {}, [], {}
        self.states = {name: "absent" for name in PENDING_FILES}
        self.original_started = False
        self.error = None
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.inotify_init1.argtypes = (ctypes.c_int,)
        self.libc.inotify_init1.restype = ctypes.c_int
        self.libc.inotify_add_watch.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32)
        self.libc.inotify_add_watch.restype = ctypes.c_int
        for name in DEFERRED_FILES:
            helpers.require(not os.path.lexists(self.root / name), "original native publication must start absent")
        descriptor = self.libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
        if descriptor < 0:
            raise OSError(ctypes.get_errno(), "cannot establish native evidence observation")
        self.descriptor = descriptor
        try:
            self.add_watch(self.root, "")
            self.initial_ancestors = ancestor_witness(self.root, helpers)
            for name, relation in self.initial_ancestors.items():
                watched = self.watch_directory(Path(name))
                helpers.require(watched not in self.watches and watched not in self.ancestors,
                                "native observation refuses aliased ancestor identities")
                self.ancestors[watched] = {"path": name, **relation}
            for base, folders, leaves in os.walk(self.root, followlinks=False):
                for name in sorted(folders):
                    path = Path(base) / name
                    info = path.lstat()
                    helpers.require(stat.S_ISDIR(info.st_mode) and not path.is_symlink(),
                                    "native observation refuses directory aliases")
                    self.add_watch(path, path.relative_to(self.root).as_posix())
            self.initial = metadata_witness(self.root, helpers)
            helpers.require(ancestor_witness(self.root, helpers) == self.initial_ancestors,
                            "native root ancestor chain changed while establishing observation")
            self.tick()
        except BaseException:
            self.close()
            raise

    def watch_directory(self, path):
        # Follow only our own already-open descriptor when registering the
        # watch. Opening the actual directory uses O_NOFOLLOW; an attacker
        # cannot swap the pathname between open() and inotify_add_watch().
        before = path.lstat()
        opened = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY)
        try:
            self.helpers.require(directory_identity(os.fstat(opened)) == directory_identity(before),
                                 "native observation directory changed before watch registration")
            descriptor = self.libc.inotify_add_watch(self.descriptor,
                os.fsencode("/proc/self/fd/" + str(opened)), MASK | IN_ONLYDIR)
            if descriptor < 0:
                raise OSError(ctypes.get_errno(), "cannot watch complete native directory: " + str(path))
            self.helpers.require(directory_identity(path.lstat()) == directory_identity(before),
                                 "native observation directory changed during watch registration")
            return descriptor
        finally:
            os.close(opened)

    def add_watch(self, path, relative):
        descriptor = self.watch_directory(path)
        self.helpers.require(descriptor not in self.watches and descriptor not in self.ancestors,
                             "native observation refuses aliased directory identities")
        self.watches[descriptor] = relative

    def refuse(self, reason):
        self.error = reason
        raise ValueError(reason)

    def accept(self, descriptor, mask, cookie, name):
        if descriptor in self.ancestors:
            ancestor = self.ancestors[descriptor]
            lost = mask & (IN_Q_OVERFLOW | IN_UNMOUNT | IN_IGNORED | IN_DELETE_SELF | IN_MOVE_SELF)
            changed_self = not name and mask & IN_ATTRIB
            changed_component = name == ancestor["child"]
            if not (lost or changed_self or changed_component):
                # Other work may legitimately create or remove siblings of the
                # native root. Their paths and timestamps are not this input.
                return
            self.events.append({"ancestor": ancestor["path"], "name": name,
                                "mask": mask, "cookie": cookie, "observed_at_ns": time.monotonic_ns()})
            self.refuse("native root ancestor identity or path binding changed")
        if len(self.events) >= MAX_EVENTS:
            self.refuse("native evidence observation exceeded its complete event bound")
        relative = self.watches.get(descriptor)
        self.events.append({"directory": relative, "name": name, "mask": mask, "cookie": cookie,
                            "observed_at_ns": time.monotonic_ns()})
        if (descriptor not in self.watches or mask & (IN_Q_OVERFLOW | IN_UNMOUNT | IN_IGNORED | IN_ISDIR)
                or mask & (IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF) or not self.original_started
                or relative != "" or name not in DEFERRED_FILES):
            self.refuse("unexpected native evidence mutation or observation loss")
        if name in PENDING_FILES:
            state = self.states[name]
            if mask == IN_CREATE and state == "absent":
                self.states[name] = "writing"
            elif mask == IN_MODIFY and state == "writing":
                pass
            elif mask == IN_CLOSE_WRITE and state == "writing":
                self.states[name] = "closed"
            elif mask == IN_MOVED_FROM and state == "closed" and cookie:
                self.states[name] = "moving"
                self.helpers.require(cookie not in self.cookies, "duplicate native publication move cookie")
                self.cookies[cookie] = name
            else:
                self.refuse("native pending publication differs from original save_report")
        else:
            pending = PENDING_FILES[FINAL_FILES.index(name)]
            if mask != IN_MOVED_TO or self.states[pending] != "moving" or self.cookies.get(cookie) != pending:
                self.refuse("native final publication differs from original save_report")
            del self.cookies[cookie]
            self.states[pending] = "published"

    def tick(self):
        if self.error is not None:
            raise ValueError(self.error)
        while True:
            try:
                raw = os.read(self.descriptor, 65536)
            except BlockingIOError:
                return
            if not raw:
                self.refuse("native evidence observation ended unexpectedly")
            offset = 0
            while offset < len(raw):
                if len(raw) - offset < 16:
                    self.refuse("native evidence observation has a truncated event")
                descriptor, mask, cookie, size = struct.unpack_from("iIII", raw, offset)
                offset += 16
                if size > len(raw) - offset:
                    self.refuse("native evidence observation has a truncated name")
                name = os.fsdecode(raw[offset:offset + size].split(b"\0", 1)[0])
                offset += size
                self.accept(descriptor, mask, cookie, name)

    def begin_original(self):
        self.tick()
        self.helpers.require(not self.original_started, "original native admission already started")
        self.original_started = True

    def complete(self):
        self.tick()
        self.helpers.require(self.original_started and not self.cookies
                             and all(value == "published" for value in self.states.values()),
                             "both original native publications must complete")
        self.helpers.require(all(not os.path.lexists(self.root / name) for name in PENDING_FILES),
                             "original native pending files remain")
        current = metadata_witness(self.root, self.helpers)
        self.helpers.require(ancestor_witness(self.root, self.helpers) == self.initial_ancestors,
                             "native root ancestor chain changed across admission")
        self.tick()
        self.helpers.require(current == self.initial, "native input path, mode or version changed across admission")
        return current

    def close(self):
        if self.descriptor is not None:
            os.close(self.descriptor)
            self.descriptor = None
