"""Pinned complete archives; only declared members are read, never executed."""
from pathlib import Path, PurePosixPath
import hashlib
import json
import zipfile
from saved_bytes_io import need, pin_file, sha


class Archive:
    def __init__(self, pin, counts):
        self.path = Path(pin["path"])
        self.pin = pin
        need(self.path.resolve() == self.path and not self.path.is_symlink(), "original regular archive")
        need(pin_file(self.path) == {"bytes": pin["bytes"], "sha256": pin["sha256"]},
             "complete original archive identity")
        counts["whole_archive_hashes_before"] += 1
        self.zip = zipfile.ZipFile(self.path)
        infos = self.zip.infolist()
        names = [x.filename for x in infos]
        need(len(names) == pin["members"] and len(set(names)) == len(names), "fixed unique archive members")
        for item in infos:
            path = PurePosixPath(item.filename)
            need(not path.is_absolute() and ".." not in path.parts and not item.is_dir(),
                 "regular relative archive member")
            need(((item.external_attr >> 16) & 0o170000) != 0o120000, "no archived symlink")
        manifest_raw = self.zip.read(pin["manifest"])
        need(len(manifest_raw) == pin["manifest_bytes"]
             and sha(manifest_raw) == pin["manifest_sha256"], "original archive leaf manifest")
        manifest = json.loads(manifest_raw)
        self.leaves = {x["path"]: x for x in manifest["files"]}
        need(len(self.leaves) == len(manifest["files"])
             and set(names) == set(self.leaves) | {pin["manifest"]}, "complete leaf closure")
        self.counts = counts
        self.reads = {}

    def read(self, name):
        need(name in self.leaves, "member is in original complete manifest")
        pin = self.leaves[name]
        need(pin["bytes"] <= 32 * 1024 * 1024, "fixed bounded original member")
        raw = self.zip.read(name)
        need(len(raw) == pin["bytes"] and sha(raw) == pin["sha256"], "original member bytes")
        self.counts["archive_member_hash_checks"] += 1
        self.reads[name] = {"bytes": len(raw), "sha256": sha(raw)}
        return raw

    def json(self, name):
        return json.loads(self.read(name))

    def after(self):
        self.zip.close()
        need(pin_file(self.path) == {"bytes": self.pin["bytes"], "sha256": self.pin["sha256"]},
             "complete source archive unchanged")
        self.counts["whole_archive_hashes_after"] += 1
        return dict(self.reads)

