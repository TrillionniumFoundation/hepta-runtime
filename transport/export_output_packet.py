# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Retain exact small transport outputs; this does not read the complete source tree."""
from pathlib import Path
import base64, hashlib, json, os, stat, sys, time
ROOT = Path(__file__).resolve().parent
started = time.monotonic()
files = {}
for name in ("report.json", "changed-objects.json", "actual-git-commit.bin", "changed.objects.pack"):
    path = ROOT / name
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > 32 << 20:
        raise ValueError("nonordinary bounded transport output")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    def identity(s):
        return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_nlink)
    with os.fdopen(descriptor, "rb") as stream:
        if identity(os.fstat(stream.fileno())) != identity(before):
            raise ValueError("transport output changed before read")
        raw = stream.read((32 << 20) + 1)
        if len(raw) != before.st_size or identity(os.fstat(stream.fileno())) != identity(before):
            raise ValueError("transport output changed during read")
    if identity(path.lstat()) != identity(before):
        raise ValueError("transport output path changed")
    files[name] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                   "base64": base64.b64encode(raw).decode()}
report = json.loads(base64.b64decode(files["report.json"]["base64"]))
if report["status"] != "EXACT_GIT_DELTA_OBJECTS_BOUND_TO_ACTUAL_CI_SOURCE":
    raise ValueError("source transport report did not complete")
for source, target in (("pack", "changed.objects.pack"), ("delta_manifest", "changed-objects.json"),
                       ("actual_original_commit", "actual-git-commit.bin")):
    if any(report[source][key] != files[target][key] for key in ("bytes", "sha256")):
        raise ValueError("complete transport output pin differs")
packet = {"schema": "hepta.runtime.small-delta-complete-output-custody.v1",
    "source_head": report["source_head"], "base_head": report["base_head"], "files": files,
    "whole_source_readback_qualified": False, "receiver_900_full_source_still_required": True}
raw = (json.dumps(packet, sort_keys=True, separators=(",", ":")) + "\n").encode()
path = ROOT / "complete-output-packet.json"
with path.open("xb") as stream:
    stream.write(raw)
    stream.flush()
    os.fsync(stream.fileno())
payload = base64.b64encode(raw).decode()
count = (len(payload) + 15999) // 16000
print("HIA_R5_DELTA_PACKET " + json.dumps({"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                                       "parts": count}, sort_keys=True), flush=True)
for index in range(count):
    print("HIA_R5_DELTA_PART " + str(index) + " " + payload[index*16000:(index+1)*16000], flush=True)
print("HIA_R5_DELTA_CUSTODY " + json.dumps({"status": "COMPLETE_OUTPUT_BYTES",
    "seconds": time.monotonic() - started, "source_transport_seconds": report["seconds"],
    "source_head": report["source_head"], "pack": report["pack"]}, sort_keys=True), flush=True)
