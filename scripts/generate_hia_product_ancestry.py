#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Write/check the bounded product parent witness for a real pre-freeze HEAD.

The first seed is retained raw commit evidence. Later writes may reuse the
tracked capsule as the historical suffix. No objects or shallow markers are
created, repaired or fetched. The ordinary child commit may name the captured
anchor as a direct parent, avoiding a self-referential source artifact.
"""
from __future__ import annotations

import argparse
import base64
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time


def read_source(path, limit, deadline=None):
    if deadline is not None and time.monotonic() >= deadline:
        raise RuntimeError("ancestry author deadline expired")
    path = Path(path)
    before = path.lstat()
    if path.resolve(strict=True) != path or not stat.S_ISREG(before.st_mode) \
            or before.st_nlink != 1 or before.st_uid != os.geteuid() \
            or before.st_mode & 0o022 or not 0 < before.st_size <= limit:
        raise RuntimeError("bounded owned source file required")
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
              "st_size", "st_mtime_ns", "st_ctime_ns")
    signature = lambda value: tuple(getattr(value, name) for name in fields)
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        if signature(os.fstat(fd)) != signature(before):
            raise RuntimeError("source identity changed before read")
        chunks, size = [], 0
        while True:
            if deadline is not None and time.monotonic() >= deadline:
                raise RuntimeError("ancestry author deadline expired")
            part = os.read(fd, min(65536, limit + 1 - size))
            if not part:
                break
            chunks.append(part)
            size += len(part)
            if size > limit:
                raise RuntimeError("source byte bound exceeded")
        raw = b"".join(chunks)
        if len(raw) != before.st_size or signature(os.fstat(fd)) != signature(before) \
                or signature(path.lstat()) != signature(before):
            raise RuntimeError("source identity changed during read")
    finally:
        os.close(fd)
    if deadline is not None and time.monotonic() >= deadline:
        raise RuntimeError("ancestry author deadline expired")
    return raw, signature(before)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-source", type=Path, required=True)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--write", action="store_true")
    modes.add_argument("--check", action="store_true")
    parser.add_argument("--seed", type=Path)
    args = parser.parse_args(argv)
    deadline = time.monotonic() + 20
    root = args.runtime_source
    if not root.is_absolute() or root.resolve(strict=True) != root:
        raise RuntimeError("canonical Runtime source required")
    driver = root / "tests/hia_scalar_call_mcp_integration.py"
    driver_raw, driver_stamp = read_source(driver, 2 << 20, deadline)
    spec = importlib.util.spec_from_file_location("_product_ancestry_author", driver)
    module = importlib.util.module_from_spec(spec)
    exec(compile(driver_raw, str(driver), "exec"), module.__dict__)
    destination = root / module.PRODUCT_ANCESTRY_PATH
    environment = dict(os.environ)
    environment.update(GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1",
                       GIT_NO_REPLACE_OBJECTS="1", GIT_TERMINAL_PROMPT="0")

    def git(arguments, *, request=None):
        module.ancestry_time_left(deadline)
        result = subprocess.run(["git", "--no-replace-objects", "-C", str(root), *arguments],
            input=request, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=environment, timeout=module.ancestry_time_left(deadline))
        module.ancestry_time_left(deadline)
        if result.returncode:
            raise RuntimeError("local ancestry author Git command failed: " + arguments[0])
        return result.stdout

    module.refuse_product_promisor(git(["config", "--includes", "--null", "--list"]))
    head = git(["rev-parse", "HEAD"]).decode("ascii").strip()
    if re.fullmatch("[0-9a-f]{40}", head) is None:
        raise RuntimeError("exact current Runtime commit required")

    def commit(oid):
        metadata = git(["cat-file", "--batch-check"], request=(oid + "\n").encode("ascii"))
        if metadata == (oid + " missing\n").encode("ascii"):
            return None
        fields = metadata.split()
        if len(fields) != 3 or fields[:2] != [oid.encode(), b"commit"] \
                or re.fullmatch(b"[1-9][0-9]*", fields[2]) is None \
                or int(fields[2]) > module.PRODUCT_ANCESTRY_MAX_COMMIT_BYTES:
            raise RuntimeError("bounded local commit object required")
        raw = git(["cat-file", "--batch"], request=(oid + "\n").encode("ascii"))
        if raw == (oid + " missing\n").encode("ascii"):
            return None
        header, separator, content = raw.partition(b"\n")
        parts = header.split()
        if not separator or len(parts) != 3 or parts[:2] != [oid.encode(), b"commit"] \
                or re.fullmatch(b"[1-9][0-9]*", parts[2]) is None:
            raise RuntimeError("unexpected raw commit response")
        size = int(parts[2])
        if size > module.PRODUCT_ANCESTRY_MAX_COMMIT_BYTES or len(content) != size + 1 \
                or not content.endswith(b"\n"):
            raise RuntimeError("raw commit response exceeds its exact bound")
        body = content[:-1]
        module.product_commit(body, oid, deadline)
        return body

    head_raw = commit(head)
    if head_raw is None:
        raise RuntimeError("current commit bytes unavailable")
    if args.check:
        if args.seed is not None:
            raise RuntimeError("check cannot select another seed")
        raw, physical = read_source(destination, module.PRODUCT_ANCESTRY_MAX_JSON_BYTES, deadline)
        result = module.decode_product_ancestry(raw, expected=head, head_raw=head_raw,
                                               deadline=deadline)
        if read_source(destination, module.PRODUCT_ANCESTRY_MAX_JSON_BYTES, deadline) != (raw, physical):
            raise RuntimeError("checked ancestry source changed")
        changed = False
    else:
        seed = args.seed if args.seed is not None else destination
        seed_raw, seed_stamp = read_source(seed, module.PRODUCT_ANCESTRY_MAX_JSON_BYTES, deadline)
        value = module.decode_json(seed_raw)
        if type(value) is not dict or type(value.get("commits")) is not list \
                or not value["commits"] or type(value["commits"][0]) is not dict:
            raise RuntimeError("raw ancestry seed record required")
        first = value["commits"][0]
        if type(first.get("raw_commit_base64")) is not str:
            raise RuntimeError("raw ancestry seed bytes required")
        seed_head = base64.b64decode(first["raw_commit_base64"], validate=True)
        module.decode_product_ancestry(seed_raw, expected=value.get("anchor_commit"),
            head_raw=seed_head, deadline=deadline)
        suffix = {row["oid"]: base64.b64decode(row["raw_commit_base64"], validate=True)
                  for row in value["commits"]}
        queue, via, bodies = [head], {head: None}, {}
        joined = None
        for oid in queue:
            if oid in suffix:
                joined = oid
                break
            if len(via) > module.PRODUCT_ANCESTRY_MAX_NODES:
                raise RuntimeError("ancestry prefix node bound exceeded")
            raw_commit = head_raw if oid == head else commit(oid)
            if raw_commit is None:
                continue
            bodies[oid] = raw_commit
            if sum(map(len, bodies.values())) > module.PRODUCT_ANCESTRY_MAX_RAW_BYTES:
                raise RuntimeError("ancestry prefix raw byte bound exceeded")
            parsed = module.product_commit(raw_commit, oid, deadline)
            for parent in parsed["parents"]:
                if parent not in via:
                    via[parent] = oid
                    queue.append(parent)
        if joined is None:
            raise RuntimeError("no local raw parent path reaches the verified seed")
        prefix, cursor = [], joined
        while cursor is not None:
            prefix.append(cursor)
            cursor = via[cursor]
        prefix.reverse()
        tail = [row["oid"] for row in value["commits"]]
        chain = prefix[:-1] + tail[tail.index(joined):]
        all_bodies = {**suffix, **bodies}
        document = {"schema": module.PRODUCT_ANCESTRY_SCHEMA, "anchor_commit": head,
            "required_ancestor": module.PRODUCT_BASE, "commits": [
                {"oid": oid, "bytes": len(all_bodies[oid]), "sha256": sha256(all_bodies[oid]).hexdigest(),
                 "raw_commit_base64": base64.b64encode(all_bodies[oid]).decode("ascii")}
                for oid in chain]}
        raw = (json.dumps(document, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
        result = module.decode_product_ancestry(raw, expected=head, head_raw=head_raw, deadline=deadline)
        if read_source(seed, module.PRODUCT_ANCESTRY_MAX_JSON_BYTES, deadline) != (seed_raw, seed_stamp):
            raise RuntimeError("ancestry seed changed before publication")
        previous = read_source(destination, module.PRODUCT_ANCESTRY_MAX_JSON_BYTES, deadline) if destination.exists() else None
        changed = previous is None or previous[0] != raw
        if changed:
            fd, temporary = tempfile.mkstemp(prefix=".hia-product-ancestry-", dir=destination.parent)
            try:
                os.fchmod(fd, 0o644)
                view = memoryview(raw)
                while view:
                    module.ancestry_time_left(deadline)
                    count = os.write(fd, view)
                    if count <= 0:
                        raise RuntimeError("ancestry author output write made no progress")
                    view = view[count:]
                os.fsync(fd)
                os.close(fd)
                fd = None
                if previous is not None and read_source(destination, module.PRODUCT_ANCESTRY_MAX_JSON_BYTES, deadline) != previous:
                    raise RuntimeError("ancestry output changed before replace")
                if previous is None and destination.exists():
                    raise RuntimeError("ancestry output appeared before replace")
                os.replace(temporary, destination)
            finally:
                if fd is not None:
                    os.close(fd)
                if os.path.exists(temporary):
                    os.unlink(temporary)
        if read_source(destination, module.PRODUCT_ANCESTRY_MAX_JSON_BYTES, deadline)[0] != raw:
            raise RuntimeError("published ancestry bytes differ")
    if git(["rev-parse", "HEAD"]).decode("ascii").strip() != head \
            or read_source(driver, 2 << 20, deadline) != (driver_raw, driver_stamp):
        raise RuntimeError("ancestry author input changed")
    module.ancestry_time_left(deadline)
    print(json.dumps({"status": "CURRENT", "mode": "write" if args.write else "check",
        "changed": changed, "output": str(destination), "bytes": len(raw),
        "sha256": sha256(raw).hexdigest(), "ancestry": result,
        "git_objects_written": False, "network_fetches": False,
        "complete_git_history_claimed": False}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
