# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Whole private control-prefix archive, only after the qualified owner proves no writers."""
import io
import json
import os
from pathlib import Path
import stat
import zipfile

import control_support as C

CAP = 32 << 20
FILE_CAP = 4 << 20
MAX_FILES = 512


def package(root, process, control_complete, budget):
    root = Path(root)
    C.require(process.get("cleanup_certain") is True
              and process.get("process_group_terminated") is True
              and process.get("child_reaped") is True, "unknown writer: no artifact traversal")
    credential_root = root / "control/credentials"
    tokens, excluded = [], {}
    if credential_root.exists():
        for path in sorted(credential_root.iterdir()):
            C.require(path.name in {"A.token", "B.token"}, "unexpected credential file")
            raw = C.read(path, cap=64)
            C.require(len(raw) == 64 and all(c in b"0123456789abcdef" for c in raw), "bounded private credential")
            tokens.append(raw)
            excluded[str(path.relative_to(root))] = dict(bytes=len(raw), sha256=C.digest(raw))
    members, total = {}, 0
    for path in sorted(root.rglob("*")):
        budget()
        row = path.lstat()
        if stat.S_ISDIR(row.st_mode):
            continue
        C.require(stat.S_ISREG(row.st_mode) and row.st_nlink == 1 and row.st_uid == os.geteuid(),
                  "unknown artifact type, hard link or owner")
        name = path.relative_to(root).as_posix()
        if name in excluded:
            continue
        raw = C.read(path, cap=FILE_CAP)
        C.require(all(token not in raw for token in tokens), "private credential found in raw evidence; no ZIP publication")
        total += len(raw)
        C.require(len(members) < MAX_FILES - 1 and total <= CAP - 65536, "complete raw evidence budget")
        members[name] = raw
    C.require("owner/PROCESS_RESULT.json" in members and "PREPACK.json" in members, "original process and admission receipts")
    # Raw evidence is never rewritten. Credentials are discarded only after a
    # completely successful control and whole owner cleanup, otherwise kept local.
    disposition = dict(schema="hepta-public-cold-credential-disposition-v1", excluded=excluded,
        token_values_archived=False, whole_payload_token_scan=True,
        deleted_after_complete_and_reaped=bool(control_complete),
        retained_locally_after_failed_prefix=not control_complete)
    if control_complete:
        C.require(set(excluded) == {"control/credentials/A.token", "control/credentials/B.token"}, "both completed control credentials")
        for name in excluded:
            (root / name).unlink()
        fd = os.open(credential_root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    C.save(root / "CREDENTIAL_DISPOSITION.json", disposition)
    members["CREDENTIAL_DISPOSITION.json"] = C.read(root / "CREDENTIAL_DISPOSITION.json", cap=65536)
    pins = {name: dict(bytes=len(raw), sha256=C.digest(raw)) for name, raw in members.items()}
    manifest = C.encoded(dict(schema="hepta-public-completed-cold-members-v1", members=pins,
        credential_files_excluded=True, runtime_elf_duplicated=False, unknown_writer_traversed=False))
    C.require(len(manifest) <= 65536, "bounded complete manifest")
    budget()
    path = root / "CONTROL_RESULTS.zip"
    with path.open("xb") as stream:
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("ARTIFACT_MEMBERS.json", manifest)
            for name, raw in members.items():
                archive.writestr(name, raw)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    raw = C.read(path, cap=CAP)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = archive.namelist()
        C.require(len(names) == len(set(names)) and set(names) == set(members) | {"ARTIFACT_MEMBERS.json"},
                  "complete unique archived member set")
        C.require(archive.read("ARTIFACT_MEMBERS.json") == manifest, "whole archived manifest")
        for name, body in members.items():
            budget()
            info = archive.getinfo(name)
            C.require(not info.is_dir() and not info.flag_bits & 1 and info.file_size == len(body), "original member extent")
            C.require(archive.read(info) == body == C.read(root / name, cap=FILE_CAP), "CRC/SHA/whole disk member equality")
    summary = dict(schema="hepta-public-completed-cold-archive-v1", archive=dict(bytes=len(raw), sha256=C.digest(raw)),
        manifest=dict(bytes=len(manifest), sha256=C.digest(manifest)), members=pins,
        member_count=len(names), all_member_crc_and_wholebytes_verified=True,
        independent_readback=False, original_checkpoints_or_models=0)
    C.save(root / "ARCHIVE_SUMMARY.json", summary)
    return summary
