# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Read-only failed-attempt binding and create-only copies of existing pinned inputs."""
from __future__ import annotations
from pathlib import Path
import hashlib
from common import ROOT, fsync_dir, manifest_directory, pin, read_bytes, read_json
from common import relative, require, save_new, write_new

OUTPUT = ROOT / "paper_out_threads1_v3"
OLD_ATTEMPT = ROOT / "attempt_pidfd_v2"
HISTORY_PINS = {
    "OWNER_RECEIPT.json": {"bytes": 3210, "sha256": "a7d5968f96ecb94c413a54027f4fd0b28c4a35bc1a2e1af52f8b93e5b8b9bafc"},
    "ORIGINAL_OUTPUT_MANIFEST.json": {"bytes": 4954, "sha256": "a319fcb57cf92aacd75e40252de4a1d5ee0c864032c3930c2296459923e3f216"},
    "stderr.txt": {"bytes": 94, "sha256": "c33e9f4c0b3d4dce9c35ca07b97ca50ed381badc07dc81aec81a2b6c07db31c3"},
}
TIMEOUT_TEXT = b"weightcode: the program failed: the program did not return within 300 seconds and was stopped\n"


def verify_timeout_history():
    observed = {}
    for name, expected in HISTORY_PINS.items():
        actual = pin(OLD_ATTEMPT / name, 8 << 20)
        require(actual == expected, "original failed-attempt evidence differs")
        observed[name] = actual
    old = read_json(OLD_ATTEMPT / "OWNER_RECEIPT.json")
    cleanup = old["descendant_cleanup"]
    require(old["returncode"] == 2 and cleanup["all_children_reaped"] is True
            and not cleanup["signals"] and not cleanup["errors"],
            "original attempt is not a completely reaped upstream failure")
    require(old["assets_unchanged"] is True and old["environment_unchanged"] is True,
            "original failed-attempt input identity was not preserved")
    require(read_bytes(OLD_ATTEMPT / "stderr.txt", 1024) == TIMEOUT_TEXT,
            "original stderr is not the frozen 300-second timeout")
    manifest = read_json(OLD_ATTEMPT / "ORIGINAL_OUTPUT_MANIFEST.json")
    require(manifest_directory(ROOT / "paper_out") == manifest,
            "original paper_out no longer matches its retained manifest")
    return {"H_job_as_reported": "1a27d6e4940-10ced-1fb3d",
            "source": str(OLD_ATTEMPT), "evidence": observed,
            "original_completed_forward_count": "unknown",
            "original_paper_out_unchanged": True}


def prepare_output(attempt):
    """Copy bytes only; never decode a model, delete an old file or follow a symlink."""
    require(not OUTPUT.exists() and not OUTPUT.is_symlink(), "new output root must not exist")
    receipt = read_json(ROOT / "ASSET_RECEIPT.json")
    prefix = "paper_out/downloads/"
    chosen = [x for x in receipt["files"] if x["path"].startswith(prefix)]
    names = [x["path"] for x in chosen]
    require(1 <= len(chosen) <= 72 and len(set(names)) == len(names), "download role-count bound")
    require(sum(x["bytes"] for x in chosen) <= 96 << 20, "download role-byte bound")
    require(all(type(x["bytes"]) is int and 0 <= x["bytes"] <= 32 << 20 for x in chosen),
            "download per-file bound")
    OUTPUT.mkdir(mode=0o700, exist_ok=False)
    fsync_dir(OUTPUT.parent)
    copied = []
    try:
        for item in sorted(chosen, key=lambda x: x["path"]):
            source = ROOT / relative(item["path"])
            raw = read_bytes(source, 32 << 20)
            expected = {"bytes": item["bytes"], "sha256": item["sha256"]}
            require({"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()} == expected,
                    "download input differs before byte copy")
            suffix = relative(item["path"][len(prefix):])
            dest = OUTPUT / "downloads" / suffix
            require(write_new(dest, raw) == expected, "download byte copy differs")
            copied.append({"source": str(source), "destination": str(dest), **expected})
        result = {"schema": "hepta.weightcode_scan.thread1_input_copies_v3",
                  "status": "EXACT_ORIGINAL_DOWNLOAD_BYTES_COPIED",
                  "source_receipt": pin(ROOT / "ASSET_RECEIPT.json"),
                  "files": copied, "bytes": sum(x["bytes"] for x in copied),
                  "new_network_downloads": 0, "model_arrays_decoded": 0,
                  "existing_files_replaced": 0}
        save_new(attempt / "INPUT_COPY_RECEIPT.json", result)
        return pin(attempt / "INPUT_COPY_RECEIPT.json")
    except BaseException as error:
        save_new(attempt / "INPUT_COPY_FAILURE.json",
                 {"type": type(error).__name__, "message": str(error)[:4000],
                  "completed_copies": copied, "partial_files_retained": True,
                  "scientific_launch_attempted": False})
        raise
