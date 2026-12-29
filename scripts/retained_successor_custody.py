# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check exact retained source and one pinned public metadata projection.

The two operator-home fields were redacted upstream. Historical source, helper
pins and execution remain unchanged. This checker never grants runtime authority.
"""
import argparse
import hashlib
import json
from pathlib import Path
import stat

RETAINED_COMMIT = "69b34953bc4fd3bedc2170374a993df08c2fad69"
CUSTODY_PATH = "docs/qualification/v9-harness-drafts-20261013/original-active-script-baseline-r1.json"
ORIGINAL_SHA256 = "4ef7eb288773b1e7f073ac07573669b2097c95187ebcf7eecb0ad38c10b98811"
PUBLIC_SHA256 = "30ab0823c23d266dc26ab0666b2c700d7ad84808162bf04fd3e792fdad9b12e3"
PUBLIC_FIELDS = {
    "draft_directory": "/home/REDACTED_OPERATOR/hepta-runtime-v9-harness-drafts-20261013",
    "source_directory": "/home/REDACTED_OPERATOR/hepta-runtime-dc-functional-20261013",
}
PATTERNS = (
    "tests/dc_functional_v[6789]_*.py", "tests/dc_functional_v10_*.py",
    "tests/dc_parity_*acceptance.py", "tests/dc_successor_contract*.py",
    "tests/runtime_http_acceptance.py", "tests/host_health_acceptance.py",
    "tests/multi_read_six_host_acceptance.py",
    "tests/fixtures/dc_successor_contract_v8_ae495800.py",
    "deploy/contracts/hepta-runtime-full-operator-v*.json", CUSTODY_PATH,
)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def compare_retained_file(relative, original, candidate, original_mode, candidate_mode):
    """Accept exact bytes/mode, or the one independently pinned projection."""
    if (type(original) is not bytes or type(candidate) is not bytes
            or type(original_mode) is not int or type(candidate_mode) is not int
            or original_mode != candidate_mode):
        raise ValueError("retained file type or mode changed: " + relative)
    if original == candidate:
        return {"path": relative, "status": "BYTE_AND_MODE_IDENTICAL",
                "bytes": len(original), "sha256": digest(original)}
    if (relative != CUSTODY_PATH or digest(original) != ORIGINAL_SHA256
            or digest(candidate) != PUBLIC_SHA256):
        raise ValueError("retained input changed outside fixed public projection: " + relative)
    # Both literal digests bind reviewed artifacts; no generic normalization.
    document = json.loads(original)
    projected = original
    for key, public_value in PUBLIC_FIELDS.items():
        source_value = document[key]
        if type(source_value) is not str:
            raise ValueError("original custody path is not a string")
        old = json.dumps(source_value).encode("utf-8")
        new = json.dumps(public_value).encode("utf-8")
        if projected.count(old) != 1:
            raise ValueError("custody field does not have one exact source occurrence")
        projected = projected.replace(old, new, 1)
    if projected != candidate:
        raise ValueError("public record is not the exact two-field projection")
    return {"path": relative, "status": "PINNED_PUBLIC_METADATA_PROJECTION",
            "original": {"bytes": len(original), "sha256": ORIGINAL_SHA256},
            "public": {"bytes": len(candidate), "sha256": PUBLIC_SHA256},
            "projected_fields": sorted(PUBLIC_FIELDS),
            "other_bytes_equal": True, "historical_execution_identity_changed": False}


def check_inventory(candidate_root, retained_root):
    expected = {p.relative_to(retained_root) for pattern in PATTERNS
                for p in retained_root.glob(pattern)}
    actual = {p.relative_to(candidate_root) for pattern in PATTERNS
              for p in candidate_root.glob(pattern)}
    if not expected or actual != expected:
        raise ValueError("retained successor input inventory changed")
    observations = []
    for relative in sorted(expected):
        original, candidate = retained_root / relative, candidate_root / relative
        a, b = original.lstat(), candidate.lstat()
        if not stat.S_ISREG(a.st_mode) or not stat.S_ISREG(b.st_mode):
            raise ValueError("retained successor input is not a regular file: " + str(relative))
        if max(a.st_size, b.st_size) > 16 * 1024 * 1024:
            raise ValueError("retained successor input exceeds byte bound")
        observations.append(compare_retained_file(
            relative.as_posix(), original.read_bytes(), candidate.read_bytes(),
            stat.S_IMODE(a.st_mode), stat.S_IMODE(b.st_mode)))
    return {"schema": "hepta.runtime.retained-successor-custody-check.v1",
            "retained_execution_commit": RETAINED_COMMIT,
            "files_checked": len(observations),
            "byte_and_mode_identical": sum(x["status"] == "BYTE_AND_MODE_IDENTICAL"
                                           for x in observations),
            "public_metadata_projections": sum(x["status"] == "PINNED_PUBLIC_METADATA_PROJECTION"
                                               for x in observations),
            "historical_helper_pins_changed": False,
            "current_runtime_qualified": False, "observations": observations}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--retained", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(check_inventory(args.candidate.resolve(), args.retained.resolve()),
                     sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
