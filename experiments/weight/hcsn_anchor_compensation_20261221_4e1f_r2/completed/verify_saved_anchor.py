"""Verify saved anchor-compensation evidence without model or compiler calls."""
from pathlib import Path
import hashlib
import json
import struct
import sys

def need(value, message):
    if not value:
        raise ValueError(message)

def read(path):
    need(path.is_file() and not path.is_symlink(), "regular file: " + str(path))
    before = path.stat()
    raw = path.read_bytes()
    after = path.stat()
    need((before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
         (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
         "unstable file: " + str(path))
    return raw

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def main():
    need(len(sys.argv) == 2, "usage: verify_saved_anchor.py COMPLETED_ROOT")
    root = Path(sys.argv[1]).resolve()
    complete = root / "complete"
    manifest_raw = read(root / "ACTUAL_MANIFEST.private.json")
    need(digest(manifest_raw) == "8bc1d510fbf353b61a0dac2174afdd3d49e53eb51d3a193d00eadf3cc6c9c546", "manifest identity")
    manifest = json.loads(manifest_raw)
    need(len(manifest["files"]) == 69, "all69 files")
    for item in manifest["files"]:
        rel = Path(item["path"])
        need(not rel.is_absolute() and ".." not in rel.parts, "relative member")
        raw = read(complete / rel)
        need(len(raw) == item["bytes"] and digest(raw) == item["sha256"], "file identity: " + str(rel))
    result_raw = read(complete / "run/RESULT.json")
    need(digest(result_raw) == "a975f6fddf532b66f84b9150f4a8b7d62aeb19e185449593047aff5dfa6f1f14", "result identity")
    owner = json.loads(read(complete / "execution/OWNER_RESULT.json"))
    need(owner["status"] == "COMPLETE" and all(x["passed"] for x in owner["final_identity_checks"]), "owner gates")
    rows = []
    specifications = [
        ("raw_teacher_anchorcomp.hcsnq", "trained_raw.hcsnq", "trained_anchored_folded.hcsnq", "00b72ee2e827336b9d7b22e7e21973240996c799bd67cba61c518196603878f9"),
        ("teacher_raw_anchorcomp.hcsnq", "trained_anchored_folded.hcsnq", "trained_raw.hcsnq", "25444743ac8a5b65d5671107366bb902238d2529dce487a81372057dd0969223"),
    ]
    for candidate, receiver, donor, expected in specifications:
        c = read(complete / "run" / candidate)
        r = read(complete / "inputs" / receiver)
        d = read(complete / "inputs" / donor)
        need(len(c) == len(r) == len(d) == 1526 and digest(c) == expected, "candidate identity")
        need(c[:806] == r[:806] and c[806:1446] == d[806:1446], "fixed body/donor matrix")
        cw, rw, dw = [struct.unpack("<166Q", x[198:]) for x in (c, r, d)]
        counts = {
            "body": sum(cw[i] != rw[i] for i in range(76)),
            "readout_vs_receiver": sum(cw[i] != rw[i] for i in range(76, 156)),
            "offset_vs_receiver": sum(cw[i] != rw[i] for i in range(156, 166)),
            "offset_vs_original_cross": sum(cw[i] != dw[i] for i in range(156, 166)),
        }
        need(counts == {"body": 0, "readout_vs_receiver": 80, "offset_vs_receiver": 10, "offset_vs_original_cross": 10}, "actual changed words")
        rows.append({"candidate": candidate, "sha256": expected, "changed_words": counts})
    print(json.dumps({"saved_file_checks": 69, "candidate_checks": rows, "new_forward_calls": 0, "new_compiler_calls": 0, "quality_admission": False}, sort_keys=True))

if __name__ == "__main__":
    main()
