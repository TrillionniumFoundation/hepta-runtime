"""Only file identity, fixed framing and prior-terminal binding; no target math."""
import hashlib
import json
import os
from pathlib import Path
import stat

OLD_KEY = "wsp601614-real9093-cut95-aggregate-retained-projection-20261221-v2"
OLD_PROTOCOL = "27d6b6f7e588d862da2a64354477559909e08f12f51037700cea3ddb88297872"
OLD_ELF = "d2297490ebea69fbda179a3ebbdbbf2072c5af1690281a0583608806de6a1712"


def need(value, reason):
    if not value:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    # Original timing lexemes need no machine floating-point interpretation.
    return json.loads(raw, parse_float=str)


def encode(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()


def read_pin(pin):
    p = Path(pin["path"])
    need(p.is_absolute() and str(p.resolve(strict=True)) == pin["resolved_path"],
         "frozen absolute canonical input path")
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        s = os.fstat(fd)
        need(stat.S_ISREG(s.st_mode), "regular pinned file")
        actual = (s.st_size, s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode), s.st_nlink)
        expected = tuple(pin[k] for k in ("bytes", "uid", "gid", "mode", "nlink"))
        need(actual == expected, "actual pinned metadata; platform ownership is not task ownership")
        chunks = []
        remaining = pin["bytes"] + 1
        while remaining:
            b = os.read(fd, min(1 << 20, remaining))
            if not b:
                break
            chunks.append(b)
            remaining -= len(b)
        raw = b"".join(chunks)
        need(len(raw) == pin["bytes"] and digest(raw) == pin["sha256"], "full input byte identity")
        after = os.fstat(fd)
        stable = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
                  "st_size", "st_mtime_ns", "st_ctime_ns")
        need(all(getattr(after, k) == getattr(s, k) for k in stable),
             "same file identity/content metadata throughout input read; atime is not frozen")
        return raw
    finally:
        os.close(fd)


def create_bytes(path, raw, cap):
    need(type(raw) is bytes and len(raw) <= cap, "bounded complete output")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    done = 0
    try:
        while done < len(raw):
            n = os.write(fd, raw[done:])
            need(n > 0, "output write progress")
            done += n
        os.fsync(fd)
    finally:
        os.close(fd)
    p = Path(path)
    need(p.read_bytes() == raw, "full output byte readback")
    return {"bytes": len(raw), "sha256": digest(raw)}


def bind_prior(p):
    raw = {name: read_pin(pin) for name, pin in p["inputs"].items()}
    completion, launch, result, manifest, pack, prior = (
        decode(raw[k]) for k in ("completion", "launch", "result", "manifest", "pack", "prior_protocol"))
    need(completion["key"] == launch["key"] == result["key"] == prior["key"] == OLD_KEY,
         "same originally completed native execution")
    need(digest(raw["prior_protocol"]) == OLD_PROTOCOL and
         launch["protocol_sha256"] == result["protocol_sha256"] == OLD_PROTOCOL,
         "original frozen scientific identity")
    for key, role in (("actual_files_manifest", "manifest"), ("launch_result", "launch")):
        need(completion[key] == {"bytes": len(raw[role]), "sha256": digest(raw[role])},
             "completion binds full actual manifest and actual launcher")
    need(completion["passed"] is True and launch["passed"] is True and result["passed"] is True
         and launch["child_returncode"] == 0 and launch["raw_wait_status"] == 0
         and launch["full_collection"] is True and launch["immutable_after"] is True
         and launch["automatic_retry"] is False and launch["unknown_execution_prefix"] is False
         and launch["cleanup_actions"] == [] and result["pending"] is None,
         "complete original success, not a synthetic/unknown terminal")
    need(result["counters"]["cut_intents"] == result["counters"]["cut_returns"] == 9093
         and result["counters"]["aggregate_returns"] == 95
         and result["counters"]["target_returns"] == 9188
         and result["counters"]["reference_calls"] == 0
         and result["new_cut_workspace_M_T_C_reference_recomputed"] is False
         and result["qualified_ELF_sha256"] == OLD_ELF,
         "exact original arithmetic gap and qualified machine identity")
    need(prior["subject"] == p["subject"], "unchanged original data scope")
    for flag in ("complete_planner_qualified", "quality_admission", "production_admission",
                 "live_MCP_supported", "universal_machine_refinement_proved"):
        need(result[flag] is False, "no upgraded prior claim: " + flag)
    need(pack["result_passed"] is True and pack["completed_actual_frames"] == 9188
         and pack["completed_call_records"] == 9188 and pack["poisoned"] == {}
         and pack["open_failures"] == {} and pack["close_or_readback_errors"] == [],
         "complete original physical evidence")
    files = {row["path"]: row for row in manifest["files"]}
    need(len(files) == manifest["count"] == 25 and manifest["complete_readback"] is True,
         "original fixed manifest schema")
    for role, relative in p["manifest_roles"].items():
        expected = {"bytes": len(raw[role]), "sha256": digest(raw[role])}
        need({k: files[relative][k] for k in expected} == expected,
             "selected actual file belongs to original complete manifest")
        if relative.startswith("worker/") and relative != "worker/PACK_MANIFEST.json":
            old = pack["files"][relative[7:]]
            need({k: old[k] for k in expected} == expected and old["sealed"] is True
                 and old["partial_tail_not_counted_complete"] is False,
                 "selected sealed original worker file")
    return raw
