# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Precise private barrier admission and pidfd kill; no model or proposal API."""
import fcntl
from fractions import Fraction
import gzip
import hashlib
import io
import json
import math
import os
from pathlib import Path
import signal
import stat
import struct

ABSENT = ("renewal-candidate-outcome.json", "renewal-inverse-intent.json",
    "renewal-inverse-outcome.json", "renewal-q147-complete.json",
    "renewal-q147-recovery.json", "renewal-q147-unknown.json")
NATIVE = dict(claim="renewal-fixed-b-claim.json", trial="renewal-fixed-b-trial.json",
    execution="renewal-fixed-b-execution.json", certificate="renewal-fixed-b-certificate.json")
BYTE = dict(intent="renewal-q147-intent.json", seal="renewal-q147-seal.json",
    inverse_reservation="renewal-inverse-reservation.json", candidate_intent="renewal-candidate-intent.json")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def read(path, expected=None, cap=1 << 20):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and before.st_uid == os.geteuid() and 0 <= before.st_size <= cap, "private complete file identity")
        raw = stream.read(cap + 1)
        after = os.fstat(stream.fileno())
    identity = lambda x: (x.st_dev, x.st_ino, x.st_size, x.st_mtime_ns, x.st_ctime_ns)
    require(identity(before) == identity(after) and len(raw) == before.st_size, "whole file changed")
    observed = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    require(expected is None or observed == expected, "whole record or artifact differs")
    return raw, observed


def put(path, value):
    raw = canonical(value) + b"\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    fd = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def live_identity(pid, pidfd, expected):
    require(os.waitid(os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None,
        "original owned writer is not live")
    # The pidfd is inherited from the original Popen, never reopened from marker PID.
    text = Path(f"/proc/{pid}/stat").read_text()
    tail = text.rsplit(")", 1)[1].split()
    observed = dict(pid=pid, process_group=int(tail[2]), start_ticks=int(tail[19]),
        boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip())
    require(observed == expected, "owned writer identity differs")
    return observed


def lock_probe(path, must_be_blocked):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        require(before.st_uid == os.geteuid(), "owned lock identity")
        blocked = False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            blocked = True
        else:
            fcntl.flock(fd, fcntl.LOCK_UN)
        require(blocked == must_be_blocked, "actual writer fence/store lock state differs")
        return dict(device=before.st_dev, inode=before.st_ino, blocked=blocked)
    finally:
        os.close(fd)


def byte_relation(original, candidate):
    def decode(raw):
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as source:
            full = source.read((2 << 20) + 1)
        require(len(full) <= 2 << 20, "bounded complete model JSON")
        value = json.loads(full)
        require(value.get("schema") == "joint-policy-v1" and value.get("family") == "renewal"
            and value.get("fit") == 11 and value.get("head_dimensions") == [85, 48, 4], "fixed original fit11 model")
        rows, bias = value["network"]["w2"], value["network"]["b2"]
        require(len(rows) == len(bias) == 4 and all(len(row) == 48 for row in rows), "complete head shape")
        words = [x for row, b in zip(rows, bias) for x in [*row, b]]
        require(all(type(x) in (float, int) and math.isfinite(x) and abs(x) <= 1e6 for x in words), "finite stored head")
        raw_head = struct.pack("<196d", *words)
        for j in range(3):
            rows[j] = [0] * 48
            bias[j] = 0
        return value, words, raw_head
    old, q0, old_raw = decode(original)
    new, q1, new_raw = decode(candidate)
    require(canonical(old) == canonical(new) and old_raw[147 * 8:] == new_raw[147 * 8:], "all nonhead and B49 words unchanged")
    radius = sum(Fraction(float(x)) ** 2 for x in q0[:147]) / 4
    change = sum((Fraction(float(b)) - Fraction(float(a))) ** 2 for a, b in zip(q0[:147], q1[:147]))
    require(change <= radius, "exact represented original Q147 half-radius")
    return dict(parent_head196_sha256=hashlib.sha256(old_raw).hexdigest(),
        candidate_head196_sha256=hashlib.sha256(new_raw).hexdigest(),
        original_reserve_verified=True, candidate_nonhead_b49_and_radius_verified=True,
        independent_model_forwards=0, independent_DP_calls=0)


def admit_hit(state, arm, arm_pin, marker_raw, source_authority, expected_elf, pid, pidfd, process_identity, fence_lock):
    """Read-only. Caller supplies the real authenticated prepare/source authority.

    No caller H/A/b, candidate or certificate is accepted into Runtime. This
    independently reads the actual marker and native/byte chains before kill.
    """
    state = Path(state)
    require(state == state.resolve(strict=True) and str(state) == arm["state_dir"], "exact frozen state")
    marker = json.loads(marker_raw)
    require(marker["schema"] == "hepta.research.fixed-b-publication-barrier-hit.v1"
        and marker["phase"] == "candidate-renamed-and-root-fsynced-before-outcome"
        and marker["execution_id"] == arm["execution_id"] and marker["nonce_sha256"] == arm["nonce_sha256"]
        and marker["arm"] == arm_pin and marker["process_id"] == pid
        and marker["attempt_id"] == arm["expected_attempt_id"]
        and marker["method"] == arm["expected_method"]
        and marker["barrier_source_sha256"] == arm["expected_barrier_source_sha256"]
        and marker["registered_source_sha256"] == arm["expected_registered_source_sha256"]
        and marker["math_source_sha256"] == arm["expected_math_source_sha256"], "native barrier marker identity")
    for value in marker["native_order"].values():
        require(value is True, "native phase marker is incomplete")
    identity = live_identity(pid, pidfd, process_identity)
    # /proc/PID/exe is intentionally a kernel link, not a filesystem source path.
    with Path(f"/proc/{pid}/exe").open("rb") as executable:
        info = os.fstat(executable.fileno())
        sha = hashlib.file_digest(executable, "sha256").hexdigest()
    require(dict(bytes=info.st_size, sha256=sha) == expected_elf, "actual live research ELF differs")
    native = state / "weight-cohort-journal-v1" / arm["expected_attempt_id"]
    journal = state / "weight-cohort-journal-v1" / marker["journal_id"]
    artifacts = state / "weight-artifacts-v1"
    require(len(marker["journal_id"]) == 64 and all(c in "0123456789abcdef" for c in marker["journal_id"]), "whole journal ID")
    documents = {}
    for group, directory, names in (("native_records", native, NATIVE), ("byte_records", journal, BYTE)):
        require(directory == directory.resolve(strict=True), "nonaliased original journal")
        for key, name in names.items():
            raw, _ = read(directory / name, marker[group][key])
            documents[key] = json.loads(raw)
    claim = documents["claim"]
    require(claim["authority"] == source_authority
        and hashlib.sha256(canonical(source_authority)).hexdigest() == marker["authority_sha256"]
        and claim["attempt_id"] == arm["expected_attempt_id"]
        and claim["budget_charged_before_native_worker"] is True
        and claim["semantic"]["method"] == arm["expected_method"]
        and claim["semantic"]["original_gzip_sha256"] == arm["original_gzip_sha256"]
        and claim["semantic"]["original_graph_gzip_sha256"] == arm["original_graph_gzip_sha256"]
        and hashlib.sha256(canonical(claim["semantic"])).hexdigest() == arm["expected_attempt_id"], "actual authenticated source/claim binding")
    require(documents["trial"]["journal_id"] == marker["journal_id"]
        and documents["trial"]["intent_sha256"] == marker["intent_sha256"]
        and documents["execution"]["complete"] is True, "actual native-to-byte trial")
    for name in ABSENT:
        require(not (journal / name).exists(), "publication already passed the selected barrier")
    for key, inverse in (("candidate_artifact_id", False), ("inverse_artifact_id", True)):
        expected = "wr1_" + hashlib.sha256(canonical(dict(schema="hepta.renewal.q147.artifact-id.v1",
            intent_sha256=marker["intent_sha256"], inverse=inverse))).hexdigest()
        require(marker[key] == expected, "same original byte intent artifact identity")
    require(not (artifacts / marker["inverse_artifact_id"]).exists(), "inverse already exists")
    candidate_dir = artifacts / marker["candidate_artifact_id"]
    reserve_dir = artifacts / (".pending-renewal-q147-" + marker["inverse_artifact_id"])
    for directory, inverse in ((candidate_dir, False), (reserve_dir, True)):
        require(directory == directory.resolve(strict=True), "original artifact/reserve directory identity")
        manifest_raw, manifest_pin = read(directory / "manifest.json")
        manifest = json.loads(manifest_raw)
        require(manifest["schema"] == "hepta.weight.renewal-q147-research.v1"
            and manifest["intent"] == documents["intent"] and manifest["inverse"] is inverse
            and manifest["journal_id"] == marker["journal_id"]
            and manifest["intent_sha256"] == marker["intent_sha256"]
            and manifest["artifact_id"] == marker["inverse_artifact_id" if inverse else "candidate_artifact_id"]
            and manifest["target_sha256"] == marker["original_gzip" if inverse else "candidate_gzip"]["sha256"],
            "complete original manifest to byte intent binding")
        if inverse:
            require(documents["inverse_reservation"]["manifest_sha256"] == manifest_pin["sha256"],
                "whole durable inverse reservation manifest")
    candidate, _ = read(candidate_dir / "model.json.gz", marker["candidate_gzip"], cap=1 << 20)
    original, _ = read(reserve_dir / "model.json.gz", marker["original_gzip"], cap=1 << 20)
    require(marker["original_gzip"]["sha256"] == arm["original_gzip_sha256"], "inverse reserve original identity")
    relation = byte_relation(original, candidate)
    locks = dict(store=lock_probe(artifacts, True), fence=lock_probe(fence_lock, True))
    live_identity(pid, pidfd, process_identity)
    return dict(marker=marker, marker_wholepin=dict(bytes=len(marker_raw), sha256=hashlib.sha256(marker_raw).hexdigest()),
        actual_live_process=identity, lock_observations=locks, **relation,
        native_and_byte_records_verified=True, source_authority_verified_from_actual_http=True)


def kill_at_admitted_hit(admission, kill_intent_path, pid, pidfd, process_identity):
    """Only after complete independent reserve/candidate relation verification.

    No wait/sleep selects a phase. The compiled hook cannot resume after marker
    write, including marker I/O errors. No valid hit => do not call this function.
    """
    require(admission.get("original_reserve_verified") is True
        and admission.get("candidate_nonhead_b49_and_radius_verified") is True
        and admission.get("source_authority_verified_from_actual_http") is True,
        "independent bytes and real HTTP authority still required before kill")
    live_identity(pid, pidfd, process_identity)
    pin = put(kill_intent_path, dict(schema="hepta.research.fixed-b.precise-kill-intent.v1",
        attempt_id=admission["marker"]["attempt_id"], marker_sha256=admission["marker_wholepin"]["sha256"],
        process=process_identity, actual_phase=admission["marker"]["phase"],
        phase_selected_by_sleep=False, signal="SIGKILL", before_send=True))
    live_identity(pid, pidfd, process_identity)
    signal.pidfd_send_signal(pidfd, signal.SIGKILL)
    return dict(kill_intent=pin, signal_sent=True, death_wait4_and_P_ALL_still_required=True,
        no_successor_allowed_before_full_reap=True)
