#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify the one-shot launch reservation separately from process execution."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
from subprocess import PIPE, Popen
import sys
import time

from qualify_publication import (
    Campaign, DURABLE, NEW, OTHER, PRECOMMIT, REUSED, STAGED_BOUND, UNCERTAIN, fixture,
    original_intent, publish_legacy_record, record_is_original, request_path,
)


RESERVE = b"HIHSPL01"
INSPECT = b"HIHSPC01"
OBSERVE = b"HIHSPQ01"
PUBLISH = b"HIHSPW01"
RESERVED, OUTCOME_UNKNOWN = (0, 0, 3), (0, 0, 4)
ABSENT, INVALID_INTENT = (0, 0, 0), (2, 11, 0)
EFFECTS = r"\b(?:mkdirat|pwrite64|fsync|renameat2|flock|socket|connect|clone|fork|vfork)\("
ROOT_SYNC = r"fsync\(\d+<[^\n]*?/stream_handoffs>\)\s+= 0"


def launch_intent(session):
    return {"schema": "native-stream-launch-intent-v1",
            "unit": "hepta-stream-" + sha256(session.encode()).hexdigest()[:20] + ".service"}


def cases(campaign, key, pids, different):
    stable = original_intent(key, pids)
    marker = launch_intent(stable["session_id"])
    durable = {**stable, "native_launch_intent": marker}
    start_ms = time.time_ns() // 1000000

    def call(state, label, expect, *, operation=RESERVE, **kwargs):
        job = campaign.start(state, label, key, pids, operation=operation, **kwargs)
        return campaign.finish(job, expect, intent=stable if expect[0] == 0 else None)

    def inspect(state, label, expect):
        trace = call(state, label, expect, operation=INSPECT)
        assert not re.search(EFFECTS, trace) and trace.count("execve(") == 1

    state = campaign.group("plain-request-cannot-be-upgraded")
    path = request_path(state, stable)
    inspect(state, "absent-read-never-reserves", ABSENT)
    assert not list(state.iterdir())
    call(state, "create-plain", NEW, operation=PUBLISH)
    previous = fixture.observed_state(path)
    call(state, "reserve-refuses-to-upgrade-plain", REUSED)
    inspect(state, "plain-request-is-not-launch-evidence", REUSED)
    assert fixture.observed_state(path) == previous
    record_is_original(path, stable, minimum_ms=start_ms)

    state = campaign.group("legacy-compatibility")
    path = request_path(state, stable)
    previous = publish_legacy_record(path, {**stable, "legacy_extra": {"untouched": True}})
    call(state, "existing-legacy-reservation-refused", REUSED)
    inspect(state, "legacy-is-not-launch-evidence", REUSED)
    assert fixture.observed_state(path) == previous

    state = campaign.group("legacy-writer-wins-at-rename")
    path = request_path(state, stable)
    job = campaign.start(state, "delayed-reservation", key, pids, operation=RESERVE,
                         inject="renameat2:delay_enter=1400ms:when=1")
    campaign.until(job, STAGED_BOUND)
    assert not path.exists()
    previous = publish_legacy_record(path, stable)
    trace = campaign.finish(job, REUSED, intent=stable)
    assert re.search(r"renameat2\([^\n]*RENAME_NOREPLACE\)\s+= -1 EEXIST", trace)
    inspect(state, "legacy-winner-still-cannot-be-armed", REUSED)
    assert fixture.observed_state(path) == previous

    for label, bad in (
        ("wrong-unit", {**marker, "unit": "hepta-stream-" + "0" * 20 + ".service"}),
        ("wrong-schema", {**marker, "schema": "old"}),
        ("unknown-extension", {**marker, "force": True}),
        ("wrong-marker-type", [marker]),
        ("null-marker", None),
    ):
        state = campaign.group(label)
        path = request_path(state, stable)
        previous = publish_legacy_record(path, {**stable, "native_launch_intent": bad})
        inspect(state, "inspect-invalid-marker", INVALID_INTENT)
        call(state, "reserve-invalid-marker", INVALID_INTENT)
        call(state, "original-observe-ignores-extra-fields", REUSED, operation=OBSERVE)
        assert fixture.observed_state(path) == previous

    state = campaign.group("concurrent-reservations")
    path = request_path(state, stable)
    contenders = [campaign.start(state, f"contender-{index}", key, pids, operation=RESERVE)
                  for index in range(8)]
    dispositions = []
    for job in contenders:
        campaign.until(job, r"\bwrite\(1<[^\n]*HIHSPR01[^\n]* = 40")
        raw = (job["artifacts"] / "stdout").read_bytes()
        magic, status, reason, _, disposition = fixture.HEADER.unpack_from(raw)
        assert (magic, status, reason) == (b"HIHSPR01", 0, 0)
        assert disposition in (3, 4)
        trace = campaign.finish(job, (status, reason, disposition), intent=stable)
        assert bool(re.search(DURABLE, trace)) == (disposition == 3)
        dispositions.append(disposition)
    assert sorted(dispositions) == [3, 4, 4, 4, 4, 4, 4, 4]
    record_is_original(path, durable, minimum_ms=start_ms)
    previous = fixture.observed_state(path)
    inspect(state, "read-reserved-is-unknown", OUTCOME_UNKNOWN)
    call(state, "cannot-reissue", OUTCOME_UNKNOWN)
    call(state, "old-publisher-still-reuses", REUSED, operation=PUBLISH)
    call(state, "old-observer-still-reuses", REUSED, operation=OBSERVE)
    assert fixture.observed_state(path) == previous
    campaign.finish(campaign.start(state, "different-process", key, different, operation=RESERVE), OTHER)

    state = campaign.group("sync-fails-before-rename")
    path = request_path(state, stable)
    trace = call(state, "fails-before-commit", PRECOMMIT, inject="fsync:error=EIO:when=1")
    assert not re.search(DURABLE, trace) and not path.exists()
    inspect(state, "no-reservation-to-recover", ABSENT)
    call(state, "fresh-explicit-reserve", RESERVED)
    record_is_original(path, durable, minimum_ms=start_ms)

    state = campaign.group("sync-fails-after-rename")
    path = request_path(state, stable)
    trace = call(state, "no-grant-after-late-failure", UNCERTAIN, inject="fsync:error=EIO:when=4")
    assert re.search(DURABLE, trace) and "(INJECTED)" in trace.split("renameat2(", 1)[1]
    record_is_original(path, durable, minimum_ms=start_ms)
    inspect(state, "read-persisted-outcome-unknown", OUTCOME_UNKNOWN)
    trace = call(state, "resync-but-never-grant", OUTCOME_UNKNOWN)
    assert trace.count("fsync(") == 4 and not re.search(DURABLE, trace)

    state = campaign.group("crash-after-durable-reservation-before-reply")
    path = request_path(state, stable)
    job = campaign.start(state, "killed", key, pids, operation=RESERVE,
                         inject="write:delay_enter=1800ms:when=1")
    campaign.kill_own_tracee(job, ROOT_SYNC)
    trace = campaign.finish(job, None)
    assert re.search(DURABLE, trace) and re.search(ROOT_SYNC, trace.split("renameat2(", 1)[1])
    record_is_original(path, durable, minimum_ms=start_ms)
    previous = fixture.observed_state(path)
    inspect(state, "lost-reply-observe-only", OUTCOME_UNKNOWN)
    call(state, "lost-reply-cannot-reissue", OUTCOME_UNKNOWN)
    assert fixture.observed_state(path) == previous


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    output = args.evidence.resolve()
    output.mkdir(mode=0o700)
    campaign = Campaign(args.executable.resolve(), output)
    with Popen([sys.executable, "-I", "-S", "-B", fixture.__file__, "--fixture"],
               stdin=PIPE, stdout=PIPE) as worker:
        try:
            raw = worker.stdout.readline()
            (output / "FIXTURE.json").write_bytes(raw)
            tree = json.loads(raw)
            key = b"native-\xc3\xa9-launch-reservation"
            cases(campaign, key, [tree["leader"], tree["grandchild"]],
                  [tree["leader"], tree["leaves"][-1]])
        finally:
            campaign.close()
            worker.stdin.close()
            status = worker.wait(timeout=8)
            (output / "FIXTURE-EXIT.json").write_text(json.dumps({"pid": worker.pid, "exit": status}) + "\n")
            assert status == 0
    report = {"cases": len(campaign.rows), "results": campaign.rows,
              "native_elf_sha256": sha256(campaign.binary.read_bytes()).hexdigest(),
              "launch_reservations_on_eight_competing_calls": 1,
              "processes_launched_by_capsule": 0, "provider_calls": 0}
    (output / "RESULT.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(f"{len(campaign.rows)} native launch reservation/reconciliation receipts passed")


if __name__ == "__main__":
    main()
