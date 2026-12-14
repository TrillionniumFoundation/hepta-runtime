"""Eight new host fault windows; no old 28 checks or native cases repeat.

The transaction/ledger below are explicitly synthetic stand-ins. These tests
check publication/cleanup dispatch, not HIA arithmetic or actual inverse words.
"""
import argparse
import copy
import os
from pathlib import Path
import sys
import time
from types import SimpleNamespace
from backend import EffectLease
from finalization import finish_transaction
from journal import Journal
from support import FinalizationFailure, Indeterminate, canonical, need, open_dir, sha, write_new_at

CASES = ("accepted_precomplete_failure_cleanup", "disk_refusal_cleanup_indeterminate",
         "missing_native_return_forbids_cleanup", "quarantined_host_forbids_cleanup",
         "published_complete_only_readback", "unknown_terminal_probe_forbids_cleanup",
         "already_restored_no_second_inverse", "normal_atomic_publication")


class FakeLedger:
    def __init__(self, counts, returned=None):
        self.counts = dict(counts)
        self.returned = dict(counts if returned is None else returned)
        self.closed = False

    def close(self):
        self.closed = True


class FakeStore:
    def __init__(self, root, original):
        self.root, self.original, self.records = root, original, []
        root.mkdir(mode=0o700)
        self.fd = open_dir(str(root), private=True)
        write_new_at(self.fd, "original.bin", original)

    def restore(self):
        write_new_at(self.fd, "returned_parent.bin", self.original)
        self.records.append({"synthetic_whole_bytes_restored": True})

    def _read(self, name, expected):
        raw = (self.root / name).read_bytes()
        need(sha(raw) == expected, "SYNTHETIC_WHOLE_READBACK")
        return raw

    def close(self):
        os.close(self.fd)


class FakeTransaction:
    def __init__(self, ledger, store, phase="ACCEPTED_LOCAL", deny_cleanup=False):
        self.ledger, self.artifact_store = ledger, store
        self.parent = SimpleNamespace(artifact=store.original,
                                      triplet=(sha(store.original), sha(b"toy canonical"), sha(b"toy payload")))
        self.phase = phase
        self.edited_payload = b"synthetic edited view"
        self.host_quarantined = False
        self.state = b"explicit synthetic state"
        self.history = [{"synthetic_state": phase}]
        raw = canonical({"synthetic_receipt": True})
        self.receipts = {sha(raw): raw}
        self.rollback_calls = 0
        self.deny_cleanup = deny_cleanup

    @property
    def status(self):
        return {"phase": SimpleNamespace(name=self.phase)}

    def rollback(self):
        self.rollback_calls += 1
        if self.deny_cleanup:
            # Mimics a reservation whose ledger write fails before the FFI.
            self.ledger.counts["controller"] += 1
            self.host_quarantined = True
            raise OSError("synthetic ledger disk refusal")
        self.ledger.counts["controller"] += 2
        self.ledger.counts["patch"] += 1
        need(self.ledger.counts["controller"] <= 11 and self.ledger.counts["patch"] <= 2,
             "SYNTHETIC_BUDGET")
        self.ledger.returned = dict(self.ledger.counts)
        self.artifact_store.restore()
        self.phase = "ROLLED_BACK"
        self.state = b"explicit synthetic rolled-back state"
        self.history.append({"synthetic_state": self.phase})
        raw = canonical({"synthetic_inverse_and_whole_restore": True})
        self.receipts[sha(raw)] = raw

    def cancel(self):
        raise AssertionError("these windows occur after an observed edit")


class FailBeforeComplete(Journal):
    def _publish_complete(self, raw):
        raise OSError("injected before COMPLETE publication")


class RefuseControlWrites(FailBeforeComplete):
    def write(self, name, raw):
        if name == "CONTROL_HISTORY.json" or name.startswith("FAILURE_"):
            raise OSError("synthetic unavailable journal storage")
        return super().write(name, raw)


class FailAfterComplete(Journal):
    def finish(self, result):
        super().finish(result)
        self.published_bytes = self._bytes()
        raise OSError("injected lost acknowledgement after publication")

    def _bytes(self):
        return {str(p.relative_to(self.path)): p.read_bytes()
                for p in self.path.rglob("*") if p.is_file()}


class UnknownTerminal(Journal):
    def terminal_visible(self):
        raise OSError("synthetic terminal visibility unavailable")


def run_case(output, name):
    root = output / name
    root.mkdir(mode=0o700)
    journal_class = (RefuseControlWrites if name == "disk_refusal_cleanup_indeterminate"
        else FailAfterComplete if name == "published_complete_only_readback"
        else UnknownTerminal if name == "unknown_terminal_probe_forbids_cleanup"
        else Journal if name == "normal_atomic_publication" else FailBeforeComplete)
    j = journal_class(str(root), "ws_" + "3" * 24, sha(name.encode()))
    raw = canonical({"synthetic_request": name})
    identity = {"synthetic_scope": "new host finalization boundary only"}
    need(j.reserve(raw, identity), "FRESH_SYNTHETIC_CLAIM")
    counts = {"controller": 9, "patch": 1}
    phase = "ACCEPTED_LOCAL"
    if name == "already_restored_no_second_inverse":
        counts, phase = {"controller": 10, "patch": 2}, "ROLLED_BACK"
    returned = {"controller": 8, "patch": 1} if name == "missing_native_return_forbids_cleanup" else None
    ledger = FakeLedger(counts, returned)
    store = FakeStore(j.path / "artifact", b"exact original synthetic container bytes")
    tx = FakeTransaction(ledger, store, phase, name == "disk_refusal_cleanup_indeterminate")
    if name == "quarantined_host_forbids_cleanup":
        tx.host_quarantined = True
    if name == "already_restored_no_second_inverse":
        store.restore()
    result = {"schema": "synthetic-control-fixture-not-a-scientific-result",
        "request_sha256": sha(raw), "identity": identity, "outcome": phase,
        "native_counts_upper": dict(counts), "native_returned": dict(ledger.returned),
        "synthetic_only": True, "scientific_pass": False}
    lease = EffectLease(result, ledger, tx, store, SimpleNamespace(verdicts=[]), j)
    error, answer = None, None
    try:
        try:
            answer = finish_transaction(lease, j)
        except FinalizationFailure as failure:
            error = failure.details
        need(ledger.closed, "LEASE_CLOSED_AFTER_COMPLETION_OR_FAILURE")
        if name == "accepted_precomplete_failure_cleanup":
            need(error and error["status"] == "RESTORED_WITHOUT_COMPLETE" and
                 error["whole_original_gzip_restored"] and tx.rollback_calls == 1 and
                 ledger.counts == ledger.returned == {"controller": 11, "patch": 2},
                 "KNOWN_PREPUBLICATION_FAILURE_HAS_ONE_BOUNDED_CLEANUP")
            need(not j.terminal_visible(), "UNCOMMITTED_FAILURE_MUST_NOT_HAVE_COMPLETE")
            try:
                j.read_complete(sha(raw), identity)
            except Indeterminate:
                pass
            else:
                raise AssertionError("uncommitted restoration may not masquerade as a complete journal")
        elif name == "disk_refusal_cleanup_indeterminate":
            need(error and error["status"] == "INDETERMINATE" and not error["whole_original_gzip_restored"]
                 and not error["failure_record_retained"] and tx.rollback_calls == 1 and
                 ledger.counts != ledger.returned, "DISK_REFUSAL_IS_NOT_DURABLE_ROLLBACK")
        elif name in ("missing_native_return_forbids_cleanup", "quarantined_host_forbids_cleanup",
                      "unknown_terminal_probe_forbids_cleanup"):
            need(error and error["status"] == "INDETERMINATE" and tx.rollback_calls == 0,
                 "UNKNOWN_STATE_MUST_NOT_TRIGGER_ANOTHER_EFFECT")
        elif name == "published_complete_only_readback":
            need(error is None and answer["resolved_original_complete_after_exception"] and
                 tx.rollback_calls == 0 and j._bytes() == j.published_bytes,
                 "AFTER_COMPLETE_ONLY_ORIGINAL_READBACK")
        elif name == "already_restored_no_second_inverse":
            need(error and error["status"] == "RESTORED_WITHOUT_COMPLETE" and
                 error["whole_original_gzip_restored"] and tx.rollback_calls == 0 and
                 ledger.counts == {"controller": 10, "patch": 2}, "NO_SECOND_INVERSE")
        elif name == "normal_atomic_publication":
            need(error is None and answer["result"] == result and tx.rollback_calls == 0 and
                 not (j.path / "COMPLETE_PENDING.json").exists() and
                 j.read_complete(sha(raw), identity)["result"] == result, "ATOMIC_TERMINAL_READBACK")
        return {"case": name, "passed": True, "synthetic_rollback_dispatches": tx.rollback_calls,
                "synthetic_counts_upper": dict(ledger.counts), "native_calls": 0,
                "actual_checkpoint_restore_proved": False}
    finally:
        j.close(); store.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", type=Path, required=True)
    a = ap.parse_args()
    os.umask(0o077)
    a.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    fd = open_dir(str(a.output), private=True)
    started, rows = time.monotonic(), []
    try:
        for name in CASES:
            row = run_case(a.output, name)
            rows.append(row)
            write_new_at(fd, "CHECK_" + str(len(rows)).zfill(2) + ".json", canonical(row))
        need(len(rows) == 8 and not {"ctypes", "numpy", "scipy", "native_ledger", "api", "controller"} & set(sys.modules),
             "PURE_NEW_HOST_WINDOW_QUALIFICATION")
        result = {"schema": "wsp-local-hia-finalization-host-qualification-v2", "status": "PASS",
            "cases": rows, "count": 8, "native_model_solver_DP_calls": 0,
            "actual_checkpoint_or_arrays_decoded": 0, "repeated_previous_28_host_checks": False,
            "repeated_previous_48_native_calls": False, "actual_native_cleanup_window_proved": False,
            "wall_seconds": time.monotonic() - started}
        write_new_at(fd, "RESULTS.json", canonical(result))
        print(canonical({"status": "PASS", "new_checks": 8, "native_calls": 0}).decode())
    except BaseException as error:
        write_new_at(fd, "FAILURE.json", canonical({"type": type(error).__name__, "message": str(error),
            "completed": rows, "native_calls": 0, "retry_permitted": False}))
        raise
    finally:
        os.close(fd)


if __name__ == "__main__":
    main()
