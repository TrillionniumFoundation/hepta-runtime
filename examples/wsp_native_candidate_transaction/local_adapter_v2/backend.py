"""Lazy, exact-source bridge to the already qualified offline native core.

Importing this module does not load a native image. Only run_registered is an
effect. Admission, the permanent request claim, and all source/input bindings
must precede it. No model, optimizer, Bellman or training module is imported.
"""
import os
from pathlib import Path
import resource
import sys
from registry import FIXED
from support import canonical, need, parse, read_bound, sha, write_new_at, open_dir


def _dependency_sources(profile):
    paths = {k: Path(v) for k, v in profile["paths"].items()}
    raw = profile["retained_proofs"]
    wiring, core = parse(raw["wiring_protocol"]), parse(raw["core_protocol"])
    for name, spec in wiring["files"].items():
        need(Path(name).name == name, "FLAT_QUALIFIED_WIRING_SOURCE")
        read_bound(str(paths["wiring_root"] / name), spec)
    for name, digest in core["source_sha256"].items():
        need(Path(name).name == name, "FLAT_QUALIFIED_CORE_SOURCE")
        p = paths["core_root"] / name
        need(sha(p.read_bytes()) == digest, "ORIGINAL_CORE_SOURCE_CHANGED")
    for name, digest in core["support_sha256"].items():
        p = paths["core_root"].parent / name
        need(sha(p.read_bytes()) == digest, "ORIGINAL_AUTHOR_SUPPORT_CHANGED")
    # A local command uses a fresh interpreter. Refuse a preloaded replacement
    # instead of silently accepting Python's process-global module cache.
    origins = {"contract": paths["core_root"], "api": paths["core_root"],
        "controller": paths["core_root"], "fit53_adapter": paths["core_root"],
        "artifact_store": paths["core_root"], "integrity": paths["core_root"],
        "patch_backend": paths["core_root"], "fixture_io": paths["wiring_root"],
        "evidence_owner": paths["wiring_root"], "retained_authority": paths["wiring_root"],
        "native_ledger": paths["wiring_root"], "wiring_integrity": paths["wiring_root"]}
    for name, directory in origins.items():
        if name in sys.modules:
            need(Path(getattr(sys.modules[name], "__file__", "")).resolve() == directory / (name + ".py"),
                 "FOREIGN_PRELOADED_DEPENDENCY")
    sys.path[:0] = [str(paths["core_root"]), str(paths["wiring_root"])]
    return paths, wiring


def _store_control(journal, tx, store, owner):
    journal.write("CONTROL_HISTORY.json", canonical(tx.history))
    journal.write("STORE_HISTORY.json", canonical(store.records))
    journal.write("OWNER_VERDICTS.json", canonical(owner.verdicts))
    journal.write("FINAL_STATE.bin", tx.state)
    receipts = journal.path / "receipts"
    receipts.mkdir(mode=0o700, exist_ok=False)
    fd = open_dir(str(receipts), private=True)
    try:
        for digest, raw in sorted(tx.receipts.items()):
            write_new_at(fd, digest + ".json", raw)
    finally:
        os.close(fd)
    os.fsync(journal.fd)



class EffectLease:
    """Own a known offline effect until publication or bounded cleanup."""
    def __init__(self, result, ledger, tx, store, owner, journal):
        self.result, self.ledger, self.tx = result, ledger, tx
        self.store, self.owner, self.journal = store, owner, journal
        self.closed = False

    def retain_control(self):
        if self.tx is not None:
            _store_control(self.journal, self.tx, self.store, self.owner)
        self.journal.event("BOUND_EFFECT_RETURN", {
            "outcome": self.result["outcome"],
            "native_counts_upper": self.result["native_counts_upper"],
            "native_returned": self.result["native_returned"], "retry_permitted": False})

    def _counts(self):
        if self.ledger is None:
            return {"controller": 0, "patch": 0}, {"controller": 0, "patch": 0}
        return dict(self.ledger.counts), dict(self.ledger.returned)

    def finalization_failed(self, error):
        initial_counts, initial_returned = self._counts()
        details = {"schema": "wsp-local-hia-finalization-failure-v2", "status": "INDETERMINATE",
            "error": {"type": type(error).__name__, "message": str(error)[:2048]},
            "request_sha256": self.result["request_sha256"],
            "cleanup_attempted": False, "whole_original_gzip_restored": False,
            "terminal_visibility": "UNKNOWN", "failure_record_retained": False,
            "native_counts_upper": initial_counts, "native_returned": initial_returned,
            "retry_permitted": False, "production_adoption": False}
        try:
            present = self.journal.terminal_visible()
        except BaseException as probe:
            details["terminal_probe_error"] = type(probe).__name__
            return details
        details["terminal_visibility"] = "PRESENT" if present else "ABSENT"
        if present:
            # Publication is a one-way effect fence. Even an incomplete or
            # malformed terminal is never a reason to perform another inverse.
            try:
                details["original_complete"] = self.journal.read_complete(
                    self.result["request_sha256"], self.result["identity"])
                details["status"] = "ORIGINAL_COMPLETE_OBSERVED"
            except BaseException as reconcile:
                details["read_only_reconciliation_error"] = type(reconcile).__name__
            return details
        counts, returned = self._counts()
        known = (self.tx is not None and self.ledger is not None and counts == returned
                 and not self.tx.host_quarantined)
        if known:
            try:
                phase = self.tx.status["phase"].name
                if phase in ("INSPECTED", "PLANNED"):
                    details["cleanup_attempted"] = True
                    self.tx.cancel()
                elif phase in ("EDIT_PENDING", "STAGED", "VERIFYING", "VERIFIED",
                               "ACCEPTED_LOCAL", "ROLLBACK_REQUIRED"):
                    if self.tx.edited_payload is not None:
                        details["cleanup_attempted"] = True
                        self.tx.rollback()
                counts, returned = self._counts()
                if (counts == returned and not self.tx.host_quarantined
                        and self.tx.status["phase"].name == "ROLLED_BACK"):
                    restored = self.store._read("returned_parent.bin", self.tx.parent.triplet[0])
                    details["whole_original_gzip_restored"] = restored == self.tx.parent.artifact
                    if details["whole_original_gzip_restored"]:
                        details["status"] = "RESTORED_WITHOUT_COMPLETE"
            except BaseException as cleanup:
                details["cleanup_error"] = {"type": type(cleanup).__name__,
                                             "message": str(cleanup)[:1024]}
        counts, returned = self._counts()
        details.update(native_counts_upper=counts, native_returned=returned,
            phase=None if self.tx is None else self.tx.status["phase"].name,
            host_quarantined=None if self.tx is None else self.tx.host_quarantined)
        # Failure to reserve/write a native ledger entry, an absent native
        # return or failed whole-artifact IO remains INDETERMINATE. Inverse is
        # never described as unconditionally durable under disk failure.
        if counts != returned or (self.tx is not None and self.tx.host_quarantined):
            details["status"] = "INDETERMINATE"
        try:
            need(not self.journal.terminal_visible(), "PUBLICATION_FENCE_CHANGED")
            if self.tx is not None:
                self.journal.write("FAILURE_CONTROL_HISTORY.json", canonical(self.tx.history))
                self.journal.write("FAILURE_FINAL_STATE.bin", self.tx.state)
                self.journal.write("FAILURE_STORE_HISTORY.json", canonical(self.store.records))
                self.journal.write("FAILURE_RECEIPTS.json", canonical(
                    {digest: raw.decode("utf-8") for digest, raw in self.tx.receipts.items()}))
            record = dict(details, failure_record_retained=True)
            self.journal.write("FINALIZATION_FAILURE.json", canonical(record))
            details = record
        except BaseException as retention:
            details["failure_retention_error"] = type(retention).__name__
        return details

    def close(self):
        if not self.closed:
            self.closed = True
            if self.ledger is not None:
                self.ledger.close()

def run_registered(profile, parsed, admission_sha, journal):
    """One registered retained candidate; hard upper bound 11 + 2 calls."""
    ledger = tx = store = owner = None
    error = None
    restoration = False
    paths = profile["paths"]
    kind = parsed["recipe"]["kind"]
    journal.event("BOUND_EFFECT_START", {
        "admission_sha256": admission_sha, "recipe_id": parsed["recipe_id"],
        "native_hard_cap": {"controller": 11, "patch": 2}, "retry_permitted": False})
    try:
        need(sys.byteorder == "little" and os.uname().sysname == "Linux" and
             os.uname().machine == "x86_64", "QUALIFIED_NATIVE_HOST_ABI")
        need(len(os.sched_getaffinity(0)) == 1, "ONE_EFFECT_CPU_REQUIRED")
        cpu, memory = resource.getrlimit(resource.RLIMIT_CPU), resource.getrlimit(resource.RLIMIT_AS)
        need(all(0 < x <= 30 for x in cpu) and all(0 < x <= 268435456 for x in memory),
             "EXTERNAL_EFFECT_RESOURCE_LIMITS_REQUIRED")
        paths, qualified = _dependency_sources(profile)
        import contract as c
        import integrity
        from controller import OfflineTransaction
        from fit53_adapter import Snapshot
        from artifact_store import OfflineArtifactStore
        from evidence_owner import ScopedRetainedOwner, checkpoint_facts, make_bundles, owner_context_document
        from retained_authority import RetainedAuthority
        from native_ledger import Ledger, BudgetController, BudgetPatch

        binding_raw = profile["retained_proofs"]["input_binding"]
        binding = parse(binding_raw)
        pins_raw = read_bound(str(paths["wiring_root"] / "INPUT_PINS.json"),
                              qualified["files"]["INPUT_PINS.json"])
        pins = parse(pins_raw)
        need(binding["input_pins_sha256"] == sha(pins_raw), "EXACT_PREPARED_PIN_LINEAGE")
        selected = ("private/A.json.gz", "private/" + kind + ".json.gz",
                    "private/" + kind + "_ARCHIVE.zip", "private/AUTHORITY_SOURCES.zip",
                    "private/" + kind + "/forward_patch.bin", "private/" + kind + "/inverse_patch.bin")
        data = {name: read_bound(str(paths["prepared_root"] / name),
                                 binding["prepared_private_files"][name]) for name in selected}
        authority = RetainedAuthority(kind, data["private/" + kind + "_ARCHIVE.zip"],
                                       data["private/AUTHORITY_SOURCES.zip"], pins)
        parent = Snapshot.read(data["private/A.json.gz"], "gzip")
        target = Snapshot.read(data["private/" + kind + ".json.gz"], "gzip")
        fixture = binding["fixtures"][kind]
        plan, facts = checkpoint_facts(parent, target, fixture["facts"]["allowed_indices"])
        need(facts == fixture["facts"], "REGISTERED_PARAMETER_SUPPORT_READBACK")
        need(plan.forward == data["private/" + kind + "/forward_patch.bin"] and
             plan.inverse == data["private/" + kind + "/inverse_patch.bin"], "REGISTERED_PROGRAM_READBACK")
        # The pipeline's numeric identity must be the authority's original
        # complete profile, not the unrelated machine running this adapter.
        numeric = profile["pipeline"]["components"]["numeric_profile"]["binding"]
        need(numeric["retained_runtime_sha256"] == pins["numeric_profile"]["private_report_sha256"] ==
             sha(authority.members["private/RUNTIME_BEFORE.json"]), "PIPELINE_AUTHORITY_PROFILE_LINK")
        need(numeric["original_execution_archive_sha256"] == pins["archives"]["Q26"]["sha256"],
             "PIPELINE_CURRENT_H_AUTHORITY_LINK")
        goal_raw = read_bound(str(paths["wiring_root"] / ("GOAL_" + kind + ".json")),
                              qualified["files"]["GOAL_" + kind + ".json"])
        need(sha(goal_raw) == parsed["recipe"]["goal_sha256"], "REGISTERED_GOAL_READBACK")
        source_protocol = integrity.verify_sources(paths["core_root"] / "SOURCE_PROTOCOL.json",
                                                    FIXED["core_protocol"])
        native_binding, _ = integrity.verify_build(paths["controller_target"],
            paths["controller_target"] / "BUILD_BINDING.json", FIXED["controller_binding"],
            FIXED["core_protocol"], source_protocol)
        need(sha((paths["patch_target"] / "word_patch.so").read_bytes()) == FIXED["patch_image"] and
             sha((paths["patch_target"] / "build.json").read_bytes()) == FIXED["patch_receipt"],
             "QUALIFIED_PATCH_IMAGE_READBACK")
        owner_doc = owner_context_document(kind, FIXED["wiring_protocol"],
            qualified["files"]["evidence_owner.py"]["sha256"], sha(goal_raw), authority)
        owner_doc["local_adapter"] = dict(profile["identity"], request_sha256=parsed["raw_sha256"],
                                           admission_sha256=admission_sha)
        verifier_doc = {"adapter_protocol_sha256": profile["adapter_protocol_sha256"],
                        "qualified_owner_protocol_sha256": FIXED["wiring_protocol"],
                        "feature_pipeline_sha256": profile["pipeline_sha256"],
                        "trust_mode": "retained original executor; no new per-state numerical validation"}
        context = {"transaction": sha(canonical({"profile": profile["profile_sha256"],
                       "session": parsed["request"]["session_id"], "request": parsed["raw_sha256"]})),
            "protocol": profile["adapter_protocol_sha256"], "goal_recipe": sha(goal_raw),
            "data_manifest": profile["pipeline_sha256"],
            "model_schema": sha(canonical(qualified["model_schema"])),
            "allowed_support": facts["support_sha256"], "verifier_manifest": sha(canonical(verifier_doc)),
            "owner_context": sha(canonical(owner_doc))}
        bundles = make_bundles(authority, goal_raw, binding_raw)
        owner = ScopedRetainedOwner(authority, fixture, goal_raw, binding_raw, context,
                                    {str(g): sha(b.manifest) for g, b in bundles.items()})
        journal.write("OWNER_CONTEXT.json", canonical(owner_doc))
        journal.write("NATIVE_CONTEXT.json", canonical(context))
        journal.write("REGISTERED_PARAMETER_FACTS.json", canonical(facts))
        journal.write("EVIDENCE_MANIFESTS.json", canonical({str(g): parse(b.manifest) for g, b in bundles.items()}))
        journal.event("RETAINED_AUTHORITY_READY", {"new_forward_or_DP": False,
            "complete_archive_sha256": sha(authority.archive_raw), "original_status": authority.results["status"],
            "source_bundle_sha256": sha(authority.source_raw), "trust_original_executor": True})
        # The frozen Ledger's one ordinary case has exactly the required 11/2
        # ceiling. This adapter never changes its case or exposes its raw fn.
        ledger = Ledger(journal.path / "private_native")
        ledger.case = "local_registered_candidate"
        kernel = BudgetController(paths["controller_target"], native_binding, ledger)
        patch = BudgetPatch(paths["patch_target"], FIXED["patch_receipt"], ledger)
        store = OfflineArtifactStore(journal.path / "artifact")
        tx = OfflineTransaction(kernel, patch, owner, parent, context,
            lambda: read_bound(str(paths["prepared_root"] / "private/A.json.gz"),
                               binding["prepared_private_files"]["private/A.json.gz"]), store)
        owner.bind(tx)
        tx.inspect(); tx.plan(plan); tx.edit(); tx.verify(bundles)
        if tx.status["phase"] == c.Phase.VERIFIED:
            tx.accept_local()
        need(tx.status["phase"] in (c.Phase.ACCEPTED_LOCAL, c.Phase.ROLLED_BACK, c.Phase.QUARANTINED),
             "NONTERMINAL_NATIVE_RESULT")
        if tx.status["phase"] == c.Phase.ACCEPTED_LOCAL:
            need(tx.accepted_snapshot == target and
                 tx.status["gate_status"] == {"1": "PASS", "2": "PASS", "4": "PASS"},
                 "LOCAL_ACCEPT_REQUIRES_ALL_OWNED_GATES")
        if tx.status["phase"] == c.Phase.ROLLED_BACK:
            restoration = store._read("returned_parent.bin", parent.triplet[0]) == parent.artifact
            need(restoration and tx.accepted_snapshot is None, "WHOLE_ORIGINAL_GZIP_RESTORATION")
    except BaseException as e:
        error = {"type": type(e).__name__, "message": str(e)[:2048]}
        # A missing native return is indeterminate. Never manufacture the next
        # state or attempt an inverse based on missing process/log evidence.
        if tx is not None and ledger is not None and ledger.counts == ledger.returned and not tx.host_quarantined:
            try:
                phase = tx.status["phase"].name
                if phase in ("INSPECTED", "PLANNED"):
                    tx.cancel()
                elif phase in ("EDIT_PENDING", "STAGED", "VERIFYING", "VERIFIED", "ACCEPTED_LOCAL", "ROLLBACK_REQUIRED"):
                    if tx.edited_payload is not None:
                        tx.rollback()
                if tx.status["phase"].name == "ROLLED_BACK":
                    restoration = store._read("returned_parent.bin", tx.parent.triplet[0]) == tx.parent.artifact
            except BaseException as cleanup:
                error["cleanup_error"] = {"type": type(cleanup).__name__, "message": str(cleanup)[:1024]}
    counts = {"controller": 0, "patch": 0} if ledger is None else dict(ledger.counts)
    returned = {"controller": 0, "patch": 0} if ledger is None else dict(ledger.returned)
    need(counts["controller"] <= 11 and counts["patch"] <= 2, "LOCAL_NATIVE_HARD_CAP")
    if tx is not None:
        state = tx.status
        phase, gates = state["phase"].name, state["gate_status"]
        uncertain = tx.host_quarantined or counts != returned
    else:
        phase, gates, uncertain = "NOT_ENTERED", {"1": "UNVERIFIED", "2": "UNVERIFIED", "4": "UNVERIFIED"}, counts != returned
    if uncertain:
        outcome = "INDETERMINATE"
    elif phase == "ACCEPTED_LOCAL" and error is None:
        outcome = "ACCEPTED_LOCAL"
    elif phase == "ROLLED_BACK" and restoration:
        outcome = "ERROR_AND_RESTORED" if error is not None or "ERROR" in gates.values() else "REJECTED_AND_RESTORED"
    elif phase == "QUARANTINED":
        outcome = "QUARANTINED"
    elif not any(counts.values()):
        outcome = "REFUSED_BEFORE_NATIVE"
    elif phase == "CANCELLED":
        outcome = "CANCELLED_BEFORE_EDIT"
    else:
        outcome = "INDETERMINATE"
    result = {"schema": "wsp-local-hia-registered-result-v1", "outcome": outcome,
        "request_sha256": parsed["raw_sha256"], "request_id": parsed["request"]["request_id"],
        "recipe_id": parsed["recipe_id"], "identity": profile["identity"], "goal_sha256": parsed["recipe"]["goal_sha256"],
        "admission_sha256": admission_sha, "phase": phase, "gate_status": gates, "error": error,
        "native_counts_upper": counts, "native_returned": returned,
        "whole_original_gzip_restored": restoration,
        "trust_original_executor": True, "new_per_state_scientific_validation": False,
        "model_calls": 0, "solver_calls": 0, "DP_calls": 0, "training_updates": 0,
        "production_adoption": False, "global_optimality_claim": False, "retry_permitted": False}
    return EffectLease(result, ledger, tx, store, owner, journal)
