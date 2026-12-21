"""Isolated research owner; one durable request fence, no production routing."""
from dataclasses import asdict
from pathlib import Path
import os
import time
from installed_profile import (InstalledProfile, atomic_state, canonical, checked, decode, durable_mkdir,
    fsync_dir, load_installed_profile, need, owner_lock, read_regular, sha, valid_id, write_once)
from model_store import ModelStore
from native_adapter import NativeAdapter, process_start_ticks
from trusted_verifier import TrustedVerifier

REQUEST_FIELDS = {"schema", "request_id", "owner_id", "expected_epoch",
                  "expected_model_version", "registered_candidate_id"}
STATE_FIELDS = {"schema", "owner_id", "epoch", "active_model_version", "active_manifest_sha256",
                "last_request_id", "last_transition_sha256"}


class ResearchF64Owner:
    @classmethod
    def initialize(cls, root, installation):
        root = Path(root).resolve()
        profile = InstalledProfile(installation)
        durable_mkdir(root, must_create=True)
        store = ModelStore(root, profile)
        registry = {name: store.register_frozen_version(profile.artifact_bytes(name))
                    for name in sorted(profile.spec["models"])}
        registry_raw = canonical(registry)
        write_once(root / "REGISTRY.json", registry_raw)
        owner_id = sha(canonical({"research_root": str(root), "installed_scope": profile.scope_id}))
        config = dict(installation, schema="hepta.research-f64-owner.installation.v1",
                      owner_id=owner_id, registry_sha256=sha(registry_raw))
        write_once(root / "installed.json", canonical(config))
        initial = {"schema": "hepta.research-f64-owner.initial.v1", "owner_id": owner_id,
                   "model_version": registry["parent"], "baseline_quality_acceptance_claimed": False}
        write_once(root / "INITIAL.json", canonical(initial))
        state = {"schema": "hepta.research-f64-owner.state.v1", "owner_id": owner_id, "epoch": 0,
                 "active_model_version": registry["parent"], "active_manifest_sha256": registry["parent"],
                 "last_request_id": None, "last_transition_sha256": sha(canonical(initial))}
        write_once(root / "state.json", canonical(state))
        fsync_dir(root)
        return cls(root)

    def __init__(self, root, qualification_hook=None):
        self.root = Path(root).resolve()
        self.profile = load_installed_profile(self.root)
        self.owner_id = self.profile.config["owner_id"]
        raw = read_regular(self.root / "REGISTRY.json")
        need(sha(raw) == self.profile.config["registry_sha256"], "installed model registry")
        self.registry = decode(raw)
        self.store = ModelStore(self.root, self.profile)
        self.verifier = TrustedVerifier(self.profile, self.store)
        self.native = NativeAdapter(self.profile)
        need(qualification_hook is None or self.profile.mode == "fixture_transaction",
             "fault injection only on separate fixture owner")
        self.hook = qualification_hook or (lambda point: None)
        self._publication = None

    def state(self):
        state = decode(read_regular(self.root / "state.json"))
        need(type(state) is dict and set(state) == STATE_FIELDS, "exact owner state fields")
        need(state["schema"] == "hepta.research-f64-owner.state.v1" and state["owner_id"] == self.owner_id,
             "owner state schema and identity")
        need(type(state["epoch"]) is int and 0 <= state["epoch"] <= (1 << 64) - 1, "finite uint64 epoch")
        need(state["active_model_version"] == state["active_manifest_sha256"], "state immutable version")
        self.store.read_version(state["active_model_version"])
        return state

    def request(self, candidate, request_id):
        state = self.state()
        return {"schema": "hepta.research-f64-owner.request.v1", "request_id": request_id,
                "owner_id": self.owner_id, "expected_epoch": state["epoch"],
                "expected_model_version": state["active_model_version"],
                "registered_candidate_id": candidate}

    def _validate_request(self, request):
        need(type(request) is dict and set(request) == REQUEST_FIELDS, "exact owner request fields")
        need(request["schema"] == "hepta.research-f64-owner.request.v1", "request schema")
        need(valid_id(request["request_id"]) and request["owner_id"] == self.owner_id, "request owner and id")
        need(type(request["expected_epoch"]) is int and 0 <= request["expected_epoch"] <= (1 << 64) - 3,
             "reserve a forward and rollback epoch")
        need(valid_id(request["registered_candidate_id"]) and request["registered_candidate_id"] in self.registry,
             "installed registered candidate id")
        need(type(request["expected_model_version"]) is str and request["expected_model_version"] in self.registry.values(),
             "registered source version")
        return sha(canonical(request))

    def _folder(self, identifier):
        need(valid_id(identifier), "bounded request id")
        return self.root / "requests" / identifier

    def _core_state(self, state):
        model = self.store.read_version(state["active_model_version"])
        return self.native.core.OwnerState(self.owner_id, state["epoch"], sha(model["gzip"]), sha(model["head"]))

    def _first_failure(self, folder, error):
        path = folder / "FIRST_FAILURE.json"
        if not path.exists():
            try:
                state, state_error = self.state(), None
            except Exception as state_failure:
                state, state_error = None, str(state_failure)
            write_once(path, canonical({"type": type(error).__name__, "message": str(error),
                                       "state_at_record": state, "state_read_error": state_error}))

    def _finish(self, folder, intent, status, decision=None, extra=None):
        final = self.state()
        outcome = {"schema": "hepta.research-f64-owner.outcome.v1", "status": status,
                   "request_digest": intent["request_digest"], "owner_scope": self.profile.scope_id,
                   "source_state": intent["source_state"], "final_state": final,
                   "production_publications": 0, "Actor_calls": 0, "fit_calls": 0,
                   "DP_recomputations": 0, "new_scientific_candidates": 0,
                   "qualification_only": self.profile.mode == "fixture_transaction",
                   "real_quality_accepted": False,
                   "decision_sha256": sha(canonical(decision)) if decision is not None else None}
        if extra:
            outcome.update(extra)
        write_once(folder / "OUTCOME.json", canonical(outcome))
        return outcome

    def submit(self, request):
        digest = self._validate_request(request)
        with owner_lock(self.root):
            folder = self._folder(request["request_id"])
            if (folder / "INTENT.json").exists():
                intent = decode(read_regular(folder / "INTENT.json"))
                need(intent["request_digest"] == digest, "same request id has different immutable payload")
                return self._inspect_locked(folder, intent)
            state = self.require_stable_locked()
            need(state["epoch"] == request["expected_epoch"] and
                 state["active_model_version"] == request["expected_model_version"], "stale epoch/version CAS")
            existing = list((self.root / "requests").iterdir()) if (self.root / "requests").exists() else []
            need(len(existing) < 64, "owner request quota")
            intent = {"schema": "hepta.research-f64-owner.intent.v1", "request": request,
                      "request_digest": digest, "owner_scope": self.profile.scope_id,
                      "source_state": state, "target_version": self.registry[request["registered_candidate_id"]]}
            write_once(folder / "INTENT.json", canonical(intent))
            self.hook("after_intent")
            try:
                decision = self.verifier.assess_registered_candidate(state["active_model_version"],
                    intent["target_version"], request["registered_candidate_id"])
                write_once(folder / "DECISION.json", canonical(decision))
                self.hook("after_decision")
                if decision["status"] == "RETAINED_NOOP":
                    return self._finish(folder, intent, "RETAINED_NOOP", decision)
                if not decision["allowed"]:
                    return self._finish(folder, intent, "REJECTED_UNCHANGED", decision)
                return self._forward(folder, intent, decision)
            except Exception as error:
                self._first_failure(folder, error)
                return self._recover_locked(folder, intent)

    def _forward(self, folder, intent, decision):
        state = self.state()
        need(state == intent["source_state"], "forward owner fence")
        left, right = self.store.check_only_Q_changed(state["active_model_version"], intent["target_version"])
        prepared = self.native.prepare(self._core_state(state), left["gzip"], right["gzip"],
                                       intent["request_digest"], 0, left["gzip"])
        plan = self.native.execute_prepared(prepared, folder / "forward_0",
                    lambda: self.hook("forward_after_native_intent"))
        self.hook("forward_after_native")
        retained = self.native.load_retained_plan(prepared, folder / "forward_0")
        need(retained.receipt_json == plan.receipt_json, "durable actual native plan before publication")
        self._apply(retained, folder, intent, decision, "forward")
        self.hook("forward_after_publish")
        return self._finish(folder, intent, "COMPLETED_FIXTURE", decision,
                            {"native_forward_completed": True, "restored": False})

    def _apply(self, plan, folder, intent, decision, direction):
        self._publication = {"folder": folder, "intent": intent, "decision": decision,
                             "direction": direction, "receipt": plan.receipt_json}
        try:
            return self.native.core.apply_owner_commit_plan(self._core_state(self.state()), plan,
                authenticated_owner_sha256=self.owner_id, publish_atomic=self._publish_atomic)
        finally:
            self._publication = None

    def _publish_atomic(self, *, expected_state, next_state, artifact_bytes, head_bytes,
                        original_parent_bytes, prior_artifact_bytes, receipt_bytes):
        ctx = self._publication
        need(ctx is not None, "publisher capability is internal to installed owner")
        current = self.state()
        need(self._core_state(current) == expected_state, "locked complete owner CAS")
        need(next_state.generation == current["epoch"] + 1 and next_state.owner_sha256 == self.owner_id,
             "monotone publication epoch")
        need(receipt_bytes == ctx["receipt"], "exact internal commit plan receipt")
        intent, direction, folder = ctx["intent"], ctx["direction"], ctx["folder"]
        source = self.store.read_version(current["active_model_version"])
        need(prior_artifact_bytes == source["gzip"], "exact complete prior artifact")
        original = self.store.read_version(intent["source_state"]["active_model_version"])
        need(original_parent_bytes == original["gzip"], "retained exact request parent")
        if direction == "forward":
            fresh = self.verifier.assess_registered_candidate(current["active_model_version"],
                intent["target_version"], intent["request"]["registered_candidate_id"])
            need(fresh["allowed"] and canonical(fresh) == canonical(ctx["decision"]),
                 "owner fresh installed decision before publication")
            expected_version = intent["target_version"]
        else:
            need((folder / "FIRST_FAILURE.json").exists(), "rollback has retained original failure")
            expected_version = intent["source_state"]["active_model_version"]
        registered = self.store.read_version(expected_version)
        need(artifact_bytes == registered["gzip"] and head_bytes == registered["head"],
             "full registered target bytes and layout")
        need(sha(artifact_bytes) == next_state.checkpoint_gzip_sha256 and
             sha(head_bytes) == next_state.head_sha256, "core next-state complete hashes")
        transition = {"request_digest": intent["request_digest"], "direction": direction,
                      "expected_state": current, "next_epoch": next_state.generation,
                      "next_model_version": expected_version, "core_receipt_sha256": sha(receipt_bytes),
                      "decision_sha256": sha(canonical(ctx["decision"]))}
        transition_raw = canonical(transition)
        write_once(folder / (direction.upper() + "_PUBLISH_INTENT.json"), transition_raw)
        following = {"schema": "hepta.research-f64-owner.state.v1", "owner_id": self.owner_id,
                     "epoch": next_state.generation, "active_model_version": expected_version,
                     "active_manifest_sha256": expected_version,
                     "last_request_id": intent["request"]["request_id"],
                     "last_transition_sha256": sha(transition_raw)}
        self.hook(direction + "_before_publish")
        atomic_state(self.root, following, intent["request"]["request_id"] + "_" + direction,
                     lambda point: self.hook(direction + "_" + point))
        reread = self.store.read_version(expected_version)
        need(reread["gzip"] == artifact_bytes and reread["head"] == head_bytes,
             "complete publication readback, including full Actor")
        publication = {"state": following, "full_gzip_byte_readback": True,
                       "full_head_and_layout_readback": True, "production_publication": False}
        write_once(folder / (direction.upper() + "_PUBLISHED.json"), canonical(publication))
        return publication

    def _inspect_locked(self, folder, intent):
        need(intent["owner_scope"] == self.profile.scope_id, "same installed recovery scope")
        need(sha(canonical(intent["request"])) == intent["request_digest"], "retained canonical request")
        path = folder / "OUTCOME.json"
        if not path.exists():
            return {"status": "OUTCOME_UNKNOWN_RECONCILE_REQUIRED", "request_digest": intent["request_digest"],
                    "active_now": self.state(), "automatic_reexecution": False}
        outcome = decode(read_regular(path))
        need(outcome["request_digest"] == intent["request_digest"] and
             outcome["owner_scope"] == self.profile.scope_id and
             outcome["source_state"] == intent["source_state"], "immutable completion binding")
        self.store.read_version(outcome["final_state"]["active_model_version"])
        decision_path = folder / "DECISION.json"
        if outcome["decision_sha256"] is not None:
            need(sha(read_regular(decision_path)) == outcome["decision_sha256"], "completion decision binding")
            decision = decode(read_regular(decision_path))
            fresh = self.verifier.assess_registered_candidate(intent["source_state"]["active_model_version"],
                intent["target_version"], intent["request"]["registered_candidate_id"])
            need(canonical(fresh) == canonical(decision), "completed owner decision reauthenticated")
        else:
            decision = None
        status = outcome["status"]
        need(status in {"RETAINED_NOOP", "REJECTED_UNCHANGED", "FAILED_UNPUBLISHED", "ABORTED_UNPUBLISHED",
                        "COMPLETED_FIXTURE", "RESTORED_AFTER_FAILURE"}, "completion status")
        if status == "COMPLETED_FIXTURE":
            need(self.profile.mode == "fixture_transaction" and decision is not None and decision["allowed"],
                 "fixture-only successful publication")
            need(outcome["final_state"]["epoch"] == intent["source_state"]["epoch"] + 1 and
                 outcome["final_state"]["active_model_version"] == intent["target_version"], "completed target")
            left = self.store.read_version(intent["source_state"]["active_model_version"])
            right = self.store.read_version(intent["target_version"])
            prepared = self.native.prepare(self._core_state(intent["source_state"]), left["gzip"], right["gzip"],
                                           intent["request_digest"], 0, left["gzip"])
            self.native.load_retained_plan(prepared, folder / "forward_0")
            need(sha(read_regular(folder / "FORWARD_PUBLISH_INTENT.json")) ==
                 outcome["final_state"]["last_transition_sha256"], "completed forward transition")
        elif status == "RESTORED_AFTER_FAILURE":
            need(outcome["final_state"]["epoch"] == intent["source_state"]["epoch"] + 2 and
                 outcome["final_state"]["active_model_version"] == intent["source_state"]["active_model_version"],
                 "completed restore epoch/version")
            saved = decode(read_regular(folder / "ROLLBACK_PLAN.json"))
            place = folder / ("rollback_%d" % saved["attempt"])
            need(sha(read_regular(place / "PLAN.json")) == saved["plan_sha256"], "completed inverse plan pin")
            self.native.load_retained_plan(self._inverse_prepared(intent), place)
            need(sha(read_regular(folder / "ROLLBACK_PUBLISH_INTENT.json")) ==
                 outcome["final_state"]["last_transition_sha256"], "completed inverse transition")
        else:
            need(outcome["final_state"] == intent["source_state"], "unpublished completion preserved entire state")
            if status == "RETAINED_NOOP":
                need(intent["target_version"] == intent["source_state"]["active_model_version"], "exact no-op")
            if status == "REJECTED_UNCHANGED":
                need(decision is not None and not decision["allowed"], "actual owner rejection")
        return dict(outcome, active_now=self.state(), historical_completion_may_not_be_current=True)

    def inspect_request(self, request_id, digest):
        with owner_lock(self.root):
            folder = self._folder(request_id)
            intent = decode(read_regular(folder / "INTENT.json"))
            need(intent["request_digest"] == digest, "same request digest for inspection")
            return self._inspect_locked(folder, intent)

    def reconcile(self, request_id, digest):
        with owner_lock(self.root):
            folder = self._folder(request_id)
            intent = decode(read_regular(folder / "INTENT.json"))
            need(intent["request_digest"] == digest and intent["owner_scope"] == self.profile.scope_id,
                 "same request and installed recovery scope")
            return self._recover_locked(folder, intent)

    def _recover_locked(self, folder, intent):
        cpu0, wall0 = time.process_time(), time.monotonic()
        count = len(list(folder.glob("RECOVERY_*.json")))
        need(count < 8, "bounded recovery attempts")
        try:
            result = self._recover_impl(folder, intent)
        except Exception as error:
            result = {"status": "RECOVERY_BLOCKED", "request_digest": intent["request_digest"],
                      "error_type": type(error).__name__, "message": str(error),
                      "restoration_claimed": False, "production_publications": 0}
        write_once(folder / ("RECOVERY_%03d.json" % count), canonical({
            "result": result, "CPU_seconds": time.process_time() - cpu0,
            "wall_seconds": time.monotonic() - wall0}))
        return result

    def _recover_impl(self, folder, intent):
        if (folder / "OUTCOME.json").exists():
            return self._inspect_locked(folder, intent)
        state = self.state()
        source_state = intent["source_state"]
        decision = decode(read_regular(folder / "DECISION.json")) if (folder / "DECISION.json").exists() else None
        failed = (folder / "FIRST_FAILURE.json").exists()
        if state == source_state:
            status = "FAILED_UNPUBLISHED" if failed else "ABORTED_UNPUBLISHED"
            return self._finish(folder, intent, status, decision,
                                {"native_forward_repeated": False, "restored": False})
        need(state["last_request_id"] == intent["request"]["request_id"], "other request owns active epoch")
        if state["epoch"] == source_state["epoch"] + 2:
            need(state["active_model_version"] == source_state["active_model_version"] and failed,
                 "retained restore epoch and original failure")
            transition = read_regular(folder / "ROLLBACK_PUBLISH_INTENT.json")
            need(sha(transition) == state["last_transition_sha256"], "restored state transition")
            return self._complete_restore(folder, intent, decision)
        need(state["epoch"] == source_state["epoch"] + 1 and
             state["active_model_version"] == intent["target_version"], "current precise request target")
        transition = read_regular(folder / "FORWARD_PUBLISH_INTENT.json")
        need(sha(transition) == state["last_transition_sha256"], "forward publication binding")
        fsync_dir(self.root)
        need(self.state() == state, "recovered forward state durable and reread equal")
        write_once(folder / "RECOVERY_FORWARD_DURABILITY.json", canonical({
            "epoch": state["epoch"], "state_sha256": sha(canonical(state)),
            "owner_root_fsync_completed": True, "complete_state_reread_equal": True}))
        if failed:
            return self._rollback(folder, intent, decision)
        need(decision is not None and decision["allowed"], "no adopted unverified decision")
        fresh = self.verifier.assess_registered_candidate(source_state["active_model_version"],
            intent["target_version"], intent["request"]["registered_candidate_id"])
        need(canonical(fresh) == canonical(decision), "recovered owner-installed decision")
        left = self.store.read_version(source_state["active_model_version"])
        right = self.store.read_version(intent["target_version"])
        prepared = self.native.prepare(self._core_state(source_state), left["gzip"], right["gzip"],
                                       intent["request_digest"], 0, left["gzip"])
        self.native.load_retained_plan(prepared, folder / "forward_0")
        return self._finish(folder, intent, "COMPLETED_FIXTURE", decision,
                            {"recovered_existing_publication": True, "native_forward_repeated": False,
                             "native_forward_completed": True, "restored": False})

    def _inverse_prepared(self, intent):
        parent = self.store.read_version(intent["source_state"]["active_model_version"])
        candidate = self.store.read_version(intent["target_version"])
        state = self.native.core.OwnerState(self.owner_id, intent["source_state"]["epoch"] + 1,
                                           sha(candidate["gzip"]), sha(candidate["head"]))
        digest = sha(canonical({"request_digest": intent["request_digest"], "phase": "rollback"}))
        return self.native.prepare(state, candidate["gzip"], parent["gzip"], digest, 1, parent["gzip"])

    def _rollback(self, folder, intent, decision):
        prepared = self._inverse_prepared(intent)
        need(self._core_state(self.state()) == prepared.state, "rollback current target CAS")
        write_once(folder / "ROLLBACK_INTENT.json", canonical({"request_digest": intent["request_digest"],
                   "inverse_request_sha256": sha(prepared.request), "source_state": asdict(prepared.state),
                   "source_gzip_sha256": sha(prepared.source_gzip), "target_gzip_sha256": sha(prepared.target_gzip)}))
        self.hook("rollback_after_intent")
        attempt = 0
        while (folder / ("rollback_%d" % attempt) / "NATIVE_INTENT.json").exists():
            place = folder / ("rollback_%d" % attempt)
            if (place / "PLAN.json").exists():
                plan = self.native.load_retained_plan(prepared, place)
                break
            previous = decode(read_regular(place / "NATIVE_INTENT.json"))
            need(process_start_ticks(previous["process_pid"]) != previous["process_start_ticks"],
                 "prior inverse process still exists; outcome unknown")
            write_once(place / "UNKNOWN_ATTEMPT_RECONCILED.json", canonical({
                "old_process_confirmed_ended": True, "no_inverse_publication": True,
                "still_exact_target_state": self.state(), "old_native_call_completion_unknown": True}))
            attempt += 1
            need(attempt < 2, "inverse continuation bound; no unbounded retry")
        else:
            place = folder / ("rollback_%d" % attempt)
            plan = self.native.execute_prepared(prepared, place,
                        lambda: self.hook("rollback_after_native_intent"))
        write_once(folder / "ROLLBACK_PLAN.json", canonical({"attempt": attempt,
                   "plan_sha256": sha(read_regular(place / "PLAN.json")),
                   "inverse_request_sha256": sha(prepared.request)}))
        self.hook("rollback_after_native")
        retained = self.native.load_retained_plan(prepared, place)
        need(retained.receipt_json == plan.receipt_json, "durable inverse plan before restoration")
        self._apply(retained, folder, intent, decision, "rollback")
        self.hook("rollback_after_publish")
        return self._complete_restore(folder, intent, decision)

    def _complete_restore(self, folder, intent, decision):
        state = self.state()
        need(state["epoch"] == intent["source_state"]["epoch"] + 2 and
             state["active_model_version"] == intent["source_state"]["active_model_version"],
             "restore original version at new publication epoch")
        saved = decode(read_regular(folder / "ROLLBACK_PLAN.json"))
        place = folder / ("rollback_%d" % saved["attempt"])
        need(sha(read_regular(place / "PLAN.json")) == saved["plan_sha256"], "retained inverse plan identity")
        prepared = self._inverse_prepared(intent)
        plan = self.native.load_retained_plan(prepared, place)
        current = self.store.read_version(state["active_model_version"])
        original = self.profile.artifact_bytes("parent")
        need(current["gzip"] == original == plan.exact_target_gzip, "entire original compressed bytes restored")
        need(current["head"] == plan.exact_target_head and
             current["head"][147 * 8:] == prepared.snapshot[147 * 8:], "restored full196 and fixed Belief49")
        fsync_dir(self.root)
        need(self.state() == state, "restored state durable and reread equal")
        write_once(folder / "RESTORE_DURABILITY.json", canonical({
            "epoch": state["epoch"], "state_sha256": sha(canonical(state)),
            "owner_root_fsync_completed": True, "complete_state_reread_equal": True}))
        return self._finish(folder, intent, "RESTORED_AFTER_FAILURE", decision,
                            {"restored": True, "full_gzip_byte_equal": True,
                             "full_head_and_layout_equal": True, "retained_parent_version_reused": True,
                             "restore_epoch": state["epoch"], "inverse_attempts": saved["attempt"] + 1,
                             "native_invocation_exactly_once_claimed": False})

    def pending(self):
        directory = self.root / "requests"
        if not directory.exists():
            return []
        folders = list(directory.iterdir())
        need(len(folders) <= 64 and all(p.is_dir() and valid_id(p.name) for p in folders), "bounded journal")
        return [p.name for p in folders if (p / "INTENT.json").exists() and not (p / "OUTCOME.json").exists()]

    def require_stable_locked(self):
        need(not self.pending(), "owner has unresolved request; same-request reconcile required")
        state = self.state()
        if state["last_request_id"] is None:
            need(sha(read_regular(self.root / "INITIAL.json")) == state["last_transition_sha256"],
                 "initial state binding")
        else:
            folder = self.root / "requests" / state["last_request_id"]
            intent = decode(read_regular(folder / "INTENT.json"))
            outcome = self._inspect_locked(folder, intent)
            need(outcome["final_state"] == state, "completed publication bound to active state")
        return state
