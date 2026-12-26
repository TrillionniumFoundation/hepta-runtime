"""One administrator-bound original-E6 word transaction over the native route.

The kernel replaces binary64 encodings; it performs no neural floating-point
arithmetic. Complete checkpoint materialization and the identity binding to a
previous Python Actor result remain host operations. UNKNOWN never grants a
replacement invocation, inverse, owner, or close attempt.
"""
from pathlib import Path
import threading

from . import p641_words as words
from . import native_p641_science as science
from .errors import canonical, checksum, digest, identifier, loads, need
from .native_quality import _descriptor, read_bound
from .native_p641_transaction import P641Transaction, PROFILE as WORD_PROFILE, FIELDS as WORD_FIELDS


AUTHORITY_SCHEMA = "hepta.weight.p641-science-authority-manifest.v1"
PROFILE_SCHEMA = "hepta.weight.p641-science-authority-profile.v1"
CONTRACT_SCHEMA = "hepta.weight.p641-original-e6-science-contract.v1"
ANALYSIS_KIND = "original-e6-p641-prior-science-transaction"
PROFILE_FIELDS = {"schema", "worker_package_sha256", "services", "contract_sha256",
                  "parameter_sha256", "quality_result_sha256", "max_native_invocations", "max_new_owners"}
CONTRACT_FIELDS = {"schema", "service", "word_profile", "science_files", "science_binding", "candidate_key"}
SCIENCE_FILES = {"before", "candidate", "learner", "recipe", "seal", "materialization", "result", "rollback"}
OWNERS = "hia_owned_lease_owners_v1"
LEASES = "hia_owned_leases_v1"
CALLS = "hia_owned_lease_calls_v1"


def candidate_key(profile, binding):
    return digest({"before": words.BASE_CHECKPOINT, "stage_network": profile["stage_network"],
                   "candidate": science.CANDIDATE, "prior_quality": binding})


def validate_authority_profile(profile, descriptor):
    """Validate the additional finite domain before importing/opening a service."""
    need(__debug__, "P641_OPTIMIZATION", "Fixed science certificates require Python without -O")
    _descriptor(descriptor)
    need(type(profile) is dict and set(profile) == PROFILE_FIELDS and profile["schema"] == PROFILE_SCHEMA,
         "P641_PROFILE", "Unsupported fixed P641 authority profile")
    need(type(profile["max_native_invocations"]) is int and profile["max_native_invocations"] == 2
         and type(profile["max_new_owners"]) is int and profile["max_new_owners"] == 1,
         "P641_BUDGET", "P641 authority permits exactly two calls and one original owner")
    need(profile["contract_sha256"] == descriptor["sha256"]
         and profile["parameter_sha256"] == words.BASE_CHECKPOINT["sha256"]
         and profile["quality_result_sha256"] == science.RESULT,
         "P641_IDENTITY", "Authority must bind the original checkpoint, contract and prior science result")
    need(type(profile["services"]) is dict and len(profile["services"]) == 1,
         "P641_SERVICE", "P641 authority has exactly one configured service")
    for field in ("worker_package_sha256", "contract_sha256", "parameter_sha256", "quality_result_sha256"):
        checksum(profile[field], field)
    for alias, binding in profile["services"].items():
        identifier(alias, "service alias")
        need(type(binding) is dict and set(binding) == {"state_root", "implementation"}
             and type(binding["state_root"]) is str and Path(binding["state_root"]).is_absolute()
             and type(binding["implementation"]) is dict and binding["implementation"],
             "P641_SERVICE", "Service binding needs a fixed root and implementation")


class ScienceBoundTransaction(P641Transaction):
    """Retain the qualified word transaction and add the fixed rejection binding."""

    def __init__(self, *args, science_guard, **kwargs):
        self.science_guard = science_guard
        super().__init__(*args, **kwargs)

    def _guard(self):
        values = super()._guard()
        self.science_guard()
        return values

    def _call(self, label, patch, payload, lease):
        if label == "inverse":
            before, _, stage = self._guard()
            need(payload == stage, "P641_ACTUAL_STAGE", "Inverse must consume the complete actual native candidate")
            checkpoint, bridge = words.materialize(before, payload, self.profile["radius"])
            need((self.directory / "ACTUAL_STAGE.private.json.gz").read_bytes() == checkpoint,
                 "P641_MATERIALIZATION", "Native stage and saved complete checkpoint differ")
            need(canonical(self._read("MATERIALIZATION.json")) == canonical(bridge),
                 "P641_MATERIALIZATION", "Saved materialization receipt differs")
            binding = self.science_guard(actual_checkpoint=checkpoint)
            need(binding["decision"] == "REJECT"
                 and bridge["actual_norm_squared"] == binding["actual_norm_squared"],
                 "P641_SCIENCE", "Only the checkpoint-bound prior rejection authorizes this inverse")
            forward = self._read("forward.terminal.json")
            self._write("PRIOR_QUALITY_REJECTION.json", {
                "actual_native_network": words.pin(payload),
                "actual_materialized_checkpoint": words.pin(checkpoint),
                "forward_terminal_sha256": digest(forward),
                "bound_prior_quality": binding, "new_quality_evaluations": 0, "new_Actor_calls": 0,
                "next_action": "inverse actual stage and restore original whole gzip",
            })
        return super()._call(label, patch, payload, lease)


class NativeP641Backend:
    """Authority adapter for the existing Rust open/analyze/inspect/close route."""

    def __init__(self, session_id, policy, profile, descriptor, services):
        self.session_id, self.policy = session_id, policy
        self.profile, self.descriptor = loads(canonical(profile)), loads(canonical(descriptor))
        validate_authority_profile(self.profile, self.descriptor)
        self.contract = loads(read_bound(policy, self.descriptor))
        need(type(self.contract) is dict and set(self.contract) == CONTRACT_FIELDS
             and self.contract["schema"] == CONTRACT_SCHEMA, "P641_CONTRACT", "Unexpected P641 contract fields")
        alias = self.contract["service"]
        need(set(services) == set(profile["services"]) == {alias}, "P641_SERVICE", "Service exceeds its authority")
        self.service = services[alias]
        self.word_profile = self.contract["word_profile"]
        need(type(self.word_profile) is dict and set(self.word_profile) == WORD_FIELDS
             and self.word_profile["schema"] == WORD_PROFILE,
             "P641_PROFILE", "Original word transaction profile required")
        need(canonical(self.word_profile["service_identity"]) == canonical(self.service.identities)
             == canonical(profile["services"][alias]["implementation"]),
             "P641_SERVICE", "Word transaction belongs to another service implementation")
        need(type(self.contract["science_files"]) is dict and set(self.contract["science_files"]) == SCIENCE_FILES,
             "P641_SCIENCE", "The complete fixed science binding is required")
        for desc in self.contract["science_files"].values():
            _descriptor(desc)
        self._science_guard()
        self.directory = policy.output / "p641"
        create = not self.directory.exists()
        self.transaction = None
        self.lock = threading.RLock()
        if create:
            need(self._owner_snapshot()["state"] == "not_created", "P641_OWNER_ALREADY_USED",
                 "An existing owner requires its original journal; a new session is not recovery")
        self.transaction = ScienceBoundTransaction(self.service, policy, self.directory, self.word_profile,
                                                  create=create, science_guard=self._science_guard)
        try:
            self.transaction._guard()
        except BaseException:
            self.transaction.detach()
            raise
        self.recovery_only = not create
        self.model_id = digest({"schema": PROFILE_SCHEMA, "before": words.BASE_CHECKPOINT,
                                "candidate": science.CANDIDATE, "contract": descriptor["sha256"]})
        self.backend_id = digest({"worker": profile["worker_package_sha256"],
                                  "kernel": self.word_profile["native_image"],
                                  "implementation": self.service.identities})

    def _science_guard(self, actual_checkpoint=None):
        need(canonical(loads(read_bound(self.policy, self.descriptor))) == canonical(self.contract),
             "P641_CONTRACT_CHANGED", "Original administrator contract changed")
        files = {key: read_bound(self.policy, desc) for key, desc in self.contract["science_files"].items()}
        need(words.pin(files["before"]) == words.BASE_CHECKPOINT
             and words.network_bytes(words.decode(files["before"])) == read_bound(self.policy, self.word_profile["before_network"]),
             "P641_CHECKPOINT", "Science baseline does not bind the original network")
        need(files["before"] == read_bound(self.policy, self.word_profile["before_checkpoint"])
             and words.network_bytes(words.decode(files["candidate"])) == read_bound(self.policy, self.word_profile["stage_network"]),
             "P641_CHECKPOINT", "Science candidate does not bind the fixed native network")
        if actual_checkpoint is not None:
            need(actual_checkpoint == files["candidate"], "P641_SCIENCE", "Actual complete native candidate differs from prior science")
            files["candidate"] = actual_checkpoint
        binding = science.check(files)
        need(canonical(binding) == canonical(self.contract["science_binding"]),
             "P641_SCIENCE", "Prior science result differs from the administrator binding")
        need(self.contract["candidate_key"] == candidate_key(self.word_profile, binding),
             "P641_CANDIDATE", "Fixed candidate identity changed")
        return binding

    def _owner_snapshot(self):
        """Read original journal tables without constructing an owner or leasing."""
        db = self.service.store.db
        present = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        tables = {OWNERS, LEASES, CALLS}
        if not present.intersection(tables):
            return {"state": "not_created", "leases": [], "calls": []}
        need(tables <= present, "P641_OWNER_JOURNAL", "Incomplete original owner tables")
        owner = self.word_profile["owner"]
        row = db.execute("SELECT * FROM " + OWNERS + " WHERE owner=?", (owner,)).fetchone()
        leases = [dict(x) for x in db.execute("SELECT * FROM " + LEASES + " WHERE owner=? ORDER BY request_id", (owner,))]
        calls = [dict(x) for x in db.execute("SELECT * FROM " + CALLS + " WHERE owner=? ORDER BY request_id", (owner,))]
        if row is None:
            need(not leases and not calls, "P641_OWNER_JOURNAL", "Orphaned original lease/call rows")
            return {"state": "not_created", "leases": [], "calls": []}
        expected = {"schema": "hepta.hia.owned-slot-leases.v1", "owner": owner,
                    "session": {"profile_sha256": digest(self.word_profile), "profile": self.word_profile},
                    "implementation": self.service.identities}
        need(canonical(loads(row["binding"])) == canonical(expected),
             "P641_OWNER_JOURNAL", "Original owner binding differs")
        return {"state": row["state"], "leases": leases, "calls": calls}

    def open_result(self):
        return {"session_id": self.session_id, "model_id": self.model_id, "backend_id": self.backend_id,
                "recovery_only": self.recovery_only, "fresh_official_leases": 0,
                "native_calls_reserved": 2, "owner_created_by_open": False,
                "typed_domain": "original E6 P641 binary64 words; host checkpoint/science binding",
                "new_Actor_calls": 0, "production_eligible": False}

    def _close(self):
        try:
            self.transaction._guard()
            state = self._owner_snapshot()
            intent = (self.directory / "INTENT.json").exists()
            if not intent:
                need(state["state"] == "not_created", "P641_OWNER_JOURNAL", "Unjournaled owner exists")
                return {"closed": True, "cleanup_confirmed": True, "owner_created": False, "new_native_calls": 0}
            if not (self.directory / "DONE.json").exists():
                return {"closed": False, "cleanup_confirmed": False, "state": "original_attempt_unconfirmed",
                        "original_owner": self.word_profile["owner"], "recovery_identity_retained": True,
                        "new_native_calls": 0, "new_close_attempts": 0}
            done = self.transaction._read("DONE.json")
            need(done["status"] == "FUNCTIONALLY_RESTORED" and done["profile_sha256"] == digest(self.word_profile),
                 "P641_RECEIPT", "Original transaction has no matching completion")
            need((self.directory / "RESTORED.private.json.gz").read_bytes()
                 == read_bound(self.policy, self.word_profile["before_checkpoint"]),
                 "P641_RESTORE", "Complete restored checkpoint changed")
            need(state["state"] == "closed" and len(state["leases"]) == 1 and len(state["calls"]) == 2,
                 "P641_CLOSE", "Original owner has unexpected current journal rows")
            lease = state["leases"][0]
            acquired = self.transaction._read("ACQUIRE.done.json")
            acquire_intent = self.transaction._read("ACQUIRE.intent.json")
            need(lease["request_id"] == "acquire/p641" and lease["state"] == "released"
                 and lease["owner"] == self.word_profile["owner"] and lease["lease_id"] == acquired["id"]
                 and canonical(loads(lease["lease"])) == canonical(acquired) == canonical(done["lease"])
                 and acquired["generation"] == "1" and acquired["slot"] == self.word_profile["target_slot"]
                 and acquired["artifact"] == self.word_profile["native_artifact"]
                 and canonical(loads(lease["request"])) == canonical({k: v for k, v in acquire_intent.items() if k != "request_id"})
                 and loads(lease["release_result"]) == {"artifact_retained": True, "generation": "1", "released": True},
                 "P641_CLOSE", "Original generation-one lease is not released")
            need({x["request_id"] for x in state["calls"]} == {"native/forward", "native/inverse"}
                 and all(x["state"] == "complete" for x in state["calls"]),
                 "P641_CLOSE", "Original owned calls are incomplete")
            for call in state["calls"]:
                label = call["request_id"].removeprefix("native/")
                intent = self.transaction._read(label + ".intent.json")
                terminal = self.transaction._read(label + ".terminal.json")
                expected_request = {k: intent[k] for k in ("acquire_request_id", "function", "arguments")}
                expected_request["lease"] = acquired
                need(call["owner"] == self.word_profile["owner"] and call["acquire_request_id"] == "acquire/p641"
                     and canonical(loads(call["request"])) == canonical(expected_request)
                     and canonical(loads(call["result"])) == canonical(terminal) == canonical(done[label + "_receipt"]),
                     "P641_CLOSE", "Current call rows differ from their original terminal bindings")
            need(canonical(self.transaction._read("CLOSE.done.json")) == canonical(done["closure"]),
                 "P641_CLOSE", "Original owner close receipt changed")
            return {"closed": True, "cleanup_confirmed": True, "owner_created": True,
                    "original_owner": self.word_profile["owner"], "released_leases": 1,
                    "active_leases": 0, "pending_calls": 0, "new_native_calls": 0,
                    "current_owner_state_verified": True, "production_eligible": False}
        except Exception as error:
            return {"closed": False, "cleanup_confirmed": False, "state": "original_identity_unconfirmed",
                    "error": str(error), "recovery_identity_retained": True, "new_native_calls": 0}

    def dispatch(self, op, params, *, request_id):
        with self.lock:
            if op == "close":
                need(not params, "P641_ARGUMENT", "Close accepts no replacement authority")
                return self._close()
            if op == "inspect":
                need(not params, "P641_ARGUMENT", "Inspect accepts no selectors")
                try:
                    self.transaction._guard()
                    state = self._owner_snapshot()
                    return {"session_id": self.session_id, "original_owner": self.word_profile["owner"],
                            "owner_state": state["state"], "owned_calls": len(state["calls"]),
                            "pending_calls": sum(x["state"] == "pending" for x in state["calls"]),
                            "done": (self.directory / "DONE.json").exists(), "new_native_calls": 0}
                except Exception as error:
                    return {"status": "NOT_EVALUATED", "reason": "ORIGINAL_IDENTITY_CHANGED", "error": str(error), "new_native_calls": 0}
            need(op == "analyze", "P641_OPERATION", "Only fixed analyze, inspect and close are supported")
            need(set(params) == {"analysis_kind", "expected_contract_sha256", "candidate_ref"}
                 and params["analysis_kind"] == ANALYSIS_KIND
                 and params["expected_contract_sha256"] == self.descriptor["sha256"]
                 and params["candidate_ref"] == {"key": self.contract["candidate_key"]},
                 "P641_ARGUMENT", "Only the administrator's fixed candidate may be executed")
            answer = self.transaction.execute(request_id, expected_profile_sha256=digest(self.word_profile))
            if answer["status"] != "FUNCTIONALLY_RESTORED":
                return answer
            rejection = self.transaction._read("PRIOR_QUALITY_REJECTION.json")
            return {"status": "ROLLED_BACK", "decision": "REJECT", "transaction": answer,
                    "prior_quality_binding": rejection, "quality_evaluated": False,
                    "new_Actor_calls": 0, "new_quality_evaluations": 0, "native_calls": 2,
                    "actual_stage_used_as_inverse_input": True, "complete_checkpoint_restored": True,
                    "production_adopt": False}

    def detach(self):
        if self.transaction is not None:
            self.transaction.detach()
