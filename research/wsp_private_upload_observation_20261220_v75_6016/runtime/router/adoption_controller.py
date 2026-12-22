"""Fixed-root registered-target readiness, signed planning and one-shot execution."""
from __future__ import annotations

from dataclasses import dataclass
import datetime as dt
import types
import os
from pathlib import Path
import pwd

from adoption_security import (canonical, sha, failure, valid_id, read_private, json_private,
    create_private, mkdir_private, coordinated_lock, load_authority, verify_signed_grant, strict_json, read_trusted_code)
from kaggle_adoption_target import (registered_cpu08, registration_data, verify_history,
    observe_current, validate_grant_scope, validate_intent, verify_adoption, bind_durable_plan, verify_active_account)
from kaggle_jobs import KaggleAdapter, read_source
from kaggle_transport import KaggleTransport, AdapterError

LAUNCHER_SHA256 = "4ac7d361f11f7712154f39d23ae924b1e4805238afd084cf477f436e443bb5f4"


@dataclass(frozen=True)
class Layout:
    home: Path

    @classmethod
    def production(cls):
        home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
        if home != Path("/home/qian-qi"):
            failure("ADOPTION_CONFIGURED_HOST_REQUIRED")
        return cls(home)

    @property
    def config(self): return self.home / ".config/hepta-kaggle/accounts.json"
    @property
    def authority_root(self): return self.home / ".config/hepta-kaggle/adoption"
    @property
    def authority_file(self): return self.authority_root / "authority.json"
    @property
    def grants(self): return self.authority_root / "authorizations"
    @property
    def admissions(self): return self.authority_root / "admitted-targets"
    @property
    def state(self): return self.home / ".local/state/hepta-kaggle"
    @property
    def plans(self): return self.state / "adoption-plans"
    @property
    def account_lock(self):
        return self.home / ".local/state/hepta-compute/locks" / ("account-" + sha(b"kaggle:tomas") + ".lock")
    @property
    def launcher(self): return self.home / ".hepta-kaggle-adoption-releases/v1/trusted/account_launcher.py"


def configured_transport(layout):
    config, _ = json_private(layout.config)
    entry = config.get("accounts", {}).get("tomas", {})
    if (entry.get("username") != "braynttomas" or entry.get("batch_state_dir") != str(layout.state) or
            not isinstance(entry.get("credentials_file"), str)):
        failure("ADOPTION_CONFIGURED_ACCOUNT_MISMATCH")
    body = read_trusted_code(layout.launcher, LAUNCHER_SHA256)
    module = types.ModuleType("hepta_adoption_existing_account_loader")
    module.__file__ = str(layout.launcher)
    exec(compile(body, str(layout.launcher), "exec"), module.__dict__)
    class ExplicitAccountTransport(KaggleTransport):
        def _load_credentials(self):
            module.isolated_oauth_load(self)
    return ExplicitAccountTransport(credentials_file=entry["credentials_file"], expected_username=entry["username"])


def frozen_intent(source_sha256, *, timeout=120, max_artifact_bytes=65536):
    return {"source_sha256":source_sha256, "timeout_seconds":timeout, "accelerator":"cpu",
            "internet":False, "kernel_type":"script", "language":"python", "is_private":True,
            "dataset_sources":[], "kernel_sources":[], "model_sources":[], "competition_sources":[],
            "max_artifact_bytes":max_artifact_bytes, "artifact_manifest_name":"artifact-manifest.json"}


def authorization_target(registration):
    p = registration_data(registration)
    return {"target_id":p["target_id"], "registration_sha256":registration.digest,
            "account_alias":p["account_alias"], "username":p["username"], "user_id":p["user_id"],
            "notebook_id":p["notebook_id"], "notebook_ref":p["notebook_ref"],
            "baseline_version":p["baseline_version"], "baseline_source_sha256":p["baseline_source_sha256"],
            "original_request_id":p["original_request_id"]}


class Coordinator:
    def __init__(self, layout=None, *, registration=None, transport_factory=None):
        self.layout = layout or Layout.production()
        self.registration = registration or registered_cpu08()
        self.transport_factory = transport_factory or (lambda: configured_transport(self.layout))

    def _authority(self):
        return load_authority(self.layout.authority_file)

    def _claim(self):
        folder = self.layout.state / "bound-target-claims"
        if folder.is_symlink(): failure("ADOPTION_CLAIM_PATH_UNSAFE")
        path = folder / ("kernel-" + str(self.registration.notebook_id) + ".json")
        if path.is_symlink(): failure("ADOPTION_CLAIM_PATH_UNSAFE")
        return json_private(path)[0] if path.exists() else None

    def _unclaimed(self):
        if self._claim() is not None:
            failure("ADOPTION_TARGET_ALREADY_CLAIMED")
        marker = self._admission_path()
        if self.layout.admissions.is_symlink(): failure("ADOPTION_ADMISSION_PATH_UNSAFE")
        if marker.exists() or marker.is_symlink():
            json_private(marker)
            failure("ADOPTION_TARGET_ALREADY_ADMITTED")
        if self.layout.plans.is_symlink(): failure("ADOPTION_PLAN_PATH_UNSAFE")
        if self.layout.plans.exists() and any(self.layout.plans.iterdir()):
            failure("ADOPTION_ADMISSION_EVIDENCE_MISSING")

    def _admission_path(self):
        return self.layout.admissions / ("kernel-" + str(self.registration.notebook_id) + ".json")

    def _admission_value(self, envelope):
        grant = envelope["payload"]
        return {"schema":"hepta-kaggle-adoption-permanent-admission-v1", "request_id":grant["request_id"],
                "target_id":grant["target"]["target_id"], "notebook_id":grant["target"]["notebook_id"],
                "grant_id":grant["grant_id"], "authorization_sha256":sha(canonical(envelope)),
                "state_root":str(self.layout.state), "registration_sha256":self.registration.digest}

    def _check_admission(self, envelope):
        marker, _ = json_private(self._admission_path())
        if marker != self._admission_value(envelope):
            failure("ADOPTION_PERMANENT_ADMISSION_MISMATCH")

    def readiness(self):
        result = {"schema":"hepta-kaggle-adoption-readiness-v1", "provider":"kaggle", "account":"tomas",
                  "route":"registered_completed_target_adoption", "ready":False, "available_targets":0,
                  "authorization_required_per_request":True, "cloud_mutation_performed":False,
                  "allocation_guaranteed":False, "target_reusable_pool":False,
                  "supported_accelerators":["cpu"], "max_timeout_seconds":120,
                  "max_artifact_bytes":65536}
        try:
            with coordinated_lock(self.layout.account_lock):
                authority = self._authority()
                self._unclaimed()
                history = verify_history(self.registration, self.layout.state)
                current = observe_current(self.registration, self.transport_factory())
                result.update(ready=True, available_targets=1, target=authorization_target(self.registration),
                              current=current, history_proof_sha256=history["history_proof_sha256"],
                              controller_id=authority.controller_id, authority_sha256=authority.record_sha256)
        except AdapterError as exc:
            result["error"] = exc.as_dict()
        return result

    def prepare_authorization_intent(self, request_id, source, *, timeout=120,
                                     max_artifact_bytes=65536, router_binding=None):
        if not valid_id(request_id) or request_id == self.registration.data["original_request_id"]:
            failure("ADOPTION_NEW_REQUEST_REQUIRED")
        code = read_source(Path(source), "script")
        intent = frozen_intent(sha(code.encode()), timeout=timeout, max_artifact_bytes=max_artifact_bytes)
        validate_intent(intent, self.registration)
        authority = self._authority()
        return {"schema":"hepta-kaggle-adoption-signing-intent-v1", "controller_id":authority.controller_id,
                "authority_sha256":authority.record_sha256, "request_id":request_id,
                "target":authorization_target(self.registration), "intent":intent,
                "router_binding":router_binding, "authorization_issued":False}

    def _grant_file(self, grant_id):
        if not valid_id(grant_id): failure("ADOPTION_AUTHORIZATION_ID_INVALID")
        return self.layout.grants / (grant_id + ".json")

    def import_authorization(self, source, expected_sha256):
        """Copy an exact transported Mac signature into its fixed private root."""
        body = read_private(Path(source), limit=65536)
        if sha(body) != expected_sha256: failure("ADOPTION_AUTHORIZATION_TRANSFER_MISMATCH")
        envelope = strict_json(body)
        grant = validate_grant_scope(verify_signed_grant(envelope, self._authority()), self.registration)
        destination = self._grant_file(grant["grant_id"])
        mkdir_private(self.layout.grants)
        if destination.exists() or destination.is_symlink():
            if read_private(destination, limit=65536) != body: failure("ADOPTION_AUTHORIZATION_IMPORT_CONFLICT")
        else: create_private(destination, body)
        return {"schema":"hepta-kaggle-adoption-authorization-import-v1", "grant_id":grant["grant_id"],
                "request_id":grant["request_id"], "authorization_file":str(destination),
                "authorization_file_sha256":sha(body), "signature_verified":True, "cloud_mutation_performed":False}

    def _load_plan(self, request_id, *, allow_expired=True):
        if not valid_id(request_id) or request_id == self.registration.data["original_request_id"]:
            failure("ADOPTION_NEW_REQUEST_REQUIRED")
        root = self.layout.plans / request_id
        plan, plan_sha = json_private(root / "plan.json")
        envelope, _ = json_private(root / "authorization.json", limit=65536)
        authority = self._authority()
        grant = validate_grant_scope(verify_signed_grant(envelope, authority, allow_expired=allow_expired), self.registration)
        self._check_admission(envelope)
        source = read_private(root / "source.py", limit=2 * 1024 * 1024)
        if (plan.get("schema") != "hepta-kaggle-adoption-plan-v1" or plan.get("request_id") != request_id or
                grant["request_id"] != request_id or plan.get("intent") != grant["intent"] or
                plan.get("authorization_sha256") != sha(canonical(envelope)) or
                plan.get("source_sha256") != sha(source) or grant["intent"]["source_sha256"] != sha(source) or
                plan.get("target_identity", {}).get("authorization_sha256") != sha(canonical(envelope))):
            failure("ADOPTION_PLAN_EVIDENCE_CHANGED")
        if not source or sha(source) == self.registration.data["baseline_source_sha256"]:
            failure("ADOPTION_ORIGINAL_SOURCE_REPLAY_DENIED")
        return plan, plan_sha, envelope, authority

    def plan(self, grant_id, source):
        with coordinated_lock(self.layout.account_lock):
            authority = self._authority()
            raw_grant = read_private(self._grant_file(grant_id), limit=65536)
            envelope = strict_json(raw_grant)
            grant = validate_grant_scope(verify_signed_grant(envelope, authority), self.registration)
            if grant["grant_id"] != grant_id: failure("ADOPTION_AUTHORIZATION_ID_INVALID")
            code = read_source(Path(source), "script")
            if sha(code.encode()) != grant["intent"]["source_sha256"]:
                failure("ADOPTION_FROZEN_SOURCE_MISMATCH")
            request_id = grant["request_id"]
            folder = self.layout.plans / request_id
            if folder.exists():
                plan, plan_sha, original, _ = self._load_plan(request_id)
                if canonical(original) != canonical(envelope): failure("ADOPTION_PLAN_IDEMPOTENCY_CONFLICT")
                return {**plan, "plan_sha256":plan_sha, "reused":True, "cloud_mutation_performed":False}
            self._unclaimed()
            if (self.layout.state / "requests" / request_id).exists():
                failure("ADOPTION_REQUEST_NAMESPACE_ALREADY_USED")
            target = verify_adoption(self.registration, authority, envelope, self.layout.state, self.transport_factory())
            mkdir_private(self.layout.admissions)
            create_private(self._admission_path(), canonical(self._admission_value(envelope)) + b"\n")
            mkdir_private(self.layout.plans)
            mkdir_private(folder)
            create_private(folder / "authorization.json", raw_grant)
            create_private(folder / "source.py", code.encode())
            plan = {"schema":"hepta-kaggle-adoption-plan-v1", "request_id":request_id,
                    "grant_id":grant_id, "authorization_sha256":sha(canonical(envelope)),
                    "source_sha256":sha(code.encode()), "intent":grant["intent"],
                    "target_identity":target.identity(), "evidence":target.evidence_receipt(),
                    "router_binding":grant["router_binding"], "plan_reserves_target":True,
                    "created_at":dt.datetime.now(dt.timezone.utc).isoformat(),
                    "target_capacity":1, "target_reuse_after_new_request":"permanently_forbidden"}
            body = canonical(plan) + b"\n"
            create_private(folder / "plan.json", body)
            return {**plan, "plan_sha256":sha(body), "reused":False, "cloud_mutation_performed":False}

    def _adapter(self, authority):
        return KaggleAdapter(self.transport_factory(), self.layout.state,
                             _adoption_authority=authority, _adoption_registration=self.registration)

    def execute(self, request_id):
        if not valid_id(request_id) or request_id == self.registration.data["original_request_id"]:
            failure("ADOPTION_NEW_REQUEST_REQUIRED")
        with coordinated_lock(self.layout.account_lock):
            request_file = self.layout.state / "requests" / request_id / "request.json"
            plan, plan_sha, envelope, authority = self._load_plan(request_id, allow_expired=request_file.exists())
            adapter = self._adapter(authority)
            if request_file.exists():
                return adapter.resume(request_id)
            claim = self._claim()
            if claim is not None:
                failure("ADOPTION_CLAIMED_REQUEST_EVIDENCE_MISSING" if claim.get("request_id") == request_id else "ADOPTION_TARGET_ALREADY_CLAIMED")
            folder = self.layout.state / "requests" / request_id
            if folder.exists(): failure("ADOPTION_PARTIAL_REQUEST_EVIDENCE")
            target = verify_adoption(self.registration, authority, envelope, self.layout.state, adapter.transport)
            if target.identity() != plan["target_identity"]:
                failure("ADOPTION_PLANNED_IDENTITY_CHANGED")
            target = bind_durable_plan(target, self.layout.plans / request_id / "plan.json", plan_sha)
            i = plan["intent"]
            return adapter.submit(request_id=request_id, source=self.layout.plans / request_id / "source.py",
                                  timeout=i["timeout_seconds"], accelerator=i["accelerator"],
                                  internet=False, kernel_type="script", _adoption_target=target)

    def observe(self, request_id, *, resume=False):
        with coordinated_lock(self.layout.account_lock):
            _, _, _, authority = self._load_plan(request_id)
            adapter = self._adapter(authority)
            return adapter.resume(request_id) if resume else adapter.status(request_id)

    def account(self):
        with coordinated_lock(self.layout.account_lock):
            self._authority()
            account = self.transport_factory().account()
            verify_active_account(self.registration, account)
            return account

    def logs(self, request_id, *, cursor=None, limit=65536):
        with coordinated_lock(self.layout.account_lock):
            plan, _, _, authority = self._load_plan(request_id)
            limit = min(limit, plan["intent"]["max_artifact_bytes"])
            return self._adapter(authority).logs(request_id, cursor=cursor, limit=limit)

    def collect(self, request_id, *, max_bytes=None):
        with coordinated_lock(self.layout.account_lock):
            plan, _, _, authority = self._load_plan(request_id)
            budget = plan["intent"]["max_artifact_bytes"] if max_bytes is None else max_bytes
            if type(budget) is not int or not 1 <= budget <= plan["intent"]["max_artifact_bytes"]:
                failure("ADOPTION_ARTIFACT_BUDGET_EXCEEDED")
            return self._adapter(authority).artifacts(request_id, max_bytes=budget,
                manifest_name=plan["intent"]["artifact_manifest_name"])
