"""Research opt-in handoff: original native cohort owner -> Campaign -> HIA.

The pinned provider below executes original Fit53 complete T6 episodes. This
adapter adds no production MCP registration or promotion authority. The original
Campaign slots are the sole alpha ledger. Handoff records live in that same
campaign directory and bind the native cohort subject before any seed draw.
"""
from __future__ import annotations
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from . import fit53_complete_episode as provider

MAX_SNAPSHOT = 64 * 1024 * 1024
SCHEMA = "hepta.weight.cohort-campaign-handoff.v1"


class HandoffError(ValueError):
    pass


class OwnerOutcomeUnknown(HandoffError):
    """A launched owner call has no complete, verified success response.

    The existing owner journal, using this exact request, is the authority for
    reconciliation. A generic process error is not a proof of non-commit.
    """
    def __init__(self, request, reason):
        self.request = _json(canonical(request))
        self.request_sha256 = sha(canonical(request))
        self.reason = reason
        self.same_request_reconciliation_required = True
        super().__init__("OWNER_OUTCOME_UNKNOWN_RECONCILE_SAME_REQUEST")


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _pairs(items):
    out = {}
    for key, value in items:
        if key in out:
            raise HandoffError("DUPLICATE_JSON")
        out[key] = value
    return out


def _read(path, cap):
    path = Path(path)
    if not path.is_absolute():
        raise HandoffError("ABSOLUTE_PROFILE_PATH_REQUIRED")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > cap:
            raise HandoffError("FILE_KIND_OR_SIZE")
        with os.fdopen(fd, "rb", closefd=False) as source:
            raw = source.read(cap + 1)
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns
        ) or len(raw) != before.st_size:
            raise HandoffError("FILE_CHANGED")
        return raw
    finally:
        os.close(fd)


def _json(raw):
    return json.loads(raw, object_pairs_hook=_pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(HandoffError("NONFINITE_JSON")))


def _pin(path, digest, cap):
    if not isinstance(digest, str) or re.fullmatch("[a-f0-9]{64}", digest) is None:
        raise HandoffError("SHA256_REQUIRED")
    raw = _read(path, cap)
    if sha(raw) != digest:
        raise HandoffError("INSTALLATION_CHANGED")
    return raw


class CohortCampaign:
    """Explicit installation/profile; no caller callback or new alpha authority."""
    def __init__(self, profile_path, expected_profile_sha256, *, transcript=None):
        self.profile_path = Path(profile_path).resolve(strict=True)
        self.profile_sha = expected_profile_sha256
        self.profile = _json(_pin(self.profile_path, self.profile_sha, 65536))
        p = self.profile
        if set(p) != {"schema", "provider", "evaluation_mode", "owner", "gate", "baseline",
                      "objective", "fixture", "provider_source_sha256", "tensor_map_sha256", "spec", "evaluator_closure"}:
            raise HandoffError("PROFILE_FIELDS")
        if p["schema"] != SCHEMA + ".profile" or p["provider"] != "fit53_t6_full_f32_original_actor_v1":
            raise HandoffError("REGISTERED_PROVIDER_REQUIRED")
        if p["evaluation_mode"] not in {"fit53_public_fixed_seed_software_qualification"}:
            raise HandoffError("EVALUATION_MODE")
        if p["objective"] != provider.OBJECTIVE or p["spec"].get("objective") != p["objective"]:
            raise HandoffError("OBJECTIVE_BINDING")
        if p["tensor_map_sha256"] != provider.digest(provider.TENSOR_MAP):
            raise HandoffError("TENSOR_MAP_BINDING")
        _pin(Path(provider.__file__).resolve(), p["provider_source_sha256"], 1024*1024)
        if _json(_pin(p["fixture"]["path"], p["fixture"]["sha256"], 65536)) != provider.FIXTURE:
            raise HandoffError("FIXED_EPISODE_BINDING")
        gate = p["gate"]
        if set(gate) != {"reference", "reference_sha256", "artifact", "artifact_sha256",
                         "qualification", "qualification_sha256"}:
            raise HandoffError("GATE_INSTALLATION_FIELDS")
        _pin(gate["reference"], gate["reference_sha256"], 1024*1024)
        _pin(gate["qualification"], gate["qualification_sha256"], 4*1024*1024)
        name = "_hepta_qualified_cohort_gate_" + gate["reference_sha256"]
        existing = sys.modules.get(name)
        if existing is None:
            spec = importlib.util.spec_from_file_location(name, gate["reference"])
            if spec is None or spec.loader is None:
                raise HandoffError("GATE_MODULE")
            existing = importlib.util.module_from_spec(spec)
            sys.modules[name] = existing
            spec.loader.exec_module(existing)
        self.gate_module = existing
        self.native_gate = existing.NativeGate(gate["artifact"], gate["qualification"],
                                               expected_sha256=gate["artifact_sha256"])
        expected_closure = {str(provider.ROOT / name) for name in provider.closure_relative_files()}
        if (type(p["evaluator_closure"]) is not dict
                or set(p["evaluator_closure"]) != expected_closure
                or len(expected_closure) > 56):
            raise HandoffError("FIT53_COMPLETE_EVALUATOR_CLOSURE")
        for path, digest in p["evaluator_closure"].items():
            if str(Path(path).resolve(strict=True)) != path:
                raise HandoffError("FIT53_CANONICAL_CLOSURE_PATH")
            _pin(path, digest, 1024*1024)
        self.closure = tuple(sorted(expected_closure)) + (
            self.profile_path, Path(p["fixture"]["path"]), Path(p["owner"]["config"]))
        self.transcript = [] if transcript is None else transcript
        self._verify_owner()

    def _verify_owner(self):
        if _json(_pin(self.profile_path, self.profile_sha, 65536)) != self.profile:
            raise HandoffError("PROFILE_IN_MEMORY_CHANGED")
        for path, digest in self.profile["evaluator_closure"].items():
            _pin(path, digest, 1024*1024)
        owner = self.profile["owner"]
        required = {"binary", "binary_sha256", "config", "config_sha256"}
        if not isinstance(owner, dict) or set(owner) not in (required, required | {"hia_patch"}):
            raise HandoffError("OWNER_INSTALLATION_FIELDS")
        _pin(owner["binary"], owner["binary_sha256"], 256*1024*1024)
        config = _json(_pin(owner["config"], owner["config_sha256"], 1024*1024))
        if not isinstance(config.get("state_dir"), str) or not Path(config["state_dir"]).is_absolute():
            raise HandoffError("OWNER_STATE_ROOT")
        self.state = Path(config["state_dir"])
        command = [owner["binary"], owner["config"]]
        if "hia_patch" in owner:
            installed = owner["hia_patch"]
            if not isinstance(installed, dict) or set(installed) != {
                "schema", "profile", "profile_sha256", "artifact", "artifact_sha256"
            } or installed["schema"] != "hepta.weight.hia-f32-owner-installation.v1":
                raise HandoffError("HIA_OWNER_INSTALLATION_FIELDS")
            for key in ("profile", "artifact"):
                value = installed[key]
                if (not isinstance(value, str) or not Path(value).is_absolute()
                        or str(Path(value).resolve(strict=True)) != value):
                    raise HandoffError("HIA_OWNER_CANONICAL_PATH_REQUIRED")
            document = _json(_pin(installed["profile"], installed["profile_sha256"], 16384))
            if not isinstance(document, dict) or set(document) != {
                "schema", "abi", "kernel_sha256", "hia_source_sha256", "compiler_closure_sha256",
                "maximum_edits", "maximum_window_bytes", "lower_f32_word", "upper_f32_word"
            }:
                raise HandoffError("HIA_OWNER_PROFILE_FIELDS")
            if (document["schema"] != "hepta.weight.hia-f32-patch-profile.v1"
                    or document["abi"] != "hepta.weight.hia-f32-packed-patch.v1"
                    or type(document["maximum_edits"]) is not int or document["maximum_edits"] != 1024
                    or type(document["maximum_window_bytes"]) is not int
                    or document["maximum_window_bytes"] != 1048576):
                raise HandoffError("HIA_OWNER_PROFILE_CONTRACT")
            for key in ("kernel_sha256", "hia_source_sha256", "compiler_closure_sha256"):
                if not isinstance(document[key], str) or re.fullmatch("[a-f0-9]{64}", document[key]) is None:
                    raise HandoffError("HIA_OWNER_PROFILE_SHA256")
            bounds = []
            for key in ("lower_f32_word", "upper_f32_word"):
                word = document[key]
                if type(word) is not int or not 0 <= word <= 0xffffffff or word & 0x7f800000 == 0x7f800000:
                    raise HandoffError("HIA_OWNER_PROFILE_BOUND")
                bounds.append(0x80000000 if word & 0x7fffffff == 0 else
                              ((~word) & 0xffffffff if word & 0x80000000 else word ^ 0x80000000))
            if bounds[0] > bounds[1]:
                raise HandoffError("HIA_OWNER_PROFILE_BOUND_ORDER")
            _pin(installed["artifact"], installed["artifact_sha256"], 1048576)
            if installed["artifact_sha256"] != document["kernel_sha256"]:
                raise HandoffError("HIA_OWNER_ARTIFACT_BINDING")
            # The installation has one fixed ABI. Arbitrary argv is never accepted.
            command.extend([installed["profile"], installed["profile_sha256"], installed["artifact"]])
        return command

    def owner_call(self, request):
        command = self._verify_owner()
        raw = canonical(request)
        if len(raw) > 1024*1024:
            raise HandoffError("OWNER_REQUEST_LIMIT")
        owner = self.profile["owner"]
        try:
            completed = subprocess.run(command, input=raw,
                                       capture_output=True, timeout=330, check=False)
        except subprocess.TimeoutExpired as error:
            self.transcript.append({"request":_json(raw), "request_sha256":sha(raw),
                                    "outcome":"unknown", "reason":"timeout"})
            raise OwnerOutcomeUnknown(request, "timeout") from error
        except OSError as error:
            self.transcript.append({"request":_json(raw), "request_sha256":sha(raw),
                                    "outcome":"unknown", "reason":"process-transport-error"})
            raise OwnerOutcomeUnknown(request, "process-transport-error") from error
        row = {"request":_json(raw), "request_sha256":sha(raw),
               "returncode":completed.returncode,
               "stdout":completed.stdout[:1024*1024].decode("utf-8", "replace"),
               "stderr":completed.stderr[:65536].decode("utf-8", "replace"),
               "stdout_bytes":len(completed.stdout), "stderr_bytes":len(completed.stderr),
               "stdout_sha256":sha(completed.stdout), "stderr_sha256":sha(completed.stderr),
               "outcome":"unknown"}
        self.transcript.append(row)
        try:
            self._verify_owner()
        except (OSError, HandoffError) as error:
            row["reason"] = "installation-changed-after-call"
            raise OwnerOutcomeUnknown(request, row["reason"]) from error
        if len(completed.stdout) > 1024*1024 or len(completed.stderr) > 65536:
            row["reason"] = "output-limit"
            raise OwnerOutcomeUnknown(request, row["reason"])
        try:
            response = _json(completed.stdout.decode("utf-8", "strict"))
        except (UnicodeError, json.JSONDecodeError, HandoffError) as error:
            row["reason"] = "malformed-response"
            raise OwnerOutcomeUnknown(request, row["reason"]) from error
        if (completed.returncode != 0 or not isinstance(response, dict)
                or set(response) != {"ok", "result"} or response["ok"] is not True
                or not isinstance(response["result"], dict)):
            # Even the bridge's generic {ok:false,error:...} cannot prove that
            # the original transaction did not commit before an I/O error.
            row["reason"] = "no-complete-success-response"
            raise OwnerOutcomeUnknown(request, row["reason"])
        row["outcome"] = "complete-success-response"
        return response["result"]

    def create(self, campaign_root):
        baseline = _pin(self.profile["baseline"]["path"],
                        self.profile["baseline"]["sha256"], MAX_SNAPSHOT)
        provider.parameters(baseline)
        return self.gate_module.Campaign.create(campaign_root, self.profile["spec"], baseline,
                                                provider.evaluate, self.closure)

    def subject(self, artifact_id, *, restored=False):
        subject = self.owner_call({"op":"subject", "artifact_id":artifact_id})
        if subject.get("schema") != "hepta.weight.cohort-evaluation-subject.v1":
            raise HandoffError("NATIVE_SUBJECT_SCHEMA")
        if subject.get("artifact_id") != artifact_id or subject.get("production_eligible") is not False:
            raise HandoffError("NATIVE_SUBJECT_BINDING")
        if type(subject.get("source_size_bytes")) is not int or not 0 < subject["source_size_bytes"] <= MAX_SNAPSHOT:
            raise HandoffError("SNAPSHOT_64_MIB_LIMIT")
        expected_path = self.state / "weight-artifacts-v1" / artifact_id / "model.safetensors"
        if subject.get("artifact_path") != str(expected_path):
            raise HandoffError("NATIVE_SUBJECT_PATH")
        raw = _pin(expected_path, subject["target_sha256"], MAX_SNAPSHOT)
        if len(raw) != subject["source_size_bytes"]:
            raise HandoffError("NATIVE_SUBJECT_SIZE")
        if not restored:
            if subject.get("restoration_of") is not None:
                raise HandoffError("RESTORED_ARTIFACT_NOT_CANDIDATE")
            if subject["source_sha256"] != self.profile["baseline"]["sha256"]:
                raise HandoffError("BASELINE_SUBJECT_MISMATCH")
            expected_identity = {
                "code_sha256":self.profile["provider_source_sha256"],
                "tensor_map_sha256":self.profile["tensor_map_sha256"],
                "data_manifest_sha256":self.profile["fixture"]["sha256"],
                "objective_sha256":sha(canonical(self.profile["objective"])),
                "dependency_manifest_sha256":self.profile_sha,
            }
            if subject.get("identity") != expected_identity:
                raise HandoffError("COHORT_EVALUATION_IDENTITY_MISMATCH")
        return subject, raw

    def run(self, campaign_root, request_id, artifact_id):
        if not isinstance(request_id, str) or not re.fullmatch("[A-Za-z0-9_.-]{1,80}", request_id):
            raise HandoffError("REQUEST_ID")
        self._verify_owner()
        subject, candidate = self.subject(artifact_id)
        campaign = self.gate_module.Campaign(campaign_root)
        plan, _baseline = campaign._plan(provider.evaluate, self.closure)
        if (plan["baseline_sha256"] != self.profile["baseline"]["sha256"]
                or plan["spec"] != self.profile["spec"]):
            raise HandoffError("CAMPAIGN_PROFILE_BINDING")
        binding = {"schema":SCHEMA + ".intent", "profile_sha256":self.profile_sha,
                   "request_id":request_id, "cohort_subject":subject,
                   "campaign_plan_sha256":plan["plan_sha256"],
                   "native_artifact_sha256":self.native_gate.sha256}
        name = campaign.root / ("cohort-handoff-" + request_id + ".json")
        with campaign._lock():
            if name.exists():
                if self.gate_module._read_json(name) != binding:
                    raise HandoffError("HANDOFF_REQUEST_CONFLICT")
            else:
                # Do not allocate unlimited auxiliary records before alpha admission.
                count = sum(1 for _ in campaign.root.glob("cohort-handoff-*.json"))
                if count >= plan["spec"]["max_candidates"]:
                    raise HandoffError("HANDOFF_BUDGET_EXHAUSTED")
                self.gate_module._publish(name, canonical(binding))
        # The same original alpha owner reserves/commits/draws or replays this ID.
        gate = campaign.run(request_id, candidate, provider.evaluate,
                            closure_files=self.closure, native_gate=self.native_gate)
        completed = gate.get("status") == "completed"
        passed = completed and gate.get("statistical_gate_passed") is True and gate.get("native_gate_checked") is True
        current, _ = self.subject(artifact_id)
        if current != subject:
            raise HandoffError("SUBJECT_CHANGED_DURING_EVALUATION")
        restored = None
        if not passed:
            restore_key = sha(canonical({"schema":SCHEMA + ".restore", "profile":self.profile_sha,
                                         "plan":plan["plan_sha256"], "request_id":request_id,
                                         "cohort_artifact_id":artifact_id}))
            reply = self.owner_call({"op":"restore", "params":{"request_id":restore_key,
                                                               "artifact_id":artifact_id}})
            restored_subject, restored_bytes = self.subject(reply["artifact_id"], restored=True)
            if (restored_subject.get("restoration_of") != artifact_id
                    or restored_subject["target_sha256"] != subject["source_sha256"]
                    or sha(restored_bytes) != self.profile["baseline"]["sha256"]
                    or restored_subject.get("restored_source_sha256") != subject["source_sha256"]):
                raise HandoffError("RESTORATION_READBACK_MISMATCH")
            restored = {"request_id":restore_key, "artifact_id":reply["artifact_id"],
                        "sha256":restored_subject["target_sha256"],
                        "restoration_of":artifact_id, "full_readback_verified":True}
        result = {"schema":SCHEMA + ".result", "profile_sha256":self.profile_sha,
                  "handoff_sha256":sha(canonical(binding)), "request_id":request_id,
                  "cohort_artifact_id":artifact_id, "campaign_slot":gate["slot"],
                  "campaign_status":gate["status"], "campaign_receipt_sha256":gate.get("receipt_sha256"),
                  "native_gate_passed":passed, "restoration":restored,
                  "evaluation_mode":self.profile["evaluation_mode"],
                  "conditional_statistical_gate_passed":passed and self.profile["evaluation_mode"] == "synthetic_fresh_simulator",
                  "statistical_admission_passed":False,
                  "profile_authority":"operator-trusted installation; not a caller-supplied authorization",
                  "campaign_assumptions":gate.get("assumptions", []),
                  "external_outcome_authentication":gate.get("external_outcome_authentication", "not provided"),
                  "information_isolation_from_same_uid":gate.get("information_isolation_from_same_uid", "not provided"),
                  "admission_authority":"not provided; arithmetic success is conditional on the original Campaign assumptions",
                  "scope":"Real fit53 four-tensor F32 storage and original FP64 Actor on one exposed T6 public schedule and fixed seeds; software qualification only; no fresh statistical or market evidence",
                  "production_eligible":False, "new_alpha_ledger_created":False}
        completion = campaign.root / ("cohort-completion-" + request_id + ".json")
        with campaign._lock():
            if completion.exists():
                if self.gate_module._read_json(completion) != result:
                    raise HandoffError("HANDOFF_COMPLETION_CONFLICT")
            else:
                self.gate_module._publish(completion, canonical(result))
        return result
