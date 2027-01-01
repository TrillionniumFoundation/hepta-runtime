"""Task-scoped semantic gate for the native HMM rational threshold kernel.

No positive task authority or native implementation is installed by this module.
Only the server-side constructor accepts Authority/NativeProvider objects.
The public JSON request cannot contain attestations, booleans, receipt contents,
or a native answer. A service-internal provider is a trust boundary, not a JSON
schema proof. This component never deploys a model or places an order.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

KERNEL_SOURCE_SHA256 = "65cce60dc1662f2a29ecaf3d43b35b652fd11a8601c70abe7615b463c340beed"
THEOREM_SHA256 = "3facf729955d934fd11694aa1ecdfcc18a7ef3d595222a8093d78b9da1465f33"
NDU_PROOF_SHA256 = "6b1a95dc33a6e4e8c01ddd32ceb48b37622763a5360a51fef088f3e1d4274d2e"
SEMANTIC_PROFILE = "hepta.wsp.known-symmetric-hmm.single-terminal-error-ndu.v1"
GOAL = "NO_STRICT_POPULATION_NDU_IMPROVEMENT_OF_BOUND_CURRENT_SIGN_POLICY"
REQUEST_SCHEMA = "hepta.wsp.hmm-threshold-planner.request.v1"
REFS = ("law_sha256", "information_sha256", "reward_sha256",
        "objective_sha256", "policy_sha256")
REQUEST_KEYS = frozenset(("schema", "semantic_context_id", "goal_kind",
                         "terminal_observations", "p_num", "p_den",
                         "h_num", "h_den", *REFS))


@dataclass(frozen=True)
class BoundTask:
    """Produced only by the separately qualified server-side authority."""
    semantic_context_id: str
    authority_scope: str
    issuer_id: str
    issuer_receipt_sha256: str
    semantic_review_sha256: str
    semantic_profile: str
    theorem_sha256: str
    ndu_proof_sha256: str
    law_sha256: str
    information_sha256: str
    reward_sha256: str
    objective_sha256: str
    policy_sha256: str
    implemented_policy_receipt_sha256: str
    p: tuple[int, int]
    h: tuple[int, int]
    terminal_observations: int
    error_cost: tuple[int, int]
    beta: tuple[int, int]
    delta: tuple[int, int]


@dataclass(frozen=True)
class NativeBinding:
    source_sha256: str
    core_sha256: str
    image_sha256: str
    environment_binding_sha256: str
    lowering_receipt_sha256: str


@dataclass(frozen=True)
class NativeObservation:
    """A consumed, source-bound owner observation; never caller JSON."""
    source_sha256: str
    core_sha256: str
    image_sha256: str
    environment_binding_sha256: str
    lowering_receipt_sha256: str
    execution_receipt_sha256: str
    arguments: tuple[int, int, int, int]
    status: str
    value: int


class Authority(Protocol):
    def resolve(self, semantic_context_id: str) -> BoundTask | None: ...


class NativeProvider(Protocol):
    def classify(self, arguments: tuple[int, int, int, int],
                 binding: NativeBinding) -> NativeObservation: ...


def _digest(value: object) -> bool:
    return (type(value) is str and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


def _ratio(value: object, *, zero_allowed: bool) -> bool:
    if type(value) is not tuple or len(value) != 2:
        return False
    n, d = value
    return (type(n) is int and type(d) is int
            and (0 if zero_allowed else 1) <= n <= 65535
            and 1 <= d <= 65535)


def _law_domain(p: object, h: object) -> bool:
    return (_ratio(p, zero_allowed=False) and _ratio(h, zero_allowed=True)
            and 2 * p[0] > p[1] and p[0] < p[1] and 2 * h[0] <= h[1])


def _same_ratio(left: tuple[int, int], right: tuple[int, int]) -> bool:
    # Identity comparison only; never the threshold decision or a fallback.
    return left[0] * right[1] == right[0] * left[1]


def _not_covered(reason: str, *, provider_requests: int = 0) -> dict:
    return {"schema": "hepta.wsp.hmm-threshold-planner.result.v1",
            "decision": "NOT_COVERED", "reason": reason,
            "native_provider_requests": provider_requests,
            "execution_authorized": False, "production_adoption": False}


class PlannerService:
    """Install only through trusted server configuration, never request data.

    No positive issuer is shipped. Leaving any dependency unset is the default
    and returns NOT_COVERED. FIXTURE_ONLY is an owner/test constructor setting,
    not a field of the public request and not task semantic qualification.
    """
    def __init__(self, *, authority: Authority | None = None,
                 native: NativeProvider | None = None,
                 binding: NativeBinding | None = None,
                 issuer_id: str | None = None,
                 authority_scope: str = "APPROVED_TASK_CONTEXT"):
        self._authority = authority
        self._native = native
        self._binding = binding
        self._issuer_id = issuer_id
        self._scope = authority_scope

    def plan(self, request: object) -> dict:
        if type(request) is not dict or set(request) != REQUEST_KEYS:
            return _not_covered("REQUEST_SCHEMA_OR_UNTRUSTED_EXTRA_FIELDS")
        if (type(request["schema"]) is not str
                or request["schema"] != REQUEST_SCHEMA
                or type(request["goal_kind"]) is not str
                or request["goal_kind"] != GOAL):
            return _not_covered("GOAL_OR_SCHEMA_NOT_COVERED")
        context_id = request["semantic_context_id"]
        if (type(context_id) is not str or not 1 <= len(context_id) <= 128
                or not context_id.isascii()
                or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./-" for c in context_id)):
            return _not_covered("CONTEXT_REFERENCE_INVALID")
        if any(not _digest(request[k]) for k in REFS):
            return _not_covered("BOUND_REFERENCE_INVALID")
        horizon = request["terminal_observations"]
        if type(horizon) is not int or not 1 <= horizon <= 65535:
            return _not_covered("FIXED_TERMINAL_INVALID")
        args = tuple(request[k] for k in ("p_num", "p_den", "h_num", "h_den"))
        if any(type(x) is not int for x in args):
            return _not_covered("EXACT_INTEGER_PARAMETERS_REQUIRED")
        p, h = args[:2], args[2:]
        if not _law_domain(p, h):
            return _not_covered("RATIONAL_DOMAIN_INVALID")
        if (self._authority is None or self._native is None
                or self._binding is None or self._issuer_id is None):
            return _not_covered("NO_QUALIFIED_TASK_AUTHORITY_OR_NATIVE_BINDING")
        if self._scope not in ("APPROVED_TASK_CONTEXT", "FIXTURE_ONLY"):
            return _not_covered("AUTHORITY_SCOPE_UNSUPPORTED")
        try:
            task = self._authority.resolve(context_id)
        except Exception:
            return _not_covered("AUTHORITY_UNAVAILABLE_NO_RETRY")
        if type(task) is not BoundTask:
            return _not_covered("NO_TRUSTED_SEMANTIC_CONTEXT")
        if (task.semantic_context_id != context_id
                or task.authority_scope != self._scope
                or type(self._issuer_id) is not str or not self._issuer_id
                or task.issuer_id != self._issuer_id
                or task.semantic_profile != SEMANTIC_PROFILE
                or task.theorem_sha256 != THEOREM_SHA256
                or task.ndu_proof_sha256 != NDU_PROOF_SHA256):
            return _not_covered("SEMANTIC_AUTHORITY_OR_PROFILE_MISMATCH")
        evidence = (task.issuer_receipt_sha256, task.semantic_review_sha256,
                    task.implemented_policy_receipt_sha256, task.theorem_sha256,
                    task.ndu_proof_sha256)
        if any(not _digest(x) for x in evidence):
            return _not_covered("SEMANTIC_EVIDENCE_INCOMPLETE")
        if any(not _digest(getattr(task, k)) or getattr(task, k) != request[k]
               for k in REFS):
            return _not_covered("LAW_INFORMATION_POLICY_REWARD_OBJECTIVE_REBOUND")
        if (type(task.terminal_observations) is not int
                or task.terminal_observations != horizon
                or not _law_domain(task.p, task.h)
                or not _same_ratio(p, task.p) or not _same_ratio(h, task.h)):
            return _not_covered("LAW_PARAMETERS_OR_TERMINAL_REBOUND")
        if (not _ratio(task.error_cost, zero_allowed=False)
                or not _ratio(task.beta, zero_allowed=True)
                or not _ratio(task.delta, zero_allowed=False)):
            return _not_covered("NDU_PARAMETER_DOMAIN_UNQUALIFIED")
        binding = self._binding
        if (type(binding) is not NativeBinding
                or binding.source_sha256 != KERNEL_SOURCE_SHA256
                or any(not _digest(getattr(binding, k))
                       for k in NativeBinding.__dataclass_fields__)):
            return _not_covered("NATIVE_IDENTITY_INCOMPLETE")
        try:
            observed = self._native.classify(args, binding)
        except Exception:
            return _not_covered("NATIVE_OUTCOME_UNAVAILABLE_NO_RETRY",
                                provider_requests=1)
        if type(observed) is not NativeObservation:
            return _not_covered("NATIVE_OBSERVATION_TYPE", provider_requests=1)
        if (type(observed.arguments) is not tuple
                or len(observed.arguments) != 4
                or any(type(x) is not int for x in observed.arguments)
                or observed.arguments != args
                or observed.status != "returned"
                or type(observed.value) is not int
                or observed.value not in (0, 1, 2)
                or not _digest(observed.execution_receipt_sha256)
                or any(getattr(observed, k) != getattr(binding, k)
                       for k in NativeBinding.__dataclass_fields__)):
            return _not_covered("NATIVE_OBSERVATION_REBOUND_OR_INCOMPLETE",
                                provider_requests=1)
        if observed.value != 2:
            return _not_covered(
                "NATIVE_DOMAIN_REJECTED" if observed.value == 0
                else "BELOW_THRESHOLD_THIS_PRUNING_RULE_DOES_NOT_COVER",
                provider_requests=1)
        return {
            "schema": "hepta.wsp.hmm-threshold-planner.result.v1",
            "decision": "BOUND_BAYES_NO_STRICT_POPULATION_NDU_IMPROVEMENT",
            "authority_scope": self._scope,
            "semantic_context_id": context_id,
            "semantic_profile": SEMANTIC_PROFILE,
            "semantic_review_sha256": task.semantic_review_sha256,
            "implemented_policy_receipt_sha256": task.implemented_policy_receipt_sha256,
            "theorem_sha256": THEOREM_SHA256,
            "ndu_proof_sha256": NDU_PROOF_SHA256,
            "native_source_sha256": KERNEL_SOURCE_SHA256,
            "native_execution_receipt_sha256": observed.execution_receipt_sha256,
            "native_provider_requests": 1,
            "goal_kind": GOAL,
            "claim_domain": "REAL_POPULATION_MOMENT_NDU_SINGLE_FIXED_TERMINAL_ERROR",
            "excluded_goals": ["BRIER", "NLL", "PROBABILITY_CALIBRATION",
                               "STOPPING", "RESET", "CUMULATIVE_RETURN"],
            "execution_authorized": False,
            "production_adoption": False,
        }


def default_plan(request: object) -> dict:
    """Fail-closed public default: no issuer, registry, or native image."""
    return PlannerService().plan(request)
