# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Typed research-only join of a verified weight owner and scope8 HIA.
Loaded contexts must come from the actual registered model loader. OwnerArtifact
must come from the existing readback-verified owner manifest, not a proposed edit
list. This adapter neither proves quality nor adopts a production checkpoint.
"""
from __future__ import annotations
import ctypes
import hashlib
import json
import re
from dataclasses import dataclass, fields, replace
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import Callable, Mapping, Sequence

U64_MAX = (1 << 64) - 1
INVALID = 1 << 63
SHA_RE = re.compile(r"[0-9a-f]{64}\Z")
NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")
DECIMAL_RE = re.compile(r"(?:0|[1-9][0-9]{0,19})\Z")

class Rejected(ValueError):
    def __init__(self, code: str, detail: str):
        self.code = code
        super().__init__(f"{code}: {detail}")

def require(ok: bool, code: str, detail: str) -> None:
    if not ok:
        raise Rejected(code, detail)

def valid_sha(value: object, name: str) -> None:
    require(type(value) is str and SHA_RE.fullmatch(value) is not None,
            "INVALID_SHA", name)

def canonical_bytes(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True, allow_nan=False)).encode("utf-8")

def digest(value: object) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()

def parse_json(raw: str | bytes) -> dict:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "DUPLICATE_FIELD", key)
            result[key] = value
        return result
    def nonfinite(value):
        raise Rejected("NONFINITE_JSON", value)
    value = json.loads(raw, object_pairs_hook=unique, parse_constant=nonfinite)
    require(type(value) is dict, "INVALID_OBJECT", "root")
    return value

def closed_fields(value: object, names: set[str], schema: str) -> dict:
    require(type(value) is dict, "INVALID_OBJECT", schema)
    require(set(value) == names, "SCHEMA_FIELDS", schema)
    require(value.get("schema") == schema, "SCHEMA_VERSION", schema)
    return value

class ModelFamily(str, Enum):
    LAYA = "laya"
    FIT53 = "fit53"
    HCSNQ001 = "hcsnq001"

def family(value: object) -> ModelFamily:
    try:
        return ModelFamily(value)
    except (ValueError, TypeError):
        raise Rejected("MODEL_FAMILY", str(value)) from None

@dataclass(frozen=True)
class CheckpointIdentity:
    kind: str
    sha256: str
    components: Mapping[str, str]
    edited_component: str | None

    def __post_init__(self):
        valid_sha(self.sha256, "checkpoint.sha256")
        require(type(self.components) in (dict, MappingProxyType),
                "CHECKPOINT_COMPONENTS", "mapping required")
        copied = dict(self.components)
        if self.kind == "single_file":
            require(not copied and self.edited_component is None,
                    "CHECKPOINT_COMPONENTS", "single file has no component map")
        elif self.kind == "component_manifest":
            require(2 <= len(copied) <= 256, "CHECKPOINT_COMPONENTS",
                    "complete composite requires 2..256 components")
            for name, sha in copied.items():
                require(type(name) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name) is not None,
                        "CHECKPOINT_COMPONENTS", "component name")
                valid_sha(sha, name)
            require(self.edited_component in copied, "EDIT_COMPONENT",
                    "edited component must be explicitly bound")
            require(self.sha256 == digest(copied), "CHECKPOINT_COMPOSITE_DIGEST",
                    "canonical exact component map")
        else:
            raise Rejected("CHECKPOINT_KIND", str(self.kind))
        object.__setattr__(self, "components", MappingProxyType(copied))

    @classmethod
    def from_dict(cls, value: dict) -> "CheckpointIdentity":
        require(type(value) is dict and set(value) ==
                {"kind", "sha256", "components", "edited_component"},
                "SCHEMA_FIELDS", "checkpoint")
        return cls(**value)

    def to_dict(self) -> dict:
        return {"kind": self.kind, "sha256": self.sha256,
                "components": dict(self.components),
                "edited_component": self.edited_component}

    @property
    def artifact_sha256(self) -> str:
        if self.kind == "single_file":
            return self.sha256
        return self.components[self.edited_component]

    def with_artifact(self, sha: str) -> "CheckpointIdentity":
        valid_sha(sha, "target_artifact")
        if self.kind == "single_file":
            return CheckpointIdentity("single_file", sha, {}, None)
        updated = dict(self.components)
        updated[self.edited_component] = sha
        return CheckpointIdentity("component_manifest", digest(updated), updated,
                                  self.edited_component)

CONTEXT_SCHEMA = "hepta.weight.behavior-context.v1"
CONTEXT_SHA_FIELDS = (
    "loader_code_sha256", "tensor_map_sha256", "representation_sha256",
    "reset_law_sha256", "observation_law_sha256", "action_map_sha256",
    "objective_sha256", "numeric_profile_sha256", "data_manifest_sha256",
    "dependency_binding_sha256",
)

@dataclass(frozen=True)
class BehaviorContext:
    schema: str
    model_family: ModelFamily
    checkpoint: CheckpointIdentity
    loader_code_sha256: str
    tensor_map_sha256: str
    representation_sha256: str
    reset_law_sha256: str
    observation_law_sha256: str
    action_map_sha256: str
    objective_sha256: str
    numeric_profile_sha256: str
    data_manifest_sha256: str
    dependency_binding_sha256: str

    def __post_init__(self):
        require(self.schema == CONTEXT_SCHEMA, "SCHEMA_VERSION", "context")
        require(type(self.model_family) is ModelFamily, "MODEL_FAMILY",
                "typed model registry entry required")
        require(type(self.checkpoint) is CheckpointIdentity, "CHECKPOINT_KIND",
                "typed complete checkpoint identity required")
        for name in CONTEXT_SHA_FIELDS:
            valid_sha(getattr(self, name), name)

    @classmethod
    def from_dict(cls, value: dict) -> "BehaviorContext":
        value = dict(closed_fields(value, {f.name for f in fields(cls)}, CONTEXT_SCHEMA))
        value["model_family"] = family(value["model_family"])
        value["checkpoint"] = CheckpointIdentity.from_dict(value["checkpoint"])
        return cls(**value)

    def to_dict(self) -> dict:
        result = {name: getattr(self, name) for name in CONTEXT_SHA_FIELDS}
        result.update(schema=self.schema, model_family=self.model_family.value,
                      checkpoint=self.checkpoint.to_dict())
        return result

    @property
    def semantic_sha256(self) -> str:
        result = self.to_dict()
        del result["checkpoint"]
        return digest(result)

    def candidate(self, artifact_sha256: str) -> "BehaviorContext":
        return replace(self, checkpoint=self.checkpoint.with_artifact(artifact_sha256))

BINDING_SCHEMA = "hepta.weight.dependency-binding.v1"

@dataclass(frozen=True)
class DependencyBinding:
    schema: str
    model_family: ModelFamily
    nodes: tuple[str, ...]
    graph_u64_decimal: str
    parameter_nodes: Mapping[str, int]
    cache_nodes: Mapping[str, int]
    claim_nodes: Mapping[str, int]

    def __post_init__(self):
        require(self.schema == BINDING_SCHEMA, "SCHEMA_VERSION", "binding")
        require(type(self.model_family) is ModelFamily, "MODEL_FAMILY", "binding")
        require(type(self.nodes) is tuple and 1 <= len(self.nodes) <= 8,
                "NODE_COUNT", "scope8 supports 1..8 explicit nodes")
        require(all(type(n) is str and NAME_RE.fullmatch(n) for n in self.nodes)
                and len(set(self.nodes)) == len(self.nodes),
                "NODE_NAME", "unique typed semantic node names")
        require(type(self.graph_u64_decimal) is str
                and DECIMAL_RE.fullmatch(self.graph_u64_decimal) is not None,
                "GRAPH_WIRE_TYPE", "canonical decimal string, never JSON number")
        graph = int(self.graph_u64_decimal)
        require(graph <= U64_MAX, "GRAPH_RANGE", "uint64")
        mask = (1 << len(self.nodes)) - 1
        allowed = sum(mask << (8 * i) for i in range(len(self.nodes)))
        require(graph & ~allowed == 0, "GRAPH_NODE", "no implicit/unused nodes")
        for attr in ("parameter_nodes", "cache_nodes", "claim_nodes"):
            mapping = getattr(self, attr)
            require(type(mapping) in (dict, MappingProxyType)
                    and len(mapping) <= 4096, "BINDING_MAP", attr)
            copied = dict(mapping)
            if attr != "cache_nodes":
                require(bool(copied), "BINDING_MAP", attr + " is empty")
            for name, node in copied.items():
                require(type(name) is str and 0 < len(name) <= 512
                        and not any(ord(c) < 32 for c in name),
                        "BINDING_MAP", attr + " key")
                require(type(node) is int and 0 <= node < len(self.nodes),
                        "GRAPH_NODE", attr + ":" + name)
            object.__setattr__(self, attr, MappingProxyType(copied))

    @classmethod
    def from_dict(cls, value: dict) -> "DependencyBinding":
        value = dict(closed_fields(value, {f.name for f in fields(cls)}, BINDING_SCHEMA))
        require(type(value["nodes"]) is list, "NODE_COUNT", "JSON nodes array")
        value["nodes"] = tuple(value["nodes"])
        value["model_family"] = family(value["model_family"])
        return cls(**value)

    def to_dict(self) -> dict:
        return {"schema": self.schema, "model_family": self.model_family.value,
                "nodes": list(self.nodes), "graph_u64_decimal": self.graph_u64_decimal,
                "parameter_nodes": dict(self.parameter_nodes),
                "cache_nodes": dict(self.cache_nodes), "claim_nodes": dict(self.claim_nodes)}

    @property
    def sha256(self) -> str:
        return digest(self.to_dict())

    @property
    def graph(self) -> int:
        return int(self.graph_u64_decimal)

OWNER_FIELDS = ("code_sha256", "tensor_map_sha256", "data_manifest_sha256",
                "objective_sha256", "dependency_manifest_sha256")

@dataclass(frozen=True)
class OwnerArtifact:
    """Projection of an existing readback-verified owner and its full manifest.
    edited_tensors must include every owner member. Construction is not a readback.
    """
    source_sha256: str
    target_sha256: str
    edited_tensors: tuple[str, ...]
    identity: Mapping[str, str]

    def __post_init__(self):
        valid_sha(self.source_sha256, "owner.source")
        valid_sha(self.target_sha256, "owner.target")
        require(self.source_sha256 != self.target_sha256, "NO_CHECKPOINT_CHANGE",
                "no-op cannot establish an edit scope")
        require(type(self.edited_tensors) is tuple and 1 <= len(self.edited_tensors) <= 32
                and all(type(n) is str and bool(n) for n in self.edited_tensors)
                and len(set(self.edited_tensors)) == len(self.edited_tensors),
                "OWNER_MEMBERS", "exact unique owner member set")
        require(type(self.identity) in (dict, MappingProxyType)
                and set(self.identity) == set(OWNER_FIELDS),
                "OWNER_IDENTITY", "closed five-field identity")
        copied = dict(self.identity)
        for key, value in copied.items():
            valid_sha(value, key)
        object.__setattr__(self, "identity", MappingProxyType(copied))

@dataclass(frozen=True)
class CacheRecord:
    """Cache-owner readback metadata; does not replace reading payload bytes."""
    name: str
    model_family: ModelFamily
    producer_checkpoint_sha256: str
    behavior_semantic_sha256: str
    payload_sha256: str

    def __post_init__(self):
        require(type(self.name) is str and bool(self.name), "CACHE_NAME", "required")
        require(type(self.model_family) is ModelFamily, "MODEL_FAMILY", "cache")
        for name in ("producer_checkpoint_sha256", "behavior_semantic_sha256", "payload_sha256"):
            valid_sha(getattr(self, name), name)

class NativeScope8:
    """Call the separately qualified HIA integer kernel from a SHA-pinned library."""
    backend = "hia_scope8"
    def __init__(self, path: str, expected_sha256: str):
        valid_sha(expected_sha256, "scope8 library")
        raw = Path(path).read_bytes()
        require(hashlib.sha256(raw).hexdigest() == expected_sha256,
                "NATIVE_LIBRARY_IDENTITY", path)
        self.kernel_sha256 = expected_sha256
        self._library = ctypes.CDLL(str(Path(path).resolve()))
        self._function = self._library.wsp_scope8
        self._function.argtypes = [ctypes.c_uint64] * 3
        self._function.restype = ctypes.c_uint64
    def __call__(self, graph: int, changed: int, claimed: int) -> int:
        for name, value in (("graph", graph), ("changed", changed), ("claimed", claimed)):
            require(type(value) is int and 0 <= value <= U64_MAX,
                    "NATIVE_ARGUMENT_RANGE", name + " must be an exact Python uint64 integer")
        # Zero/high mask bits remain in the uint64 domain; the native ABI returns INVALID.
        return int(self._function(graph, changed, claimed))

def prepare_evaluation(
    subject: OwnerArtifact,
    baseline: BehaviorContext,
    loaded: BehaviorContext,
    binding: DependencyBinding,
    claims: Sequence[str],
    caches: Sequence[CacheRecord],
    native_scope: Callable[[int, int, int], int],
) -> dict:
    """Return necessary scope/cache work; never return quality or adoption success."""
    require(baseline.model_family is loaded.model_family is binding.model_family,
            "MODEL_FAMILY_MISMATCH", "owner context, actual loader and binding")
    require(baseline.checkpoint.artifact_sha256 == subject.source_sha256,
            "SOURCE_ARTIFACT_MISMATCH", "complete source checkpoint")
    expected = baseline.candidate(subject.target_sha256)
    for name in CONTEXT_SHA_FIELDS:
        require(getattr(loaded, name) == getattr(expected, name),
                "CONTEXT_IDENTITY_MISMATCH", name)
    require(loaded.checkpoint == expected.checkpoint, "CHECKPOINT_IDENTITY_MISMATCH",
            "only the explicit owner component may change")
    require(binding.sha256 == baseline.dependency_binding_sha256,
            "DEPENDENCY_BINDING_MISMATCH", "canonical graph, names and maps")
    owner_expected = {
        "code_sha256": baseline.loader_code_sha256,
        "tensor_map_sha256": baseline.tensor_map_sha256,
        "data_manifest_sha256": baseline.data_manifest_sha256,
        "objective_sha256": baseline.objective_sha256,
        "dependency_manifest_sha256": baseline.dependency_binding_sha256,
    }
    require(dict(subject.identity) == owner_expected, "OWNER_CONTEXT_MISMATCH",
            "owner's five commitments must match the context contract")
    require(type(claims) in (list, tuple) and 1 <= len(claims) <= 64
            and all(type(c) is str for c in claims) and len(set(claims)) == len(claims),
            "CLAIM_SET", "explicit unique claims required")
    unknown_tensors = sorted(set(subject.edited_tensors) - set(binding.parameter_nodes))
    require(not unknown_tensors, "UNBOUND_PARAMETER", ",".join(unknown_tensors))
    unknown_claims = sorted(set(claims) - set(binding.claim_nodes))
    require(not unknown_claims, "UNBOUND_CLAIM", ",".join(unknown_claims))
    require(type(caches) in (list, tuple) and len(caches) <= 4096
            and all(type(c) is CacheRecord for c in caches)
            and len({c.name for c in caches}) == len(caches),
            "CACHE_SET", "unique typed cache records")
    for cache in caches:
        require(cache.model_family is baseline.model_family, "CACHE_MODEL_MISMATCH", cache.name)
        require(cache.name in binding.cache_nodes, "UNBOUND_CACHE", cache.name)
    changed = sum(1 << n for n in {binding.parameter_nodes[t] for t in subject.edited_tensors})
    claimed = sum(1 << n for n in {binding.claim_nodes[c] for c in claims})
    result = native_scope(binding.graph, changed, claimed)
    require(type(result) is int and 0 <= result <= U64_MAX,
            "NATIVE_RESULT_TYPE", "uint64 result")
    require(result != INVALID, "NATIVE_INVALID_INPUT", "scope8 rejected masks")
    require(result & ~0xFFFF == 0, "NATIVE_RESULT_RESERVED", "only closure/missing bits")
    closure, missing = result & 0xFF, (result >> 8) & 0xFF
    mask = (1 << len(binding.nodes)) - 1
    require(closure & ~mask == 0 and closure & changed == changed
            and missing == (claimed & ~closure), "NATIVE_RESULT_CONTRACT",
            "bounded self-inclusive closure and exact missing-claim field")
    # This fixed-point check does not recompute transitive closure. Minimality
    # relies on the separately qualified, SHA-pinned native implementation.
    for node in range(len(binding.nodes)):
        if closure & (1 << node):
            require(((binding.graph >> (8 * node)) & mask & ~closure) == 0,
                    "NATIVE_RESULT_CONTRACT", "result must be closed under edges")
    decisions = []
    for cache in caches:
        if cache.behavior_semantic_sha256 != loaded.semantic_sha256:
            reuse, reason = False, "behavior_context_changed"
        elif cache.producer_checkpoint_sha256 == loaded.checkpoint.sha256:
            reuse, reason = True, "already_computed_for_candidate"
        elif cache.producer_checkpoint_sha256 != baseline.checkpoint.sha256:
            reuse, reason = False, "different_checkpoint"
        elif closure & (1 << binding.cache_nodes[cache.name]):
            reuse, reason = False, "edited_dependency"
        else:
            reuse, reason = True, "independent_of_this_edit"
        decisions.append({"cache": cache.name, "reuse": reuse, "reason": reason,
                          "payload_sha256": cache.payload_sha256})
    return {
        "schema": "hepta.weight.behavior-scope-plan.v1",
        "model_family": loaded.model_family.value,
        "dependency_binding_sha256": binding.sha256,
        "behavior_semantic_sha256": loaded.semantic_sha256,
        "source_checkpoint_sha256": baseline.checkpoint.sha256,
        "target_checkpoint_sha256": loaded.checkpoint.sha256,
        "graph_u64_decimal": binding.graph_u64_decimal,
        "changed_mask": changed, "claimed_mask": claimed, "closure_mask": closure,
        "missing_mask": missing,
        "unreachable_claims": [c for c in claims if missing & (1 << binding.claim_nodes[c])],
        "scope_admitted": missing == 0,
        "scope_is_necessary_only": True, "model_quality_proven": False,
        "production_eligible": False,
        "native_backend": getattr(native_scope, "backend", "unqualified_test_callable"),
        "native_kernel_sha256": getattr(native_scope, "kernel_sha256", None),
        "cache_decisions": decisions,
    }
