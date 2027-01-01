"""One declaration for the explicit ordinary Darwin scalar execution mode.

The registry and catalog project this declaration. Actual owners use the same
limits; discovery alone issues neither a native image nor a lease.
"""
from __future__ import annotations

from copy import deepcopy

MODE = "macos-arm64-scalar-executable"
EXECUTION_PROFILE = "hepta.hia.macos-arm64-scalar-owned-execution.v1"
SLOT_PROFILE = "hepta.hia.scalar-slot.macos-arm64-executable.v1"
TOOL = "hia_scalar_slot"
CATALOG_FILE = "HIA_AGENT_MACOS_ARM64_SCALAR_TOOL_CATALOG.json"
CATALOG_CHECK_FILE = "HIA_AGENT_MACOS_ARM64_SCALAR_CONTRACT_SCHEMA_CHECK.json"
MAX_PREPARE_SECONDS = 60
MAX_PROOF_MS = 15000
MIN_PROOF_MS = 100
MAX_NATIVE_MS = 20000
NATIVE_CPU_SECONDS = 10
NATIVE_STACK_BYTES = 8 * 1024 * 1024
MAX_IMAGE_BYTES = 16 * 1024 * 1024
MAX_CASES = 1024
MAX_REPETITIONS = 16
MAX_INVOCATIONS = 4096
MIN_LIVE_GENERATIONS = 2
MAX_LIVE_GENERATIONS = 64
DEFAULT_LIVE_GENERATIONS = 8
MAX_GENERATION = (1 << 63) - 1
COMMON_TOOLS = ("hia_describe", "hia_artifact", "hia_read")
ACTIONS = ("install", "publish", "invoke", "rollback", "recover", "status")
SELECTION_ACTIONS = ("install", "publish", "rollback")


def declaration():
    from .hia_arm64_scalar import macos_arm64_scalar_object_profile
    from .hia_arm64_object_validation import PROFILE as object_proof
    from .hia_agent_assembly import assembly_language_profile
    producer = macos_arm64_scalar_object_profile()
    return {
        "schema": "hepta.hia.ordinary-execution-mode.v1",
        "execution_mode": MODE, "execution_profile": EXECUTION_PROFILE,
        "slot_profile": SLOT_PROFILE, "target": producer["target"],
        "host": {"system": "Darwin", "machine": "arm64"},
        "core_admission": "hepta.hia_program.verify_program",
        "assembly_admission": "hepta.hia_agent_assembly.assemble_program",
        "source_formats": ["core-json", *assembly_language_profile()["accepted_headers"]],
        "producer": producer,
        "proof": {"object_profile": object_proof,
                  "all_input_equivalence": "same finite wrapping Core model with identified Z3",
                  "object_model_refinement": True, "whole_isa_proved": False,
                  "final_image_proved": False, "execution_observations_are_per_call": True},
        "semantics": {"overflow": "explicit operation suffix; this producer admits wrapping only",
                      "effects": [], "ownership": "no Core resources or foreign pointers in this finite mode",
                      "implicit_language_or_effect_rewrite": False},
        "limits": {"prepare_seconds": MAX_PREPARE_SECONDS, "proof_ms": MAX_PROOF_MS,
                   "minimum_proof_ms": MIN_PROOF_MS, "native_ms": MAX_NATIVE_MS,
                   "native_cpu_seconds": NATIVE_CPU_SECONDS,
                   "native_stack_bytes": NATIVE_STACK_BYTES, "address_space_bytes": None,
                   "max_image_bytes": MAX_IMAGE_BYTES, "max_cases": MAX_CASES,
                   "max_repetitions": MAX_REPETITIONS, "max_invocations": MAX_INVOCATIONS,
                   "min_live_generations": MIN_LIVE_GENERATIONS,
                   "max_live_generations": MAX_LIVE_GENERATIONS,
                   "default_live_generations": DEFAULT_LIVE_GENERATIONS,
                   "max_generation": MAX_GENERATION},
        "agent": {"tool": TOOL, "actions": list(ACTIONS),
                  "selection_actions": list(SELECTION_ACTIONS),
                  "common_tools": list(COMMON_TOOLS),
                  "catalog_tools": [*COMMON_TOOLS, TOOL],
                  "catalog_resource": "docs/" + CATALOG_FILE,
                  "slots_per_service_root": 1,
                  "target_slot": "ordinary-scalar",
                  "selection_and_request_journal": "one AgentStore connection and one SQLite transaction",
                  "publish": "all-input equivalent generation, exact generation and epoch CAS",
                  "rollback": "immutable baseline generation zero only",
                  "status": "retained state observation; does not issue execution authority",
                  "recover": "fresh proof and exact rebuild; no old process lease restored",
                  "invoke": "one bounded native call under a real current-process lease",
                  "worker_external_leases": False,
                  "unknown_request": "observe the original key; never automatically re-execute"},
        "entrypoints": {"sdk": "HIAAgentService within macos_scalar_execution_scope",
                       "worker": "hia-agent-worker --execution-mode " + MODE,
                       "ordinary_library": "ScalarMultiversionRuntime.open_macos",
                       "mcp": "Requires a Runtime operator with the explicitly selected " + MODE +
                              " adapter; availability and per-call qualification are established by that Runtime"},
        "unsupported": ["Android ordinary execution", "Linux address-space guarantees",
                        "shared-library pointers", "Core resources and effects",
                        "arbitrary retained-generation rollback", "cross-process lease restoration",
                        "implicit optimization", "detached-descendant containment"],
        "registry_grants_execution": False,
    }


def tool_shapes(artifact, profile, digest, identifier, current, u64):
    """Generate the finite action contract from the same mode declaration."""
    cap = declaration()
    def obj(properties, required=None):
        return {"type": "object", "properties": properties,
                "required": list(properties) if required is None else required,
                "additionalProperties": False}
    common = {"catalog_sha256": digest, "request_key": identifier, "execution_profile": profile}
    prepare = {"type": "integer", "minimum": 1, "maximum": 1000 * MAX_PREPARE_SECONDS}
    source = {"program": artifact, "format": {"enum": cap["source_formats"]},
              "max_prepare_ms": prepare}
    fields = {
        "install": {**source, "max_live_generations": {"type": "integer",
                    "minimum": MIN_LIVE_GENERATIONS, "maximum": MAX_LIVE_GENERATIONS}},
        "publish": {**source, "expected_current": current},
        "invoke": {"expected_current": current, "max_prepare_ms": prepare,
                   "function": {"type": "string", "pattern": "^[A-Za-z_][A-Za-z_0-9]{0,127}$",
                                "not": {"pattern": "[^A-Za-z_0-9]"}},
                   "arguments": {"type": "array", "items": u64, "minItems": 0,
                                 "maxItems": cap["producer"]["max_parameters"]},
                   "timeout_ms": {"type": "integer", "minimum": 1, "maximum": MAX_NATIVE_MS}},
        "rollback": {"expected_current": current},
        "recover": {"max_prepare_ms": prepare},
        "status": {},
    }
    inputs = {"type": "object", "oneOf": [obj({**deepcopy(common), "action": {"const": name}, **deepcopy(fields[name])})
                       for name in ACTIONS]}
    def nullable(schema):
        return {"anyOf": [schema, {"type": "null"}]}
    result = obj({"execution_mode": {"const": MODE}, "action": {"enum": list(ACTIONS)},
                  "state": {"enum": ["uninstalled", "selected"]},
                  "current": nullable(current), "core_sha256": nullable(digest),
                  "image_sha256": nullable(digest), "receipt": nullable(artifact),
                  "native_result": nullable(u64), "native_termination_confirmed": {"type": "boolean"},
                  "selection_and_journal_atomic": {"const": True},
                  "external_lease_serialized": {"const": False}})
    return inputs, result
