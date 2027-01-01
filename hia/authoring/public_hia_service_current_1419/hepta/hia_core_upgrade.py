"""Explicit, reverified adapters for the historical HIA wire formats.

The old primitive bulk-v2 and nominal-v2 producers shared a wire spelling.
Neither a version label nor a receipt authenticates a producer. The caller
must select one adapter; its entire source grammar, operations and resource
flow are checked before conversion, then the selected primitive result is
checked. The legacy nominal import retains its v6 target; explicit primitive
upgrades to v6/v7 retain the operational payload and reverify both versions.
No adapter accepts HSIR, raw Resource IR, or unverified external evidence.
"""
from __future__ import annotations

from hashlib import sha256

from .hia_program import (
    HIAProgramRejected, SCHEMA, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4,
    SCHEMA_V5, SCHEMA_V6, VerifiedProgram, _decode, _keys, verify_program,
)
from .hia_schema import (
    COMPOSITE_SCHEMA, LEGACY_COMPOSITE_PROFILE, LEGACY_COMPOSITE_SCHEMA,
    PROFILE_V2, profile_for_schema,
)


_SAFE_UPGRADE_SOURCES = frozenset({SCHEMA, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6})


def upgrade_core_to_v6(document: object, *, legacy_profile: str | None = None
                       ) -> tuple[VerifiedProgram, dict]:
    """Map only identical, reverified operational SSA to canonical v6.

    The program is standalone and source-free: no SHA, author string, or
    self-asserted validation field is evidence of producer identity or safety.
    A primitive legacy-v2 caller must select PROFILE_V2 explicitly. A nominal
    legacy-v2 document instead requires import_legacy_composite_v2. Selecting
    the profile never skips verification or enables a newer instruction.
    """
    source = verify_program(document)
    old = source.as_dict()
    schema = old["schema"]
    if legacy_profile is not None and (schema != SCHEMA_V2 or legacy_profile != PROFILE_V2):
        raise HIAProgramRejected("legacy profile does not match this adapter/source",
                                 "E_HIA_VERSION_COLLISION")
    if schema == SCHEMA_V2 and legacy_profile != PROFILE_V2:
        raise HIAProgramRejected(
            "v2 has incompatible historical producer semantics; explicit adapter required",
            "E_HIA_VERSION_COLLISION",
        )
    if schema not in _SAFE_UPGRADE_SOURCES and schema != SCHEMA_V2:
        raise HIAProgramRejected("not an admitted HIA Core family", "E_HIA_UPGRADE")
    if schema == SCHEMA_V6:
        upgraded = source
    else:
        equivalent = dict(old)
        equivalent["schema"] = SCHEMA_V6
        upgraded = verify_program(equivalent)
    after = upgraded.as_dict()
    expected = dict(old)
    expected["schema"] = SCHEMA_V6
    if after != expected:
        raise HIAProgramRejected("upgrade changed operations/CFG/effects", "E_HIA_UPGRADE")
    report = {
        "schema": "hepta.hia.core-upgrade.v1", "ok": True,
        "source_schema": schema, "target_schema": SCHEMA_V6,
        "source_input_schema": source.normalization_report["input_schema"],
        "source_input_sha256": source.input_sha256,
        "source_profile": profile_for_schema(schema),
        "target_profile": profile_for_schema(SCHEMA_V6),
        "selected_legacy_profile": legacy_profile,
        "source_program_sha256": source.sha256,
        "target_program_sha256": upgraded.sha256,
        "source_functions": len(old["functions"]),
        "claims": {
            "source_hia_program_reverified": True,
            "target_hia_program_reverified": True,
            "operational_payload_unchanged_excluding_schema": True,
            "legacy_v2_wire_ambiguity_resolved": schema == SCHEMA_V2 and legacy_profile == PROFILE_V2,
            "producer_source_authenticated": False,
            "source_to_core_refinement_proved": False,
            "llvm_backend_refinement_proved": False,
            "whole_language_soundness_proved": False,
        },
    }
    return upgraded, report


def upgrade_core_to_v7(document: object, *, legacy_profile: str | None = None
                       ) -> tuple[VerifiedProgram, dict]:
    """Explicitly reverify an unchanged primitive program under the v7 grammar.

    Old programs cannot acquire chain types/opcodes before this conversion:
    source verification happens first.  The v6 adapter remains version-fixed.
    A canonical Core conversion does not rewrite the original nominal source.
    """
    from .hia_schema import SCHEMA_V7
    source = verify_program(document)
    old = source.as_dict()
    if old["schema"] == SCHEMA_V7:
        if legacy_profile is not None:
            raise HIAProgramRejected("legacy profile does not match v7", "E_HIA_VERSION_COLLISION")
        upgraded = source
    else:
        # Preserve the existing explicit selection rule for ambiguous old v2.
        upgrade_core_to_v6(source, legacy_profile=legacy_profile)
        equivalent = dict(old)
        equivalent["schema"] = SCHEMA_V7
        upgraded = verify_program(equivalent)
    expected = dict(old)
    expected["schema"] = SCHEMA_V7
    if upgraded.as_dict() != expected:
        raise HIAProgramRejected("upgrade changed operational payload", "E_HIA_UPGRADE")
    return upgraded, {
        "schema": "hepta.hia.core-upgrade.v2", "ok": True,
        "source_schema": old["schema"], "target_schema": SCHEMA_V7,
        "source_profile": profile_for_schema(old["schema"]),
        "target_profile": profile_for_schema(SCHEMA_V7),
        "source_input_schema": source.normalization_report["input_schema"],
        "source_input_sha256": source.input_sha256,
        "source_program_sha256": source.sha256, "target_program_sha256": upgraded.sha256,
        "selected_legacy_profile": legacy_profile,
        "claims": {"source_hia_program_reverified": True, "target_hia_program_reverified": True,
                   "operational_payload_unchanged_excluding_schema": True,
                   "original_nominal_source_rewritten": False,
                   "source_to_core_refinement_proved": False,
                   "llvm_backend_refinement_proved": False,
                   "whole_language_soundness_proved": False},
    }


def import_legacy_composite_v2(document: object) -> tuple[VerifiedProgram, dict]:
    """Explicitly import the historical finite nominal profile into composite v1.

    Old nominal programs had only primitive-v1 memory operations after
    expansion. Rechecking that old output first is essential: merely changing
    the wire name would silently let a legacy document gain v6 operations.
    The returned object retains the new unambiguous structured input and is
    re-elaborated/rechecked by all existing consumers. The legacy source hash
    in the report records provenance; it grants no execution authority.
    """
    from .hia_program_composite import elaborate_program

    source, source_bytes = _decode(document)
    _keys(source, {"schema", "module", "types", "functions"}, "legacy nominal program")
    if source["schema"] != LEGACY_COMPOSITE_SCHEMA:
        raise HIAProgramRejected("explicit nominal-v2 adapter requires nominal-v2 input",
                                 "E_HIA_VERSION_COLLISION")
    renamed = dict(source)
    renamed["schema"] = COMPOSITE_SCHEMA
    old_payload = elaborate_program(renamed, legacy=True)
    old_payload["schema"] = SCHEMA
    old_core = verify_program(old_payload)
    imported = verify_program(renamed)
    expected = old_core.as_dict()
    expected["schema"] = SCHEMA_V6
    if imported.as_dict() != expected:
        raise HIAProgramRejected("nominal adapter changed primitive operations/CFG/effects",
                                 "E_HIA_UPGRADE")
    return imported, {
        "schema": "hepta.hia.legacy-composite-import.v1", "ok": True,
        "source_schema": LEGACY_COMPOSITE_SCHEMA,
        "source_profile": LEGACY_COMPOSITE_PROFILE,
        "source_input_sha256": sha256(source_bytes).hexdigest(),
        "source_primitive_schema": SCHEMA,
        "source_primitive_sha256": old_core.sha256,
        "target_schema": COMPOSITE_SCHEMA,
        "target_input_sha256": imported.input_sha256,
        "target_core_schema": SCHEMA_V6,
        "target_core_sha256": imported.sha256,
        "claims": {
            "explicit_nominal_profile_selected": True,
            "legacy_v1_instruction_set_reverified": True,
            "nominal_resource_flow_reverified": True,
            "target_v6_core_reverified": True,
            "primitive_payload_unchanged_excluding_schema": True,
            "producer_source_authenticated": False,
            "whole_language_soundness_proved": False,
            "backend_refinement_proved": False,
        },
    }



_MIGRATION_BEHAVIOR_PROFILE = "hia.migration.scalar-straight-line.v1-v7.v1"
_MIGRATION_BEHAVIOR_TYPES = frozenset({
    "bool", "unit", "i8", "u8", "i16", "u16", "i32", "u32",
    "i64", "u64", "isize", "usize"})
_MIGRATION_BEHAVIOR_SCHEMAS = frozenset(
    "hepta.hia.program.v" + str(version) for version in range(1, 8))
_MIGRATION_BEHAVIOR_OPS = frozenset({
    "const", "select", "int.cast", "int.neg.checked",
    "bit.not", "bit.and", "bit.or", "bit.xor",
    "bool.not", "bool.and", "bool.or",
    *("compare." + name for name in ("eq", "ne", "lt", "le", "gt", "ge")),
    *("int." + name + "." + mode for name in ("add", "sub", "mul")
      for mode in ("wrap", "checked")),
    *("int." + name + ".checked" for name in ("div", "rem", "shl", "shr")),
})


def migration_behavior_declaration() -> dict:
    """A finite shared semantic model, not evidence for a particular input."""
    return {
        "schema": "hepta.hia.migration-behavior-profile.v1",
        "profile": _MIGRATION_BEHAVIOR_PROFILE,
        "source_core_schemas": sorted(_MIGRATION_BEHAVIOR_SCHEMAS),
        "target_core_schemas": ["hepta.hia.program.v6", "hepta.hia.program.v7"],
        "input": "independently reverified direct primitive Core; explicit legacy-v2 selection",
        "selection": "automatic bounded check after the explicitly selected original adapter",
        "function_shape": "one entry block, scalar parameters/results, ret terminator",
        "scalar_operations": sorted(_MIGRATION_BEHAVIOR_OPS),
        "value_types": ["bool", "unit", "i8", "u8", "i16", "u16",
                        "i32", "u32", "i64", "u64", "isize", "usize"],
        "allowed_declared_effects": ["trap"],
        "observables": ["ordered scalar return values",
                        "first arithmetic trap class and operation ordinal"],
        "trap_classes": {"1": "overflow, invalid shift, or checked cast",
                         "2": "division or remainder by zero"},
        "integer_model": "declared finite-width bit-vectors; usize/isize are 64-bit",
        "proof_method": "UNSAT counterexample query for every function and all scalar inputs",
        "preconditions": [],
        "limits": {"timeout_ms": 5000, "max_functions": 64,
                   "max_scalar_operations": 4096, "max_query_bytes": 2097152},
        "unsupported": ["resources or ownership transitions", "returned loans",
                        "calls", "branches or loops", "nominal expansion",
                        "Core v8/v9 migration", "machine or backend equivalence"],
        "trusted_components": ["Core admission", "existing scalar bit-vector encoder",
                               "Z3 4.15.4"],
        "behavior_equivalence_proved": False,
        "whole_language_soundness_proved": False,
        "backend_refinement_proved": False,
        "execution_authority_granted": False,
    }


_MODERN_MIGRATION_PROFILE = "hia.migration.resource-cfg.v8-to-v9.v1"


def modern_migration_behavior_declaration() -> dict:
    """One cross-version model; its availability is not a proof receipt."""
    from .hia_optimization import PURE, TARGETS
    from .hia_optimization_models import BARRIER_RULES, WORD_OPS, expected_new_native_profile
    from .hia_schema import SCHEMA_V8, SCHEMA_V9
    return {
        "schema": "hepta.hia.migration-behavior-profile.v1",
        "profile": _MODERN_MIGRATION_PROFILE,
        "source_core_schemas": [SCHEMA_V8], "target_core_schemas": [SCHEMA_V9],
        "input": "independently reverified direct primitive v8 and v9 Core",
        "selection": "explicit upgrade_core_v8_to_v9 adapter; no optimizer schema relabel",
        "function_shape": "identical interfaces, CFG, terminators and ordered resource/call barriers",
        "scalar_operations": sorted(PURE),
        "barrier_rules": {key: value for key, value in BARRIER_RULES.items() if key not in WORD_OPS},
        "observables": [
            "scalar values at each unchanged barrier and CFG edge",
            "first arithmetic trap class and operation ordinal within its block",
            "corresponding owners, byte contents, chains and allocation outcomes",
            "corresponding live loans, permissions, parents and formal return origins",
            "identical resource/call transitions and return/trap observations"],
        "proof_method": "shared closed v8/v9 transition relation and UNSAT scalar-segment counterexample queries",
        "integer_model": "original finite-width scalar encoder; usize/isize are 64-bit",
        "preconditions": [],
        "limits": {"timeout_ms": 5000, "max_functions": 64,
                   "max_scalar_operations": 4096, "max_total_operations_both_documents": 4096,
                   "max_obligations": 1024, "max_query_bytes": 2097152},
        "operation_budget_scope": "all operations in both complete documents, including barriers",
        "allocation_coupling": "the same admissible allocation outcome sequence and related resource states",
        "call_composition": "every actual callee body checked; original scalar DAG or closed resource profile",
        "unsupported": ["other version pairs", "nominal expansion",
                        "resource-operation rewrites", "changed effects or returned-loan contracts",
                        "new v9 word-memory instructions absent from the v8 source",
                        "termination, evaluator cost or general backend equivalence"],
        "trusted_components": ["canonical Core admission", "shared opcode contracts",
                               "existing closed resource/loan model", "existing scalar encoder",
                               "Z3 4.15.4"],
        "backend_support": {
            "scope": "actual declared native profile names; separate emitter and artifact admission required",
            "profiles": [
                {"target": target,
                 "source": expected_new_native_profile(SCHEMA_V8, target),
                 "target_profile": expected_new_native_profile(SCHEMA_V9, target)}
                for target in sorted(TARGETS)],
            "same_schema_optimization_after_migration": True,
            "migration_receipt_selects_machine_validation": False,
            "structural_relation_implies_machine_support": False,
            "backend_refinement_proved": False,
            "emission_or_loaded_bytes_qualified": False},
        "behavior_equivalence_proved": False,
        "whole_language_soundness_proved": False,
        "backend_refinement_proved": False,
        "execution_authority_granted": False,
    }


def upgrade_core_v8_to_v9(document: object, *, legacy_profile=None
                          ) -> tuple[VerifiedProgram, dict]:
    """Reverify one explicit v8 payload unchanged in the v9 grammar.

    This adapter issues no behavior proof. The public migration dispatcher
    separately checks the actual source and target with the finite relation.
    No v9 instruction, effect or returned-loan origin is added by conversion.
    """
    from .hia_schema import SCHEMA_V8, SCHEMA_V9
    source = verify_program(document)
    old = source.as_dict()
    if legacy_profile is not None:
        raise HIAProgramRejected("v8 to v9 does not accept a legacy profile",
                                 "E_HIA_VERSION_COLLISION")
    if (old["schema"] != SCHEMA_V8 or source.structured_bytes is not None
            or source.normalization_report["input_schema"] != SCHEMA_V8):
        raise HIAProgramRejected("this explicit adapter requires direct primitive v8 Core",
                                 "E_HIA_UPGRADE")
    expected = dict(old)
    expected["schema"] = SCHEMA_V9
    target = verify_program(expected)
    if target.as_dict() != expected:
        raise HIAProgramRejected("v8 to v9 changed operational payload", "E_HIA_UPGRADE")
    return target, {
        "schema": "hepta.hia.core-upgrade.v3", "ok": True,
        "source_schema": SCHEMA_V8, "target_schema": SCHEMA_V9,
        "source_profile": profile_for_schema(SCHEMA_V8),
        "target_profile": profile_for_schema(SCHEMA_V9),
        "source_input_schema": source.normalization_report["input_schema"],
        "source_input_sha256": source.input_sha256,
        "source_program_sha256": source.sha256, "target_program_sha256": target.sha256,
        "selected_legacy_profile": None,
        "claims": {"source_hia_program_reverified": True,
                   "target_hia_program_reverified": True,
                   "operational_payload_unchanged_excluding_schema": True,
                   "behavior_equivalence_proved": False,
                   "source_to_core_refinement_proved": False,
                   "llvm_backend_refinement_proved": False,
                   "whole_language_soundness_proved": False},
    }


def _verify_v8_to_v9_relation(original, revised, left, right, report, deadline,
                               finish, encoder):
    """Check actual admitted versions under one closed step relation.

    No VerifiedProgram is forged or relabeled for the same-schema optimizer.
    Exact resource/call barriers compose through related states; the original
    scalar encoder supplies universal obligations between those barriers.
    """
    from dataclasses import asdict
    import time
    from .hia_opcodes import OpcodeRejected, opcode_spec
    from .hia_optimization_models import resource_model
    from .hia_schema import PRIMITIVE_FEATURES, SCHEMA_V8, SCHEMA_V9

    report["profile"] = _MODERN_MIGRATION_PROFILE
    report["model"] = modern_migration_behavior_declaration()
    if (original.structured_bytes is not None or revised.structured_bytes is not None
            or original.normalization_report["input_schema"] != SCHEMA_V8
            or revised.normalization_report["input_schema"] != SCHEMA_V9):
        return finish("unknown", "v8 to v9 relation requires direct primitive inputs")
    if time.monotonic_ns() >= deadline:
        return finish("timeout", "verification deadline exhausted before modern model admission")
    if not 1 <= len(left["functions"]) == len(right["functions"]) <= 64:
        return finish("unknown", "finite function budget exceeded")
    count = sum(len(block["ops"]) for document in (left, right)
                for function in document["functions"] for block in function["blocks"])
    if count > 4096:
        return finish("unknown", "total operation budget over both documents exceeded")
    report["total_operations_both_documents"] = count

    def operational_skeleton(document):
        return {key: value for key, value in encoder._skeleton(document).items()
                if key != "schema"}

    if operational_skeleton(left) != operational_skeleton(right):
        return finish("rejected", "migration changed the CFG, terminators or ordered resource/call protocol")
    try:
        profiles = [encoder._optimization_core_profile(program)
                    for program in (original, revised)]
        if (profiles[0]["profile"] != profiles[1]["profile"]
                or profiles[0]["profile"] not in
                {encoder.SCALAR_CFG_PROFILE, encoder.RESOURCE_V89_PROFILE}):
            return finish("unknown", "actual structural profiles do not share a qualified relation")
        if not (PRIMITIVE_FEATURES[SCHEMA_V9] - PRIMITIVE_FEATURES[SCHEMA_V8]
                == {"fixed_width_byte_memory"}
                and PRIMITIVE_FEATURES[SCHEMA_V8] <= PRIMITIVE_FEATURES[SCHEMA_V9]
                and {"recursive_chain", "parameter_loan_returns"} <= PRIMITIVE_FEATURES[SCHEMA_V8]):
            return finish("unknown", "the reviewed v8 to v9 feature extension changed")
        used = sorted({operation["op"] for document in (left, right)
                       for function in document["functions"] for block in function["blocks"]
                       for operation in block["ops"]})
        contracts = {}
        for name in used:
            source_spec = opcode_spec(name, SCHEMA_V8)
            target_spec = opcode_spec(name, SCHEMA_V9)
            if asdict(source_spec) != asdict(target_spec):
                return finish("unknown", "shared opcode contract differs between actual versions: " + name)
            contracts[name] = asdict(source_spec)
        models = [resource_model(document, encoder.PURE) for document in (left, right)]
        if any(model["word_operations"] for model in models):
            return finish("unknown", "v9 word-memory operations cannot be acquired from a v8 source")
        common_models = [{key: value for key, value in model.items() if key != "core_schema"}
                         for model in models]
        if common_models[0] != common_models[1]:
            return finish("rejected", "resource or returned-loan transition contracts differ")
    except (OpcodeRejected, encoder.OptimizationRejected, ValueError, KeyError) as error:
        return finish("unknown", "the shared version transition model is unavailable: " + str(error))
    report["actual_structural_profiles"] = profiles
    report["shared_opcode_contracts"] = contracts
    report["resource_models"] = {"source": models[0], "target": models[1]}
    report["version_relation"] = {
        "source_schema": SCHEMA_V8, "target_schema": SCHEMA_V9,
        "common_runtime_features": sorted(PRIMITIVE_FEATURES[SCHEMA_V8]),
        "new_target_feature_unused": "fixed_width_byte_memory",
        "source_schema_relabelled_for_optimizer": False,
        "resource_state_coupling": common_models[0]["relation"],
        "cfg_and_resource_protocol_preserved": True,
        "returned_formal_origins_preserved": True,
        "resource_rewrites_proved": False, "termination_proved": False,
        "evaluator_tick_count_proved": False}
    if time.monotonic_ns() >= deadline:
        return finish("timeout", "verification deadline exhausted during modern model admission")
    try:
        import z3
    except ImportError:
        return finish("unknown", "optional pinned z3-solver is unavailable")
    if z3.get_version_string() != encoder.PINNED_Z3_VERSION:
        return finish("unknown", "SMT solver version differs from the qualified profile")
    try:
        report["checker_sha256"] = _migration_behavior_identity(encoder)
        report["solver"] = _migration_solver_identity(z3)
    except (OSError, encoder.OptimizationRejected) as error:
        return finish("unknown", "model or solver identity is unavailable: " + str(error))
    context = z3.Context()

    def indexed_segments(block):
        values = []
        for ordinal, operation in enumerate(block["ops"]):
            if operation["op"] in encoder.PURE:
                values.append((ordinal, operation))
            else:
                yield values, (ordinal, operation)
                values = []
        yield values, None

    for function_index, (lf, rf) in enumerate(zip(left["functions"], right["functions"])):
        for block_index, (lb, rb) in enumerate(zip(lf["blocks"], rf["blocks"])):
            inputs = {parameter["name"]: encoder._fresh(
                z3, f"migration.f{function_index}.b{block_index}.input:{parameter['name']}",
                parameter["type"], context)
                for parameter in lb["params"] if parameter["type"] in encoder.SCALARS}
            le, re = encoder._Encoder(z3, inputs, context), encoder._Encoder(z3, inputs, context)
            left_segments, right_segments = list(indexed_segments(lb)), list(indexed_segments(rb))
            if len(left_segments) != len(right_segments):
                return finish("rejected", "resource segment inventory differs")
            for segment_index, ((ls, source_barrier), (rs, target_barrier)) in enumerate(
                    zip(left_segments, right_segments)):
                if len(report["obligations"]) >= 1024:
                    return finish("unknown", "finite proof-obligation budget exceeded")
                if time.monotonic_ns() >= deadline:
                    return finish("timeout", "verification deadline exhausted before segment encoding")
                if ((source_barrier is None) != (target_barrier is None)
                        or source_barrier is not None and source_barrier != target_barrier):
                    return finish("rejected", "resource barrier or its trap ordinal changed")
                barrier = None if source_barrier is None else source_barrier[1]
                sites = []
                try:
                    for symbolic, operations in ((le, ls), (re, rs)):
                        site = z3.IntVal(-1, ctx=context)
                        for ordinal, operation in operations:
                            before = symbolic.trap
                            symbolic.operation(operation)
                            site = z3.If(z3.And(before == 0, symbolic.trap != 0), ordinal, site)
                            if time.monotonic_ns() >= deadline:
                                return finish("timeout", "verification deadline exhausted during segment encoding")
                        sites.append(site)
                    observed = barrier["args"] if barrier is not None else encoder._term_names(lb["term"])
                    differences = []
                    for name in observed:
                        if name not in le.env and name not in re.env:
                            continue
                        if (name not in le.env or name not in re.env
                                or le.env[name][1] != re.env[name][1]):
                            return finish("unknown", "scalar effect operand correspondence is unavailable")
                        differences.append(le.env[name][0] != re.env[name][0])
                    differing_values = z3.Or(*differences) if differences else z3.BoolVal(False, ctx=context)
                    mismatch = z3.Or(
                        le.trap != re.trap,
                        z3.And(le.trap != 0, re.trap != 0, sites[0] != sites[1]),
                        z3.And(le.trap == 0, re.trap == 0, differing_values))
                    solver = z3.Solver(ctx=context)
                    solver.add(mismatch)
                    query = solver.to_smt2()
                    if len(query.encode()) > 2097152:
                        return finish("unknown", "finite symbolic query budget exceeded")
                    remaining = (deadline - time.monotonic_ns()) // 1_000_000
                    if remaining <= 0:
                        return finish("timeout", "verification deadline exhausted before solving")
                    solver.set(timeout=int(remaining))
                    outcome = solver.check()
                    row = {"function": lf["name"], "block": lb["id"], "segment": segment_index,
                           "observed": list(observed), "result": str(outcome),
                           "smt2": query, "smt2_sha256": sha256(query.encode()).hexdigest(),
                           "all_related_block_inputs": True,
                           "source_barrier_ordinal": None if source_barrier is None else source_barrier[0],
                           "target_barrier_ordinal": None if target_barrier is None else target_barrier[0]}
                    report["obligations"].append(row)
                    if time.monotonic_ns() >= deadline:
                        return finish("timeout", "verification deadline exhausted while solving")
                    if outcome == z3.sat:
                        model = solver.model()
                        row["counterexample"] = {str(key): str(model[key]) for key in model.decls()}
                        row["trap_outcomes"] = {
                            "source": str(model.eval(le.trap, model_completion=True)),
                            "target": str(model.eval(re.trap, model_completion=True)),
                            "source_operation": str(model.eval(sites[0], model_completion=True)),
                            "target_operation": str(model.eval(sites[1], model_completion=True))}
                        return finish("rejected", "a scalar/effect/first-trap counterexample exists in the shared model")
                    if outcome != z3.unsat:
                        row["reason_unknown"] = solver.reason_unknown()
                        return finish("timeout" if "timeout" in row["reason_unknown"] else "unknown",
                                      "solver did not establish the shared version relation")
                except (KeyError, ValueError, encoder.OptimizationRejected, z3.Z3Exception) as error:
                    return finish("unknown", "modern scalar encoding is unavailable: " + str(error))
                # The admitted barrier is identical, receives equal scalars
                # and related resources, and applies the same closed rule.
                # A successful scalar output is shared symbolically; resource
                # roots, contents and loan provenance remain coupled by that
                # rule. A resource trap stops both sides at this same site.
                le.trap = re.trap = z3.IntVal(0, ctx=context)
                if barrier is not None:
                    for output in barrier["out"]:
                        if output["type"] in encoder.SCALARS:
                            shared = encoder._fresh(
                                z3, f"migration.f{function_index}.b{block_index}.effect:{segment_index}:{output['name']}",
                                output["type"], context)
                            le.env[output["name"]] = re.env[output["name"]] = shared
    try:
        if (_migration_behavior_identity(encoder) != report["checker_sha256"]
                or _migration_solver_identity(z3) != report["solver"]):
            return finish("unknown", "model source or solver changed during verification")
    except (OSError, encoder.OptimizationRejected) as error:
        return finish("unknown", "model identity changed: " + str(error))
    if time.monotonic_ns() >= deadline:
        return finish("timeout", "verification deadline exhausted during final identity closure")
    return finish("verified", "shared v8/v9 resource transition relation and all scalar/first-trap queries established")


def _migration_solver_library(path):
    """Read the loaded solver library without importing an emission backend."""
    import os
    import stat
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 64 * 1024 * 1024:
        raise ValueError("solver library must be a bounded ordinary nonempty file")
    key = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    # Keep the existing artifact reader's descriptor/path race checks and
    # nonblocking open. This identity path must not import an LLVM backend.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC |
                 getattr(os, "O_NOFOLLOW", 0))
    try:
        with os.fdopen(fd, "rb", closefd=False) as stream:
            if key(os.fstat(fd)) != key(before):
                raise ValueError("solver library changed before reading")
            data = stream.read(before.st_size + 1)
            if len(data) != before.st_size or key(os.fstat(fd)) != key(before):
                raise ValueError("solver library changed during reading")
    finally:
        os.close(fd)
    if key(path.lstat()) != key(before):
        raise ValueError("solver library pathname changed during reading")
    return data


def _migration_solver_identity(z3):
    """Identify the actual ctypes library used by the pinned Python binding.

    This is a narrow qualified binding layout, not a search for any similarly
    named installed library. Unsupported binding layouts cannot grant admission.
    """
    from pathlib import Path
    from .hia_optimization import OptimizationRejected
    try:
        function = z3.z3core.Z3_get_version.__defaults__[0].f
        libraries = [v for v in function._objects.values() if hasattr(v, "_name")]
        if len(libraries) != 1:
            raise ValueError("ambiguous loaded SMT library")
        library = Path(libraries[0]._name).resolve(strict=True)
        package = Path(z3.__file__).parent
        bindings = sha256()
        for path in sorted(package.glob("*.py")):
            bindings.update(path.name.encode() + b"\0" + path.read_bytes() + b"\0")
        return {"name": "Z3", "version": z3.get_version_string(),
                "binding_sha256": bindings.hexdigest(), "library_path": str(library),
                "library_sha256": sha256(_migration_solver_library(library)).hexdigest()}
    except (AttributeError, IndexError, TypeError, OSError, ValueError) as exc:
        raise OptimizationRejected("E_HIA_OPT_SOLVER_IDENTITY: " + str(exc)) from exc


def _migration_behavior_identity(encoder) -> str:
    from pathlib import Path
    # This binds reviewed source bytes, not a claim that bytes attest loaded code.
    value = sha256()
    value.update(Path(__file__).read_bytes())
    value.update(b"\0" + encoder.checker_identity().encode())
    return value.hexdigest()


def verify_migration_behavior(source_document: object, target_document: object, *,
                              legacy_profile=None, timeout_ms=5000) -> dict:
    """Check a finite cross-version Core relation without authorizing migration.

    Both actual versions are admitted before applying a shared scalar model.
    No schema is relabeled to bypass the existing same-schema optimizer. The
    caller still needs an original explicit migration adapter and its receipt.
    Historical inputs use the original one-block scalar model. Direct v8 to
    v9 inputs may use the separate closed CFG/resource relation; unlisted
    version pairs and transition models remain unknown.
    """
    import json
    import time
    from . import hia_optimization as encoder

    require_hosted_migration()
    started = time.monotonic_ns()
    report = {
        "schema": "hepta.hia.migration-behavior-verification.v1",
        "profile": _MIGRATION_BEHAVIOR_PROFILE, "status": "unknown",
        "behavior_equivalence_proved": False,
        "source_reverified": False, "target_reverified": False,
        "model": migration_behavior_declaration(), "preconditions": [],
        "obligations": [], "policy": {"timeout_ms": timeout_ms},
        "claims": {"whole_language_soundness_proved": False,
                   "backend_refinement_proved": False,
                   "native_execution_qualified": False,
                   "execution_authority_granted": False,
                   "adapter_selection_or_admission_granted": False},
    }

    def finish(status, reason):
        report.update(status=status, reason=reason,
                      behavior_equivalence_proved=status == "verified")
        raw = json.dumps(report, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, allow_nan=False).encode()
        report["verification_sha256"] = sha256(raw).hexdigest()
        return report

    if type(timeout_ms) is not int or not 0 <= timeout_ms <= 5000:
        report["policy"] = {"timeout_ms": None}
        return finish("rejected", "timeout must be a built-in integer in [0, 5000]")
    if legacy_profile is not None and type(legacy_profile) is not str:
        return finish("rejected", "legacy profile must be an explicit built-in string")
    deadline = started + timeout_ms * 1_000_000
    try:
        source_raw, _ = _migration_input_bytes(source_document)
        target_raw, _ = _migration_input_bytes(target_document)
        original = verify_program(source_raw)
        report["source_reverified"] = True
        revised = verify_program(target_raw)
        report["target_reverified"] = True
    except (HIAProgramRejected, ValueError) as error:
        return finish("rejected", "Core admission failed: " + str(error))
    left, right = original.as_dict(), revised.as_dict()
    report["source"] = {
        "input_sha256": sha256(source_raw).hexdigest(),
        "input_schema": original.normalization_report["input_schema"],
        "core_sha256": original.sha256, "core_schema": left["schema"]}
    report["target"] = {
        "input_sha256": sha256(target_raw).hexdigest(),
        "input_schema": revised.normalization_report["input_schema"],
        "core_sha256": revised.sha256, "core_schema": right["schema"]}
    report["operational_payload_unchanged_excluding_schema"] = (
        {k: v for k, v in left.items() if k != "schema"} ==
        {k: v for k, v in right.items() if k != "schema"})
    if ((left["schema"] == SCHEMA_V2 and legacy_profile != PROFILE_V2) or
            (legacy_profile is not None and
             (left["schema"] != SCHEMA_V2 or legacy_profile != PROFILE_V2))):
        return finish("rejected", "ambiguous or mismatched explicit legacy-v2 selection")

    def contract(document):
        return {"headers": {k: v for k, v in document.items()
                            if k not in {"schema", "functions"}}, "functions": [
            {key: function.get(key) for key in
             ("name", "params", "returns", "effects", "return_loans")}
            for function in document["functions"]]}

    if contract(left) != contract(right):
        return finish("rejected", "function, ownership, effects, or returned-loan contract differs")
    if (left["schema"], right["schema"]) == ("hepta.hia.program.v8", "hepta.hia.program.v9"):
        return _verify_v8_to_v9_relation(
            original, revised, left, right, report, deadline, finish, encoder)
    if (left["schema"] not in _MIGRATION_BEHAVIOR_SCHEMAS or
            right["schema"] not in {"hepta.hia.program.v6", "hepta.hia.program.v7"} or
            int(left["schema"].rsplit("v", 1)[1]) >
            int(right["schema"].rsplit("v", 1)[1])):
        return finish("unknown", "version pair is outside the finite migration model")
    if (original.normalization_report["input_schema"] != left["schema"] or
            revised.normalization_report["input_schema"] != right["schema"]):
        return finish("unknown", "nominal expansion is outside the direct primitive model")
    functions = left["functions"]
    if not 1 <= len(functions) <= 64:
        return finish("unknown", "finite function budget exceeded")
    count = 0
    for document in (left, right):
        for function in document["functions"]:
            if (any(p["type"] not in _MIGRATION_BEHAVIOR_TYPES for p in function["params"])
                    or any(t not in _MIGRATION_BEHAVIOR_TYPES for t in function["returns"])
                    or any(e != "trap" for e in function["effects"])
                    or function.get("return_loans") is not None):
                return finish("unknown", "resources, ownership, effects or returned loans are outside the model")
            if len(function["blocks"]) != 1:
                return finish("unknown", "branches and loops are outside the one-block model")
            block = function["blocks"][0]
            if (block["id"] != function["entry"] or
                    block["params"] != function["params"] or block["term"]["op"] != "ret"):
                return finish("unknown", "entry binding or terminator is outside the one-block model")
            for operation in block["ops"]:
                if (operation["op"] not in _MIGRATION_BEHAVIOR_OPS or
                        len(operation["out"]) != 1 or
                        operation["out"][0]["type"] not in _MIGRATION_BEHAVIOR_TYPES):
                    return finish("unknown", "operation is outside the closed scalar model")
                count += 1
    if count > 4096:
        return finish("unknown", "finite scalar operation budget exceeded")
    if time.monotonic_ns() >= deadline:
        return finish("timeout", "verification deadline exhausted before solving")

    try:
        import z3
    except ImportError:
        return finish("unknown", "optional pinned Z3 solver is unavailable")
    if z3.get_version_string() != encoder.PINNED_Z3_VERSION:
        return finish("unknown", "solver version differs from the finite model")
    try:
        report["checker_sha256"] = _migration_behavior_identity(encoder)
        report["solver"] = _migration_solver_identity(z3)
    except (OSError, encoder.OptimizationRejected) as error:
        return finish("unknown", "model identity is unavailable: " + str(error))
    context = z3.Context()
    for number, (source_function, target_function) in enumerate(
            zip(left["functions"], right["functions"])):
        remaining = (deadline - time.monotonic_ns()) // 1_000_000
        if remaining <= 0:
            return finish("timeout", "verification deadline exhausted before encoding")
        inputs = {parameter["name"]: encoder._fresh(
            z3, f"migration.f{number}.argument{position}", parameter["type"], context)
            for position, parameter in enumerate(source_function["params"])}
        source_encoder, target_encoder = (
            encoder._Encoder(z3, inputs, context), encoder._Encoder(z3, inputs, context))
        sites = []
        try:
            for symbolic, function in ((source_encoder, source_function),
                                       (target_encoder, target_function)):
                site = z3.IntVal(-1, ctx=context)
                for index, operation in enumerate(function["blocks"][0]["ops"]):
                    previous_trap = symbolic.trap
                    symbolic.operation(operation)
                    site = z3.If(z3.And(previous_trap == 0, symbolic.trap != 0), index, site)
                    if time.monotonic_ns() >= deadline:
                        return finish("timeout", "verification deadline exhausted during encoding")
                sites.append(site)
            outputs = []
            for source_name, target_name in zip(
                    source_function["blocks"][0]["term"]["values"],
                    target_function["blocks"][0]["term"]["values"]):
                source_value, source_type = source_encoder.env[source_name]
                target_value, target_type = target_encoder.env[target_name]
                if source_type != target_type:
                    return finish("rejected", "return value types differ in the scalar model")
                outputs.append(source_value != target_value)
            different_values = z3.Or(*outputs) if outputs else z3.BoolVal(False, ctx=context)
            mismatch = z3.Or(
                source_encoder.trap != target_encoder.trap,
                z3.And(source_encoder.trap != 0, target_encoder.trap != 0, sites[0] != sites[1]),
                z3.And(source_encoder.trap == 0, target_encoder.trap == 0, different_values))
            solver = z3.Solver(ctx=context)
            solver.add(mismatch)
            query = solver.to_smt2()
            if len(query.encode()) > 2097152:
                return finish("unknown", "finite symbolic query budget exceeded")
            remaining = (deadline - time.monotonic_ns()) // 1_000_000
            if remaining <= 0:
                return finish("timeout", "verification deadline exhausted before solving")
            solver.set(timeout=int(remaining))
            outcome = solver.check()
            row = {"function": source_function["name"], "result": str(outcome),
                   "smt2": query, "smt2_sha256": sha256(query.encode()).hexdigest(),
                   "all_scalar_inputs": True,
                   "source_operations": len(source_function["blocks"][0]["ops"]),
                   "target_operations": len(target_function["blocks"][0]["ops"])}
            report["obligations"].append(row)
            if time.monotonic_ns() >= deadline:
                return finish("timeout", "verification deadline exhausted while solving")
            if outcome == z3.sat:
                model = solver.model()
                row["counterexample"] = {
                    parameter["name"]: {"type": parameter["type"],
                        "value": str(model.eval(inputs[parameter["name"]][0], model_completion=True))}
                    for parameter in source_function["params"]}
                row["trap_outcomes"] = {
                    "source": str(model.eval(source_encoder.trap, model_completion=True)),
                    "target": str(model.eval(target_encoder.trap, model_completion=True)),
                    "source_operation": str(model.eval(sites[0], model_completion=True)),
                    "target_operation": str(model.eval(sites[1], model_completion=True))}
                return finish("rejected", "a scalar return or first-trap counterexample exists")
            if outcome != z3.unsat:
                row["reason_unknown"] = solver.reason_unknown()
                return finish("timeout" if "timeout" in row["reason_unknown"] else "unknown",
                              "solver did not establish the finite relation")
        except (KeyError, ValueError, encoder.OptimizationRejected, z3.Z3Exception) as error:
            return finish("unknown", "scalar encoding is unavailable: " + str(error))
    try:
        if (_migration_behavior_identity(encoder) != report["checker_sha256"] or
                _migration_solver_identity(z3) != report["solver"]):
            return finish("unknown", "model source or solver changed during verification")
    except (OSError, encoder.OptimizationRejected) as error:
        return finish("unknown", "model identity changed: " + str(error))
    if time.monotonic_ns() >= deadline:
        return finish("timeout", "verification deadline exhausted during final identity closure")
    return finish("verified", "all function return/first-trap counterexample queries are UNSAT")


def _migration_implementations():
    """The closed adapter/target table used by discovery and every new entry."""
    from .hia_schema import SCHEMA_V7, SCHEMA_V8, SCHEMA_V9
    common = sorted(_SAFE_UPGRADE_SOURCES | {SCHEMA_V2})
    return (
        (upgrade_core_to_v6, SCHEMA_V6, common, [None, PROFILE_V2]),
        (upgrade_core_to_v7, SCHEMA_V7, sorted(set(common) | {SCHEMA_V7}), [None, PROFILE_V2]),
        (import_legacy_composite_v2, SCHEMA_V6, [SCHEMA], [None]),
        (upgrade_core_v8_to_v9, SCHEMA_V9, [SCHEMA_V8], [None]),
    )


def migration_declaration() -> dict:
    """Detached availability, grammar and relation metadata; never a receipt."""
    behavior = migration_behavior_declaration()
    modern = modern_migration_behavior_declaration()
    description = (
        "Explicit hosted migration through a reverified adapter. Finite behavior profile "
        + behavior["profile"] + ": " + behavior["function_shape"] + ". Verification requires "
        + behavior["proof_method"] + " and compares " + "; ".join(behavior["observables"])
        + ". Unsupported or inconclusive checks remain unknown: "
        + "; ".join(behavior["unsupported"])
        + ". The separate explicit v8-to-v9 profile " + modern["profile"]
        + " checks " + modern["function_shape"] + " using " + modern["proof_method"]
        + ". Its unsupported domains remain unknown: " + "; ".join(modern["unsupported"])
        + ". A declaration is not a proof receipt and grants no backend or execution authority."
    )
    rows = []
    for function, target, sources, profiles in _migration_implementations():
        nominal = function is import_legacy_composite_v2
        modern_adapter = function is upgrade_core_v8_to_v9
        rows.append({
            "adapter": function.__name__,
            "target_core_schema": target,
            "target_core_profile": profile_for_schema(target),
            "source_core_schemas": list(sources),
            "source_input": (
                "direct primitive v8 Core; both exact versions and the unchanged operational payload are reverified"
                if modern_adapter else
                "explicit historical nominal-v2; its original primitive-v1 expansion is reverified"
                if nominal else
                "verified primitive input or unambiguous current composite input whose canonical Core is in source_core_schemas"
            ),
            "legacy_profiles": list(profiles),
            "ambiguous_primitive_v2_requires": None if nominal or modern_adapter else PROFILE_V2,
            "adapter_source_profile": LEGACY_COMPOSITE_PROFILE if nominal else None,
            "adapter_relation": (
                "primitive_payload_unchanged_excluding_schema" if nominal
                else "operational_payload_unchanged_excluding_schema"
            ),
            "source_mapping": {
                "supported": not nominal,
                "source_format": "direct primitive Core JSON in original UTF-8 bytes",
                "nominal_expansion_origins_supported": False,
            },
            "behavior_equivalence_proved": False,
            "finite_behavior_profile": (None if nominal else _MODERN_MIGRATION_PROFILE
                                        if modern_adapter else _MIGRATION_BEHAVIOR_PROFILE),
        })
    return {
        "schema": "hepta.hia.explicit-migration-declaration.v1",
        "adapters": rows,
        "selection": {
            "adapter_required": True, "target_core_schema_required": True,
            "legacy_profile_default": None, "implicit_adapter_selection": False,
            "input_digest": "SHA256 of submitted UTF-8 bytes, or detached canonical JSON for object inputs",
            "adapter_input_digest": "the original adapter receipt retains its separate normalized input digest",
        },
        "source_mapping": {
            "option": "source_map", "default": False, "input_schema": {"type": "boolean"},
            "map_schema": "hepta.hia.migration-source-map.v1",
            "index_schema": "hepta.hia.migration-source-map-index.v1",
            "source_and_target_position_arenas": "independently bound original UTF-8 and canonical Core JSON",
            "schema_token_origin": "explicit adapter target; not an unchanged source token",
            "scope": "existing primitive structural locations with identical subtrees excluding the schema",
            "full_json_token_coverage": False, "mapping_grants_admission": False,
            "original_wire_required": True, "nominal_expansion_origins_supported": False,
        },
        "entrypoints": {
            "sdk": {"supported": True, "function": "hepta.hia_core_api.migrate_core",
                    "implementation": "hosted-reference"},
            "cli": {"supported": True, "action": "migrate",
                    "command": ["hia", "migrate", "INPUT", "--adapter", "ADAPTER",
                                "--target-core-schema", "SCHEMA"],
                    "help_command": ["hia", "migrate", "--help"],
                    "description": description,
                    "optional_arguments": ["--legacy-profile", "--output", "--source-map"],
                    "implementation": "hosted-reference"},
            "mcp": {"supported": True, "tool": "hia_candidate", "change_kind": "migrate",
                    "implementation": "hosted-reference",
                    "operator_selected_native_or_producer_modes_supported": False},
            "native_cli": {"supported": False, "fallback": False,
                           "original_action_grammar_unchanged": True},
        },
        "behavior_relation": behavior,
        "behavior_relations": [behavior, modern],
        "guarantees": {
            "source_and_target_reverified": True,
            "relation": "the selected original adapter's retained receipt, checked independently of target admission",
            "behavior_relation": "bounded scalar and explicit v8-to-v9 resource models; unsupported inputs remain unknown",
            "schema_header_relabel_is_migration": False,
            "context_supplies_overflow_effects_ownership_or_release": False,
            "original_nominal_input_rewritten": False,
            "registry_grants_admission": False, "registry_grants_execution": False,
        },
        "unsupported": [
            "automatic adapter inference for the historical v2 collision",
            "upgrades to Core v8, v9 sources/downgrades, and unlisted target pairs",
            "native CLI migration and selected native/producer Worker migration",
            "machine-code, backend or whole-language equivalence from target admission",
            "exact migration origins for nominal expansion or object-only inputs without original wire",
        ],
        "self_hosting_remaining": {
            "responsibility": "explicit migration dispatch, original adapters and result publication",
            "owner": "hosted Python",
            "native_migration_implemented": False,
            "native_migration_qualified": False,
        },
    }


def migration_change_schemas(artifact_schema: dict) -> list[dict]:
    """Project the same closed selections into the existing candidate tool."""
    from copy import deepcopy
    schemas = []
    for row in migration_declaration()["adapters"]:
        profiles = [value for value in row["legacy_profiles"] if value is not None]
        legacy = ({"anyOf": [{"type": "string", "enum": profiles}, {"type": "null"}]}
                  if profiles else {"type": "null"})
        schemas.append({
            "type": "object",
            "properties": {
                "kind": {"const": "migrate"},
                "adapter": {"const": row["adapter"]},
                "source": deepcopy(artifact_schema),
                "target_core_schema": {"const": row["target_core_schema"]},
                "legacy_profile": legacy,
                "source_map": deepcopy(migration_declaration()["source_mapping"]["input_schema"]),
            },
            "required": ["kind", "adapter", "source", "target_core_schema"],
            "additionalProperties": False,
        })
    return schemas


def select_migration(*, adapter, target_core_schema, legacy_profile=None) -> dict:
    """Validate explicit selectors before parsing, publishing or executing input."""
    if type(adapter) is not str or type(target_core_schema) is not str:
        raise HIAProgramRejected("explicit migration adapter and target are required",
                                 "E_HIA_MIGRATION_SELECTION")
    rows = [row for row in migration_declaration()["adapters"] if row["adapter"] == adapter]
    if len(rows) != 1 or rows[0]["target_core_schema"] != target_core_schema:
        raise HIAProgramRejected("unsupported migration adapter/target pair",
                                 "E_HIA_MIGRATION_SELECTION")
    if (legacy_profile is not None and type(legacy_profile) is not str
            or legacy_profile not in rows[0]["legacy_profiles"]):
        raise HIAProgramRejected("legacy profile does not match the selected adapter",
                                 "E_HIA_VERSION_COLLISION")
    return rows[0]


def require_hosted_migration() -> None:
    """An unsupported selected owner is a refusal, never a hosted fallback."""
    from .hia_scalar_call_execution_scope import (
        require_reference_selection, selected_scalar_call_execution,
    )
    from .hia_macos_scalar_scope import selected_macos_scalar_execution
    from . import hia_macos_scalar_scope as macos_scope
    try:
        if macos_scope._SELECTED.get() is not None:
            raise ValueError("a macOS execution owner is already selected")
        require_reference_selection()
        if selected_scalar_call_execution() is not None or selected_macos_scalar_execution() is not None:
            raise ValueError("an execution owner is already selected")
    except ValueError as error:
        raise HIAProgramRejected("migration requires the explicit hosted reference entry",
                                 "E_HIA_MIGRATION_PROFILE") from error


def _migration_input_bytes(document: object) -> tuple[bytes, str]:
    """Freeze one bounded input before the original adapter sees it."""
    from .hia_program import MAX_BYTES, _bounded_input_utf8_bytes
    if type(document) is bytes:
        if len(document) > MAX_BYTES:
            raise HIAProgramRejected("program exceeds byte budget", "E_HIA_LIMIT")
        return document, "submitted-utf8"
    if type(document) is str:
        try:
            _bounded_input_utf8_bytes(document)
            return document.encode("utf-8"), "submitted-utf8"
        except UnicodeError as error:
            raise HIAProgramRejected("invalid/deep UTF-8 JSON", "E_HIA_FORMAT") from error
    # A mutable object has no submitted wire. Capture the original verifier's
    # bounded detached canonical representation exactly once and pass those
    # same immutable bytes to the unchanged adapter.
    _, raw = _decode(document)
    return raw, "detached-canonical-json"


def migrate_program(document: object, *, adapter, target_core_schema,
                    legacy_profile=None, source_map=False,
                    source_name="<memory>") -> tuple[VerifiedProgram, dict]:
    """Dispatch an original adapter; optionally map only unchanged primitive locations."""
    selected = select_migration(adapter=adapter, target_core_schema=target_core_schema,
                                legacy_profile=legacy_profile)
    require_hosted_migration()
    if type(source_map) is not bool:
        raise HIAProgramRejected("source_map must be an explicit boolean",
                                 "E_HIA_MIGRATION_SELECTION")
    raw, representation = _migration_input_bytes(document)
    if source_map and (representation != "submitted-utf8"
                       or not selected["source_mapping"]["supported"]):
        raise HIAProgramRejected("exact migration spans require original primitive JSON bytes",
                                 "E_HIA_MIGRATION_MAP_UNSUPPORTED")
    function = next(function for function, _, _, _ in _migration_implementations()
                    if function.__name__ == adapter)
    if function is import_legacy_composite_v2:
        program, receipt = function(raw)
        source_core_schema = receipt["source_primitive_schema"]
        source_core_sha256 = receipt["source_primitive_sha256"]
    else:
        program, receipt = function(raw, legacy_profile=legacy_profile)
        source_core_schema = receipt["source_schema"]
        source_core_sha256 = receipt["source_program_sha256"]
    if program.as_dict()["schema"] != target_core_schema:
        raise HIAProgramRejected("adapter result differs from the explicit target",
                                 "E_HIA_MIGRATION_SELECTION")
    if function is import_legacy_composite_v2:
        behavior = {
            "schema": "hepta.hia.migration-behavior-verification.v1",
            "profile": _MIGRATION_BEHAVIOR_PROFILE, "status": "unknown",
            "behavior_equivalence_proved": False,
            "reason": "nominal expansion is outside the direct primitive model",
            "source_reverified": True, "target_reverified": True,
            "source_input_sha256": sha256(raw).hexdigest(),
            "source_core_sha256": source_core_sha256,
            "target_core_sha256": program.sha256,
            "claims": {"whole_language_soundness_proved": False,
                       "backend_refinement_proved": False,
                       "native_execution_qualified": False,
                       "execution_authority_granted": False,
                       "adapter_selection_or_admission_granted": False},
        }
    else:
        behavior = verify_migration_behavior(
            raw, program.canonical_bytes, legacy_profile=legacy_profile)
        if behavior["status"] == "rejected":
            raise HIAProgramRejected(
                "the original adapter failed its finite behavior relation: " + behavior["reason"],
                "E_HIA_MIGRATION_BEHAVIOR")
    report = {
        "schema": "hepta.hia.explicit-migration.v1", "ok": True,
        "selection": {"adapter": adapter, "target_core_schema": target_core_schema,
                      "legacy_profile": legacy_profile},
        "source": {
            "input_schema": receipt.get("source_input_schema", receipt["source_schema"]),
            "input_sha256": sha256(raw).hexdigest(),
            "input_representation": representation,
            "adapter_source_input_sha256": receipt["source_input_sha256"],
            "adapter_source_profile": receipt["source_profile"],
            "canonical_core_schema": source_core_schema,
            "canonical_core_sha256": source_core_sha256,
        },
        "target": {
            "core_schema": target_core_schema, "core_profile": profile_for_schema(target_core_schema),
            "core_sha256": program.sha256,
            "retained_input_schema": program.normalization_report["input_schema"],
            "retained_input_sha256": program.input_sha256,
        },
        "admission": {"source_reverified": True, "target_reverified": True,
                      "verifier": "hepta.hia_program.verify_program"},
        "adapter_relation": {"status": "checked_by_original_adapter", "receipt": receipt},
        "behavior_relation": behavior,
        "claims": {"execution_authority_granted": False, "installation_qualified": False,
                   "backend_refinement_proved": False, "whole_language_soundness_proved": False},
    }
    if source_map:
        from .hia_core_json_source_map import mapping_for_migrated_core
        mapping = mapping_for_migrated_core(program, raw, source_name,
            adapter=adapter, target_core_schema=target_core_schema,
            legacy_profile=legacy_profile, adapter_receipt=receipt)
        report["selection"]["source_map"] = True
        report["source_map"] = mapping
    return program, report
