# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Separate current service-helper image identity from its retained semantics.

The old actor's frozen d3 image assertion remains in its original source. A
current construction uses an explicit image admission callback instead of that
one historical identity assertion. Every other assertion, refusal, timeout and
assembly edit remains byte-for-byte in the complete derived constructor.
Candidate qualification is private; ordinary construction requires a separately
source-bound image profile produced after all retained native gates pass.
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import types

import public_current_service_helper as helper

SELF = "scripts/public_current_service_helper_images.py"
ACTOR_LAYOUT = {"child": "host_health_probe_child", "admission": "ssh_request_admission",
                "core": "ssh_shared_owner", "io": "service_status_capture_io",
                "future": "ssh_capture_future"}
HELPER_LAYOUT = {name: "service_status_" + name for name in ("command", "controller", "observation")}
SOURCE_NAMES = {"native/" + name + ".hepta" for name in (*ACTOR_LAYOUT.values(), *HELPER_LAYOUT.values())}
CONSTRUCTION_INPUTS = {helper.RELATION, helper.ACTOR, helper.HELPER, helper.POLICY,
                       helper.OBSERVATION, *helper.COPIES, *helper.OTHER_INPUTS}
IDENTITY_BEFORE = '''        if "qualified_image" in expected:
            assert PIN(image) == expected["qualified_image"], name
'''
IDENTITY_AFTER = '''        image_admission(builder, name, source, manifest, expected)
'''
SCOPE = {"component": "linux-service-status-helper", "public_route_qualified": False,
         "generic_ssh_transport_qualified": False, "darwin_qualified": False,
         "whole_public_graph_current": False}

require, pin, read = helper.require, helper.pin, helper.read


def current_actor(root):
    """Derive only the explicit current-image admission, with a complete inverse."""
    original, proof = helper.derive(root, helper.ACTOR)
    changes = [{"before": "def construct(args, builder):\n",
                "after": "def construct(args, builder, image_admission):\n", "count": 1},
               {"before": IDENTITY_BEFORE, "after": IDENTITY_AFTER, "count": 1}]
    source = original
    for row in changes:
        require(source.count(row["before"]) == row["count"], "current image admission context differs")
        source = source.replace(row["before"], row["after"])
    inverse = source
    for row in reversed(changes):
        require(inverse.count(row["after"]) == row["count"], "current image admission inverse differs")
        inverse = inverse.replace(row["after"], row["before"])
    require(inverse == original, "whole actor image admission inverse differs")
    prior_asserts = helper.guard_nodes(original, ast.Assert)
    historical = helper.guard_nodes(IDENTITY_BEFORE.strip(), ast.Assert)
    require(len(historical) == 1 and prior_asserts.count(historical[0]) == 1,
            "exact historical image identity assertion differs")
    remaining = list(prior_asserts)
    remaining.remove(historical[0])
    require(remaining == helper.guard_nodes(source, ast.Assert)
            and helper.guard_nodes(original, ast.Raise) == helper.guard_nodes(source, ast.Raise),
            "current image admission changed an original semantic guard")
    module = types.ModuleType("_current_service_image_actor")
    module.__file__ = str(Path(root) / helper.ACTOR)
    exec(compile(source, module.__file__, "exec", dont_inherit=True), module.__dict__)
    return module, {"base": proof, "prior": pin(original.encode()), "current": pin(source.encode()),
        "changes": changes, "whole_original_source_inverse_exact": True,
        "historical_image_identity_assertions_replaced": 1,
        "historical_image_identity_assertions_executed_for_current": False,
        "all_other_assert_and_raise_nodes_exact": True}


def actual_member(compiler, source, manifest):
    """Check the real owner's registered compile, full loader and source custody."""
    from public_current_member_compiler import CurrentPublicCompiler
    require(type(compiler) is CurrentPublicCompiler, "actual current compiler required for helper image")
    compiler._recheck()
    source, manifest = Path(source).resolve(strict=True), Path(manifest).resolve(strict=True)
    require(source.is_relative_to(compiler.runtime), "helper image source is outside Runtime")
    name = source.relative_to(compiler.runtime).as_posix()
    require(name in SOURCE_NAMES and name in compiler.binding["sources"], "unknown current service helper source")
    require(str(manifest) in compiler.manifests, "helper image has no actual current compile")
    record = compiler.manifests[str(manifest)]
    # This applies the original complete source/image/sealing/capacity loader.
    loaded = compiler.open_module(manifest)
    require(loaded.metadata["buffer_profile"] == "history.v1"
            and record["source"] == pin(read(source)) == compiler.binding["sources"][name]
            and record["native_compilation_executed"] is True
            and record["compiler_dependency"] == compiler.identity
            and record["runtime_source"] == compiler.runtime_tuple,
            "current helper member source, compiler or capacity differs")
    return {"path": name, "source": record["source"], "image": record["image"],
            "manifest": record["public_manifest"], "compile_receipt": record["original_build_receipt"]}


def qualifications(rows):
    """Require the complete original service-only qualification domain."""
    require(set(rows) == {"policy", "observation", "actual"}, "complete helper qualifications required")
    policy, observation, actual = (rows[name] for name in ("policy", "observation", "actual"))
    require(policy.get("cases") == 328 and policy.get("exact") is True
            and policy.get("native_image_executed") is True and policy.get("semantic_fallback") is False,
            "all 328 original current helper policy cases must pass")
    require(observation.get("exact_original_observations") == 490 and observation.get("admission_controls") == 36
            and observation.get("passed") is True and observation.get("native_image_executed") is True
            and observation.get("semantic_python_fallback") is False
            and observation.get("original_sha256") == helper.REFERENCE_PIN["sha256"],
            "all original current helper observations and controls must pass")
    require(actual.get("original_differentials") == 12 and actual.get("invalid_requests") == 4
            and actual.get("all_exact_values") is True and actual.get("all_exact_canonical") is True
            and actual.get("actual_systemctl_executed") is True and actual.get("dynamic_capture") is True
            and actual.get("application_capture_byte_cap") is None
            and actual.get("native_image_executed") is True and actual.get("semantic_python_fallback") is False
            and actual.get("pins", {}).get("original") == helper.REFERENCE_PIN["sha256"],
            "all original current helper actual differentials must pass")
    for name in ("cancellation", "output_owner_closed"):
        row = actual.get(name, {})
        require(row.get("original_child_gone") is True and row.get("native_return") == 130,
                "current helper original child lifecycle differs: " + name)
    require(all(row.get("public_route_qualified") is False for row in rows.values()),
            "service helper evidence cannot claim the public route")
    return {"policy_cases": 328, "observation_cases": 490, "admission_controls": 36,
            "original_differentials": 12, "invalid_requests": 4,
            "cancellation_and_output_owner_close_reap": True,
            "original_native_qualification_bodies_executed": True,
            "original_stage_deadlines_seconds": [600, 600]}


def load_profile(root, compiler, name):
    """Admit a fixed source-bound profile, never a provisional candidate receipt."""
    root = Path(root).resolve(strict=True)
    require(type(name) is str and re.fullmatch(r"native/current_service_helper_[a-z0-9_]+\.json", name),
            "explicit named current service helper profile required")
    compiler._recheck()
    require({SELF, name, *CONSTRUCTION_INPUTS} <= compiler.binding["sources"].keys(),
            "complete current helper image profile inputs are not source-bound")
    raw = read(root / name)
    require(pin(raw) == compiler.binding["sources"][name]
            and pin(read(root / SELF)) == compiler.binding["sources"][SELF],
            "current helper image profile source differs")
    from public_current_member_compiler import unique
    profile = json.loads(raw, object_pairs_hook=unique)
    require(profile.get("schema") == "hepta.runtime.current-service-helper-image-profile.v1"
            and profile.get("scope") == SCOPE
            and profile.get("compiler") == {"source": compiler.expected_hepta, "image": pin(read(compiler.compiler))}
            and profile.get("image_admission_source") == pin(read(root / SELF)),
            "qualified current helper compiler or scope differs")
    inputs = {path: pin(read(root / path)) for path in CONSTRUCTION_INPUTS}
    require(profile.get("construction_inputs") == inputs
            and all(value == compiler.binding["sources"][path] for path, value in inputs.items()),
            "current helper original construction input differs")
    old, current = profile.get("original", {}), profile.get("current", {})
    require(old.get("helper") == helper.HELPER_PIN and set(old.get("images", {})) == SOURCE_NAMES
            and set(current.get("images", {})) == SOURCE_NAMES,
            "complete original and current helper image domains differ")
    for path in SOURCE_NAMES:
        require(old["images"][path]["source"] == current["images"][path]["source"] == inputs[path],
                "current helper source is different from its original qualification")
    require(profile.get("qualification") == qualifications(profile.get("qualification_results", {})),
            "complete current helper qualification summary differs")
    require(profile["qualification_results"]["actual"]["pins"]["helper"] == current["helper"]["sha256"],
            "qualified current executable differs from actual lifecycle evidence")
    return profile, {"path": name, **pin(raw)}


def admitted_callback(compiler, profile):
    def admit(builder, name, source, manifest, expected):
        require(builder is compiler and Path(source).stem == name,
                "current service image compiler or source name differs")
        row = actual_member(compiler, source, manifest)
        current = profile["current"]["images"][row["path"]]
        original = profile["original"]["images"][row["path"]]
        require(row["source"] == current["source"] and row["image"] == current["image"],
                "current service helper image differs from its qualified profile")
        if "qualified_image" in expected:
            require(expected["qualified_image"] == original["image"],
                    "historical service helper image identity changed")
        return row
    return admit
