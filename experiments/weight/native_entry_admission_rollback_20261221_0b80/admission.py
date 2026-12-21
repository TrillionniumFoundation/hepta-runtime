# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Strict research admission client. It grants no production or server authority."""
from __future__ import annotations
import json
import re
from fractions import Fraction

HEX = re.compile(r"[0-9a-f]{64}\Z")
DEC = re.compile(r"(0|[1-9][0-9]*)\Z")
RAT = re.compile(r"-?(0|[1-9][0-9]*)(/[1-9][0-9]*)?\Z")

def strict_loads(text):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key: " + key)
            result[key] = value
        return result
    def constant(value):
        raise ValueError("non-finite JSON constant: " + value)
    return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)

def assess(evidence, slot):
    try:
        return _assess(evidence, slot)
    except (KeyError, TypeError, ValueError, OverflowError):
        return {"schema": "hepta.wsp.admission-decision.v1", "eligible_for_review": False,
                "reasons": ["MALFORMED_RECORD"], "native_numerical_qualified": False,
                "scientific_quality_passed": False, "priced_net_benefit_established": False,
                "runtime_compatible": False, "production_admission": False,
                "server_authority_granted": False,
                "scope": "strict client-side research gate; no server authority"}

def _assess(evidence, slot):
    """Reject incomplete/misbound inputs; a positive result is review eligibility only."""
    reasons = set()
    flags = {"native_numerical_qualified": False,
             "scientific_quality_passed": False,
             "priced_net_benefit_established": False,
             "runtime_compatible": False}
    def fail(reason):
        reasons.add(reason)
        return False
    def shape(value, keys, schema, where):
        if not isinstance(value, dict) or set(value) != set(keys):
            return fail(where + "_SHAPE")
        if value.get("schema") != schema:
            return fail(where + "_SCHEMA")
        return True
    def digest(value, where):
        return isinstance(value, str) and bool(HEX.fullmatch(value)) or fail(where + "_DIGEST")
    def generation(value, where):
        return (isinstance(value, str) and len(value) <= 20 and
                bool(DEC.fullmatch(value)) and int(value) <= 2**64-1) or fail(where + "_GENERATION")
    def fraction(value, where):
        if not isinstance(value, str) or len(value) > 4096 or not RAT.fullmatch(value):
            fail(where + "_FRACTION")
            return None
        q = Fraction(value)
        if str(q) != value:
            fail(where + "_NONCANONICAL_FRACTION")
            return None
        return q
    def count(value, where):
        return type(value) is int and 0 <= value <= 10**9 or fail(where + "_COUNT")
    def finish():
        return {"schema": "hepta.wsp.admission-decision.v1",
                "eligible_for_review": not reasons, "reasons": sorted(reasons), **flags,
                "production_admission": False, "server_authority_granted": False,
                "scope": "strict client-side research gate; evidence authenticity and server enforcement are separate"}
    if not shape(slot, ["schema", "generation", "epoch", "parent_sha256", "candidate_sha256",
                        "accepted_core_schemas", "accepted_abis"], "hepta.wsp.review-slot.v1", "SLOT"):
        return finish()
    if not shape(evidence, ["schema", "generation", "epoch", "subject", "numerical", "science", "ndu"],
                 "hepta.wsp.admission-evidence.v1", "EVIDENCE"):
        return finish()
    generation(slot["generation"], "SLOT")
    generation(evidence["generation"], "EVIDENCE")
    if evidence["generation"] != slot["generation"]:
        fail("STALE_GENERATION")
    if not isinstance(slot["epoch"], str) or not slot["epoch"] or evidence["epoch"] != slot["epoch"]:
        fail("EPOCH_MISMATCH")
    for key in ["accepted_core_schemas", "accepted_abis"]:
        v = slot[key]
        if not isinstance(v, list) or not v or any(not isinstance(x, str) or not x for x in v):
            fail("SLOT_" + key.upper())
    digest(slot["parent_sha256"], "SLOT_PARENT")
    digest(slot["candidate_sha256"], "SLOT_CANDIDATE")
    subject = evidence["subject"]
    if not isinstance(subject, dict) or set(subject) != {"candidate_sha256", "parent_sha256", "kind", "core_schema", "abi"}:
        fail("SUBJECT_SHAPE")
        return finish()
    for key in ["parent_sha256", "candidate_sha256"]:
        digest(subject[key], "SUBJECT_" + key.upper())
        if subject[key] != slot[key]:
            fail(key.upper() + "_MISMATCH")
    if subject["kind"] not in ["program", "tensor"]:
        fail("SUBJECT_KIND")
    supported_core = isinstance(slot["accepted_core_schemas"], list) and subject["core_schema"] in slot["accepted_core_schemas"]
    supported_abi = isinstance(slot["accepted_abis"], list) and subject["abi"] in slot["accepted_abis"]
    if not supported_core:
        fail("CORE_SCHEMA_UNSUPPORTED")
    if not supported_abi:
        fail("ENTRY_ABI_UNSUPPORTED")
    flags["runtime_compatible"] = bool(supported_core and supported_abi)
    def bound(row, keys, schema, where):
        before = set(reasons)
        ok = shape(row, keys, schema, where)
        if not ok:
            return False
        for key in ["candidate_sha256", "parent_sha256"]:
            if row[key] != subject[key]:
                fail(where + "_" + key.upper() + "_MISMATCH")
        digest(row["result_sha256"], where + "_RESULT")
        return before == reasons
    n = evidence["numerical"]
    nok = bound(n, ["schema", "candidate_sha256", "parent_sha256", "result_sha256",
                    "scientific_result_sha256", "passed", "native_execution_observed"],
                "hepta.wsp.numerical-qualification.v1", "NUMERICAL")
    if isinstance(n, dict):
        if n.get("passed") is not True:
            fail("NUMERICAL_FAILED")
            nok = False
        if n.get("native_execution_observed") is not True:
            fail("NATIVE_EXECUTION_UNOBSERVED")
            nok = False
        if not digest(n.get("scientific_result_sha256"), "NUMERICAL_SCIENCE_BINDING"):
            nok = False
    flags["native_numerical_qualified"] = nok
    s = evidence["science"]
    sok = bound(s, ["schema", "candidate_sha256", "parent_sha256", "result_sha256", "protocol_sha256",
                    "worlds", "states", "all_outcomes_retained", "laws"],
                "hepta.wsp.scientific-quality.v1", "SCIENCE")
    if sok:
        before = set(reasons)
        digest(s["protocol_sha256"], "SCIENCE_PROTOCOL")
        if not count(s["worlds"], "WORLDS") or s["worlds"] == 0:
            fail("NO_WORLDS")
        if not count(s["states"], "STATES") or s["states"] < s["worlds"]:
            fail("STATES_INVALID")
        if s["all_outcomes_retained"] is not True:
            fail("OUTCOMES_INCOMPLETE")
        if not isinstance(n, dict) or n.get("scientific_result_sha256") != s["result_sha256"]:
            fail("NUMERICAL_SCIENCE_BINDING_MISMATCH")
        laws = s["laws"]
        if not isinstance(laws, dict) or set(laws) != {"independent", "learned"}:
            fail("DUAL_LAW_INCOMPLETE")
        else:
            for name in ["independent", "learned"]:
                law = laws[name]
                fields = {"negative_roots", "positive_roots", "zero_roots", "negative_states", "positive_states",
                          "mean_root_delta_exact"}
                if not isinstance(law, dict) or set(law) != fields:
                    fail(name.upper() + "_SHAPE")
                    continue
                valid_counts = all([count(law[k], name.upper() + "_" + k.upper())
                                    for k in fields - {"mean_root_delta_exact"}])
                if not valid_counts:
                    continue
                if sum(law[k] for k in ["negative_roots", "positive_roots", "zero_roots"]) != s["worlds"]:
                    fail(name.upper() + "_ROOT_ACCOUNTING")
                if law["negative_states"] + law["positive_states"] > s["states"]:
                    fail(name.upper() + "_STATE_ACCOUNTING")
                if law["negative_roots"] or law["negative_states"]:
                    fail(name.upper() + "_REGRESSION")
                if not law["positive_roots"]:
                    fail(name.upper() + "_NO_POSITIVE_ROOT")
                q = fraction(law["mean_root_delta_exact"], name.upper() + "_MEAN")
                if q is None or q <= 0:
                    fail(name.upper() + "_NONPOSITIVE_MEAN")
        sok = before == reasons
    flags["scientific_quality_passed"] = sok
    d = evidence["ndu"]
    dok = shape(d, ["schema", "candidate_sha256", "scientific_result_sha256", "pricing_complete",
                     "net_gain_exact", "cost_receipt_sha256"], "hepta.wsp.ndu-review.v1", "NDU")
    if dok:
        before = set(reasons)
        if d["candidate_sha256"] != subject["candidate_sha256"]:
            fail("NDU_CANDIDATE_MISMATCH")
        if not isinstance(s, dict) or d["scientific_result_sha256"] != s.get("result_sha256"):
            fail("NDU_SCIENCE_BINDING_MISMATCH")
        if d["pricing_complete"] is not True:
            fail("NDU_UNPRICED")
        else:
            digest(d["cost_receipt_sha256"], "NDU_COST_RECEIPT")
            q = fraction(d["net_gain_exact"], "NDU_NET_GAIN")
            if q is None or q <= 0:
                fail("NDU_NONPOSITIVE_NET_GAIN")
        dok = before == reasons
    flags["priced_net_benefit_established"] = dok
    return finish()

