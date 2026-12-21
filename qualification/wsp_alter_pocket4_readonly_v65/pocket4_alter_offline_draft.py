"""SOURCE_ONLY offline ALTER-style A-side mapping for the observed Pocket4 bytes.

Not executed or numerically qualified. This callable has no model, network,
filesystem output, owner mutation or publication path. It accepts a frozen
external contract and saved moments; it never obtains missing moments itself.
The host must separately qualify the collector receipts, strict RN environment,
BLAS/LAPACK build and bounded execution. Hash equality is not that qualification.

Only the pretrained-zero update anchor is implemented. A trained-parent anchor,
cross-input target, hard guard constraints or rank-changing edit is rejected.
"""
import json
import math
import warnings
from pocket4_layout import (BASE_ID, CHILD_SHA, PARENT_SHA, TRADER_COMMIT,
    LAYA_COMMON_BLOB, SPECS, read_observed_adapter, replace_selected_A,
    require, sha, unique)


def _hex64(text, *, positive=False):
    require(type(text) is str and len(text) <= 32, "frozen finite F64 hex scalar")
    value = float.fromhex(text)
    require(math.isfinite(value) and (value > 0 if positive else value >= 0), "scalar domain")
    return value


def _digest(text):
    return type(text) is str and len(text) == 64 and all(c in "0123456789abcdef" for c in text)


def prepare_mapping(adapter_bytes, contract_bytes, expected_contract_sha256, moment_blobs):
    """One map per listed module; return (new adapter bytes, full mapped A words, receipt).

    moment_blobs maps frozen logical names to raw row-major little-endian F64 C.
    All file/role/provenance checks finish before numerical-library import.
    The external contract is still UNBOUND in this source delivery.
    """
    require(type(contract_bytes) is bytes and len(contract_bytes) <= 65536
            and _digest(expected_contract_sha256) and sha(contract_bytes) == expected_contract_sha256,
            "externally frozen complete contract bytes")
    c = json.loads(contract_bytes, object_pairs_hook=unique)
    require(c.get("schema") == "pocket4.alter.offline-ridge.v1"
            and c.get("state") == "FROZEN_ONE_MAPPING", "new independently admitted mapping contract")
    require(c.get("anchor") == "PRETRAINED_ZERO_UPDATE_ON_FROZEN_INPUTS"
            and c.get("regularizer") == "EFFECTIVE_UPDATE_FROBENIUS_ZERO", "unsupported anchor/regularizer")
    require(c.get("child_adapter_sha256") == CHILD_SHA and c.get("parent_adapter_sha256") == PARENT_SHA
            and c.get("base_id") == BASE_ID and c.get("heptatrader_commit") == TRADER_COMMIT
            and c.get("laya_common_git_blob") == LAYA_COMMON_BLOB, "fixed model/source identities")
    modules = c.get("modules")
    require(modules in (["act_head.2"], ["act_head.2", "scorer.1", "scorer.3"]), "one declared module scope")
    require(c.get("output_store") == "F32_A_ONLY_ORIGINAL_HEADER_AND_B_BYTES"
            and c.get("mu_rule") in ("FROZEN_ABSOLUTE", "GUARD_TRACE_TIMES_FIXED_RELATIVE"), "operator profile")
    factor = read_observed_adapter(adapter_bytes)
    strength = _hex64(c["strength_hex64"])
    if c["mu_rule"] == "GUARD_TRACE_TIMES_FIXED_RELATIVE":
        relative_mu = _hex64(c["mu_relative_hex64"], positive=True)
    else:
        require(set(c["mu_absolute_hex64"]) == set(modules), "all fixed ridges")
    expected_blob_names = set()
    records = c.get("moments", {})
    require(set(records) == {"new", "guard"}, "two separately declared data roles")
    for role in ("new", "guard"):
        require(set(records[role]) == set(modules), "complete moment modules per role")
        for module in modules:
            record = records[role][module]
            d = SPECS[module]["factor_input"]
            name = record["logical_name"]
            require(name not in expected_blob_names and type(name) is str, "unique moment object")
            expected_blob_names.add(name)
            raw = moment_blobs[name]
            require(type(raw) is bytes and len(raw) == 8*d*d
                    and record["shape"] == [d, d] and record["dtype"] == "<f8"
                    and record["sha256"] == sha(raw), "complete raw second moment")
            require(type(record["count"]) is int and 0 < record["count"] <= c["max_module_samples"]
                    and record["statistic"] == "UN_CENTERED_E_X_XT", "count/raw second semantics")
            require(record["source_adapter_sha256"] == CHILD_SHA
                    and record["source_base_id"] == BASE_ID
                    and record["tap_module"] == module
                    and record["feature_dimension"] == d, "actual input tap identity")
            for key in ("ordered_sample_keys_sha256", "dataset_payload_sha256", "capture_receipt_sha256",
                        "capture_source_sha256", "moment_producer_sha256", "numeric_profile_sha256"):
                require(_digest(record[key]), "missing separately qualified provenance pin: " + key)
    require(set(moment_blobs) == expected_blob_names, "no undeclared moments")
    require(type(c["max_module_samples"]) is int and c["max_module_samples"] > 0, "finite data budget")

    # These imports and every arithmetic statement below remain unexecuted.
    import numpy as np
    import scipy
    import scipy.linalg as la
    require(c["numpy_version"] == np.__version__ and c["scipy_version"] == scipy.__version__, "frozen library versions")
    replacements, mapped_words, detail = {}, {}, {}
    for module in modules:
        spec = SPECS[module]
        d, r = spec["factor_input"], spec["rank"]
        a = np.frombuffer(factor["model." + module + ".A"]["raw"], dtype="<f4").astype(np.float64).reshape(r, d)
        matrices = {}
        for role in ("new", "guard"):
            record = records[role][module]
            value = np.frombuffer(moment_blobs[record["logical_name"]], dtype="<f8").reshape(d, d).copy()
            require(np.isfinite(value).all() and np.array_equal(value, value.T), "finite exactly symmetric supplied C")
            matrices[role] = value
        cn, cg = matrices["new"], matrices["guard"]
        ridge = (_hex64(c["mu_absolute_hex64"][module], positive=True)
                 if c["mu_rule"] == "FROZEN_ABSOLUTE" else relative_mu * np.trace(cg) / d)
        require(math.isfinite(float(ridge)) and ridge > 0, "positive finite ridge; no silent zero-energy fallback")
        with np.errstate(over="raise", invalid="raise", divide="raise"):
            system = cn + strength * cg + ridge * np.eye(d)
            rhs = (a @ cn).T
            require(np.isfinite(system).all() and np.isfinite(rhs).all(), "finite mapped system")
            # Same algebra and parenthesization as recipe_fs, without its VLA-specific branches.
            # Actual bit equality requires a separately fixed LAPACK/thread/FP profile.
            with warnings.catch_warnings(record=True) as emitted:
                warnings.simplefilter("always")
                mapped = la.solve(system, rhs, assume_a="pos").T
            require(not emitted, "solver warning: refuse without adaptive regularization: "
                    + "; ".join(type(w.message).__name__ + ": " + str(w.message) for w in emitted))
            require(mapped.shape == (r, d) and np.isfinite(mapped).all(), "finite same-rank mapped A")
            stored = mapped.astype("<f4")  # exactly one F32 conversion per selected A array
            require(np.isfinite(stored).all(), "F32 overflow refusal")
        replacements[module] = stored.tobytes(order="C")
        mapped_words[module] = mapped.astype("<f8", copy=False).tobytes(order="C")
        detail[module] = {"dimension": d, "rank": r, "ridge_hex64": float(ridge).hex(),
                          "A64_sha256": sha(mapped_words[module]), "A32_sha256": sha(replacements[module]),
                          "solver_calls": 1, "rhs_gemm_calls": 1, "stored_f32_words": r*d}
    output = replace_selected_A(adapter_bytes, replacements)
    receipt = {"schema": "pocket4.alter.offline-candidate-receipt.v1", "contract_sha256": sha(contract_bytes),
               "source_adapter_sha256": CHILD_SHA, "output_adapter_sha256": sha(output), "bytes": len(output),
               "modules": detail, "B_and_nonselected_words_unchanged": True,
               "solver_calls": len(modules), "model_forwards": 0, "gradient_steps": 0,
               "trained_parent_preservation_proved": False, "whole_network_preservation_proved": False,
               "NDU_accepted": False, "production_eligible": False,
               "numerical_profile_must_be_qualified_by_outer_runner": True}
    return output, mapped_words, receipt
