#!/usr/bin/env python3
"""Extract already-recorded calibration aggregates; no calibrator/model execution."""
import argparse
import hashlib
import json
from pathlib import Path

SOURCE_SHA256 = "4e394fc98e2cce78629ca38f024b403f9fbcf236f5c521167a1dd6861e0ca6a9"
SOURCE_BYTES = 219353


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", required=True)
    ap.add_argument("--output", required=True)
    args = ap.parse_args()
    raw = Path(args.source).read_bytes()
    if len(raw) != SOURCE_BYTES or hashlib.sha256(raw).hexdigest() != SOURCE_SHA256:
        raise ValueError("ORIGINAL_CANDIDATE_MANIFEST_IDENTITY_MISMATCH")
    original = json.loads(raw)
    calibration = original["price_calibration"]
    measurement = original["price_calibration_training_measurement"]
    if not (calibration["training_rows"] == measurement["rows"] == 32
            and calibration["calibration_is_train_only"] is True
            and measurement["training_only"] is True
            and measurement["held_out"] is False
            and calibration["additional_independent_training_rows"] == 0
            and measurement["additional_independent_rows"] == 0):
        raise ValueError("ORIGINAL_SCOPE_MISMATCH")
    result = {
        "schema": "wsp.price.phaseA.original-calibration-context.v1",
        "evidence_kind": "READ_ONLY_EXTRACTION_OF_PREVIOUSLY_SAVED_MEASUREMENT",
        "source": {"name": "candidate_manifest.private.json", "bytes": SOURCE_BYTES,
                   "sha256": SOURCE_SHA256},
        "source_fields": ["price_calibration", "price_calibration_training_measurement"],
        "recorded_calibration": {key: calibration[key] for key in (
            "schema", "adapter_sha256", "profile_id", "training_rows", "model_weight",
            "model_weight_max", "calibration_is_train_only",
            "additional_independent_training_rows", "future_value_proven",
            "model_or_trading_authority", "fit_spec")},
        "recorded_training_measurement": measurement,
        "new_calibrator_fits": 0,
        "new_calibrator_evaluations": 0,
        "new_model_forward_calls": 0,
        "phaseA_measurement_scope": "RAW_HEAD_LOGITS_AND_RAW_HEAD_ARGMAX",
        "calibrated_metrics_recomputed_in_phaseA": False,
        "verified_live_incumbent_or_deployment_claim": False,
        "limitations": [
            "The recorded calibration and prior were fitted and measured on the same 32 training rows.",
            "The raw Phase A CPU result is not the recorded calibrated output metric.",
            "This extraction preserves old measurements and adds no fresh/generalization evidence.",
            "The ideal shared-readout argmax bound does not bound calibrated probabilities or their decisions."
        ]
    }
    output = Path(args.output)
    with output.open("x", encoding="utf-8") as handle:
        json.dump(result, handle, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)
        handle.write("\n")
    print(json.dumps({"output_bytes": output.stat().st_size,
                      "output_sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
                      "new_model_calls": 0, "new_calibration_calls": 0}))


if __name__ == "__main__":
    main()
