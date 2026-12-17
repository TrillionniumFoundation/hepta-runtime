"""Retain software integration evidence; these policies are synthetic fixtures."""
import argparse
import json
from pathlib import Path

from paired_ndu import Campaign, NativeGate
from test_paired_ndu import evaluator, spec


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--native-build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    expected_sha256 = json.loads((args.native_build / "qualification.json").read_text())["build_receipt"]["artifact_sha256"]
    native = NativeGate(args.native_build / "ndu_gate.so", args.native_build / "qualification.json",
                        expected_sha256=expected_sha256)
    campaign = Campaign.create(args.output / "campaign", spec(), b"0", evaluator)
    rows = []
    for label, candidate in (("gain", b"0.8"), ("noop", b"0"), ("harm", b"-0.8")):
        receipt = campaign.run(label, candidate, evaluator, native_gate=native)
        assert receipt["statistical_gate_passed"] == (label == "gain")
        assert receipt["native_gate_checked"] is True
        assert receipt["production_eligible"] is False
        assert receipt == campaign.run(label, candidate, evaluator, native_gate=native)
        rows.append(receipt)
    summary = {"schema": "hepta.weight.ndu-campaign-software-check.v1", "ok": True,
               "fixtures": "synthetic scalar policies with common random episode shocks",
               "real_checkpoint_or_financial_quality": False,
               "receipts": rows, "native_artifact_sha256": native.sha256}
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"ok": True, "native_checked_campaigns": len(rows),
                      "pass_reject_reject": [r["statistical_gate_passed"] for r in rows]}))


if __name__ == "__main__":
    main()
