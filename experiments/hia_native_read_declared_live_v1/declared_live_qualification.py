"""Declared Native Read live driver using the original qualification loop."""
from __future__ import annotations
import argparse
from pathlib import Path
import sys
import time

sys.dont_write_bytecode = True
HERE = Path(__file__).absolute().parent
CANONICAL = HERE.parent / "hia_native_read_core826_live_v1"
sys.path.insert(0, str(CANONICAL))
sys.path.insert(0, str(HERE))
import qualify_live_read as original
import live_read_protocol as p
import declared_live_input_contract as contract
import declared_live_selection as selection

DECLARED_DRIVERS = ("declared_live_input_contract.py", "live_input_common.py",
    "declared_live_selection.py", "declared_live_qualification.py",
    "prepare_declared_live_plan.py", "run_declared_live_read.py")

def driver_paths():
    p.require(Path(original.__file__).absolute() == CANONICAL / "qualify_live_read.py"
              and Path(p.__file__).absolute() == CANONICAL / "live_read_protocol.py"
              and Path(contract.__file__).absolute() == HERE / "declared_live_input_contract.py"
              and Path(selection.__file__).absolute() == HERE / "declared_live_selection.py",
              "explicit canonical and declared driver origins differ")
    return {**original.driver_paths(), **{name: HERE / name for name in DECLARED_DRIVERS}}

def validate_plan(plan):
    fields = {"schema", "scope", "qualification_seconds", "cleanup_seconds", "runtime_binary",
        "runtime_source", "business_core", "helper_core", "local_inputs", "remote_inputs",
        "driver_sources", "runtime_gate", "source_controls_do_not_authorize_live", "evidence_domain",
        *p.FALSE_SCOPE}
    contract.closed(plan, fields, "declared live qualification plan")
    p.require(plan["schema"] == selection.PLAN_SCHEMA and plan["scope"] == selection.SCOPE
              and type(plan["qualification_seconds"]) is int and plan["qualification_seconds"] == 150
              and type(plan["cleanup_seconds"]) is int and plan["cleanup_seconds"] == 3
              and plan["source_controls_do_not_authorize_live"] is True
              and all(plan[k] is False for k in p.FALSE_SCOPE),
              "explicit declared live scope or original budget differs")
    p.require(plan["business_core"] == contract.CORE, "declared business Core differs")
    core = contract.closed(plan["helper_core"], ("root", "commit", "tree", "files", "bytes"),
                           "declared helper Core")
    p.require({k: core[k] for k in ("commit", "tree")} == contract.CORE
              and type(core["files"]) is int and core["files"] == contract.CORE_FILES
              and type(core["bytes"]) is int and core["bytes"] == contract.CORE_BYTES,
              "complete declared helper source differs")
    p.absolute(core["root"])
    runtime = contract.closed(plan["runtime_source"], ("root", "tree", "files", "bytes"),
                              "selected Runtime source")
    p.require(runtime["tree"] == contract.RUNTIME["tree"]
              and type(runtime["files"]) is int and runtime["files"] > 0
              and type(runtime["bytes"]) is int and runtime["bytes"] > 0,
              "declared Runtime source differs")
    p.absolute(runtime["root"])
    contract.pin_row(plan["evidence_domain"], 65536, external=True)
    p.require(type(plan["local_inputs"]) is dict
              and "release_inputs" in plan["local_inputs"]
              and not any(k in plan["local_inputs"] for k in ("rust_report", "prior-report"))
              and "evidence_domain" in plan["local_inputs"],
              "complete original release and independent declaration inputs required")
    pinned = plan["local_inputs"]["evidence_domain"]
    contract.closed(pinned, ("path", "bytes", "sha256", "maximum"), "local declaration capture")
    p.absolute(pinned["path"])
    p.require({k: pinned[k] for k in ("bytes", "sha256")}
              == {k: plan["evidence_domain"][k] for k in ("bytes", "sha256")}
              and pinned.get("maximum") == 65536,
              "local domain capture differs from independently pinned plan")
    p.require(set(plan["driver_sources"]) == set(driver_paths()),
              "complete declared and canonical driver closure required")

class DeclaredQualification(original.Qualification):
    catalog = contract.CATALOG["sha256"]
    business_core = contract.CORE

    def driver_paths(self):
        return driver_paths()

    def admit_inputs(self):
        validate_plan(self.plan)
        self.selected = selection.DeclaredLiveSelection(
            self.local_raw["evidence_domain"], self.plan["evidence_domain"])
        p.require(self.config["hia_native_read"] == self.profile
                  and self.config.get("hia_worker") is None,
                  "one explicit declared Read selection required")
        self.selected.check_staging(self.local_raw, self.config, self.profile,
                                    self.local_raw["ledger"], p)
        expected = {"path": self.plan["evidence_domain"]["path"],
                    "maximum": 65536, "retain": False,
                    "expected": {k: self.plan["evidence_domain"][k] for k in ("bytes", "sha256")}}
        rows = [row for row in self.plan["remote_inputs"]
                if row.get("path") == expected["path"]]
        p.require(rows == [expected], "one original independently pinned remote domain required")

    def check_business_pair(self, raw):
        return self.selected.check_business_pair(raw, p)

    def check_owner(self, raw, job, tool, arguments):
        return self.selected.check_owner(raw, job, tool, arguments, self.config,
            self.local_raw["subject"], self.profile, self.entry, self.local_raw["ledger"], p)

def run(plan, output):
    validate_plan(plan)
    return original.run_selected(plan, output, DeclaredQualification, selection.SCOPE,
                                 "hepta.native-read-declared-live-qualification.v1")

def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for name in ("plan", "plan-sha256", "output"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--plan-bytes", required=True, type=int)
    args = parser.parse_args()
    raw = original.read_pinned({"path": args.plan, "bytes": args.plan_bytes,
        "sha256": args.plan_sha256}, time.monotonic() + 20)
    print(p.wire(run(p.decode(raw, canonical=True), args.output), True).decode(), end="")

if __name__ == "__main__":
    main()
