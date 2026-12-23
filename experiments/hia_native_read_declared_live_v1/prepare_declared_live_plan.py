"""Prepare the explicit declared plan through the shared release capture."""
from __future__ import annotations
import argparse
from pathlib import Path
import sys
sys.dont_write_bytecode = True
HERE = Path(__file__).absolute().parent
CANONICAL = HERE.parent / "hia_native_read_core826_live_v1"
sys.path.insert(0, str(CANONICAL))
sys.path.insert(0, str(HERE))
import prepare_live_plan as original
import live_read_protocol as p
import declared_live_input_contract as contract
import declared_live_selection as selection
import declared_live_qualification as live

class Preparation:
    schema = selection.PLAN_SCHEMA
    scope = selection.SCOPE
    catalog = contract.CATALOG["sha256"]
    business_core = contract.CORE
    ledger_schema = "hepta.hia.installed-release-ledger-helper-config.v3"

    def __init__(self, args):
        p.require(Path(original.__file__).absolute() == CANONICAL / "prepare_live_plan.py",
                  "shared plan preparation origin differs")
        self.core = {"root": p.absolute(args.core_root), **contract.CORE,
                     "files": contract.CORE_FILES, "bytes": contract.CORE_BYTES}
        self.evidence_domain = {"path": p.absolute(args.evidence_domain),
            "bytes": args.evidence_domain_bytes, "sha256": args.evidence_domain_sha256}
        contract.pin_row(self.evidence_domain, 65536, external=True)
        self.local = {"config": "manager-success/runtime-config.json",
            "staging": "manager-success/STAGING.json",
            "success_manifest": "manager-success/success-manifest.original.json",
            "subject": "selection/subject.json", "profile": "selection/profile.json",
            "ledger": "selection/ledger.json", "entry": "selection/entry.json",
            "artifacts": "preparation/ARTIFACTS.json",
            "core_rows": p.absolute(args.core_rows), "evidence_domain": p.absolute(args.evidence_domain_local)}

    def driver_paths(self):
        return live.driver_paths()

    def admit(self, local, config, profile, ledger):
        selected = selection.DeclaredLiveSelection(local["evidence_domain"], self.evidence_domain)
        selected.check_staging(local, config, profile, local["ledger"], p)
        p.require(p.decode(local["ledger"]) == ledger, "original ledger view differs")

def prepare(args):
    p.require(args.release_inputs is not None and args.jobctl is not None,
              "complete original release artifacts and both binary copies required")
    args.build_report = args.runtime_rows = None
    for name in ("report", "receipt", "exit", "started"):
        setattr(args, "prior_" + name, None)
    return original.prepare_selected(args, Preparation(args))

def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for name in ("inputs", "runtime-source", "binary", "collection", "output",
                 "release-inputs", "jobctl", "core-root", "core-rows",
                 "evidence-domain", "evidence-domain-sha256", "evidence-domain-local"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--evidence-domain-bytes", required=True, type=int)
    args = parser.parse_args()
    print(p.wire(prepare(args), True).decode(), end="")

if __name__ == "__main__":
    main()
