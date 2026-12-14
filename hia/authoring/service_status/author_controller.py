#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author service request, deadline, capture and aggregation policies as HIA."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    spec = importlib.util.spec_from_file_location("service_controller_support",
        runtime / "authoring/public_publication_v1/source_support.py")
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    constants = {name: support.WORD(value) for name, value in {
        "REQUEST": "SVCRQ001", "REQUEST_REPLY": "SVCRP001",
        "BUDGET": "SVCBG001", "BUDGET_REPLY": "SVCBR001",
        "CAPTURE": "SVCCP001", "CAPTURE_REPLY": "SVCCR001",
        "AGGREGATE": "SVCAG001", "AGGREGATE_WORK": "SVCAW001",
        "SEQUENCE": "SVCSQ001", "SEQUENCE_REPLY": "SVCSO001",
        "SEQUENCE_WORK": "SVCSW001"}.items()}
    constants.update(INVALID=0xffffffff, SHORT=0xfffffffe)
    pseudo = (HERE / "controller.pseudo").read_text()
    raw, names, report = support.compile_new(support.tools(args.hepta),
        (runtime / "native/jobs_audit_event.hepta").read_bytes(),
        {"utf8": "f3", "read64": "f11", "put": "f12"}, pseudo, constants,
        "runtime_service_status_controller")
    report.update(schema="hepta.runtime.service-status-controller.author.v1", names=names,
        constants=constants, pseudo=support.identity(pseudo.encode()),
        author=support.identity(Path(__file__).read_bytes()),
        probe_seconds=3, total_seconds=15, service_count_limit=64,
        source_name_admission="1..128 ASCII alphanumeric or ._-@",
        public_route_qualified=False, full_tool_qualified=False)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "service_status_controller.hepta").write_bytes(raw)
    (args.output / "service_status_controller_composition.json").write_bytes(support.ENCODE(report))
    print(json.dumps({k: report[k] for k in ("source", "functions", "blocks", "operations")}))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
