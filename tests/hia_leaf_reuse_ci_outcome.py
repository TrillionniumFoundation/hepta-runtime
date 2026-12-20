"""Combine CI gate outcomes with the original v3 report; never run a Worker."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re

REQUIRED = ("DEPENDENCIES", "SOURCE_BEFORE", "SOURCE_CONTROLS", "BUILD", "COLD",
            "LEAF_REUSE_MCP", "SOURCE_AFTER")


def outcome(stages, report, runtime_source, hepta_source, binary_stamp):
    result = {"schema": "hepta.runtime.leaf-reuse-ci-outcome.v1", "stage_outcomes": stages,
              "status": "HOLD", "runtime_mcp_qualified": False,
              "whole_language_soundness_proved": False}
    try:
        if set(stages) != set(REQUIRED) or any(value != "success" for value in stages.values()):
            raise ValueError("every original gate must succeed")
        if (report.get("schema") != "hepta.runtime.native-leaf-reuse-mcp-qualification.v3"
                or report.get("status") != "PASS" or report.get("runtime_mcp_qualified") is not True
                or report.get("sources") != report.get("sources_after")):
            raise ValueError("missing complete original v3 MCP report")
        for name, expected in (("runtime", runtime_source), ("hepta", hepta_source)):
            if not re.fullmatch("[0-9a-f]{40}", expected) or report["sources"][name]["commit"] != expected:
                raise ValueError("MCP report source pair differs")
            if not re.fullmatch("[0-9a-f]{40}", report["sources"][name]["tree"]):
                raise ValueError("MCP report omits a complete source tree identity")
        pin, path = binary_stamp.split()
        if (not re.fullmatch("[0-9a-f]{64}", pin) or path != "target/debug/hepta-runtime"
                or report.get("runtime_binary_sha256") != pin):
            raise ValueError("MCP report binary differs from the actual build")
        scope = report.get("scope", {})
        if (scope.get("whole_language_soundness_proved") is not False
                or scope.get("net_optimization_benefit_proved") is not False):
            raise ValueError("MCP observation promoted an unsupported proof claim")
        result.update(status="PASS", runtime_mcp_qualified=True,
                      sources=report["sources"], runtime_binary_sha256=pin)
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        result["error"] = {"type": type(error).__name__, "message": str(error)}
    return result


def main():
    root = Path(os.environ["RUNNER_TEMP"])
    stages = {name: os.environ.get(name + "_OUTCOME", "missing") for name in REQUIRED}
    try:
        report = json.loads((root / "hia-leaf-reuse-mcp/report.json").read_text())
        stamp = (root / "hia-consumer-stage/runtime-binary.sha256").read_text()
    except (OSError, ValueError):
        report, stamp = None, ""
    result = outcome(stages, report, os.environ.get("RUNTIME_SOURCE_SHA", ""),
                     os.environ.get("HEPTA_SOURCE_SHA", ""), stamp)
    (root / "hia-leaf-reuse-outcome.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
