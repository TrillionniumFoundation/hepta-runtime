# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Regression inputs for mode selection. Only checked-in HIA text is sent to MCP."""
from pathlib import Path
import json
from flow_core import Flow,flatten
from machine import require

HERE = Path(__file__).resolve().parent
MAX = 2**32-1


def suite(editor, proofs, plan):
    test = json.loads((HERE/"job.json").read_text())
    fixtures = json.loads((HERE/"fixtures.json").read_text())
    stale = test["alternatives"][0]
    source = test["source"]
    short = flatten(Flow(source))
    switch = source.replace("flow_saturate", "another_export")
    drop = short.replace("ret(temp3)", "ret(temp0)")
    def run(text, profile, expected, **kwargs):
        job = dict(test, source=text, profile=profile, alternatives=[])
        job.update(kwargs)
        result = plan(editor, job, proofs)
        require(result["selected"]["name"] == expected, (expected, result["selected"]))
        require(result["active_source"] == (text if job["rollback"] else result["selected_source"]),
                "activation identity")
        return result
    normal = test["profile"]
    overflow = [[10, 123, 342], [90, MAX, 1]]
    equal = [[1,123,342],[3,MAX,1]]
    results = {}
    results["normal"] = run(source, normal, "flatten", alternatives=[stale,drop,switch])
    require([r["decision"] for r in results["normal"]["candidates"]] ==
            ["different_return","different_return","outside_model_or_interface","eligible"],
            "stale comparison or interface")
    results["overflow"] = run(source, overflow, "baseline")
    results["tie"] = run(source, equal, "baseline")
    results["size"] = run(source, overflow, "flatten", objective="text_bytes")
    results["restore"] = run(source, normal, "external0", alternatives=[short], rollback=True)
    require(results["restore"]["restored"]["object_sha256"] ==
            results["normal"]["baseline"]["receipt"]["object_sha256"], "rollback")
    results["stack"] = run(source, normal, "baseline", stack_limit=807)
    require(results["stack"]["candidates"][0]["decision"] == "stack_limit", "stack")
    results["mixed"] = run(fixtures["mix"], [[1,0,3],[1,MAX,MAX]], "flatten")
    results["boolean"] = run(fixtures["logic"], [[1,0,1,2,3,4,5],[1,MAX,42,36,9,7,MAX]],
                              "flatten", stack_limit=4096, objective="text_bytes")
    results["eighth"] = run(fixtures["eighth"], [[1,0,1,2,3,4,5,6,7],[3,MAX,42,36,9,7,MAX,0,1]],
                             "flatten",stack_limit=4096, objective="text_bytes")
    results["nested"] = run(fixtures["nested"], [[1,0,1],[1,1,0],[1,0,0],[1,MAX,MAX]],
                             "flatten", stack_limit=4096, objective="text_bytes")
    invalid = [dict(profile=p) for p in ([],[[0,0,1]], [[True,1,1]], [[1,1]], [[1,-1,0]], [[1,0,2**32]])]
    invalid += [dict(rollback=1),dict(stack_limit=False),dict(source=fixtures["loop"]),
                dict(objective="nanoseconds"),dict(alternatives=[short]*4)]
    for changed in invalid:
        try:
            plan(editor,dict(test,**changed),proofs)
        except ValueError:
            continue
        raise ValueError("expected rejected case")
    return dict(results=results, invalid=len(invalid))
