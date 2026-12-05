#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive the service pipe owner, preserving the complete original inverse."""
import argparse
import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    spec=importlib.util.spec_from_file_location("service_capture_support",a.runtime/"authoring/public_publication_v1/source_support.py")
    support=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    original=(a.runtime/"native/ssh_capture_io.hepta").read_bytes()
    assert support.SHA(original)=="d703b52577d4e6bc16a4c5a4ae68d72576fbb4b185a0775af6dcaa240e79299d"
    retained=(HERE/"retained_io.pseudo").read_text()
    assert support.SHA(retained.encode())=="2e3737d0e0951bb624697739e74a96e880712a6a2918e1f7dd921188be3b7aaf"
    edits=[]
    source=retained
    def edit(before,after,count=1):
        nonlocal source
        assert source.count(before)==count,(before,source.count(before))
        source=source.replace(before,after)
        edits.append(dict(before=before,after=after,count=count))
    edit("        return command(s, o)\n","        if read64(s, 32) != 6:\n            return 4294967295\n        return command(s, o)\n")
    edit("        if b > 7 or c != 0 or seq != 0:\n","        if a != 0 or b != 6 or c != 0 or seq != 0:\n")
    edit("        if (b & 1) == 0:\n            fail(w, 4, 0)\n        elif (b & 2) == 0:\n            fail(w, 5, 0)\n        elif (b & 4) == 0:\n            fail(w, 6, 0)\n","")
    edit("8388608","9223372036854775807",3)
    restored=source
    for change in reversed(edits):
        if change["after"]:
            assert restored.count(change["after"])==change["count"]
            restored=restored.replace(change["after"],change["before"])
        else:
            anchor="        put(w, 128, hi)\n"
            assert restored.count(anchor)==1
            restored=restored.replace(anchor,anchor+change["before"])
    assert restored==retained
    nodes=ast.parse(source).body
    generated="\n\n".join(ast.get_source_segment(source,node) for node in nodes if node.name in {"io","ack","valid"})+"\n"
    names=json.loads((a.runtime/"native/ssh_capture_io_composition.json").read_bytes())["names"]
    constants=dict(COMMAND_MAGIC=support.WORD("HSDCMD01"),REQUEST_MAGIC=support.WORD("HSDIOQ01"),
                   STATE_MAGIC=support.WORD("HSDIOS01"),RESULT_MAGIC=support.WORD("HSDIOR01"))
    raw,names,proof=support.compile_delta(support.tools(a.hepta),original,names,generated,constants,
                                         "runtime_service_status_capture_io")
    proof.update(schema="hepta.runtime.service-status-capture.author.v1",names=names,
                 original_source=support.identity(original),retained_pseudo=support.identity(retained.encode()),
                 generated_pseudo=support.identity(generated.encode()),source_edits=edits,
                 whole_author_input_inverse_exact=True,author=support.identity(Path(__file__).read_bytes()),
                 capture_limit_kind="Py_ssize_t address domain only; no application byte cap",
                 allocation_boundary="grow before copying every accepted read; allocation failure is a resource failure",
                 stdin="inherited",stdout="pipe",stderr="pipe",public_route_qualified=False)
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/"service_status_capture_io.hepta").write_bytes(raw)
    (a.output/"service_status_capture_io_composition.json").write_bytes(support.ENCODE(proof))
    print(json.dumps({key:proof[key] for key in ("source","functions","blocks","operations")}))


if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
