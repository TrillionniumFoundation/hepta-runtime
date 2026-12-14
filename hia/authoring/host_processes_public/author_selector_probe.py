#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Expose the unchanged selector closures to an independent native test entry."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys

PSEUDO = '''
def entry(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(o)<16 or length(w)<8192:
        return 4294967294
    if length(s)>4096:
        return 4294967295
    copy_range(w,s,4096,0,length(s))
    value=tool_kind(w,4096,length(s))
    put(w,112,value)
    put(o,0,value)
    put(o,8,binary_request_magic(w))
    return 16
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    path = root / "authoring/public_publication_v1/source_support.py"
    spec = importlib.util.spec_from_file_location("host_selector_probe_support", path)
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for label, stem in (("prior", "public_process_list_frontend"),
                        ("current", "public_host_processes_frontend")):
        raw = (root / "native" / (stem + ".hepta")).read_bytes()
        composition_raw = (root / "native" / (stem + "_composition.json")).read_bytes()
        composition = json.loads(composition_raw)
        support.require(support.identity(raw) == composition["source"], "frontend source differs")
        aliases = composition["aliases"]
        roots = {key: aliases[key] for key in ("tool_kind", "binary_request_magic", "put")}
        source, _, proof = support.compile_new(api, raw, roots, PSEUDO, {},
                                               "runtime_host_selector_probe_" + label)
        proof.update(schema="hepta.runtime.public-host-processes.selector-probe.v1",
                     source=support.identity(source), baseline=support.identity(raw),
                     baseline_composition=support.identity(composition_raw),
                     author=support.identity(Path(__file__).read_bytes()),
                     observer_only=True, public_route_qualified=False)
        (args.output / (label + ".hepta")).write_bytes(source)
        (args.output / (label + ".json")).write_bytes(support.ENCODE(proof))
    print(json.dumps({"selector_probes": ["prior", "current"], "observer_only": True}))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
