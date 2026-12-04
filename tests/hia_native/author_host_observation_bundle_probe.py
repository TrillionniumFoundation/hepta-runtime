#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author a qualification-only HIA parent for fixed-child growth and ownership controls."""
from pathlib import Path
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True)
 spec=importlib.util.spec_from_file_location("observation_bundle_probe_support",r/"authoring/public_publication_v1/source_support.py")
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 prior=(r/"native/binary_call_plan.hepta").read_bytes()
 assert support.SHA(prior)=="fc8624cc760735a0fdaea46fb5c7434c09cc1fe96d8b218d510a3858fe3305bc"
 pseudo=(HERE/"host_observation_bundle_probe.pseudo").read_text()
 raw,names,proof=support.compile_new(support.tools(hepta),prior,{"load":"f1","get":"f2","put":"f3"},pseudo,
  {"REQUEST":support.WORD("HOBLPQ01"),"RESPONSE":support.WORD("HOBLRS01"),"WORK":support.WORD("HOBLPW01"),"ACTION":support.WORD("HJAUA001"),
   "MAX":18446744073709551615,"INVALID":0xffffffff,"GROW_WORK":0xffffffef,"GROW_OUTPUT":0xffffffee,"EFFECT":0xfffffff0},"runtime_host_observation_bundle_probe")
 proof.update(schema="hepta.runtime.host-observation-bundle-probe.v1",aliases=names,qualification_only=True,
  author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
 return {"bundle_probe.hepta":raw,"bundle_probe_composition.json":support.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for n,raw in files.items():(a.output/n).write_bytes(raw)
 print(json.dumps({k:proof[k] for k in ("source","functions","blocks","operations")}))
if __name__=="__main__":main()
