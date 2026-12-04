#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author native read/stat/directory/clock/uname policy over the retained owned-effect ABI."""
from pathlib import Path
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True)
 spec=importlib.util.spec_from_file_location("host_observation_io_support",r/"authoring/public_publication_v1/source_support.py")
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 original=(r/"native/binary_call_plan.hepta").read_bytes()
 assert support.SHA(original)=="fc8624cc760735a0fdaea46fb5c7434c09cc1fe96d8b218d510a3858fe3305bc"
 pseudo=(HERE/"io.pseudo").read_text()
 raw,names,proof=support.compile_new(support.tools(hepta),original,{"load":"f1","get":"f2","put":"f3"},pseudo,
  {"REQUEST":support.WORD("HOBIRQ01"),"RESPONSE":support.WORD("HOBIRS01"),"WORK":support.WORD("HOBIWS01"),"ACTION":support.WORD("HJAUA001"),
   "INVALID":0xffffffff,"GROW_WORK":0xffffffef,"GROW_OUTPUT":0xffffffee,"EFFECT":0xfffffff0},"runtime_host_observation_io")
 proof.update(schema="hepta.runtime.host-observation-io.author.v1",aliases=names,
  complete_original_inspection=support.identity((r/"src/mcp/runtime/inspect.rs").read_bytes()),
  retained_effect_abi=support.identity((r/"authoring/jobs_audit_event/APPEND_ABI.md").read_bytes()),
  platform="linux-x86_64",io_operations={1:"read-complete-file",2:"follow-stat",3:"read-complete-directory",4:"realtime-clock",5:"uname"},
  opaque_registry_handles=True,raw_effect_bytes_preserved=True,read_eintr_policy="HIA",close_retry=False,
  workspace_growth_preserves_all_bytes=True,hardware_network_public_qualified=False,
  author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
 return {"host_observation_io.hepta":raw,"host_observation_io_composition.json":support.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for n,raw in files.items():(a.output/n).write_bytes(raw)
 print(json.dumps({k:proof[k] for k in ("source","functions","blocks","operations")},sort_keys=True))
if __name__=="__main__":main()
