#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive the output-only HIA policy under the unchanged module limits."""
import argparse,ast,json
from pathlib import Path
from types import ModuleType
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
POLICIES=("owner","drain","terminal","publication","render","snapshot")
BROKER_PIN="449a7b71de89de207c06e90a61b81194a0f5141cd19b09691d05596d10b1d15a"
def load(name,path,raw):
 module=ModuleType(name);module.__file__=str(path)
 exec(compile(raw,str(path),"exec"),module.__dict__)
 return module
def functions(raw):
 source=raw.decode()
 return {node.name:ast.get_source_segment(source,node) for node in ast.parse(source).body if isinstance(node,ast.FunctionDef)}
def derive(hepta,output):
 paths={"author":HERE/"author.py","layout":HERE/"layout.py","boundary":HERE/"kernel.fragment.S",
  "broker":ROOT/"src/mcp/runtime/stream_broker.py","seed":ROOT/"native/directory_errno.hepta",
  "support":ROOT/"authoring/public_publication_v1/source_support.py",
  "base_layout":ROOT/"authoring/stream_handoff_native/layout.py",
  "json":ROOT/"authoring/stream_handoff_native/json.pseudo",
  "process":ROOT/"authoring/stream_handoff_native/process.pseudo",
  "contract":ROOT/"authoring/stream_handoff_native/contract.pseudo",
  "process_source":ROOT/"authoring/stream_final_status/process_identity.pseudo",
  "buffer":ROOT/"authoring/jobs_audit_event/event.pseudo",
  **{n:HERE/(n+".pseudo") for n in POLICIES}}
 inputs={k:p.read_bytes() for k,p in paths.items()}
 support=load("output_support",paths["support"],inputs["support"])
 layout=load("output_layout",paths["layout"],inputs["layout"])
 support.require(support.identity(inputs["broker"])["sha256"]==BROKER_PIN,"original broker changed")
 ps=functions(inputs["process"]); identities=functions(inputs["process_source"])
 contract=functions(inputs["contract"]); buffer=functions(inputs["buffer"])
 pseudo="\n\n".join((
  *(inputs[n].decode() for n in POLICIES),inputs["json"].decode(),
  *(ps[n] for n in ("valid_boot","proc_path","private_node","same_node","same_record","same_published","usable_fd","clock_ns")),
  contract["identity_fields"],
  *(identities[n] for n in ("proc_decimal","decimal_end","stat_identity","same_uids","process_alive")),
  buffer["read64"],buffer["read64"].replace("def read64","def get"),buffer["put"],layout.pool_source()))
 constants=layout.constants()
 constants.update(BAD_NUMBER=constants["BAD"],M_PID=constants["CHECK_PID"],M_TICKS=constants["CHECK_TICKS"],
  M_STAT_A_LEN=constants["OBS_STAT_A"],M_STAT_B_LEN=constants["OBS_STAT_B"],M_STATUS_LEN=constants["OBS_STATUS"])
 program,names,proof=support.compile_new(support.tools(hepta),inputs["seed"],{},pseudo,constants,"runtime_stream_output_native")
 support.require(names["output_owner"]=="f0","output entry changed")
 support.require(all(p.read_bytes()==inputs[k] for k,p in paths.items()),"output author input changed")
 output.mkdir(mode=0o700)
 (output/"stream_output_native.hepta").write_bytes(program)
 report={"schema":"hepta.runtime.stream-output-native.author.v1",**proof,
  "source_inputs":{str(paths[k].relative_to(ROOT)):support.identity(v) for k,v in inputs.items()},
  "scope":"output_only","public_activation":False,"write_close_control":False,
  "full_receiver_integration_qualified":False,"archive_sync_before_complete":True,
  "original_max_write":65536,"original_write_deadline_seconds":5,
  "receiver_phase_preserved":True,"eof_invalidates_owned_fd_before_close":True,
  "new_version_reason":"prior local output source unavailable; no old qualification transferred"}
 (output/"AUTHOR.json").write_bytes(support.ENCODE(report))
 print(json.dumps({k:proof[k] for k in ("source","functions","blocks","operations")},sort_keys=True))
if __name__=="__main__":
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--hepta",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
 a=p.parse_args();derive(a.hepta,a.output)
