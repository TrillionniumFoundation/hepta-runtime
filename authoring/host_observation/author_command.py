#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author raw subprocess ownership, PATH admission, duplex capture and deadlines in HIA."""
from pathlib import Path
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
FIELDS={"INLEN":24,"ARGC":32,"ENVC":40,"ARGV":48,"ENVV":56,"STDINSIZE":64,"STDINAT":72,"TIMEOUT":80,"STDINMODE":88,"CHILD":96,"OUTR":104,"OUTW":112,"ERRR":120,"ERRW":136,"EXECR":144,"EXECW":152,"INR":160,"INW":168,"START":176,"DEADLINE":184,"STATUS":192,"OUTTOTAL":200,"ERRTOTAL":224,"LOGBASE":232,"LOGEND":240,"ERRNO":248,"STDINPOS":384,"EXECGOT":392,"WAITSTATUS":400,"FINISH":416,"PATHAT":424,"PATHLEN":432,"ARG0AT":440,"ARG0LEN":448,"HASSLASH":456,"PATHCURSOR":464,"EXECFIRST":472,"PATHBUF":480,"EXECPATHLEN":488,"IOFIELD":504,"NEXTPHASE":512,"POLLINDEX":520,"KILLED":528,"ERRORBUF":544,"CLOCKBUF":552,"PIPEPAIR":568,"POLLROWS":584,"POLLEVENTS":632,"WAITBUF":656,"READBUF":672}
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True)
 spec=importlib.util.spec_from_file_location("host_observation_command_support",r/"authoring/public_publication_v1/source_support.py")
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 original=(r/"native/binary_call_plan.hepta").read_bytes()
 assert support.SHA(original)=="fc8624cc760735a0fdaea46fb5c7434c09cc1fe96d8b218d510a3858fe3305bc"
 pseudo=(HERE/"command.pseudo").read_text()
 constants=dict(FIELDS,REQUEST=support.WORD("HOBCRQ01"),RESPONSE=support.WORD("HOBCRS01"),WORK=support.WORD("HOBCWS01"),
  ACTION=support.WORD("HJAUA001"),MAX=2**64-1,INVALID=0xffffffff,GROW_WORK=0xffffffef,GROW_OUTPUT=0xffffffee,EFFECT=0xfffffff0,AGAIN=1,
  DEFAULT_PATH_A=support.WORD("/bin:/us"),DEFAULT_PATH_B=int.from_bytes(b"r/bin\0\0\0","little"))
 raw,names,proof=support.compile_new(support.tools(hepta),original,{"load":"f1","get":"f2","put":"f3"},pseudo,constants,"runtime_host_observation_command")
 proof.update(schema="hepta.runtime.host-observation-command.author.v1",aliases=names,fields=FIELDS,
  complete_original_inspection=support.identity((r/"src/mcp/runtime/inspect.rs").read_bytes()),platform="linux-x86_64",
  request="HOBCRQ01 header128 plus length-prefixed complete argv/environment vectors and optional stdin",
  result="HOBCRS01 header128; complete stdout/stderr are borrowed workspace spans",
  no_business_output_limit=True,all_path_deadline_retry_capture_reap_policy="HIA",opaque_child_and_descriptor_tokens=True,
  production_public_qualified=False,author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
 return {"host_observation_command.hepta":raw,"host_observation_command_composition.json":support.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for n,raw in files.items():(a.output/n).write_bytes(raw)
 print(json.dumps({k:proof[k] for k in ("source","functions","blocks","operations")},sort_keys=True))
if __name__=="__main__":main()
