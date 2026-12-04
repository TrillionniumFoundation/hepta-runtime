#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the certificate's complete native worker continuation."""
import argparse,importlib.util,json,sys
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def literal_function(name,values):
 out=["def "+name+"(o:mutbuf,at:u64,key:u64) -> u64:"]
 for key,text in values.items():
  raw=text.encode();out.append("    if key=="+str(key)+":")
  pos=0
  while pos+8<=len(raw):
   out.append("        put(o,at+"+str(pos)+","+str(int.from_bytes(raw[pos:pos+8],"little"))+")");pos+=8
  for i in range(pos,len(raw)):out.append("        store(o,at+"+str(i)+","+str(raw[i])+")")
  out.append("        return at+"+str(len(raw)))
 out.append("    return at")
 return "\n".join(out)+"\n"
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();root=a.runtime.resolve(strict=True)
 spec=importlib.util.spec_from_file_location("certificate_core_support",root/"authoring/public_publication_v1/source_support.py")
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support);api=support.tools(a.hepta)
 literals=json.loads((HERE/"core_literals.json").read_text());errors=json.loads((HERE/"core_errors.json").read_text())
 constants={name:i for i,name in enumerate(literals)}
 constants.update(REQUEST=support.WORD("HWCORQ01"),RESULT=support.WORD("HWCORS01"),STATE=support.WORD("HWCVST01"),
  PARAMS_REQUEST=support.WORD("HWCPRQ01"),PARAMS_RESULT=support.WORD("HWCPRS01"),
  ARITH_REQUEST=support.WORD("HWCERQ01"),ARITH_RESULT=support.WORD("HWCERS01"),
  ELAPSED_REQUEST=support.WORD("HBELRQ01"),ELAPSED_RESULT=support.WORD("HBELRS01"),
  ACTION_MAGIC=support.WORD("HWCVAC01"),CLOCK_MAGIC=support.WORD("HWCVCK01"),
  INVALID=0xffffffff,CAPACITY=0xfffffffe,FIRST_ERROR=0xffff0000,CALL=0xfffffff0,CLOCK=0xffffffe0,
  META=16384,ACTION=4096,IDS=65536,ROWS=327680,CENTER=1120000,WITNESS=1122048,HASH_SAVE=1123072,SCRATCH=1124096,TRUSTED=1124352,
  PROOF=1572864,INPUT=2097152,OUTPUT=138412032,PARAMS=411041792,WORK_BYTES=683671552,INPUT_CAP=134217856,PARAMS_CAP=272629760)
 pseudo=(HERE/"core.pseudo").read_text()+"\n"+(HERE/"core_render.pseudo").read_text()+"\n"
 pseudo+=literal_function("literal",{i:text for i,text in enumerate(literals.values())})
 pseudo+=literal_function("error_literal",errors)
 # A native Value string decodes to no more bytes than its canonical span.
 # Serialization retains each scalar span, with field-name insertion only for
 # supported struct sequences. Descriptor rows are bounded before output.
 fields=json.loads((HERE/"fields.json").read_text())
 keys=lambda names:sum(len(name.encode())+3 for name in names)
 overhead=256+8192*128+8192*keys(fields[12:22])+keys(fields[7:12])+keys(fields[1:7])+7
 maximum=134217696
 assert overhead<=4*1024*1024
 assert 2*maximum+overhead<=constants["PARAMS_CAP"]
 original=(root/"native/bellman_commitment.hepta").read_bytes()
 assert support.SHA(original)=="18a810c251fa1c73764bb0968d8db969ac5fc6a922e4a692cd5ce5e3f960ae36"
 raw,names,proof=support.compile_new(api,original,{"sha_init":"f42","sha_update":"f43","sha_finish":"f44","format_bits":"f37"},pseudo,constants,"runtime_continuation_certificate_core")
 proof.update(schema="hepta.runtime.continuation-certificate-core.author.v1",aliases=names,constants=constants,
  author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()),
  input="private immutable worker request with trusted installation identities and actual worker start",
  children=["native/continuation_certificate_params.hepta","native/continuation_certificate_arithmetic.hepta","tests/hia_native/bellman_call_ci/worker-source/native/bellman_elapsed.hepta"],
  clock="actual worker CLOCK_MONOTONIC, source-owned comparisons and Serde write checkpoints",
  whole_public_handler_qualified=False, public_value_bound={"authority":"native/serde_json_span.hepta history.v1","canonical_max_bytes":134217696,"params_copy_capacity":272629760,"projection_bound":"at most twice canonical input plus fixed row descriptors and inserted sequence field names","maximum_projection_overhead":overhead,"maximum_projection_bytes":2*maximum+overhead,"field_table":support.identity((HERE/"fields.json").read_bytes()),"compiler_limits_unchanged":True})
 a.output.mkdir(parents=True,exist_ok=True)
 (a.output/"continuation_certificate_core.hepta").write_bytes(raw)
 (a.output/"continuation_certificate_core_composition.json").write_bytes(support.ENCODE(proof))
 print(json.dumps({k:proof[k] for k in ("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
