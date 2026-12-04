#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author whole original Rust lossy/trim remote diagnostic formatting in HIA."""
from pathlib import Path
from hashlib import sha256
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
TEXT={'REMOTE':'remote helper on ','FAILED':' failed with ','STDOUT':'\nstdout:\n','STDERR':'\nstderr:\n',
      'INVALID':' returned invalid JSON: ','OUTPUT':'; output=',
      'PROCESS':'operator process request failed (do not blindly retry a signal): '}
def module(path,name):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 s=module(r/'authoring/public_publication_v1/source_support.py','host_remote_diagnostic_support')
 ssh=(r/'src/mcp/runtime/ssh.rs').read_bytes();operator=(r/'src/mcp/runtime/operator.rs').read_bytes()
 assert s.SHA(ssh)=='4967d444813acebf1b716713528df63a55e34907041662dfd13e7743b7cea063'
 assert s.SHA(operator)=='f9adf20f5cb6bdcfd15f993c1a548c5f35936fc060e0844a22742025b0afcaa3'
 extractor=module(r/'authoring/host_inspection/author_original_gateway_frontier.py','host_diag_original_function')
 projected=ssh.decode().replace('fn decode_remote_json<O: DeserializeOwned>(', 'fn decode_remote_json(')
 function=extractor.function(projected,'decode_remote_json').replace('fn decode_remote_json(','fn decode_remote_json<O: DeserializeOwned>(',1)
 assert function in ssh.decode()
 process=extractor.function(operator.decode(),'process_rpc');assert process in operator.decode()
 constants={'REQUEST':s.WORD('HHSDQ001'),'RESPONSE':s.WORD('HHPORS01'),'INVALID':0xffffffff,'CAPACITY':0xfffffffe,'MAXIMUM':(1<<64)-1,'REPLACEMENT':(0xfffd<<8)|128}
 literals=['def literal(o:mutbuf,at:u64,kind:u64) -> u64:']
 for number,(label,value)in enumerate(TEXT.items(),1):
  raw=value.encode();constants['J_'+label]=number;constants['J_'+label+'_SIZE']=len(raw)
  assert value.replace('\n','\\n') in (ssh+operator).decode()
  literals.append('    if kind=='+str(number)+':')
  for i in range(0,len(raw),8):
   part=raw[i:i+8]
   if len(part)==8:literals.append('        put(o,at+'+str(i)+','+str(int.from_bytes(part,'little'))+')')
   else:
    for j,c in enumerate(part):literals.append('        store(o,at+'+str(i+j)+','+str(c)+')')
  literals.append('        return at+'+str(len(raw)))
 literals.append('    return at')
 pseudo=(r/'authoring/host_inspection/remote_diagnostic.pseudo').read_text()+'\n'+'\n'.join(literals)+'\n'
 old=(r/'native/binary_call_plan.hepta').read_bytes()
 raw,aliases,proof=s.compile_new(s.tools(a.hepta),old,{'load':'f1','put':'f3','grow':'f4','utf8':'f34'},pseudo,constants,'runtime_host_remote_diagnostic_v1')
 proof.update(schema='hepta.runtime.host-remote-diagnostic.author.v1',aliases=aliases,constants=constants,original_ssh=s.identity(ssh),original_operator=s.identity(operator),
  original_complete_functions={'decode_remote_json':s.identity(function.encode()),'process_rpc':s.identity(process.encode())},
  covered_semantics=['whole Rust String::from_utf8_lossy','whole Rust str::trim','nonzero decode_remote_json error','invalid-json error envelope with original parser diagnostic','nonzero process_rpc error'],
  json_parser_diagnostic_must_come_from_original_semantics=True,public_route_qualified=False,runtime_python_required=False,runtime_rust_required=False,
  author=s.identity(Path(__file__).read_bytes()),pseudo=s.identity(pseudo.encode()))
 (out/'host_remote_diagnostic.hepta').write_bytes(raw);(out/'host_remote_diagnostic_composition.json').write_bytes(s.ENCODE(proof))
 (out/'complete.pseudo').write_text(pseudo);(out/'complete-original-decode.rs').write_text(function);(out/'complete-original-process-rpc.rs').write_text(process)
 print(json.dumps({k:proof[k]for k in ['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__':main()
