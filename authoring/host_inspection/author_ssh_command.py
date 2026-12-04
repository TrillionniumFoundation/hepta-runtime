#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the unchanged general SSH argv and all three original pipe flags."""
from pathlib import Path
from hashlib import sha256
import argparse,ast,importlib.util,json,re,sys
sys.dont_write_bytecode=True
def pin(b):return {'bytes':len(b),'sha256':sha256(b).hexdigest()}
def imported(path,name):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ['runtime','hepta','output']:p.add_argument('--'+name,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 support=imported(r/'authoring/public_publication_v1/source_support.py','host_ssh_command_support');api=support.tools(a.hepta)
 original=(r/'src/mcp/runtime/ssh.rs').read_bytes();assert sha256(original).hexdigest()=='4967d444813acebf1b716713528df63a55e34907041662dfd13e7743b7cea063'
 text=original.decode();begin=text.index('pub fn ssh_base(');end=text.index('\nasync fn read_bounded(',begin);function=text[begin:end]
 prefix=['ssh']+[json.loads(x)for x in re.findall(r'\.arg\(("(?:[^"\\]|\\.)*")\)',function)]
 assert prefix==['ssh','-T','-o','BatchMode=yes','-o','ConnectTimeout=8','-o','StrictHostKeyChecking=yes','-o','ForwardAgent=no']
 assert function.count('.arg(&host.ssh_target)')==1 and function.count('Command::new("ssh")')==1
 capture=text[text.index('async fn run_capture_until('):text.index('/// Consume the embedding owner')]
 for stream in ['stdin','stdout','stderr']:assert '.'+stream+'(Stdio::piped())'in capture
 assert '.kill_on_drop(true)'in capture and 'direct::capture(&host.ssh_target, command, stdin_data, deadline).await'in capture
 health=(r/'authoring/host_health/command.pseudo').read_bytes();assert sha256(health).hexdigest()=='b37be8d8aa5e74db379e7d9fe07aba63ae3ddcd8b89c4916e7e1483d5e46f8ea'
 retained=health.decode();nodes=ast.parse(retained).body;helpers='\n\n'.join(ast.get_source_segment(retained,n)for n in nodes if n.name in ['clear','contains_nul','valid_environment'])
 assert len([n for n in nodes if n.name in ['clear','contains_nul','valid_environment']])==3
 lines=['def emit_prefix(o:mutbuf,at:u64) -> u64:']
 for value in prefix:
  raw=value.encode();lines.append('    put(o,at,'+str(len(raw))+')')
  lines += ['    store(o,at+'+str(8+i)+','+str(b)+')'for i,b in enumerate(raw+b'\0')]
  lines.append('    at=at+'+str(9+len(raw)))
 lines.append('    return at')
 pseudo=(r/'authoring/host_inspection/ssh_command.pseudo').read_text()+'\n'+helpers+'\n\n'+'\n'.join(lines)+'\n'
 constants={'REQUEST':support.WORD('HHSCQ001'),'RESULT':support.WORD('HRWRR001'),'COMMAND':support.WORD('HSDCMD01'),'INVALID':0xffffffff,'CAPACITY':0xfffffffe,'MAXIMUM':(1<<64)-1,'ARGC':len(prefix)+2,'FIXED_FRAME_BYTES':64+4+sum(9+len(x.encode())for x in prefix)+18}
 old=(r/'native/binary_call_plan.hepta').read_bytes()
 raw,names,proof=support.compile_new(api,old,{'load':'f1','get':'f2','put':'f3','grow':'f4','utf8':'f34'},pseudo,constants,'runtime_host_ssh_command_v1')
 proof.update(schema='hepta.runtime.host-ssh-command.author.v1',aliases=names,constants=constants,original_ssh=pin(original),whole_original_ssh_base=pin(function.encode()),original_helpers=pin(old),retained_environment_helpers=pin(helpers.encode()),argv_prefix=prefix,stdio_flags=7,deadline='original caller captures monotonic deadline before command encoding and queueing',environment_inherited_without_utf8_requirement=True,no_health_target_or_stream_caps=True,public_route_qualified=False,author=pin(Path(__file__).read_bytes()),pseudo=pin(pseudo.encode()))
 (out/'host_ssh_command.hepta').write_bytes(raw);(out/'host_ssh_command_composition.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
 (out/'original-ssh.rs').write_bytes(original);(out/'original-ssh-base.rs').write_text(function);(out/'complete.pseudo').write_text(pseudo)
 print(json.dumps({k:proof[k]for k in ['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__':main()
