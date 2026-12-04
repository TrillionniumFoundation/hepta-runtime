#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the unchanged original host-health argv and null/pipe/null flags."""
from pathlib import Path
import argparse,importlib.util,json,re,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();root=a.runtime.resolve(strict=True)
 spec=importlib.util.spec_from_file_location('health_command_support',root/'authoring/public_publication_v1/source_support.py')
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 api=support.tools(a.hepta)
 health=(root/'src/mcp/runtime/health.rs').read_bytes()
 assert support.SHA(health)=='5a6f8b483ac0a4f077da9aeea975baa03dee7e6f4e62369d4d31967d8bea79bf'
 text=health.decode()
 raw=re.search(r'command\.args\(\[(.*?)\]\);',text,re.S).group(1)
 prefix=['ssh']+[json.loads(s) for s in re.findall(r'"(?:[^"\\]|\\.)*"',raw)]
 command=json.loads(re.search(r'const PROBE_COMMAND: &str = ("(?:[^"\\]|\\.)*");',text).group(1))
 assert prefix[-1]=='--' and len(prefix)==19 and command=="printf 'hepta-host-health-v1\\n'"
 assert 'command.arg(&host.ssh_target).arg(PROBE_COMMAND);' in text
 assert '.stdin(Stdio::null())' in text and '.stdout(Stdio::piped())' in text and '.stderr(Stdio::null())' in text
 def emitter(name,values):
  lines=['def '+name+'(o:mutbuf,at:u64) -> u64:']
  for value in values:
   b=value.encode();lines.append('    put(o,at,'+str(len(b))+')')
   lines.extend('    store(o,at+'+str(8+i)+','+str(c)+')' for i,c in enumerate(b+b'\0'))
   lines.append('    at=at+'+str(9+len(b)))
  lines.append('    return at');return '\n'.join(lines)+'\n'
 pseudo=(HERE/'command.pseudo').read_text()+'\n'+emitter('emit_prefix',prefix)+'\n'+emitter('emit_fixed_command',[command])
 constants=dict(REQUEST=support.WORD('HHWCQ001'),RESULT=support.WORD('HRWRR001'),COMMAND=support.WORD('HSDCMD01'),
  INVALID=0xffffffff,CAPACITY=0xfffffffe,ARGC=len(prefix)+2,
  FIXED_FRAME_BYTES=64+4+sum(9+len(s.encode()) for s in prefix)+9+9+len(command.encode()))
 original=(root/'native/binary_call_plan.hepta').read_bytes()
 raw,names,proof=support.compile_new(api,original,{'load':'f1','get':'f2','put':'f3','grow':'f4','utf8':'f34'},pseudo,constants,'runtime_host_health_command')
 proof.update(schema='hepta.runtime.host-health-command.author.v1',aliases=names,constants=constants,
  original_health=support.identity(health),original_helpers=support.identity(original),
  fixed_argv_prefix=prefix,fixed_command=command,stdio_flags=42,environment_inherited_without_utf8_requirement=True,
  target_only_from_installed_config=True,public_route_qualified=False,
  author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
 out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 (out/'host_health_command.hepta').write_bytes(raw)
 (out/'host_health_command_composition.json').write_bytes(support.ENCODE(proof))
 print(json.dumps(dict(source=proof['source'],functions=proof['functions'],operations=proof['operations'])))
if __name__=='__main__':main()
