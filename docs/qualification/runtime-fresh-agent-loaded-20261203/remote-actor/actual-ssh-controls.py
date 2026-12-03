from pathlib import Path
import hashlib,json,os,socket,sys,time,types
os.umask(0o077)
root=Path('/home/qq/HeptaRuntimeTasks/runtime-p0-remote-actor-ssh-controls-20261203-v1');root.mkdir(mode=0o700)
(root/'tmp').mkdir(mode=0o700);os.environ['TMPDIR']=str(root/'tmp')
raw=Path('/home/qq/HeptaRuntimeTasks/runtime-p0-actor-ssh-payload-20261203-v1.json').read_bytes()
assert hashlib.sha256(raw).hexdigest()=='0b32cc69b88bae1b08172327f49ad786b49b03ccbc6580c9a702a4d5ff8230be'
payload=json.loads(raw)
def module(name,source,path):
 value=types.ModuleType(name);value.__file__=str(path);exec(compile(source,str(path),'exec',dont_inherit=True),value.__dict__);return value
for name,text in payload.items():(root/(name+'.py')).write_text(text)
actor=module('actual_actor',payload['helper'],root/'helper.py')
agent=module('actual_agent',payload['agent'],root/'agent.py')
owner=module('actual_owner',payload['owner'],root/'owner.py')
assert hashlib.sha1(b'blob '+str(len(payload['owner'].encode())).encode()+b'\0'+payload['owner'].encode()).hexdigest()=='34d8c94d73b56693f27426dfee9ba5bf7e31592b'
selection={'schema':actor.SELECTION,'actor_host':'desktop','service_host':'ai395','checker_host':'ai395','actor_target':'desktop-ts','service_target':'ai395-lan','actor_python':'/usr/bin/python3.12','actor_base':'/home/qian-qi/HeptaRuntimeTasks/runtime-p0-remote-actor-ssh-controls-20261203-v1','codex':{'path':'/opt/hepta-paper/codex-cli-0.144.1/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex','bytes':298520624,'sha256':'a96f944d1a596dbfb7fdd84f482be5c50e34b04bb371126840d873e4ebf26902','mode':0o555}}
event_values=[{'type':'thread.started','thread_id':'synthetic-actual-ssh-no-model'},{'type':'turn.started'}]
for index,tool in enumerate(sorted(agent.TOOLS)):
 envelope={'contract_version':'fixture.v1','status':'completed','result':{}}
 item={'id':str(index),'type':'mcp_tool_call','server':'hia_native','tool':tool,'arguments':{},'result':{'structured_content':envelope,'content':[{'type':'text','text':json.dumps(envelope)}]},'error':None,'status':'completed'}
 event_values.append({'type':'item.completed','item':item})
event_values += [{'type':'item.completed','item':{'id':'final','type':'agent_message','text':'Synthetic SSH executor control; no model or native tool request.'}},{'type':'turn.completed','usage':{'input_tokens':10,'cached_input_tokens':0,'output_tokens':2,'reasoning_output_tokens':1}}]
lines=[actor.encoded(value).decode() for value in event_values]
child="from pathlib import Path\nimport json,os,subprocess,sys,time\nroot=Path(sys.argv[1])\nwith (root/'fixture-invocations').open('a') as stream:stream.write('one\\n')\nsub=subprocess.Popen([sys.executable,'-I','-B','-c','import time;time.sleep(60)'])\n(root/'fixture-pids.json').write_text(json.dumps({'leader':os.getpid(),'child':sub.pid}))\nlines="+repr(lines)+"\nfor index,line in enumerate(lines):\n print(line,flush=True)\n if sys.argv[2]=='slow' and index==1:\n  while True:time.sleep(.02)\n"
fixture_agent=payload['agent']+"\n# Synthetic SSH executor control only; this dispatch invokes no model.\ndef cli_command(binary, model, proxy, descriptor_path, descriptor_sha256, workspace, output, **kwargs):\n    return [sys.executable, '-I', '-B', '-c', "+repr(child)+", str(output), 'slow' if model.endswith('disconnect') else 'fast']\n"
(root/'synthetic-agent.py').write_text(fixture_agent)
source_tuple={'scope':'synthetic SSH executor control, not release or model qualification','runtime_helper_commit':'65ed3a939f30c6d0d15be6ec14fa0c5ffd7a668e','original_agent_pin':actor.pin(payload['agent'].encode()),'fixture_agent_pin':actor.pin(fixture_agent.encode()),'owner_blob':'34d8c94d73b56693f27426dfee9ba5bf7e31592b'}
proxy={'python':str(Path(sys.executable).resolve()),'source':str(root/'synthetic-agent.py'),'source_pin':actor.pin(fixture_agent.encode()),'descriptor':str(root/'unused-native-descriptor.json'),'descriptor_sha256':hashlib.sha256(b'not used in synthetic control').hexdigest(),'service_identity':{'hostname':socket.gethostname(),'uid':os.geteuid(),'machine':os.uname().machine}}
reports=[]
for label in ('complete','disconnect'):
 run_id='fresh-agent-'+hashlib.sha256((str(root)+label).encode()).hexdigest()
 stop=[False]
 def bound_run(argv,cwd,output,**kwargs):
  if label=='disconnect' and Path(output).name=='run-transport':
   original=kwargs['on_line']
   def disconnect(line):
    original(line)
    if json.loads(line).get('kind')=='event':stop[0]=True
   kwargs['on_line']=disconnect;kwargs['stop_requested']=lambda:stop[0]
  return owner.run_owned(argv,cwd,output,**kwargs)
 report=actor.controller_run(selection,payload['helper'].encode(),fixture_agent.encode(),payload['owner'].encode(),source_tuple,run_id,proxy,'synthetic-'+label,b'Synthetic executor fixture; no model request.\n',root/label,bound_run,agent.AgentEvents())
 reports.append({'case':label,'run_id':run_id,'status':report['status'],'remote_terminal_state':report['remote_terminal_state'],'report':actor.pin((root/label/'report.json').read_bytes()),'seconds':report['elapsed_ns']/1e9,'controller_cleanup':report['controller_cleanup'],'remote_cleanup':(report.get('remote') or {}).get('remote_cleanup_confirmed'),'reconciliation':(report.get('reconciliation') or {}).get('remote_terminal_state')})
 print(json.dumps(reports[-1]),flush=True)
 if label=='complete':assert report['status']=='PASS' and report['remote']['remote_cleanup_confirmed']
 else:assert report['status']=='HOLD' and stop[0] and report['controller_cleanup']['confirmed']
summary={'schema':'runtime.p0.actual-ssh-actor-controls.v1','scope':'real SSH connections and owned synthetic process groups; no model/native qualification','model_requests':0,'native_tool_requests':0,'helper':actor.pin(payload['helper'].encode()),'source_tuple':source_tuple,'cases':reports}
(root/'summary.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n')
print(json.dumps(summary),flush=True)
