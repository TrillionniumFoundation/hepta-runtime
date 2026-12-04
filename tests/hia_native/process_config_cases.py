# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Current original configuration domain inputs; expected values come from Rust."""
import copy,json
ROLES=dict(zip(["entry","submit","observation","cancel","launcher"],["hia-job-entry","hia-job-submit","hia-job-observation","hia-job-cancel","hia-job-launch"]))
def host():
 return {"ssh_target":"node","remote_state_dir":"/jobs"}
def jobs():
 return {key:{"executable":"/installed/"+role,"sha256":"a"*64} for key,role in ROLES.items()}
def config():
 return {"state_dir":"/state","hosts":{"one":host()}}
def cases():
 rows=[]
 def add(name,kind,value,raw=False):
  rows.append((name,kind,value if raw else json.dumps(value,ensure_ascii=False,separators=(",",":"))))
 def native(value,name):
  c=config();c["hosts"]["one"]["native_jobs"]=value;add(name,100,c)
 add("legacy-absent",100,config());native(None,"legacy-null");native(jobs(),"all-five-roles")
 values=[None,False,True,0,-1,1.5,"", "x","中😀",[],{},["/"],[0]]
 for kind,base in [(101,host()),(109,jobs()),(110,{"executable":"/installed/hia-job-entry","sha256":"a"*64})]:
  for value in values:add("root-type-"+str(kind),kind,value)
  for field in list(base):
   for value in values:
    c=copy.deepcopy(base);c[field]=value;add("field-"+field,kind,c)
   c=copy.deepcopy(base);del c[field];add("missing-"+field,kind,c)
  c=copy.deepcopy(base);c["unknown"]={"deep":[1,{"x":"😀"}]};add("unknown-"+str(kind),kind,c)
  raw=json.dumps(base,separators=(",",":"));key=next(iter(base))
  add("duplicate-"+str(kind),kind,raw[:-1]+","+json.dumps(key)+":"+json.dumps(base[key])+"}",True)
 fields=["checkpoint_binary","checkpoint_binary_sha256","execution_mode","ssh_target","platform","remote_state_dir","allow_execute","allow_pty","allow_write","allow_job_network","allow_detached_fallback","allowed_cwd_prefixes","allowed_read_path_prefixes","allowed_write_path_prefixes","protected_path_prefixes","protected_argument_substrings","denied_executables","allowed_dangerous_executables","privileged_actions","native_jobs"]
 for field in fields:
  for value in values+[jobs() if field=="native_jobs" else ["/allowed"]]:
   c=host();c[field]=value;add("host-all-field-types-"+field,101,c)
 defaults=[None,None,"isolated","node","linux","/jobs",False,False,False,False,False,[],[],[],[],[],[],[],{}]
 ordered=[None,*defaults]
 for n in range(24):add("host-sequence-length-"+str(n),101,(ordered+[False]*4)[:n])
 for index in range(20):
  for replacement in [None,{},1,False,"x"]:
   current=copy.deepcopy(ordered);current[index]=replacement;add("host-sequence-type-"+str(index),101,current)
 ordered[0]=jobs();add("host-sequence-some",101,ordered)
 for kind,sequence in [(109,list(jobs().values())),(110,["/installed/hia-job-entry","a"*64])]:
  for n in range(len(sequence)+3):add("nested-sequence-"+str(kind)+"-"+str(n),kind,(sequence+[None,None])[:n])
 for name,role in ROLES.items():
  path="/installed/"+role
  bad=["",role,"/"+role+"/","//"+role,"/a//"+role,"/./"+role,"/a/../"+role,"/a/./"+role,"/a/"+role+"/.","/a/"+role+"/..","/installed/"+role.upper(),"/installed/not-"+role,"/installed/"+role+"x"]
  good=["/"+role,"/a/.../"+role,"/./x/"+role,"/a\\b/"+role,"/a:context/"+role,"/中😀/"+role]
  for value in bad+good:
   current=jobs();current[name]["executable"]=value;native(current,"path-"+name+"-"+repr(value))
  for byte in list(range(0,33))+list(range(126,161))+[0x2028,0x2029,0x200b,0xfeff,0x1f600]:
   current=jobs();current[name]["executable"]="/x"+chr(byte)+"/"+role;native(current,"control-unicode-"+name+"-"+str(byte))
  for size in [4095,4096,4097]:
   current=jobs();current[name]["executable"]="/"+"x"*(size-len(role)-2)+"/"+role;native(current,"path-boundary-"+name+"-"+str(size))
  hashes=["","0"*63,"0"*64,"0"*65,"a"*64,"f"*64,"g"*64,"A"*64,"９"*64,"a"*63+"\0","a"*63+"\n"]
  for i in range(64):hashes.append("a"*i+"G"+"a"*(63-i))
  for value in hashes:
   current=jobs();current[name]["sha256"]=value;native(current,"sha-"+name)
  for index,other in enumerate(ROLES):
   current=jobs();current[name]["executable"]="bad";current[other]["sha256"]="bad";native(current,"two-role-errors-"+name+"-"+other)
 for platform in ["linux","macos"]:
  for mode in ["isolated","operator"]:
   for execute in [False,True]:
    for malformed in [False,True]:
     c=config();h=c["hosts"]["one"];h.update(platform=platform,execution_mode=mode,allow_execute=execute,native_jobs=jobs())
     if malformed:h["native_jobs"]["entry"]["sha256"]="bad"
     add("platform-mode-execute",100,c)
 for changed in ["state_dir","root","checkpoint-pair","checkpoint-host","checkpoint-pin","operator-policy","operator-network","host-name","ssh_target","remote-state","prefix","action-name","action-timeout","action-pair","action-many","action-regex"]:
  for with_native in [None,False,True]:
   c=config();h=c["hosts"]["one"]
   if with_native is not None:
    h["native_jobs"]=jobs()
    if with_native:h["native_jobs"]["entry"]["sha256"]="bad"
   if changed=="state_dir":c["state_dir"]="relative"
   elif changed=="root":c["controller_workspace_roots"]=["relative"]
   elif changed=="checkpoint-pair":h["checkpoint_binary"]="/pin"
   elif changed=="checkpoint-host":h.update(checkpoint_binary="/pin",checkpoint_binary_sha256="a"*64)
   elif changed=="checkpoint-pin":h.update(checkpoint_binary="bad",checkpoint_binary_sha256="a"*64,execution_mode="operator",allow_execute=True,allow_job_network=True)
   elif changed=="operator-policy":h.update(execution_mode="operator",denied_executables=["/bin/x"])
   elif changed=="operator-network":h.update(execution_mode="operator",allow_execute=True)
   elif changed=="host-name":c["hosts"]["bad host"]=c["hosts"].pop("one")
   elif changed=="ssh_target":h["ssh_target"]="-x"
   elif changed=="remote-state":h.update(allow_execute=True,remote_state_dir="relative")
   elif changed=="prefix":h["allowed_cwd_prefixes"]=["relative"]
   else:
    action={"executable":"/bin/true"}
    h["privileged_actions"]={"run":action}
    if changed=="action-name":h["privileged_actions"]={"bad name":action}
    elif changed=="action-timeout":action["timeout_seconds"]=0
    elif changed=="action-pair":action["allow_extra_args"]=True
    elif changed=="action-many":action.update(allow_extra_args=True,extra_arg_patterns=["x"]*33)
    elif changed=="action-regex":action.update(allow_extra_args=True,extra_arg_patterns=["["])
   add("error-precedence-"+changed+"-"+str(with_native),100,c)
 for before in ["ssh","checkpoint","regex","valid-regex"]:
  for order in [False,True]:
   a=host();z=host();a["native_jobs"]=jobs();z["native_jobs"]=jobs();z["native_jobs"]["entry"]["sha256"]="bad"
   if before=="ssh":a["ssh_target"]=""
   elif before=="checkpoint":a["checkpoint_binary"]="/pin"
   elif before=="regex":a["privileged_actions"]={"one":{"executable":"/bin/true","allow_extra_args":True,"extra_arg_patterns":["["]}}
   else:a["privileged_actions"]={"one":{"executable":"/bin/true","allow_extra_args":True,"extra_arg_patterns":[r"\p{Greek}+"]}}
   c=config();c["hosts"]={"z":z,"a":a} if order else {"a":a,"z":z};add("map-order-first-error-"+before,100,c)
 for pattern in ["a+",r"\p{Greek}+",r"(?i:abc)",r"a{1,3}","[",r"\p{UnknownClass}"]:
  c=config();h=c["hosts"]["one"];h["native_jobs"]=jobs();h["privileged_actions"]={"run":{"executable":"/bin/true","allow_extra_args":True,"extra_arg_patterns":[pattern]}};add("native-plus-original-regex-"+pattern,100,c)
 for roots in [[],["/allowed"],["/","/two"],["relative"]]:
  c=config();h=c["hosts"]["one"];h.update(execution_mode="operator",allow_execute=True,allow_job_network=True,allowed_cwd_prefixes=roots,native_jobs=jobs());add("current-operator-cwd-policy",100,c)
 for extra in ["unknown", "nativeJobs", "native_jobs_extra"]:
  c=host();c[extra]={"entry":[1,False,None],"x":"\u0000"};add("ignored-host-unknown",101,c)
 raw='{"ssh_target":"node","remote_state_dir":"/jobs","native_jobs":null,"native_jobs":null}'
 add("duplicate-native-jobs",101,raw,True)
 # These cross the initial schema/arena borrow and error-output extents.
 large=jobs();large["entry"]["executable"]="/"+"x"*(4<<20)+"/hia-job-entry";native(large,"wide-typed-role-string")
 c=config();h=c["hosts"].pop("one");h["native_jobs"]=jobs();h["native_jobs"]["entry"]["sha256"]="bad";c["hosts"]["x"*(2<<20)]=h;add("wide-native-error-before-host-name",100,c)
 c=config();c["hosts"]={f"host-{i:04d}":dict(host(),native_jobs=jobs()) for i in range(4096)};add("wide-valid-host-arena",100,c)
 return rows
