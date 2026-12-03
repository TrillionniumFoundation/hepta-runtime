import ctypes,fcntl,hashlib,importlib.util,json,mmap,os,pathlib,struct,subprocess,sys,time
os.umask(0o077)
out=pathlib.Path("/home/qian-qi/HeptaRuntimeTasks/hia-E-service-native-config-diagnosis-20261203-2c4ada-v1");out.mkdir(mode=0o700)
root=pathlib.Path("/home/qian-qi/HeptaRuntimeTasks/hia-common-D6-R6-installed-20261203-2c4ada")
source=root/"hepta"; runtime=root/"runtime"
r=json.loads(pathlib.Path("/home/qian-qi/HeptaRuntimeTasks/hia-E-component-execution-20261203-2c4ada-v1/report.json").read_bytes())
service=pathlib.Path(r["service_argv"][0]); elf=service.read_bytes();assert hashlib.sha256(elf).hexdigest()==r["service"]["sha256"]
assembly=source/"tools/hia_mcp_service_syscalls.S"
assert assembly.read_bytes()==subprocess.check_output(["git","--no-replace-objects","-C",str(source),"show","c981ee2e9a51406803735c230177321c5cdf59b4:tools/hia_mcp_service_syscalls.S"])
started=time.monotonic_ns()
subprocess.run(["/usr/bin/as","--64",str(assembly),"-o",str(out/"adapter.o")],check=True,capture_output=True,timeout=15)
subprocess.run(["/usr/bin/objcopy","-O","binary","-j",".text",str(out/"adapter.o"),str(out/"adapter.bin")],check=True,capture_output=True,timeout=15)
symbols={name:int(address,16) for address,kind,name in (line.split() for line in subprocess.check_output(["/usr/bin/nm","-n",str(out/"adapter.o")],text=True).splitlines())}
actual={k:176+v for k,v in symbols.items() if k.startswith("mcp_service_")}
def target(name):
 at=actual["mcp_service_"+name+"_hole"];return at+4+struct.unpack_from("<i",elf,at)[0]
roles=("bootstrap","setup","stream","dispatch","transport","response","scheduler","files","state","audit_transport","session","reply","canonical","config","admission","catalog","input_schema","controller_json","output_schema","sdk_request","json","sha","bridge","audit")
offsets={name:target(name) for name in roles};assert list(offsets.values())==sorted(offsets.values())
original=(out/"adapter.bin").read_bytes()
holes=[]
for k,v in actual.items():
 size=32 if k.endswith("_pin") else 4
 holes.extend(range(v-176,v-176+size))
assert all(original[i]==elf[176+i] for i in range(len(original)) if i not in holes)
start,end=offsets["config"],offsets["admission"]; flat=elf[start:end];(out/"original-service-config.flat").write_bytes(flat)
assert len(flat)>64 and end<=len(elf)
fd=os.memfd_create("hia-E-native-config-diagnosis",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
os.write(fd,flat);seals=fcntl.F_SEAL_SEAL|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_GROW|fcntl.F_SEAL_WRITE;fcntl.fcntl(fd,fcntl.F_ADD_SEALS,seals);assert fcntl.fcntl(fd,fcntl.F_GET_SEALS)==seals
libc=ctypes.CDLL(None,use_errno=True);libc.mmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_long];libc.mmap.restype=ctypes.c_void_p
address=libc.mmap(None,len(flat),mmap.PROT_READ|mmap.PROT_EXEC,mmap.MAP_PRIVATE,fd,0);assert address not in (None,ctypes.c_void_p(-1).value)
entry=ctypes.CFUNCTYPE(ctypes.c_uint32,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t)(address)
with open("/proc/self/mem","rb",buffering=0) as mem:
 mem.seek(address);assert mem.read(len(flat))==flat
config_path=pathlib.Path(r["service_argv"][1]);config_raw=config_path.read_bytes();assert hashlib.sha256(config_raw).hexdigest()==r["installed_binding"]["runtime_config_sha256"];cfg=json.loads(config_raw)
values=[]
for name,changed in [("actual-original-E",False),("pure-counterfactual-empty-operator-cwd-only",True)]:
 value={"configuration":json.loads(config_raw),"default_state_dir":cfg["state_dir"],"catalog_sha256":r["native_catalog"]["sha256"]}
 if changed:value["configuration"]["hosts"]["public_native"]["allowed_cwd_prefixes"]=[]
 raw=json.dumps(value,sort_keys=True,separators=(",",":")).encode();(out/(name+".input.json")).write_bytes(raw)
 ib=ctypes.create_string_buffer(raw);ob=ctypes.create_string_buffer(4<<20);wb=ctypes.create_string_buffer(64+262144*72+(9<<20))
 began=time.monotonic_ns();rc=int(entry(ib,len(raw),ob,4<<20,wb,len(wb)));duration=time.monotonic_ns()-began
 body=ob.raw[:rc] if 0<rc<=4<<20 else b""
 (out/(name+".output.json")).write_bytes(body)
 values.append({"name":name,"native_return":rc,"elapsed_ns":duration,"input_sha256":hashlib.sha256(raw).hexdigest(),"output_sha256":hashlib.sha256(body).hexdigest(),"output_bytes":len(body),"config_applied_to_service":False})
with open("/proc/self/mem","rb",buffering=0) as mem:mem.seek(address);assert mem.read(len(flat))==flat
assert config_path.read_bytes()==config_raw and service.read_bytes()==elf
report={"schema":"hia-E-actual-service-native-config-diagnosis.v1","status":"DIAGNOSTIC_COMPLETE_PARENT_HOLD","parent_status":"HOLD","model_requests":0,"business_mcp_calls":0,"actual_service":{"bytes":len(elf),"sha256":hashlib.sha256(elf).hexdigest()},"extracted_original_config_kernel":{"offset":start,"end":end,"bytes":len(flat),"sha256":hashlib.sha256(flat).hexdigest()},"adapter_template_equal_except_declared_relocations":True,"sealed_fd_rx_memory_before_after_equal":True,"actual_config_unchanged":True,"counterfactual_is_memory_only_not_authorized_configuration":True,"cases":values,"elapsed_ns":time.monotonic_ns()-started}
(out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
print(json.dumps(report,sort_keys=True))
libc.munmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t];libc.munmap(address,len(flat));os.close(fd)
