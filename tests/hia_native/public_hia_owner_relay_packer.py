#!/usr/bin/env python3
"""Run all 162 native buffer, 14 original observer and 8 ELF relay controls.

Only physical input and output locations are parameters. The original corpus,
full-buffer comparisons, resource limits and refusal expectations stay fixed.
The embedded service in this packer corpus is an explicit format fixture.
"""
from pathlib import Path
import argparse, hashlib, importlib.util, json, struct, sys, subprocess, os, stat, time
sys.dont_write_bytecode=True
parser=argparse.ArgumentParser(description=__doc__)
for name in ("runtime-source","compiler-source","template-source","packer-manifest","relay-manifest","json-manifest","output"):
    parser.add_argument("--"+name,type=Path,required=True)
args=parser.parse_args()
assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
RUNTIME=args.runtime_source.resolve(strict=True)
COMPILER=args.compiler_source.resolve(strict=True)
TEMPLATE=args.template_source.resolve(strict=True)
OUTPUT=args.output.absolute()
assert not any(OUTPUT.is_relative_to(root) for root in (RUNTIME,COMPILER,TEMPLATE))
OUTPUT.mkdir(mode=0o700,parents=True,exist_ok=False)
SHA=lambda b:hashlib.sha256(b).hexdigest()
assert subprocess.check_output(["/usr/bin/git","--no-replace-objects","rev-parse","HEAD"],cwd=COMPILER).strip()==b"d3e2c90173cf733e42b299d0c4274df4b593a12f"
sys.path.insert(0,str(RUNTIME/"scripts"))
from hia_native_loader import NativeModule
manifest=args.packer_manifest.resolve(strict=True)
metadata=json.loads(manifest.read_bytes())
image=manifest.parent/metadata["image"]
assert metadata["compiler_commit"]=="d3e2c90173cf733e42b299d0c4274df4b593a12f"
assert metadata["source_sha256"]==SHA((RUNTIME/"native/public_hia_owner_relay_packer.hepta").read_bytes())=="c07059b6c0a6eefa07c5e5787a0a8ba8af23135e5fff288bc085463d80943b84"
assert metadata["image_sha256"]==SHA(image.read_bytes())=="541cfec5cbca67eff2b7890ae430b68bfac0d1bfcc59fdee688fe47cfe0021cc"
composition_path=RUNTIME/"native/public_hia_owner_relay_packer_composition.json"
composition=json.loads(composition_path.read_bytes())
author_path=RUNTIME/"authoring/public_hia_owner/author_relay_packer.py"
spec=importlib.util.spec_from_file_location("relay_packer_author_controls",author_path)
author=importlib.util.module_from_spec(spec);spec.loader.exec_module(author)
retained_path=TEMPLATE/"tools/hia_mcp_service_syscalls.S"
prefix,holes=author.template(RUNTIME,retained_path.read_bytes())
assert SHA(prefix)==composition["template"]["sha256"] and len(prefix)==1032
assert holes==composition["template"]["holes"]
role_manifests={"public-hia-owner-relay":args.relay_manifest.resolve(strict=True),
                "public-hia-owner-relay-json":args.json_manifest.resolve(strict=True)}
captured_paths=[manifest,image,composition_path,author_path,retained_path,
                RUNTIME/"asm/public_hia_owner_relay.S",
                RUNTIME/"native/public_hia_owner_relay_packer.hepta",
                RUNTIME/"scripts/hia_native_loader.py",*role_manifests.values()]
for path in role_manifests.values():
    info=json.loads(path.read_bytes())
    captured_paths.append(path.parent/info["image"])
frozen={str(path):path.read_bytes() for path in captured_paths}
rows=[]; fixed=[]
def service(size):
    raw=bytearray((bytes(range(256))*((size+255)//256))[:size])
    raw[:7]=b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI",raw,16,2,62,1)
    return bytes(raw)
def packet(a,b,c):
    return b"HHRLPK01"+struct.pack("<3Q",len(a),len(b),len(c))+a+b+c
def expected(a,b,c):
    raw=bytearray(prefix); total=len(raw)+len(a)+len(b)+len(c)
    struct.pack_into("<Q",raw,96,total);struct.pack_into("<Q",raw,104,total)
    at=len(raw)
    for role,part in zip(("relay","json","service"),(a,b,c)):
        offset=holes[role];struct.pack_into("<i",raw,offset,at-offset-4);at+=len(part)
    struct.pack_into("<I",raw,holes["service_size"],len(c))
    return bytes(raw)+a+b+c
def original_receipt(name,wire,capacity,code,expect_output):
    # This remains the original fixed d3 1MiB observer, with its original limits.
    from tools.qualify_hia_selfhost import invoke
    d=OUTPUT/"original-observer";d.mkdir(exist_ok=True)
    record,raw=invoke(d,name,image,wire,capacity=capacity,workspace_size=256,workspace_fill=0x5A,output_initial=b"\xc3"*capacity)
    assert record.get("status")=="returned" and type(record.get("abi_status")) is int and record["abi_status"]==0,record
    assert type(record.get("core_u32")) is int and record["core_u32"]==code,record
    assert type(record.get("result_u64")) is int and record["result_u64"]==code,record
    assert record.get("source_unchanged") is True and record.get("input_sha256")==SHA(wire),record
    assert record.get("artifact_sha256")==metadata["image_sha256"],record
    assert record.get("output_sha256")==SHA(raw) and raw==expect_output,record
    assert type(record.get("input_bytes")) is int and record["input_bytes"]==len(wire),record
    assert record.get("forbidden_compiler_modules_loaded")==[],record
    assert record["limits"]["cpu_seconds"]==10 and record["limits"]["address_bytes"]==256<<20,record
    assert all(v==0x5A5A5A5A5A5A5A5A for v in record["workspace_header"].values()),record
    fixed.append({"name":name,"receipt":str(d/(name+".receipt.json")),"return":code,"full_output_sha256":SHA(raw)})
sys.path.insert(0,str(COMPILER))
with NativeModule(manifest,manifest_sha256=SHA(manifest.read_bytes())) as module:
    def check(name,wire,good=None,capacity=4096,original=False,save=False,workspace=256):
        code=0xFFFFFFFF if good is None else (len(good) if len(good)<=capacity else 0xFFFFFFFE)
        target=b"\xc3"*capacity if code>=0xFFFF0000 else good+b"\xc3"*(capacity-len(good))
        actual=module.invoke_raw(wire,output_capacity=capacity,workspace_capacity=workspace,output_fill=0xC3,workspace_fill=0x5A)
        assert actual==(code,target,b"\x5a"*workspace),{"case":name,"expected_return":code,"actual_return":actual[0],"expected_output":SHA(target),"actual_output":SHA(actual[1]),"workspace":SHA(actual[2])}
        row={"case":name,"input_bytes":len(wire),"input_sha256":SHA(wire),"output_capacity":capacity,"return":code,"full_output_sha256":SHA(actual[1]),"full_workspace_sha256":SHA(actual[2])}
        if save and code<0xFFFF0000:
            path=OUTPUT/(name+".elf");path.write_bytes(actual[1][:code]);path.chmod(0o500);row["elf"]=str(path)
        rows.append(row)
        if original:original_receipt(name,wire,capacity,code,target)
    a,b,c=b"R",b"J",service(64)
    wire=packet(a,b,c);good=expected(a,b,c)
    for n in range(len(wire)):check("truncated-"+str(n),wire[:n],original=n in (0,7,31,32,97))
    for at in range(8):
        bad=bytearray(wire);bad[at]^=0x20;check("magic-"+str(at),bytes(bad),original=at==7)
    for index in range(3):
        values=(0,(1<<20)+1,1<<63,(1<<64)-1) if index<2 else (0,1,63,(16<<20)+1,1<<63,(1<<64)-1)
        for value in values:
            bad=bytearray(wire);struct.pack_into("<Q",bad,8+index*8,value);check("length-%d-%d"%(index,value),bytes(bad),original=index==2 and value==63)
    check("trailing-one",wire+b"\0");check("trailing-eight",wire+bytes(8),original=True)
    for at in list(range(7))+[16,17,18,19,20,21,22,23]:
        bad=bytearray(wire);bad[34+at]^=0x40;check("service-identity-"+str(at),bytes(bad),original=at==18)
    for capacity in (0,1,31,32,64,len(prefix)-1,len(prefix),len(good)-1,len(good),len(good)+31):
        check("output-capacity-"+str(capacity),wire,good,capacity,original=capacity in (0,len(good)-1,len(good)),workspace=0 if capacity==0 else 256)
    check("valid-minimum",wire,good,len(good)+257,original=True,save=True)
    for size in (65,127,128,129,4095,4096,4097):
        parts=(bytes(range(17)),bytes(range(29)),service(size))
        want=expected(*parts);check("valid-service-"+str(size),packet(*parts),want,len(want)+31)
    for role in ("public-hia-owner-relay","public-hia-owner-relay-json"):
        path=role_manifests[role]
        info=json.loads(path.read_bytes());raw=(path.parent/info["image"]).read_bytes()
        assert SHA(raw)==info["image_sha256"]
        if role.endswith("-json"):native_json=raw
        else:native_relay=raw
    parts=(native_relay,native_json,service(256));want=expected(*parts)
    check("real-native-modules-format-fixture",packet(*parts),want,len(want)+73,original=True,save=True)
    pattern=bytes(range(256))*4096
    parts=(pattern,pattern[::-1],service(16<<20));want=expected(*parts);wire=packet(*parts)
    check("maximum-all-three",wire,want,20<<20,save=True)
    check("maximum-output-short",wire,want,len(want)-1)
    check("maximum-trailing-byte",wire+b"\0",capacity=20<<20)
    for index in (0,1,2):
        bad=bytearray(wire);struct.pack_into("<Q",bad,8+8*index,len(parts[index])+1)
        check("maximum-overflow-"+str(index),bytes(bad),capacity=20<<20)
exe=OUTPUT/"real-native-modules-format-fixture.elf"
mechanical=[]
cases=[("argc-0",[],{}),("argc-1",["x"],{}),("argc-3",["x"]*3,{}),("argc-5",["x"]*5,{}),
       ("argument-4097",["x"*4097,"y","z","w"],{}),
       ("environment-8192",["x","y","z","w"],{"A":"x"*8190}),
       ("environment-129",["x","y","z","w"],{"X%d"%i:"" for i in range(129)}),
       ("environment-capacity",["x","y","z","w"],{"X%03d"%i:"x"*8185 for i in range(70)})]
for name,args,env in cases:
    run=subprocess.run([str(exe),*args],input=b"",stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=5)
    assert (run.returncode,run.stdout,run.stderr)==(65,b"",b""),(name,run.returncode,run.stdout,run.stderr)
    mechanical.append({"case":name,"returncode":run.returncode,"stdout_sha256":SHA(run.stdout),"stderr_sha256":SHA(run.stderr)})
assert (len(rows),len(fixed),len(mechanical))==(162,14,8)
assert all(Path(name).read_bytes()==raw for name,raw in frozen.items())
report={"parameterized_original_control_source_sha256":"936172f3e9cdea3581e95e8c58467a402fd0757283ad00ce39e71ac202b47b4e",
        "complete_original_case_counts_retained":True,"terminal_all_inputs_unchanged":True,
        "schema":"hepta.runtime.public-hia-owner.relay-packer-native-controls.v1","status":"PASS",
        "cases":len(rows),"original_fixed_observer_cases":len(fixed),"mechanical_elf_refusal_cases":len(mechanical),
        "all_output_workspace_bytes_compared":True,"maximum_payload_bytes":18<<20,"maximum_output_capacity":20<<20,
        "source_sha256":metadata["source_sha256"],"image_sha256":metadata["image_sha256"],"manifest_sha256":SHA(manifest.read_bytes()),
        "borrowed_buffer_loader_sha256":SHA((RUNTIME/"scripts/hia_native_loader.py").read_bytes()),
        "test_source_sha256":SHA(Path(__file__).read_bytes()),
        "format_service_is_synthetic_fixture":True,"actual_service_business_qualified":False,
        "observations":rows,"original_fixed_observer":fixed,"mechanical_elf_refusals":mechanical}
(OUTPUT/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
print(json.dumps({k:v for k,v in report.items() if k not in ("observations","original_fixed_observer","mechanical_elf_refusals")},sort_keys=True),flush=True)
