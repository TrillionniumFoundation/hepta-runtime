# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Prepare fixed original bytes for the reviewed Colab route; never execute science."""
import argparse,base64,hashlib,json,os,resource,signal,sys,time,types
from pathlib import Path
HERE=Path(__file__).resolve().parent
_bundle_raw=(HERE/"private_bundle.py").read_bytes()
if hashlib.sha256(_bundle_raw).hexdigest()!="5badfa2539c5506f97b9e557dddd69610bbc48f3dfea0ac93a2e54d72b914374":
    raise RuntimeError("private_bundle_source_identity")
b=types.ModuleType("private_bundle");sys.modules["private_bundle"]=b
exec(compile(_bundle_raw,str(HERE/"private_bundle.py"),"exec"),b.__dict__)
SEAL="d6ae6dc72dc4480c00b2dc2d50c6e7460b592cd3823267215bb73ed1a277b19c"
PROTOCOL="36d02fd628e6c4e6abe8e73d5b5e29e11cf68798055c073a176314dcdac2dce1"
TASK="wsp-q32-fixed-label66-20261215-5177-v1"
CLOUD="/content/wsp_q32_fixed_label66_20261215_5177_v1"
REMOTE="/home/qian-qi/wsp_colab_fixed66_inputs_20261215_5177_v1"
MODULE_ORDER=("private_bundle","original_shards","cloud120_owner","cloud66_entry")
def enc(obj):return (json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def raw_id(raw):return {"bytes":len(raw),"sha256":b.sha(raw)}
def assemble(cfg,modules):
    encoded_modules={name:{"base64":base64.b64encode(raw).decode(),**raw_id(raw)}
                     for name,raw in modules.items()}
    body=("# Copyright 2026 Muvon Un Limited\n# SPDX-License-Identifier: Apache-2.0\n"
        "# Frozen transport only. Scientific source and original ELF remain separate byte inputs.\n"
        "import base64,hashlib,json,sys,types\n"
        "_modules="+repr(encoded_modules)+"\n"
        "_cfg=json.loads("+repr(json.dumps(cfg,sort_keys=True,separators=(",",":")))+")\n"
        "for _name in "+repr(MODULE_ORDER)+":\n"
        "    if _name in sys.modules:raise RuntimeError('transport_module_shadow')\n"
        "    _r=_modules[_name];_raw=base64.b64decode(_r['base64'],validate=True)\n"
        "    if len(_raw)!=_r['bytes'] or hashlib.sha256(_raw).hexdigest()!=_r['sha256']:raise RuntimeError('transport_module_identity')\n"
        "    _m=types.ModuleType(_name);sys.modules[_name]=_m\n"
        "    exec(compile(_raw,'<frozen-'+_name+'>','exec'),_m.__dict__)\n"
        "raise SystemExit(sys.modules['cloud66_entry'].main(_cfg))\n").encode()
    b.need(len(body)<=180000,"code_envelope_bound")
    return body
def prepare(config,transport_seal):
    b.need(set(config)=={"source_root","public_root","private_zip","native_image",
        "witness","label_plan","authority_result","authority_complete","output_root"},"prepare_config_schema")
    source=Path(config["source_root"]);out=Path(config["output_root"])
    b.need(source.is_absolute() and out.is_absolute() and source.resolve()==source and out.resolve()==out,
           "prepare_absolute_roots")
    source_seal_raw=b.read(source/"SOURCE_SEAL.json",{"bytes":3041,"sha256":SEAL},1<<20)
    source_seal=json.loads(source_seal_raw)
    ids=dict(source_seal["files"]);ids["SOURCE_SEAL.json"]=raw_id(source_seal_raw)
    b.need(len(ids)==21 and {p.name for p in source.iterdir()}==set(ids),"exact_science_source21")
    source_bytes={n:b.read(source/n,r,1<<20) for n,r in ids.items()}
    b.need(b.sha(source_bytes["PROTOCOL_FROZEN.json"])==PROTOCOL,"unchanged_science_protocol")
    original=json.loads(source_bytes["ORIGINAL_INPUT_MANIFEST.json"])
    selection=json.loads(source_bytes["INPUT_SELECTION.json"])
    b.need(selection["original_manifest"]==raw_id(source_bytes["ORIGINAL_INPUT_MANIFEST.json"]),"source_metadata_link")
    public={n:r for n,r in selection["files"].items() if not n.startswith("private/")}
    b.need(len(public)==38,"public_role_count")
    paths={"source_v2/"+n:str(source/n) for n in ids};rows={"source_v2/"+n:r for n,r in ids.items()}
    for n,r in public.items():paths["public/"+n]=str(Path(config["public_root"])/n);rows["public/"+n]=r
    rows["private/PRIVATE_ORIGINALS.zip"]=selection["private_zip"];paths["private/PRIVATE_ORIGINALS.zip"]=config["private_zip"]
    binding=json.loads(source_bytes["BINDING_TEMPLATE.json"])
    binding.update(source_seal_sha256=SEAL,private_zip=CLOUD+"/private/PRIVATE_ORIGINALS.zip",
        public_root=CLOUD+"/public",native_image=CLOUD+"/native/q32_branch_dag.so",
        out_dir=CLOUD+"/q32_fixed_label66_attempt_v1",cpu_id=0)
    binding["execution_owner"]={"provider":"colab","context_label":"__CURRENT_JOB__",
        "runtime_identity":{"kind":"root_observed_runtime_manifest","sha256":"__CURRENT_RUNTIME_SHA256__"}}
    fixed={"native/q32_branch_dag.so":("native_image",{"bytes":48544,"sha256":"318e4f1e5415d3292ab17a2fd483e225150ab3e7a3e6bf58321cc2afa19b30d5"}),
        "authority/RESULT.json":("authority_result",{"bytes":42500,"sha256":"bd4c464a1d8cc338e040a07c8801972ae58137cba61051a93ce90673d9af8011"}),
        "authority/COMPLETE.json":("authority_complete",{"bytes":588,"sha256":"6e34f2c3251c51342c9a915cafe211ee2d5d3e3a880ead189531b287c2adf0c5"})}
    for kind,role,name in (("witness","witness","WITNESS_CERTIFICATE.json"),("plan","label_plan","SELECTED_LABEL_PLAN.json")):
        rel="label/"+name;fixed[rel]=(role,binding["label_program"][kind]["identity"])
        binding["label_program"][kind]["path"]=CLOUD+"/"+rel
    binding["kernel_authority_paths"]={n:CLOUD+"/authority/"+n for n in ("RESULT.json","COMPLETE.json")}
    for rel,(role,identity) in fixed.items():paths[rel]=config[role];rows[rel]=identity
    modules={}
    for name in MODULE_ORDER:
        modules[name]=b.read(HERE/(name+".py"),transport_seal["files"][name+".py"],1<<20)
    out.mkdir(mode=0o700,exist_ok=False);b.syncdir(out.parent)
    binding_raw=enc(binding);b.new(out/"BINDING_TEMPLATE.json",binding_raw)
    rows["transport/BINDING_TEMPLATE.json"]=raw_id(binding_raw)
    paths["transport/BINDING_TEMPLATE.json"]=str(out/"BINDING_TEMPLATE.json")
    b.need(len(rows)==66,"transport66roles")
    tar_name="fixed66-private-inputs.tar"
    packed=b.pack(paths,rows,out/tar_name)
    cfg={"schema":"hepta-fixed66-private-transport-v1","request_id":TASK,"task_root":CLOUD,
        "bundle":{"name":tar_name,"bytes":packed["bytes"],"sha256":packed["sha256"]},
        "rows":rows,"binding_template_relative":"transport/BINDING_TEMPLATE.json",
        "source_relative":"source_v2","source_seal_sha256":SEAL,"protocol_sha256":PROTOCOL}
    b.new(out/"CLOUD_CONFIG_FROZEN.json",enc(cfg))
    code=assemble(cfg,modules);b.new(out/"cloud66_transport.py",code)
    manifest={"schema":"hepta-private-input-manifest-v1","owning_task":TASK,"is_private":True,
        "license_name":"LicenseRef-Hepta-Private","total_bytes":packed["bytes"],
        "files":[{"name":tar_name,"path":REMOTE+"/"+tar_name,"bytes":packed["bytes"],"sha256":packed["sha256"]}]}
    manifest_raw=enc(manifest);b.new(out/"PRIVATE_INPUT_MANIFEST.json",manifest_raw)
    artifacts=[f"wsp66-{i:02d}.tar.part" for i in range(16)]+[
        "SHARD_MANIFEST.json","TRANSPORT_RECEIPT.json","hepta-input-attestation.json"]
    entry="/home/qian-qi/.local/bin/hepta-compute-wsp-private-inputs-5177-v1"
    argv=[entry,"plan","--provider","colab","--account","qiqian","--accelerator","cpu",
        "--timeout","300","--request-id",TASK,"--source",REMOTE+"/cloud66_transport.py",
        "--private-input-manifest",REMOTE+"/PRIVATE_INPUT_MANIFEST.json",
        "--colab-job-release","wsp-private-inputs-20261215-5177-v1"]
    for name in artifacts:argv.extend(["--artifact",name])
    b.new(out/"UNEXECUTED_PLAN_ARGV.json",enc({"executable":argv[0],"args":argv[1:],
        "allocation_performed":False,"plan_created":False}))
    b.new(out/"UNEXECUTED_LIFECYCLE.json",enc({"execute":[entry,"execute",TASK],
        "inspect":[entry,"inspect",TASK],"collect":[entry,"collect",TASK,"--max-bytes",str(130<<20)],
        "no_unknown_retry":True,"max_new_runtime":1,"account":"qiqian","accelerator":"cpu",
        "provider_task_seconds":300,"single_child_owner_seconds":120,
        "release":"original formal collect/control owner; confirmation must be recovered"}))
    result={"schema":"hepta-fixed66-byte-preparation-v1","status":"PREPARED_NOT_PLANNED_OR_EXECUTED",
        "bundle":packed,"input_components":rows,"transport_code":raw_id(code),
        "private_input_manifest":raw_id(manifest_raw),"binding_template":raw_id(binding_raw),
        "science_source_seal_sha256":SEAL,"science_protocol_sha256":PROTOCOL,
        "compressed_original_ZIP_passed_unchanged":True,"private_graph_JSON_decodes":0,
        "scientific_model_solver_native_DP_calls":0,"provider_calls":0,
        "input_manifest_budget_is_actual_tar_bytes":True,"unpacked_outer_payload_max":32<<20,
        "inner_selected_data_decode_budget_owned_by_original_science":True}
    b.new(out/"PREPARE_RESULT.json",enc(result));return result
def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--config",required=True);p.add_argument("--config-sha256",required=True)
    p.add_argument("--transport-seal-sha256",required=True);args=p.parse_args()
    os.umask(0o077);resource.setrlimit(resource.RLIMIT_AS,(512<<20,)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(20,20));resource.setrlimit(resource.RLIMIT_FSIZE,(32<<20,)*2)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    def alarm(_s,_f):raise TimeoutError("byte_preparation_deadline")
    signal.signal(signal.SIGALRM,alarm);signal.setitimer(signal.ITIMER_REAL,25)
    began=time.monotonic();cfg=None
    try:
        raw=Path(args.config).read_bytes();b.need(len(raw)<=65536 and b.sha(raw)==args.config_sha256,"preparation_config_identity")
        cfg=json.loads(raw)
        raw=(HERE/"TRANSPORT_SOURCE_SEAL.json").read_bytes()
        b.need(len(raw)<=65536 and b.sha(raw)==args.transport_seal_sha256,"transport_source_seal")
        seal=json.loads(raw)
        for name,identity in seal["files"].items():b.read(HERE/name,identity,1<<20)
        result=prepare(cfg,seal)
        print(json.dumps({"status":result["status"],"bundle":result["bundle"],
            "transport_code":result["transport_code"],"elapsed_seconds":time.monotonic()-began,
            "provider_calls":0,"native_calls":0,"data_JSON_decodes":0}),flush=True);return 0
    except BaseException as exc:
        result={"status":"PREPARATION_FAILED_OR_INCOMPLETE","error_type":type(exc).__name__,
            "message":str(exc)[:1024],"elapsed_seconds":time.monotonic()-began,
            "provider_calls":0,"native_calls":0,"automatic_retry":False}
        if cfg is not None:
            try:b.new(Path(cfg["output_root"])/"FAILURE.json",enc(result))
            except BaseException:pass
        print(json.dumps(result),flush=True);return 2
    finally:signal.setitimer(signal.ITIMER_REAL,0)
if __name__=="__main__":raise SystemExit(main())
