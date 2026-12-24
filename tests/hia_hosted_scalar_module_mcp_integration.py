#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual hosted multi-export object delivery through ordinary Runtime MCP.

Explicit disposable GitHub-hosted or original private local rootless SSH. No native Worker release, linking,
target execution, slot access, or production authority is granted.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import stat
import sys
import traceback

PROFILES = (
    ("hepta.hia.program.macos-arm64-scalar-module-object-hosted.v1",
     "arm64-apple-macos13", "MACHO64", "f1caeb3d139ba9bf76a20c27ac0a7212f345ca2978cbe0eb0ef6fee46612e5c3"),
    ("hepta.hia.program.android-arm64-scalar-module-object-hosted.v1",
     "aarch64-linux-android", "ELF64", "41f9c2adc13165eba8103bf51681a339284a2b8b41170428abd98113283ac9ce"),
)
FIELD = "hosted_scalar_module_object_profile"
VALIDATION_FIELD = "hosted_scalar_module_object_validation_profile"
VALIDATION = "hepta.hia.arm64-scalar-module-supplied-object-semantics.v1"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


PRIVATE_LOCAL_ENVIRONMENT = "private-local-ssh-v1"


def private_config_path(ssh):
    """Only the original owned rootless fixture's ordinary client config."""
    path = Path(ssh.ssh_config_file)
    directory = Path(ssh.directory)
    require(path.is_absolute() and path.resolve(strict=True) == path
            and directory.resolve(strict=True) == directory
            and path.parent == directory, "private SSH config path differs from original fixture")
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600,
            "private SSH config is not the original owned regular 0600 input")
    return str(path)


def verify_private_config(config, ssh, environment_profile):
    selected = config["hosts"]["loopback"]
    if environment_profile == PRIVATE_LOCAL_ENVIRONMENT:
        require(selected.get("ssh_config_file") == private_config_path(ssh),
                "private-local Runtime requires the exact owned SSH config; default config is refused")
        ssh.check_selection()
    else:
        require("ssh_config_file" not in selected, "private SSH config requires the explicit private-local profile")


def bind_private_config(config, ssh, environment_profile):
    selected = config["hosts"]["loopback"]
    if environment_profile == PRIVATE_LOCAL_ENVIRONMENT:
        expected = private_config_path(ssh)
        require("ssh_config_file" not in selected or selected["ssh_config_file"] == expected,
                "conflicting private SSH config selection")
        selected["ssh_config_file"] = expected
    verify_private_config(config, ssh, environment_profile)


def run_scene(transport, session, row, source, journal, support, output):
    profile, triple, format_name, object_sha = row
    producer = session.manifest["selected_capabilities"]["compiler"]["producer"]
    require(producer["profile"] == profile and producer["target"] == triple
            and producer["format"] == format_name
            and producer["mandatory_supplied_object_validation_before_service_publication"] is True
            and producer[VALIDATION_FIELD] == VALIDATION,
            "MCP discovery selected a different producer")
    example = session.read_json(session.manifest["resources"]["examples"])
    session.freeze({**example["workload"], "entry": "hia_region_fold"},
                   objective=example["objective"], budget={"max_native_wall_ms":60000})
    candidate = session.import_program(source, format="hia-asm.v1")
    proof = session.verify(candidate)
    require(proof[FIELD] == profile and proof["target_triple"] == triple
            and proof["object_format"] == format_name
            and VALIDATION_FIELD not in proof
            and [check["status"] for check in proof["checks"]] == ["proved"]
            and proof["checks"][0]["execution_authority_granted"] is False,
            "MCP Core admission changed the exact proof scope")
    arguments = session.arguments(candidate=candidate, backend_profile=session.backend,
        output_kind="object", codegen={"kind":"canonical","lowering_profile":session.profiles["lowering"]},
        verification_receipts=[proof["verification_receipt"]])
    reply = session.client.call("hia_emit", arguments)
    result = reply["result"]
    require(result[FIELD] == profile and result[VALIDATION_FIELD] == VALIDATION
            and result["target_triple"] == triple and result["object_format"] == format_name
            and result["codegen_backend"] == "hia-direct"
            and all(result[k] is False for k in ("linker_used","native_execution_observed","adopted",
                                               "llvm_codegen_used","external_assembler_used"))
            and not any(k in result for k in ("hosted_scalar_object_profile","hosted_scalar_object_owner_profile",
                                             "hosted_scalar_object_proof_profile")),
            "MCP emit introduced an old producer or execution marker")
    data = session.read(result["native_artifact"])
    receipt = session.read_json(result["build_receipt"])
    report = receipt["native_build"]["producer_receipt"]["supplied_object_validation"]
    require(sha(data) == object_sha == receipt["native_build"]["artifact_sha256"]
            == report["object_binding"]["object_sha256"], "retained object identity differs")
    require(report["profile"] == VALIDATION and report["ok"] is True
            and report["status"] == "smt_validated_not_executed"
            and report["scope"]["execution_authorized"] is False
            and set(report["entries"]) == {"hia_region_fold","hia_region_byte"},
            "object validation omitted a public export or changed authority")
    for entry in report["entries"].values():
        require([o["result"] for o in entry["obligations"]] == ["sat","unsat","unsat","unsat","unsat"],
                "object validation omitted an original proof obligation")
    (output/"object").write_bytes(data)
    support.write_json(output/"build-receipt.json", receipt)
    before = support.job_ids(transport, journal)
    wrong = session.arguments(candidate=candidate, base_program=None, validation_profile=session.profiles["validation"],
        claims=["lowering_refinement"], subject={"kind":"native_artifact","backend_profile":session.backend,
        "native_artifact":result["native_artifact"],"build_receipt":result["build_receipt"]})
    for tool, args in (
        ("hia_verify",wrong),
        ("hia_slot_status",{"catalog_sha256":arguments["catalog_sha256"],"request_key":"refused-slot",
                            "target_slot":"unavailable"})):
        rejected = session.client.call(tool,args,expected_status="rejected")
        require(rejected["error"]["code"] == "E_HIA_HOSTED_SCALAR_MODULE_PROFILE",
                "object-only provider did not refuse unsupported authority")
    require(support.job_ids(transport,journal)==before, "refused new authority admitted a Worker")
    require(session.client.call("hia_emit",arguments)==reply, "same-key completion changed")
    require(support.job_ids(transport,journal)==before, "same-key replay launched a replacement Worker")
    return {"arguments":arguments,"reply":reply,"jobs_before_restart":before,
            "object_sha256":object_sha,"proof":proof,"all_public_exports":sorted(report["entries"])}


def main(*, producer_rows=PROFILES, worker_selector="--hosted-scalar-module-object-profile",
         profile_field=FIELD, effective_field="hosted_scalar_module_object", scene_runner=run_scene,
         lane_prefix="hosted-module"):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","runtime-source","hepta","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--expected-runtime-source",required=True)
    parser.add_argument("--expected-hepta-source",required=True)
    parser.add_argument("--environment-profile", choices=("github-disposable-ssh-v1","private-local-ssh-v1"),
                        default="github-disposable-ssh-v1")
    parser.add_argument("--allow-disposable-sshd",action="store_true")
    parser.add_argument("--allow-private-local-sshd",action="store_true")
    parser.add_argument("--private-local-root",type=Path)
    args=parser.parse_args()
    args.existing_dev_root=None
    args.existing_dev_ssh_target=None
    require(not any(key.startswith(("HEPTA_HIA_","HIA_TRANSPORT_")) for key in os.environ),
            "inherited HIA selections are not admitted")
    runtime_source,hepta,runtime=(args.runtime_source.resolve(strict=True),args.hepta.resolve(strict=True),
                                  args.runtime.resolve(strict=True))
    output=args.output.absolute()
    report={"passed":False,"native_worker_release_qualified":False,"target_execution_observed":False,
            "production_activated":False,"scenes":[],"environment_profile":args.environment_profile}
    support_path=runtime_source/"tests/hia_native_helper_mcp_integration.py"
    reviewed=subprocess.check_output(["git","-C",str(runtime_source),"show",
        args.expected_runtime_source+":tests/hia_native_helper_mcp_integration.py"])
    require(reviewed==support_path.read_bytes(),"support source differs from selected Runtime")
    import types
    support=types.ModuleType("reviewed_native_support")
    support.__file__=str(support_path)
    sys.modules[support.__name__]=support
    exec(compile(reviewed,str(support_path),"exec"),support.__dict__)
    workspace=support.environment_workspace(args,os.environ)
    require(output.is_relative_to(workspace) and output.parent.resolve(strict=True)==output.parent
            and not output.exists() and not output.is_relative_to(runtime_source)
            and not output.is_relative_to(hepta), "fresh selected evidence root required")
    output.mkdir(mode=0o700)
    private=workspace/("hia-module-mcp-private-"+output.name)
    private.mkdir(mode=0o700)
    inputs=private/"inputs";inputs.mkdir(mode=0o700)
    environment=support.clean_environment()
    ssh=None
    transport=None
    try:
        before={"runtime":support.source_identity(runtime_source,args.expected_runtime_source),
                "hepta":support.source_identity(hepta,args.expected_hepta_source)}
        report["sources"]=before
        report["runtime_binary_sha256"]=sha(runtime.read_bytes())
        report["python_source_imports"]=support.prepare_source_imports([hepta,runtime_source], private/"import-cache")
        sys.path.insert(0,str(hepta))
        from tools.hia_agent_native_qualification import Session, ToolClient
        from tools.hia_agent_native_transport import MCPStdio
        sys.path.insert(0,str(runtime_source/"deploy"))
        from hia_mcp_catalog import verify_native
        catalog_path=hepta/"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"
        require(catalog_path.read_bytes()==(runtime_source/"src/mcp/hia_tool_catalog.json").read_bytes(),
                "Core and Runtime catalogs differ")
        source=(hepta/"tests/fixtures/hia_host_region/scalars.hepta").read_text()
        ssh=support.environment_ssh(args,runtime_source=runtime_source,private=private,
                                    output=output,environment=environment)
        ssh.start()
        if args.environment_profile==support.PRIVATE_LOCAL_ENVIRONMENT:
            ssh.check_selection()
        with (output/"calls.jsonl").open("xb") as journal:
            for index,row in enumerate(producer_rows):
                profile=row[0]
                lane=output/f"target-{index}";lane.mkdir(mode=0o700)
                manifest=subprocess.run([sys.executable,"-B","-E","-s","-X","pycache_prefix="+str(private/"import-cache"),
                    "-m","hepta.hia_agent_worker",worker_selector,profile,
                    "--installation-manifest"],cwd=hepta,env=environment,capture_output=True,timeout=30,check=True)
                require(not manifest.stderr,"Worker manifest had stderr")
                pins=json.loads(manifest.stdout)
                require(set(pins)=={"worker_sha256","backend_sha256","catalog_sha256"}
                        and pins["catalog_sha256"]==sha(catalog_path.read_bytes()),"installation catalog mismatch")
                support.write_json(lane/"installation.json",pins)
                state=private/f"target-{index}";state.mkdir(mode=0o700)
                config={"state_dir":str(state/"controller-state"),"controller_workspace_roots":[str(output)],
                    "hosts":{"loopback":{"execution_mode":"operator","ssh_target":ssh.target,"platform":"linux",
                        "remote_state_dir":str(state/"owner-state"),"allow_execute":True,"allow_write":True,
                        "allow_job_network":True,"allow_detached_fallback":False,
                        "allowed_read_path_prefixes":[str(hepta),str(output),str(private),str(Path(sys.executable).parent),"/usr/bin"],
                        "allowed_write_path_prefixes":[str(private),str(output)]}},
                    "hia_worker":{"host":"loopback","python_executable":sys.executable,
                        "working_directory":str(hepta),"state_root":str(state/"worker-state"),
                        "artifact_roots":[str(inputs)],**pins,profile_field:profile,
                        "timeout_seconds":120,"memory_max_bytes":1073741824}}
                bind_private_config(config, ssh, args.environment_profile)
                config_path=lane/"runtime-config.json";support.write_json(config_path,config)
                def open_transport():
                    retained=json.loads(config_path.read_bytes())
                    require(retained==config, "Runtime config changed after the original binding")
                    verify_private_config(retained, ssh, args.environment_profile)
                    return MCPStdio([str(runtime),"mcp","--path",str(output),"--runtime-config",str(config_path)],
                                    cwd=runtime_source,env=ssh.env,timeout=180)
                transport=open_transport()
                verify_native(transport.list_tools())
                effective=support.generic_call(transport,"effective_config",{},journal)
                selection=effective["hia_worker"]["selected_profiles"]
                require(selection.get(effective_field)==profile
                        and selection.get("hosted_scalar_object") is None
                        and selection.get("worker_release") is False,
                        "ordinary Runtime configuration did not select exact object-only profile")
                support.write_json(lane/"effective-config.json",effective)
                def client_for(t):
                    def observed_call(tool, arguments):
                        if args.environment_profile==support.PRIVATE_LOCAL_ENVIRONMENT:
                            ssh.check_selection()
                        result=t.call(tool,arguments)
                        if args.environment_profile==support.PRIVATE_LOCAL_ENVIRONMENT:
                            ssh.check_selection()
                        return result
                    return ToolClient(observed_call,catalog_path=catalog_path,
                                      journal=lambda event:support.record(journal,event))
                session=Session(client_for(transport),prefix=f"{lane_prefix}-{index}")
                scene=scene_runner(transport,session,row,source,journal,support,lane)
                transport.close();transport=open_transport()
                require(client_for(transport).call("hia_emit",scene["arguments"])==scene["reply"],
                        "restart changed original completed object result")
                require(support.job_ids(transport,journal)==scene["jobs_before_restart"],
                        "restart replay launched a replacement Worker")
                transport.close();transport=None
                report["scenes"].append({"profile":profile,"installation":pins,**scene})
                support.write_json(output/"report.json",report)
        after={"runtime":support.source_identity(runtime_source,args.expected_runtime_source),
               "hepta":support.source_identity(hepta,args.expected_hepta_source)}
        require(before==after,"source identities changed")
        report["sources_after"]=after
        report["passed"]=True
    except BaseException:
        report["error"]=traceback.format_exc()
        raise
    finally:
        if transport is not None:transport.close()
        if ssh is not None:
            errors=ssh.close()
            if errors:
                report["passed"]=False
                report["cleanup_errors"]=errors
        support.write_json(output/"report.json",report)
        require(report["passed"],"object-only MCP qualification did not complete")


if __name__=="__main__":
    main()
