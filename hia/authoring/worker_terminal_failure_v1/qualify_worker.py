#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Finite formal Worker-source, real kernel and original native ledger controls.

The exact production START_CODE creates the unit, stages the selected request,
seals a complete ELF entry and stdin, runs its original supervisor/reap path,
and contacts its original keeper from a fresh process. Entry business programs
and controller-owner authority are explicit fixtures; no production/default or
cold admission is claimed.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import signal
import stat
import struct
import subprocess
import sys
import time
import types
import uuid
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import protocol as p
import qualify_lease as lease
import qualify_kernel as kernel
import observe_worker_context as context
import observe_kernel_audit as kernel_audit
import failure_evidence
import source_profiles

def require(ok,message):
    if not ok:raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def manager_namespace(source):
    value = types.ModuleType("original_selected_system_manager")
    exec(compile(source, "<actual-runtime:system-manager>", "exec", dont_inherit=True, optimize=0), value.__dict__)
    value.SOURCE_SHA256 = sha(source.encode())
    return value



def connected_execution(runtime):
    raw=(runtime/"src/mcp/runtime/hia_worker_connected_exec_v2.py").read_bytes()
    entry=(runtime/"src/mcp/runtime/hia_worker_entry.py").read_text()
    jobs=(runtime/"src/mcp/runtime/jobs.rs").read_text()
    original,=re.findall(r'const START_CODE: &str = r#"(.*?)"#;',jobs,re.S)
    module=types.ModuleType("captured_connected_worker_v2")
    exec(compile(raw,"<actual-runtime:connected-worker-v2>","exec",dont_inherit=True,optimize=0),module.__dict__)
    require(sha(entry.encode())==module._HC_ORIGINAL_ENTRY_SHA256,
        "complete retained entry source differs")
    projected=module.project_hia_connected_start(original)
    selection={"schema":module._HC_PROTOCOL,"protocol":2,"source_sha256":sha(raw),
        "projected_start_sha256":sha(projected.encode()),
        "original_start_sha256":module._HC_ORIGINAL_START_SHA256,
        "reference_capture_sha256":module._HC_ORIGINAL_ENTRY_SHA256}
    bundle=entry+"\n"+raw.decode()+"\nbind_hia_connected_exec("+json.dumps(sha(raw))+", "+json.dumps(sha(projected.encode()))+")\n"
    return {"selection":selection,"projected":projected,"entry":bundle,
        "pack_launch":module.pack_hia_connected_launch_source}

def assess_connected_capture(row,selection):
    import math
    require(row.get("actual_sealed_worker_exec") is False,
        "connected execution cannot be described as sealed-inode execution")
    evidence=row.get("connected_exec_custody")
    require(type(evidence) is dict and set(evidence)=={"prepared","released"},
        "complete connected custody pair absent")
    prepared,released=evidence["prepared"],evidence["released"]
    keys={"schema","selection","job_id","request_digest","subject_sha256",
        "reference_entry_sha256","stdin_sha256","original_deadline_monotonic",
        "protocol","gate_opened","ptrace_seized","first_business_instruction_released",
        "parent_security_context","sealed_reference","connected_image","entry_capture_schema",
        "child_birth","pidfd_opened","ptrace_options","initial_wait_status","child",
        "mapped_image","kernel_write_open_errno","kernel_exec_stop","capture_complete_monotonic"}
    extra={"release_submitted_monotonic","ptrace_detach_returned",
        "release_returned_monotonic","released_after_deadline"}
    require(type(prepared) is dict and set(prepared)==keys
        and type(released) is dict and set(released)==keys|extra,
        "connected custody fields differ")
    comparison={key:value for key,value in released.items() if key not in extra}
    comparison["first_business_instruction_released"]=False
    require(comparison==prepared and prepared["selection"]==selection
        and prepared["schema"]=="hepta.hia.worker-connected-exec-custody.v2"
        and prepared["protocol"]==2 and type(prepared["protocol"]) is int
        and prepared["entry_capture_schema"]=="hepta.hia.worker-release-entry-capture.v1",
        "connected capture/release/source binding differs")
    require(prepared["first_business_instruction_released"] is False
        and released["first_business_instruction_released"] is True
        and released["ptrace_detach_returned"] is True
        and released["released_after_deadline"] is False,
        "kernel release was not verified under the original deadline")
    for field in ("gate_opened","ptrace_seized","pidfd_opened"):
        require(prepared[field] is True,"connected original custody incomplete")
    require(type(prepared["ptrace_options"]) is int and prepared["ptrace_options"]==0x100010
        and type(prepared["kernel_exec_stop"]) is int and prepared["kernel_exec_stop"]==4
        and type(prepared["kernel_write_open_errno"]) is int and prepared["kernel_write_open_errno"]==26,
        "kernel EXEC-stop or write-exclusion witness differs")
    status=prepared["initial_wait_status"]
    require(type(status) is int and os.WIFSTOPPED(status)
        and os.WSTOPSIG(status)==signal.SIGTRAP and status>>16==4,
        "original kernel wait is not the EXEC stop")
    times=[prepared["capture_complete_monotonic"],released["release_submitted_monotonic"],
        released["release_returned_monotonic"],prepared["original_deadline_monotonic"]]
    require(all(type(value) in (int,float) and math.isfinite(value) and value>0 for value in times)
        and times[0]<=times[1]<=times[2]<times[3],"connected original execution deadline differs")
    entry=row["entry"];identity=row["original_child"]
    require(prepared["child"]==prepared["child_birth"]
        and prepared["child"]["pid"]==identity["pid"]
        and prepared["child"]["process_group"]==identity["pid"]
        and prepared["child"]["session"]==identity["pid"]
        and prepared["child"]["parent_pid"]==row["origin"]["supervisor_pid"],
        "connected child birth differs from the original supervisor")
    for field in ("status","profile","namespaces","cgroup"):
        require(prepared["child"][field]==prepared["parent_security_context"][field],
            "original security context changed at execution")
    require(prepared["child"]["status"]["NoNewPrivs"]=="1"
        and bool(prepared["child"]["profile"]),"original protection unavailable")
    require(prepared["mapped_image"]==prepared["connected_image"]
        and prepared["mapped_image"]["mode"]==0o500
        and prepared["mapped_image"]["links"]==1,
        "mapped complete connected inode differs")
    require(prepared["sealed_reference"]["seals"]==15
        and prepared["sealed_reference"]["sha256"]==prepared["mapped_image"]["sha256"]==entry["entry_sha256"]
        and prepared["sealed_reference"]["bytes"]==prepared["mapped_image"]["bytes"]==entry["image_bytes"]
        and prepared["reference_entry_sha256"]==entry["entry_sha256"]
        and prepared["stdin_sha256"]==entry["stdin_sha256"]
        and prepared["subject_sha256"]==entry["subject_sha256"]
        and prepared["job_id"]==entry["job_id"]
        and prepared["request_digest"]==entry["request_digest"]
        and prepared["original_deadline_monotonic"]==entry["original_deadline_monotonic"],
        "original sealed reference, stdin or full request binding differs")
    return True

def verity_execution(runtime, installation):
    """Build the explicit compiled adapter and capture root authority once."""
    image_raw=(runtime/"src/mcp/runtime/hia_worker_verity_image_v1.py").read_bytes()
    exec_raw=(runtime/"src/mcp/runtime/hia_worker_verity_exec_v1.py").read_bytes()
    entry=(runtime/"src/mcp/runtime/hia_worker_entry.py").read_text()
    connected_raw=(runtime/"src/mcp/runtime/hia_worker_connected_exec_v2.py").read_bytes()
    jobs=(runtime/"src/mcp/runtime/jobs.rs").read_text()
    original,=re.findall(r'const START_CODE: &str = r#"(.*?)"#;',jobs,re.S)
    image=types.ModuleType("captured_verity_image_v1")
    exec(compile(image_raw,"<actual-runtime:verity-image-v1>","exec",dont_inherit=True,optimize=0),
         image.__dict__)
    adapter=types.ModuleType("captured_verity_exec_v1")
    exec(compile(entry+"\n"+connected_raw.decode()+"\n"+exec_raw.decode(),
                 "<actual-runtime:verity-worker-v1>","exec",dont_inherit=True,optimize=0),
         adapter.__dict__)
    require(sha(entry.encode())==adapter._HC_ORIGINAL_ENTRY_SHA256,
            "complete original sealed capture differs")
    projected=adapter.project_hia_connected_verity_start(original)
    pins={path:{"bytes":len((runtime/path).read_bytes()),"sha256":sha((runtime/path).read_bytes())}
          for path in adapter._HV_SOURCE_PATHS}
    capture=image.capture_installation(installation["path"],installation["sha256"],time.monotonic()+15)
    manifest=image.validate_capture(capture)
    require(manifest["runtime_sources"]==pins,"installed sources differ from the compiled adapter")
    selection={"schema":adapter._HV_PROTOCOL,"protocol":1,"source_pins":pins,
               "projected_start_sha256":sha(projected.encode()),
               "original_start_sha256":adapter._HC_ORIGINAL_START_SHA256,"installation":capture}
    encoded=lambda value:json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False)
    bundle=(entry+"\n"+connected_raw.decode()+"\nimport types as _hv_types\n"
        "_hv_image_contract=_hv_types.ModuleType('_compiled_hia_verity_image_v1')\n"
        "exec(compile("+encoded(image_raw.decode())+",'<compiled-runtime:verity-image-v1>',"
        "'exec',dont_inherit=True,optimize=0),_hv_image_contract.__dict__)\n"
        +exec_raw.decode()+"\nbind_hia_connected_verity(_hv_image_contract, "
        +encoded(pins)+", "+encoded(sha(projected.encode()))+")\n")
    return {"selection":selection,"projected":projected,"entry":bundle,
            "pack_launch":adapter.pack_hia_connected_launch_source}

def explicit_verity_installation(profile, protocol, path, pin):
    selected=profile==source_profiles.CONNECTED_VERITY
    require(selected==(protocol=="connected-fsverity-v1"),
            "immutable-image protocol requires its explicit source profile")
    require(selected==(path is not None and pin is not None)
            and (selected or path is None and pin is None),
            "immutable-image installation requires both explicit pins")
    if not selected:return None
    require(isinstance(path,Path) and path.is_absolute()
            and re.fullmatch(r"/etc/hepta-worker-connected-verity/[a-z][a-z0-9-]{0,63}/manifest.json",str(path))
            and type(pin) is str and re.fullmatch("[0-9a-f]{64}",pin)
            and pin!="0"*64,"canonical complete immutable-image installation required")
    return {"path":str(path),"sha256":pin}

def assess_verity_capture(row,selection):
    import math
    require(row.get("actual_sealed_worker_exec") is False,
        "connected execution cannot be described as sealed-inode execution")
    evidence=row.get("connected_verity_custody")
    require(type(evidence) is dict and set(evidence)=={"prepared","released"},
        "complete connected custody pair absent")
    prepared,released=evidence["prepared"],evidence["released"]
    keys={"schema","selection","job_id","request_digest","subject_sha256",
        "reference_entry_sha256","stdin_sha256","original_deadline_monotonic",
        "protocol","gate_opened","ptrace_seized","first_business_instruction_released",
        "parent_security_context","sealed_reference","connected_image","entry_capture_schema",
        "child_birth","pidfd_opened","ptrace_options","initial_wait_status","child",
        "mapped_image","kernel_fs_verity","kernel_exec_stop","capture_complete_monotonic",
        "installation_sha256","fs_verity","image_path","read_only_nosuid_nodev_mount",
        "same_boot_administrator_profile"}
    extra={"release_submitted_monotonic","ptrace_detach_returned",
        "release_returned_monotonic","released_after_deadline"}
    require(type(prepared) is dict and set(prepared)==keys
        and type(released) is dict and set(released)==keys|extra,
        "connected custody fields differ")
    comparison={key:value for key,value in released.items() if key not in extra}
    comparison["first_business_instruction_released"]=False
    require(comparison==prepared and prepared["selection"]==selection
        and prepared["schema"]=="hepta.hia.worker-connected-fsverity-custody.v1"
        and prepared["protocol"]==1 and type(prepared["protocol"]) is int
        and prepared["entry_capture_schema"]=="hepta.hia.worker-release-entry-capture.v1",
        "connected capture/release/source binding differs")
    require(prepared["first_business_instruction_released"] is False
        and released["first_business_instruction_released"] is True
        and released["ptrace_detach_returned"] is True
        and released["released_after_deadline"] is False,
        "kernel release was not verified under the original deadline")
    for field in ("gate_opened","ptrace_seized","pidfd_opened"):
        require(prepared[field] is True,"connected original custody incomplete")
    require(type(prepared["ptrace_options"]) is int and prepared["ptrace_options"]==0x100010
        and type(prepared["kernel_exec_stop"]) is int and prepared["kernel_exec_stop"]==4
        and prepared["kernel_fs_verity"]==prepared["fs_verity"]
        and prepared["read_only_nosuid_nodev_mount"] is True,
        "kernel EXEC-stop or write-exclusion witness differs")
    status=prepared["initial_wait_status"]
    require(type(status) is int and os.WIFSTOPPED(status)
        and os.WSTOPSIG(status)==signal.SIGTRAP and status>>16==4,
        "original kernel wait is not the EXEC stop")
    times=[prepared["capture_complete_monotonic"],released["release_submitted_monotonic"],
        released["release_returned_monotonic"],prepared["original_deadline_monotonic"]]
    require(all(type(value) in (int,float) and math.isfinite(value) and value>0 for value in times)
        and times[0]<=times[1]<=times[2]<times[3],"connected original execution deadline differs")
    entry=row["entry"];identity=row["original_child"]
    require(prepared["child"]==prepared["child_birth"]
        and prepared["child"]["pid"]==identity["pid"]
        and prepared["child"]["process_group"]==identity["pid"]
        and prepared["child"]["session"]==identity["pid"]
        and prepared["child"]["parent_pid"]==row["origin"]["supervisor_pid"],
        "connected child birth differs from the original supervisor")
    for field in ("status","profile","namespaces","cgroup"):
        require(prepared["child"][field]==prepared["parent_security_context"][field],
            "original security context changed at execution")
    require(prepared["child"]["status"]["NoNewPrivs"]=="1"
        and prepared["child"]["status"]["Seccomp"]=="2"
        and bool(prepared["child"]["profile"]),"original protection unavailable")
    require(prepared["mapped_image"]==prepared["connected_image"]
        and prepared["mapped_image"]["mode"]==0o555
        and prepared["mapped_image"]["links"]==1,
        "mapped complete connected inode differs")
    require(prepared["sealed_reference"]["seals"]==15
        and prepared["sealed_reference"]["sha256"]==prepared["mapped_image"]["sha256"]==entry["entry_sha256"]
        and prepared["sealed_reference"]["bytes"]==prepared["mapped_image"]["bytes"]==entry["image_bytes"]
        and prepared["reference_entry_sha256"]==entry["entry_sha256"]
        and prepared["stdin_sha256"]==entry["stdin_sha256"]
        and prepared["subject_sha256"]==entry["subject_sha256"]
        and prepared["job_id"]==entry["job_id"]
        and prepared["request_digest"]==entry["request_digest"]
        and prepared["original_deadline_monotonic"]==entry["original_deadline_monotonic"],
        "original sealed reference, stdin or full request binding differs")
    captured=selection["installation"]
    manifest=json.loads(captured["manifest_json"])
    require(sha(captured["manifest_json"].encode())==captured["sha256"]
        and prepared["installation_sha256"]==captured["sha256"]
        and prepared["same_boot_administrator_profile"]==manifest["profile"]
        and prepared["child"]["profile"]==manifest["profile"]+" (enforce)",
        "root installation, immutable selection or enforcing profile differs")
    images=[image for image in manifest["images"] if image["sha256"]==entry["entry_sha256"]]
    require(len(images)==1,"executed image is not unique in the original administrator inventory")
    image=images[0]
    require(prepared["image_path"]==image["path"] and prepared["fs_verity"]==image["verity"]
        and prepared["fs_verity"]["algorithm"]==1 and prepared["fs_verity"]["block_size"]==4096
        and type(prepared["fs_verity"]["digest"]) is str
        and re.fullmatch("[0-9a-f]{64}",prepared["fs_verity"]["digest"])
        and prepared["mapped_image"]["device"]==image["physical"]["st_dev"]
        and prepared["mapped_image"]["inode"]==image["physical"]["st_ino"],
        "kernel-executed immutable inode or verity descriptor differs")
    return True


def source_closure(runtime, source_profile=source_profiles.CURRENT, execution_protocol="sealed-v1", verity=None):
    scope=source_profiles.manager_scope(source_profile)
    jobs=(runtime/"src/mcp/runtime/jobs.rs").read_text()
    capture=lambda name:re.findall(r'const '+name+r': &str = r#"(.*?)"#;',jobs,re.S)
    start,=capture("START_CODE")
    directory,=capture("PRIVATE_DIRECTORY_CODE")
    sources={"protocol":(runtime/"hia/authoring/worker_terminal_failure_v1/protocol.py").read_text(),
        "native":(runtime/"src/mcp/runtime/hia_worker_terminal_native.py").read_text(),
        "custody":(runtime/"src/mcp/runtime/hia_worker_terminal_custody.py").read_text(),
        "terminal":(runtime/"src/mcp/runtime/hia_release_terminal.py").read_text(),
        "capture":(runtime/"src/mcp/runtime/hia_release_ledger_transport.py").read_text(),
        "directory":directory}
    launcher="REMOTE_DIRECTORY_SOURCE="+repr(directory)+"\n"
    entry=(runtime/"src/mcp/runtime/hia_worker_entry.py").read_text()
    if execution_protocol=="connected-exec-v2":
        require(scope is None,"connected protocol does not select a manager authority")
        connected=connected_execution(runtime)
        entry,start=connected["entry"],connected["projected"]
    elif execution_protocol=="connected-fsverity-v1":
        require(scope is None and type(verity) is dict,"explicit immutable source bundle required")
        entry,start=verity["entry"],verity["projected"]
    else:require(execution_protocol=="sealed-v1" and verity is None,"unknown execution protocol")
    launcher+="HIA_WORKER_ENTRY_SOURCE="+repr(entry)+"\n"
    launcher+="HIA_WORKER_TERMINAL_SOURCE="+repr((runtime/"src/mcp/runtime/hia_worker_terminal.py").read_text())+"\n"
    if scope is None:
        launcher+=directory+"\n"+start
    else:
        sources["manager"]=(runtime/"src/mcp/runtime/hia_worker_system_manager.py").read_text()
        sources["custody"]+="\n"+(runtime/"src/mcp/runtime/hia_worker_system_manager_custody.py").read_text()
        manager=manager_namespace(sources["manager"])
        require(manager.PROFILE_SCOPES[source_profiles.selected(source_profile)["terminal_profile"]]==scope,
            "selected production manager scope differs")
        launcher+=directory+"\nimport types\n_hia_system_manager=types.ModuleType('_hia_system_manager')\n"
        launcher+="exec(compile("+repr(sources["manager"])+",'<compiled-runtime:system-manager>','exec',dont_inherit=True,optimize=0),_hia_system_manager.__dict__)\n"
        launcher+="_hia_system_manager.SOURCE_SHA256="+repr(sha(sources["manager"].encode()))+"\n"
        launcher+="exec(compile(_hia_system_manager.launch_source("+repr(start)+"),'<compiled-runtime:system-manager-start>','exec',dont_inherit=True,optimize=0),globals())\n"
        ast.parse(launcher)
        launcher="import zlib\nexec(compile(zlib.decompress(bytes.fromhex("+repr(zlib.compress(launcher.encode(),9).hex())+")),'<actual-runtime:complete-manager-start>','exec',dont_inherit=True,optimize=0),globals())\n"
        require(len(launcher.encode())+1<=128*1024,"actual manager launch exceeds the original argv bound")
    if execution_protocol=="connected-exec-v2":
        launcher=connected["pack_launch"](launcher)
    elif execution_protocol=="connected-fsverity-v1":
        launcher=verity["pack_launch"](launcher)
    ast.parse(launcher)
    return sources,launcher

def tiny_elf(body,configuration):
    size=176+len(body)+len(configuration)+8
    return (b"\x7fELF\x02\x01\x01\x00"+bytes(8)
        +struct.pack("<HHIQQQIHHHHHH",2,62,1,0x4000b0,64,0,0,64,56,2,0,0,0)
        +struct.pack("<IIQQQQQQ",1,5,0,0x400000,0x400000,size,size,4096)
        +struct.pack("<IIQQQQQQ",0x6474e551,6,0,0,0,0,0,16)
        +body+configuration+struct.pack("<Q",len(configuration)))

def exit_body(code):
    return b"\xb8\x3c\x00\x00\x00\xbf"+struct.pack("<I",code)+b"\x0f\x05"

def pause_body():
    return b"\xb8\x22\x00\x00\x00\x0f\x05\xeb\xf7"

def program(case):
    if case in ("cancelled","timed_out","preexec_keeper_loss"):return pause_body()
    if case in ("live_descendant","incomplete_cleanup"):
        child=bytes()
        if case=="live_descendant":
            for fd in (0,1,2):
                child+=b"\xb8\x03\x00\x00\x00\xbf"+struct.pack("<I",fd)+b"\x0f\x05"
        parent=exit_body(7)
        return b"\xb8\x39\x00\x00\x00\x0f\x05\x85\xc0\x74"+bytes([len(parent)])+parent+child+pause_body()
    return exit_body(7)

def installed_fixture(root,runtime,case):
    install=root/"installation";install.mkdir(mode=0o700)
    collection="d"*64
    (install/"store"/collection).mkdir(mode=0o700,parents=True)
    profile=p.canonical({"schema":"a205.fixture.native-worker-profile.v1"})
    identity={"worker_sha256":"3"*64,"backend_sha256":"4"*64,
        "catalog_sha256":sha((runtime/"src/mcp/hia_tool_catalog.json").read_bytes()),
        "native_helpers_sha256":sha(profile)}
    artifact=b"HIARAC01"+bytes(64)+struct.pack("<2Q",0,0)
    capsule=struct.pack("<8s6Q",b"HIANCP01",1,1,0,0,0,len(artifact))+bytes(48)+artifact
    launcher=exit_body(7)
    descriptor=p.canonical({"schema":"a205.fixture.descriptor.v1"})
    sections=[b"worker.json\0",profile,("store/"+collection).encode()+b"\0",
        b"evaluate-full-worker-capsule.bin\0"+sha(capsule).encode()+b"\0",launcher,p.canonical(identity),
        b"",b"",b"",b"",b""]
    config=bytearray(104);config[:8]=b"HIAWEC01"
    for index,raw in enumerate(sections):
        struct.pack_into("<Q",config,16+index*8,len(config))
        config.extend(struct.pack("<Q",len(raw))+raw)
    struct.pack_into("<Q",config,8,len(config))
    files={"worker.json":profile,"evaluate-full-worker.json":descriptor,
        "evaluate-full-worker-capsule.bin":capsule,
        "store/"+collection+"/hia-agent-evaluate-full-launcher":launcher,
        "store/"+collection+"/hia-release-set":exit_body(0),
        "hia-agent-worker":tiny_elf(program(case),bytes(config))}
    for path,raw in files.items():
        p.publish(install/path,raw)
        (install/path).chmod(0o500 if path.endswith(("hia-agent-worker","hia-agent-evaluate-full-launcher","hia-release-set")) else 0o400)
    table={path:{"path":path,"bytes":len(raw),"mode":stat.S_IMODE((install/path).stat().st_mode),"sha256":sha(raw)}
        for path,raw in files.items()}
    inventory={"files":[table[path] for path in sorted(table)],
        "directories":[{"path":"","mode":0o700},{"path":"store","mode":0o700},
                       {"path":"store/"+collection,"mode":0o700}]}
    overrides={**identity,"python_executable":str(install/"hia-agent-worker"),
        "native_helpers_manifest":str(install/"worker.json")}
    subject={"schema":"hepta.hia.worker-release-subject.v1",
        "profile":"linux-x86_64-native-worker-operator-snapshot-v1","selection_kind":"operator-pinned-manifest-v1",
        "collection":{"format":"HIASET01","sha256":collection,"bytes":4096,"volumes":1,"members":6,
            "manifest_bytes":1024,"manifest_sha256":"5"*64},
        "identity":identity,"artifact_roots":[],"profile_overrides":overrides,
        "worker":{"installation_root":str(install),"entry":table["hia-agent-worker"],
            "profile":table["worker.json"],"descriptor":table["evaluate-full-worker.json"],
            "capsule":table["evaluate-full-worker-capsule.bin"],
            "launcher":table["store/"+collection+"/hia-agent-evaluate-full-launcher"],
            "entry_configuration_sha256":sha(bytes(config)),"inventory":inventory,
            "inventory_sha256":sha(p.canonical(inventory))},
        "installation_receipt":{"schema":"hepta.hia.native-worker-install.v1","bytes":1,"sha256":"6"*64},
        "native_read_only_observations":{"worker_identity":{"bytes":1,"sha256":"7"*64},
            "collection_receipt":{"bytes":1,"sha256":"8"*64},
            "collection_verifier":table["store/"+collection+"/hia-release-set"]}}
    return p.canonical(subject)

def terminal_selection(root,candidate,manager_installation=None):
    built=p.decode((candidate/"native.json").read_bytes())
    profile=source_profiles.selected(built["source_profile"])
    require(built["compiler_sha256"]==profile["compiler_image_sha256"],
        "terminal candidate source profile and compiler differ")
    directory=root/"terminal";directory.mkdir(mode=0o700)
    files={"policy_source":"source.hepta","policy_image":"policy.image.bin",
        "compiler_input":"policy.input.bin","compiler_output":"policy.output.bin",
        "compiler_receipt":"policy.receipt.json"}
    document={"schema":"hepta.hia.worker-terminal-native-manifest.v1",
        "profile":profile["terminal_profile"],
        "compiler_sha256":profile["compiler_image_sha256"],
        "cold_qualified":False,"whole_stack_closure":False}
    installed=profile["terminal_profile"]=="same-boot-system-manager-installed-gateway-development-v1"
    require(installed==(manager_installation is not None),"explicit installed selection cannot be omitted or added to an old profile")
    if installed:document["manager_installation"]=manager_installation
    for key,name in files.items():
        raw=(candidate/name).read_bytes()
        p.publish(directory/name,raw)
        document[key]={"path":str(directory/name),"sha256":sha(raw)}
    raw=p.canonical(document);p.publish(directory/"manifest.json",raw)
    return {"selection":{"profile":document["profile"],"manifest":str(directory/"manifest.json"),
        "manifest_sha256":sha(raw)},"manifest_json":raw.decode()}

def fresh_contact(sources,q,deadline=15):
    code="import json,sys,time\nsys.dont_write_bytecode=True\nx=json.load(sys.stdin)\n"
    code+="exec(compile(x['sources']['custody'],'<actual-runtime:custody>','exec',dont_inherit=True,optimize=0),globals())\n"
    code+="setup(x['sources'])\nprint(json.dumps(contact(x['query'],'consume',time.monotonic()+x['query']['timeout_seconds']),sort_keys=True))\n"
    done=subprocess.run([sys.executable,"-I","-S","-B","-c",code],
        input=p.canonical({"sources":sources,"query":q}),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=deadline+2)
    return done

def retain_transport(root, name, done):
    """Keep original child output before constructing a bounded display summary."""
    require(name in {"launcher", "recovery", "repeat", "lost_keeper", "unit_journal"},
        "unknown original transport label")
    result = {"exit": done.returncode, "original_streams": {}}
    for stream, raw in (("stdout", done.stdout), ("stderr", done.stderr)):
        require(type(raw) is bytes, "original transport output must be complete bytes")
        filename = name + "." + stream + ".bin"
        p.publish(root / filename, raw)
        require((root / filename).read_bytes() == raw, "retained original transport differs")
        result["original_streams"][stream] = {
            "path": filename, "bytes": len(raw), "sha256": sha(raw)}
    return result


def observe_failed_case(report, root, directory, launched):
    """Retain bounded original files even when loaded-unit qualification failed.

    These later reads do not establish a loaded invocation, execution or lease
    authority. Missing, changed or unreadable originals remain unavailable;
    secondary observation failures never replace the first qualification error.
    """
    observation = {"schema": "hepta.runtime.failed-worker-observations.v1",
        "diagnostic_only": True, "execution_proved": False,
        "lease_release_authorized": False, "files": {}}
    report["failure_observations"] = observation
    for name in ("request.json", "worker-release-cgroup.json", "worker-release-entry.json",
                 "worker-release-launch-diagnostic.json", "exit.json", "exit.witness.json",
                 "child.json"):
        try:
            raw = p.capture(directory / name, 1 << 20)
            destination = root / ("failed-original-" + name)
            p.publish(destination, raw)
            require(p.capture(destination, 1 << 20) == raw,
                    "retained failed Worker observation differs")
            row = {"status": "retained", "path": destination.name,
                   "source_path": str(directory / name), "bytes": len(raw), "sha256": sha(raw)}
            observation["files"][name] = row
            try:
                row["value"] = p.decode(raw)
            except (ValueError, UnicodeError, RecursionError) as error:
                row["decode_error"] = type(error).__name__ + ": " + str(error)
        except Exception as error:
            observation["files"][name] = {"status": "unavailable",
                "error": type(error).__name__ + ": " + str(error),
                "errno": getattr(error, "errno", None)}
    if launched:
        try:
            tail = subprocess.run(["/usr/bin/journalctl", "--system" if report.get("manager_scope") else "--user", "-u", report["unit"],
                "--no-pager", "-n", "20"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=p.env(), timeout=5)
            report["unit_journal_transport"] = retain_transport(root, "unit_journal", tail)
            report["unit_journal_tail"] = tail.stdout.decode(errors="replace")[-10000:]
        except Exception as error:
            report["unit_journal_observation_error"] = type(error).__name__ + ": " + str(error)


def pidfd_original(record):
    require(record["boot_id"]==str(uuid.UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))
        and p.ticks(record["pid"])==record["start_ticks"],"original keeper incarnation changed")
    fd=os.pidfd_open(record["pid"])
    require(p.ticks(record["pid"])==record["start_ticks"],"keeper PID was reused")
    return fd

def loaded_original_unit(directory, bindings, manager_show=None):
    """Capture this invocation while its original unit is still loaded.

    A terminal cleanup failure can unload its transient unit before the later
    observation. The unloaded unit's default properties are not execution
    properties. Missing original observation remains a qualification refusal.
    """
    origin_raw=p.capture(directory/"worker-release-cgroup.json")
    request_raw=p.capture(directory/"request.json")
    origin,request=p.decode(origin_raw),p.decode(request_raw)
    boot=str(uuid.UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))
    context.bind_origin(origin,request,bindings,boot,os.geteuid())
    properties=(p.show if manager_show is None else manager_show)(origin["unit"])
    require(properties.get("LoadState")=="loaded"
        and properties.get("InvocationID")==origin["invocation_id"]
        and properties.get("Description")=="Hepta Runtime job "+origin["job_id"]+" "+origin["launch_nonce"],
        "original loaded unit invocation was not observed")
    for key,value in (("NoNewPrivileges","yes"),("ProtectControlGroups","yes"),
        ("Delegate","no"),("KillMode","control-group"),("Restart","no"),("RemainAfterExit","yes")):
        require(properties.get(key)==value,"original loaded unit constraint differs: "+key)
    require(p.capture(directory/"worker-release-cgroup.json")==origin_raw
        and p.capture(directory/"request.json")==request_raw,
        "original loaded unit bindings changed during capture")
    return {"schema":"hepta.runtime.original-loaded-worker-unit.v1","origin":origin,
        "properties":properties,"origin_sha256":sha(origin_raw),"request_file_sha256":sha(request_raw),
        "original_binding_rechecked":True,"lease_release_authorized":False}

def wait_loaded_original_unit(directory, bindings, finish, manager_show=None):
    """Wait for the original supervisor's atomic publication within its wait budget.

    START_CODE acknowledges systemd ownership before the supervisor publishes
    its cgroup origin. Absence is only a pending observation: it grants no unit
    authority and never changes the original terminal-wait deadline.
    """
    while time.monotonic()<finish:
        if (directory/"worker-release-cgroup.json").exists():
            return loaded_original_unit(directory,bindings,manager_show)
        time.sleep(0.05)
    raise TimeoutError("original loaded unit origin was not published within the original wait budget")


def original_manager_request(manager, directory, bindings, query, sources, scope):
    raw=p.capture(directory/"request.json",4<<20)
    request=p.decode(raw)
    manager.validate_observation({"manager_scope":scope,
        **{key:bindings[key] for key in ("job_id","job_dir","unit","request_digest")}},request)
    require(request["hia_worker_terminal"]==query and request["hia_worker_terminal_sources"]==sources,
        "original manager private query/source closure differs")
    custody=p.decode(p.capture(directory/"worker-terminal-custody.json"))
    require(custody["bindings"]==bindings and custody["request_sha256"]==sha(raw)
        and p.capture(directory/"request.json",4<<20)==raw,
        "original manager keeper request binding differs")
    return request,raw


def original_manager_parent(manager,directory,bindings,request_raw):
    raw=p.capture(directory/"worker-system-manager-observations.jsonl",131072)
    rows=[p.decode(line+b"\n") for line in raw.splitlines()]
    require(rows and all(row["bindings"]==bindings and row["request_sha256"]==sha(request_raw)
        for row in rows),"original parent observation binding differs")
    created=[row["value"] for row in rows if row["kind"]=="created"]
    require(len(created)==1,"exact original parent creation is unavailable")
    request=p.decode(request_raw)
    manager.parent_properties(created[0]["manager"],request["system_manager_owner"]["parent_unit"],active=True)
    require(created[0]["initial"]["events"]["populated"]=="0",
        "original keeper did not capture its parent before execution")
    return created[0]


def cleanup_manager_fixture(manager,request,created,origin,release):
    """Fixture teardown never supplies a terminal proof or RELEASE authority."""
    if release is not None:
        cleanup=release["owned_parent_cleanup"]
        require(cleanup["cleanup_complete"] is True and cleanup["cleanup_errors"]==[],
            "production parent cleanup is incomplete")
        return {"production_cleanup_complete":True,"test_teardown_performed":False,
            "lease_release_authorized":False,"cleanup_evidence_sha256":sha(p.canonical(cleanup))}
    deadline=time.monotonic()+15
    parent=request["system_manager_owner"]["parent_unit"]
    invocation=created["manager"]["InvocationID"]
    before=manager.show(parent,manager.PARENT_PROPERTIES,deadline,request=request)
    manager.parent_properties(before,parent,active=True,invocation=invocation)
    service=request["unit"]+".service"
    unit=manager.show(service,manager.UNIT_PROPERTIES,deadline,request=request)
    service_stopped=False
    unit_absent=False
    if unit["InvocationID"]:
        require(origin is not None and unit["InvocationID"]==origin["invocation_id"]
            and unit["Description"]=="Hepta Runtime job "+request["job_id"]+" "+request["launch_nonce"]
            and unit["KillMode"]=="control-group","fixture teardown lost its original service")
        manager.control("stop",service,deadline,request=request)
        service_stopped=True
    else:
        require(unit["ActiveState"]=="inactive" and unit["MainPID"]=="0"
            and unit["ControlGroup"]=="","unbound fixture service is still active")
        unit_absent=unit["LoadState"]=="not-found"
    # Only the captured parent invocation is stopped. These later observations
    # are fixture cleanup, never substitutes for the keeper's original FDs.
    same=manager.show(parent,manager.PARENT_PROPERTIES,deadline,request=request)
    manager.parent_properties(same,parent,active=True,invocation=invocation)
    manager.control("stop",parent,deadline,request=request)
    after=manager.show(parent,manager.PARENT_PROPERTIES,deadline,request=request)
    manager.parent_properties(after,parent,active=False,invocation=invocation)
    absent=[]
    for path in ("/"+parent,"/"+parent+"/"+service):
        try:
            fd=manager.open_cgroup(path)
        except FileNotFoundError as error:
            require(error.errno==2,"fixture cgroup absence differs")
            absent.append({"path":path,"errno":error.errno})
        else:
            os.close(fd)
            raise ValueError("fixture cgroup cleanup is incomplete")
    return {"test_teardown_performed":True,"test_teardown_confirmed":True,
        "lease_release_authorized":False,"held_descriptor_removal_proved":False,
        "parent_unit":parent,"parent_invocation":invocation,"before":before,"after":after,
        "service_before":unit,"service_stopped":service_stopped,"unit_absent":unit_absent,
        "no_replacement_cleanup":unit_absent and not service_stopped,"original_paths_absent":absent}

def run_case(case,args,sources,launcher,closure):
    scope=source_profiles.manager_scope(getattr(args,"source_profile",source_profiles.CURRENT))
    manager=manager_namespace(sources["manager"]) if scope is not None else None
    root=args.output/case;root.mkdir(mode=0o700)
    state=root/"state";state.mkdir(mode=0o700)
    (state/"jobs").mkdir(mode=0o700)
    job_id="a205-worker-"+case.replace("_","-")+"-"+uuid.uuid4().hex[:16]
    directory=state/"jobs"/job_id
    subject=installed_fixture(root,args.runtime,case)
    sv=p.decode(subject)
    authority=sha(p.canonical({"host":"fixture-desktop","uid":os.geteuid(),"root":str(root)}))
    selected,config=lease.setup_selection(root,args.hepta,subject,args.ledger_image.read_bytes(),authority,closure)
    installed=None
    if scope=="system-manager-installed-gateway-v1":
        installed={"path":str(args.manager_installation),"sha256":args.manager_installation_sha256}
    terminal=terminal_selection(root,args.terminal_candidate,installed)
    timeout=8
    profile={**sv["profile_overrides"],"host":"fixture-desktop","working_directory":str(root),
        "state_root":str(root/"worker-state"),"artifact_roots":[],
        "worker_release_manifest":config["subject"]["path"],"worker_release_sha256":sha(subject),
        "worker_release_ledger_config":selected["config_path"],"worker_release_ledger_sha256":selected["config_sha256"],
        "timeout_seconds":timeout,"memory_max_bytes":268435456}
    body={"schema":"hia-agent-worker-request-v1","tool":"hia_artifact",
        "arguments":{"fixture":case},"profile_sha256":sha(p.canonical(profile)[:-1]),
        "catalog_sha256":sv["identity"]["catalog_sha256"]}
    worker={**body,"request_sha256":sha(p.canonical(body)[:-1])}
    argv=["-B","-E","-s","-m","hepta.hia_agent_worker","--state-root",profile["state_root"],
        "--expected-worker-sha256",profile["worker_sha256"],"--expected-backend-sha256",profile["backend_sha256"],
        "--expected-catalog-sha256",profile["catalog_sha256"],"--native-helpers-manifest",profile["native_helpers_manifest"],
        "--expected-native-helpers-sha256",profile["native_helpers_sha256"],"--request-json-stdin"]
    params={"host":profile["host"],"executable":profile["python_executable"],"args":argv,
        "cwd":str(root),"env":{},"stdin":p.canonical(worker).decode(),"timeout_seconds":timeout,
        "nice":10,"cpu_quota_percent":100,"memory_max_bytes":268435456}
    digest=sha(p.canonical(params)[:-1])
    key="hia-agent-"+sha(job_id.encode())
    lease_id=sha(p.canonical({"schema":"hepta.hia.worker-release-lease.v1","owner_key":key,
        "job_id":job_id,"subject_sha256":sha(subject),"authority_sha256":authority})[:-1])
    fixture_owner={"schema":"hepta.runtime.a205.fixture-controller-owner.v1","profile":profile,
        "subject_sha256":sha(subject),"terminal":terminal,"params":params,"owner_key":key,"job_id":job_id}
    if scope is not None:fixture_owner["manager_scope"]=scope
    if args.execution_protocol=="connected-exec-v2":
        fixture_owner["execution_protocol"]=connected_execution(args.runtime)["selection"]
    if args.execution_protocol=="connected-fsverity-v1":
        fixture_owner["verity_protocol"]=args.verity_selection
    p.publish(root/"controller-owner.json",p.canonical(fixture_owner))
    bindings={"owner_key":key,"owner_sha256":sha(p.canonical(fixture_owner)),"job_id":job_id,
        "job_dir":str(directory),"unit":"hepta-runtime-job-"+job_id,"request_digest":digest,
        "subject_sha256":sha(subject),"collection_sha256":sv["collection"]["sha256"],
        "inventory_sha256":sv["worker"]["inventory_sha256"],"authority_sha256":authority,
        "lease_sha256":lease_id,"job_sha256":sha(b"hepta.hia.worker-release-job.v1\0"+job_id.encode())}
    q={"schema":"hepta.hia.worker-terminal-custody-request.v1","bindings":bindings,"ledger":selected,
        "terminal":terminal,"timeout_seconds":min(timeout,15),"custody_seconds":timeout+60}
    request={**{k:v for k,v in params.items() if k!="host"},"job_id":job_id,"job_dir":str(directory),
        "unit":bindings["unit"],"request_digest":digest,"request_fingerprint":digest,"platform":"linux",
        "execution_mode":"operator","allowed_cwd_prefixes":[],"allow_job_network":True,"allow_detached_fallback":False,
        "hia_worker_release":{"subject_json":subject.decode(),"subject_sha256":sha(subject),
            "profile_json":p.canonical(profile)[:-1].decode()},"hia_worker_cgroup_protocol":1,
        "hia_worker_terminal":q,"hia_worker_terminal_sources":sources}
    if scope is not None:request["manager_scope"]=scope
    if args.execution_protocol=="connected-exec-v2":
        request["hia_worker_exec_protocol"]=fixture_owner["execution_protocol"]
    if args.execution_protocol=="connected-fsverity-v1":
        request["hia_worker_verity_protocol"]=fixture_owner["verity_protocol"]
    initialized=lease.helper(selected,config)
    bound=lease.helper(selected,config,bindings)
    require(initialized["status"]=="INITIALIZED" and bound["status"]=="BOUND","original native ledger binding failed")
    journal=Path(config["journal_root"])
    original=lease.snapshot(journal)
    report={"case":case,"status":"RUNNING","unit":bindings["unit"]+".service",
        "fixture_controller_owner":True,"fixture_worker_business_program":True,
        "actual_production_start_source":True,"actual_sealed_entry_capture":False,
        "actual_sealed_worker_exec":False,
        "original_bound_lease":bound,"controls":[]}
    keeper_fd=None
    launched=False
    manager_request=parent_created=None
    if scope is not None:report["manager_scope"]=scope
    def show_original(unit):
        if manager is None:return p.show(unit)
        frozen,_=original_manager_request(manager,directory,bindings,q,sources,scope)
        require(unit==bindings["unit"]+".service","qualification observation selected another unit")
        return manager.show(unit,p.PROPERTIES,time.monotonic()+3,request=frozen)
    observer=context.SupervisorObserver(directory,bindings)
    kernel_observer=kernel_audit.KernelAuditWindow(root,bindings)
    try:
        kernel_observer.start()
        observer.start()
        done=subprocess.run([sys.executable,"-I","-S","-B","-c",launcher],
            input=p.canonical(request),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=25,env=p.env())
        report["launcher"]={**retain_transport(root,"launcher",done),
            "stdout":done.stdout.decode(errors="replace"),
            "stderr":done.stderr.decode(errors="replace")[-6000:]}
        require(done.returncode==0,"actual START_CODE failed: "+report["launcher"]["stderr"])
        launched=True
        acknowledgement=p.decode(done.stdout)
        require(acknowledgement["backend"]==("systemd" if manager is None else manager.BACKEND),
            "formal Worker was not owned by its selected systemd manager")
        if manager is not None:
            require(acknowledgement.get("manager_scope")==scope,"original manager ACK scope differs")
            manager_request,manager_raw=original_manager_request(manager,directory,bindings,q,sources,scope)
            parent_created=original_manager_parent(manager,directory,bindings,manager_raw)
            report["manager_owner"]=manager_request["system_manager_owner"]
            report["original_parent_created"]=parent_created
        custody=p.decode(p.capture(directory/"worker-terminal-custody.json"))
        keeper_fd=pidfd_original(custody)
        report["keeper"]=custody
        finish=time.monotonic()+timeout+12
        report["unit_loaded"]=wait_loaded_original_unit(directory,bindings,finish,
            None if manager is None else show_original)
        cancel_sent=False
        while time.monotonic()<finish:
            if case=="cancelled" and not cancel_sent and (directory/"child.json").exists():
                origin=p.decode(p.capture(directory/"worker-release-cgroup.json"))
                pid=origin["supervisor_pid"]
                require(p.ticks(pid)==int(origin["supervisor_start_ticks"]),"original supervisor incarnation changed")
                fd=os.pidfd_open(pid)
                try:
                    require(p.ticks(pid)==int(origin["supervisor_start_ticks"]),"original supervisor PID reused")
                    signal.pidfd_send_signal(fd,signal.SIGTERM)
                finally:os.close(fd)
                cancel_sent=True
            if (directory/"exit.witness.json").exists():
                props=show_original(report["unit"])
                if props["MainPID"]=="0":break
            time.sleep(0.05)
        require((directory/"exit.witness.json").exists(),"formal supervisor did not publish terminal witness")
        report["entry"]=p.decode(p.capture(directory/"worker-release-entry.json"))
        report["actual_sealed_entry_capture"]=True
        report["origin"]=p.decode(p.capture(directory/"worker-release-cgroup.json"))
        report["terminal"]=p.decode(p.capture(directory/"exit.json"))
        diagnostic=directory/"worker-release-launch-diagnostic.json"
        if diagnostic.exists():
            diagnostic_raw=p.capture(diagnostic,65536)
            report["launch_diagnostic"]={"path":str(diagnostic.relative_to(root)),
                "bytes":len(diagnostic_raw),"sha256":sha(diagnostic_raw),
                "value":p.decode(diagnostic_raw)}
        report["unit_after"]=show_original(report["unit"])
        if case=="exec_refused":
            terminal=report["terminal"]
            require(not (directory/"child.json").exists()
                and terminal.get("exit_code")==127
                and terminal.get("output_complete") is True
                and terminal.get("output_durable") is True
                and str(terminal.get("launch_error","")).startswith("[Errno 13] ")
                and "/proc/self/fd/" in terminal["launch_error"],
                "expected original sealed-inode exec refusal was not observed")
            require(report["entry"]["image_seals"]==15 and report["entry"]["stdin_seals"]==15
                and report["entry"]["job_id"]==job_id
                and report["entry"]["request_digest"]==digest,
                "refused exec did not retain the original complete sealed capture")
            report["expected_kernel_exec_refusal"]=True
        else:
            require((directory/"child.json").exists(),
                "formal sealed Worker never crossed exec: "+str(report["terminal"].get("launch_error")))
            report["original_child"]=p.decode(p.capture(directory/"child.json"))
            if args.execution_protocol=="connected-exec-v2":
                report["connected_exec_custody"]={
                    "prepared":p.decode(p.capture(directory/"worker-connected-exec.json",65536)),
                    "released":p.decode(p.capture(directory/"worker-connected-exec-release.json",65536))}
                assess_connected_capture(report,request["hia_worker_exec_protocol"])
                report["actual_connected_worker_exec"]=True
            elif args.execution_protocol=="connected-fsverity-v1":
                report["connected_verity_custody"]={
                    "prepared":p.decode(p.capture(directory/"worker-connected-verity.json",65536)),
                    "released":p.decode(p.capture(directory/"worker-connected-verity-release.json",65536))}
                assess_verity_capture(report,request["hia_worker_verity_protocol"])
                report["actual_connected_verity_worker_exec"]=True
            else:report["actual_sealed_worker_exec"]=True
        if case=="lost_keeper":
            signal.pidfd_send_signal(keeper_fd,signal.SIGKILL)
            ready,_,_=select.select([keeper_fd],[],[],3)
            require(ready,"original keeper did not exit")
            report["original_keeper_exit_observed"]=True
        if case=="pending_intent":
            dummy=types.SimpleNamespace(query={"schema":"hepta.hia.worker-release-terminal-request.v1",
                "bindings":bindings,**selected,"timeout_seconds":15},bindings=bindings)
            report["pending_intent"]=lease.original_pending_intent(dummy,args.runtime,journal)
        if case=="unknown_launch":
            path=directory/"exit.json"
            terminal_raw=p.capture(path)
            value=p.decode(terminal_raw);value["launch_confirmed"]=False
            raw=p.canonical(value);lease.replace_original(path,raw)
            wp=directory/"exit.witness.json";w=p.decode(p.capture(wp));w["exit_sha256"]=sha(raw)
            lease.replace_original(wp,p.canonical(w))
        result=fresh_contact(sources,q)
        report["recovery_transport"]={**retain_transport(root,"recovery",result),
            "stderr":result.stderr.decode(errors="replace")[-4000:],"fresh_process":True}
        positive=case in ("failed","cancelled","timed_out")
        if positive:
            require(result.returncode==0,"formal original recovery refused: "+report["recovery_transport"]["stderr"])
            value=p.decode(result.stdout)
            require(value["changed"] is True and value["retained_lease"]["state"]==3
                and value["terminal_decision"]["outcome"]=={"failed":1,"cancelled":2,"timed_out":3}[case],
                "formal native ledger did not consume the original failure")
            report["release"]=value
            after=lease.snapshot(journal)
            repeat=fresh_contact(sources,q)
            report["same_owner_readback_transport"]={**retain_transport(root,"repeat",repeat),
                "fresh_process":True}
            require(repeat.returncode==0,"same-owner formal recovery was unavailable")
            repeated=p.decode(repeat.stdout)
            require(repeated["changed"] is False and repeated["proof_sha256"]==value["proof_sha256"]
                and lease.snapshot(journal)==after,"formal repeated observation duplicated the release")
            report["same_owner_readback"]=repeated
        else:
            require(result.returncode!=0,"negative formal control released the lease")
            require((journal/"ledger.bin").read_bytes()==original["ledger.bin"],
                "negative formal control changed the original native lease")
            require(not (directory/"worker-terminal-custody-proof.json").exists(),
                "negative formal control published a releasable proof")
            report["original_bound_state_unchanged"]=True
            if case=="pending_intent":require((journal/"intent.json").exists(),"pending intent was recovered")
            if case=="exec_refused":
                require("original keeper retained the lease" in report["recovery_transport"]["stderr"],
                    "fresh client did not receive the original keeper refusal")
                require(lease.snapshot(journal)==original
                    and not (directory/"worker-terminal-retain.bin").exists(),
                    "failed exec fabricated retention or changed the original journal")
                custody_raw=p.capture(directory/"worker-terminal-custody.json")
                require(not select.select([keeper_fd],[],[],0)[0],
                    "original keeper was already gone before the loss control")
                signal.pidfd_send_signal(keeper_fd,signal.SIGTERM)
                require(select.select([keeper_fd],[],[],3)[0],"original keeper loss was not observed")
                lost=fresh_contact(sources,q)
                report["lost_original_keeper_transport"]={**retain_transport(root,"lost_keeper",lost),
                    "fresh_process":True}
                require(lost.returncode!=0 and lease.snapshot(journal)==original
                    and p.capture(directory/"worker-terminal-custody.json")==custody_raw
                    and not (directory/"worker-terminal-custody-proof.json").exists(),
                    "lost original keeper was replaced or released its original lease")
                report["lost_original_keeper"]={"pidfd_exit_observed":True,"fresh_process":True,
                    "exit":lost.returncode,"stderr":lost.stderr.decode(errors="replace")[-4000:],
                    "journal_bytes_unchanged":True,"keeper_record_unchanged":True,
                    "new_keeper_created":False,"new_cgroup_descriptors_acquired":False}
                report["original_journal_sha256"]={name:sha(raw) for name,raw in original.items()}
        report["status"]="PASS"
    except BaseException as exc:
        report["status"]="FAIL";report["error"]=type(exc).__name__+": "+str(exc)
        kernel_observer.failed()
        observe_failed_case(report,root,directory,launched)
        raise
    finally:
        report["supervisor_context"]=observer.finish()
        try:
            if launched and manager is not None:
                require(manager_request is not None and parent_created is not None,
                    "original manager teardown binding was not captured")
                report["cleanup"]=cleanup_manager_fixture(manager,manager_request,parent_created,
                    report.get("origin"),report.get("release"))
            elif launched:
                props=p.show(report["unit"])
                if props["LoadState"]=="not-found":
                    report["cleanup"]={"unit_absent":True,"no_replacement_cleanup":True}
                else:
                    original_request=p.decode(p.capture(directory/"request.json"))
                    description="Hepta Runtime job "+job_id+" "+original_request["launch_nonce"]
                    report["cleanup"]=kernel.cleanup_owned(report["unit"],description,report.get("origin"))
            if keeper_fd is not None:
                if not select.select([keeper_fd],[],[],0)[0]:signal.pidfd_send_signal(keeper_fd,signal.SIGTERM)
                require(select.select([keeper_fd],[],[],3)[0],"original finite keeper cleanup not observed")
                os.close(keeper_fd)
            if manager is not None and not report.get("release"):
                require((journal/"ledger.bin").read_bytes()==original["ledger.bin"]
                    and not (directory/"worker-terminal-custody-proof.json").exists(),
                    "fixture teardown changed the original retained lease")
                report["retained_after_test_teardown"]=True
        except BaseException as error:
            report["status"]="FAIL"
            report["teardown_error"]=type(error).__name__+": "+str(error)
            raise
        finally:
            kernel_observer.finish(report)
            p.publish(root/"CASE.json",p.canonical(report))
    return report

def run_recorded_case(case,args,sources,launcher,closure,report):
    """Keep failed-case custody reachable while preserving the original error."""
    try:
        result=run_case(case,args,sources,launcher,closure)
    except BaseException:
        report["failed_case"]=failure_evidence.case_index(args.output,case)
        raise
    report["cases"].append(result)
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","terminal-candidate","ledger-image","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--case",action="append")
    parser.add_argument("--execution-protocol",choices=("sealed-v1","connected-exec-v2","connected-fsverity-v1"),default="sealed-v1")
    parser.add_argument("--source-profile",choices=tuple(source_profiles.SOURCE_PROFILES),
        default=source_profiles.CURRENT)
    parser.add_argument("--manager-installation",type=Path)
    parser.add_argument("--manager-installation-sha256")
    parser.add_argument("--verity-installation",type=Path)
    parser.add_argument("--verity-installation-sha256")
    args=parser.parse_args()
    verity_installation=explicit_verity_installation(args.source_profile,args.execution_protocol,
        args.verity_installation,args.verity_installation_sha256)
    installed=args.source_profile==source_profiles.SYSTEM_MANAGER_INSTALLED
    require(installed==(args.manager_installation is not None and args.manager_installation_sha256 is not None)
        and (installed or args.manager_installation is None and args.manager_installation_sha256 is None),
        "complete installed authority is only accepted by its explicit profile")
    if installed:
        require(args.manager_installation.is_absolute() and re.fullmatch("[0-9a-f]{64}",args.manager_installation_sha256),
            "complete canonical installed authority pin required")
    allowed={"failed","cancelled","timed_out","live_descendant","incomplete_cleanup",
        "lost_keeper","pending_intent","unknown_launch","exec_refused"}
    require(not args.case or all(case in allowed for case in args.case),"unknown formal control case")
    args.runtime=args.runtime.resolve(strict=True);args.hepta=args.hepta.resolve(strict=True)
    args.terminal_candidate=args.terminal_candidate.resolve(strict=True)
    args.ledger_image=args.ledger_image.resolve(strict=True);args.output=args.output.absolute()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
        and not sys.flags.optimize and sys.platform=="linux" and os.uname().machine=="x86_64",
        "isolated fixed qualification lane required")
    os.umask(0o077)
    args.output.mkdir(mode=0o700,parents=True,exist_ok=False)
    require(args.execution_protocol=="sealed-v1" or source_profiles.manager_scope(args.source_profile) is None,
        "connected execution only selects the original default manager profile")
    require(args.execution_protocol=="sealed-v1" or not args.case or "exec_refused" not in args.case,
        "old sealed EACCES is not connected execution qualification")
    verity=verity_execution(args.runtime,verity_installation) if verity_installation is not None else None
    args.verity_selection=verity["selection"] if verity is not None else None
    sources,launcher=source_closure(args.runtime,args.source_profile,args.execution_protocol,verity)
    closure=json.loads((args.hepta/"docs/HIA_INSTALLED_RELEASE_SOURCE_RESTORATION_A205.json").read_text())
    report={"schema":"hepta.runtime.worker-terminal-formal-development.v1","status":"RUNNING",
        "kernel":os.uname().release,"cases":[],"source_sha256":{k:sha(v.encode()) for k,v in sources.items()},
        "launcher_source_sha256":sha(launcher.encode()),"cold_qualified":False,
        "default_route_enabled":False,"installed_production_lease_consumed":False,
        "full_hia_business_worker_qualified":False,"controller_owner_is_fixture":True,
        "qualifier_sha256":sha(Path(__file__).read_bytes()),
        "context_observer_sha256":sha(Path(context.__file__).read_bytes()),
        "expected_exec_refusal_cases":[] if not args.case else [case for case in args.case if case=="exec_refused"],
        "cross_boot_qualified":False,"observer_restart_qualified":False,"whole_stack_closure":False}
    if source_profiles.manager_scope(args.source_profile) is not None:
        report["source_profile"]=args.source_profile
        report["manager_scope"]=source_profiles.manager_scope(args.source_profile)
        report["source_closure_sha256"]=sha(p.canonical(sources))
    if args.execution_protocol=="connected-exec-v2":
        report["execution_protocol"]=args.execution_protocol
        report["execution_selection"]=connected_execution(args.runtime)["selection"]
    if verity is not None:
        report["execution_protocol"]=args.execution_protocol
        report["execution_selection"]=verity["selection"]
    if installed:
        report["manager_installation"]={"path":str(args.manager_installation),"sha256":args.manager_installation_sha256}
    try:
        for case in args.case or ("failed","cancelled","timed_out","live_descendant","incomplete_cleanup",
                                  "lost_keeper","pending_intent","unknown_launch"):
            run_recorded_case(case,args,sources,launcher,closure,report)
            print(json.dumps({"case":case,"status":"PASS"}),flush=True)
        report["status"]="PASS"
    except BaseException as exc:
        report["status"]="FAIL";report["error"]=type(exc).__name__+": "+str(exc)
        raise
    finally:p.publish(args.output/"REPORT.json",p.canonical(report))

if __name__=="__main__":main()
