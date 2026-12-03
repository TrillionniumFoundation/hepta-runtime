#!/usr/bin/env python3
"""Prepare an independent, explicitly mixed-source MCP diagnostic installation.

All capsules, entry configuration, controller inventory and runtime bindings are
produced by the captured native programs. Original E and the original first
describe remain unchanged. This does not repair E's receipt or qualify a release.
"""
from __future__ import annotations
import argparse
from contextlib import ExitStack
import copy
import fcntl
from hashlib import sha256
import importlib.metadata
import importlib.util
import json
import os
from pathlib import Path
import selectors
import signal
import stat
import struct
import subprocess
import sys
import time
import traceback
from types import SimpleNamespace

HELPER_SHA = "51166edccbec513783dbcbf3611761634edd2c4f2d72e4e70779810f5f635c1b"
BASE_SHA = "3dc6901a5eb9cb27d3d0eab543c28b8854f6dc459c36faeab47276607328a317"
SERVICE_SHA = "cb006022123ef49ad6baeee8eb83f8815a7cb0caee4011541872b4d97607d802"
SERVICE_PROOF_SHA = "2e3b073ed9ed78680d0f02006fab0fafe776083e5685dda58827cb8ebf4a6be5"
PINS = {"jsonschema":"4.26.0","z3-solver":"4.15.4.0","setuptools":"78.1.1","wheel":"0.46.3"}
CHILD_SECONDS, CLEANUP_SECONDS, OUTPUT_LIMIT = 120, 3, 4 << 20

def require(value, message):
    if not value:
        raise ValueError(message)

def pin(raw):
    return {"bytes":len(raw),"sha256":sha256(raw).hexdigest()}

def write(path, raw, mode=0o600):
    with Path(path).open("xb") as f:
        f.write(raw);f.flush();os.fchmod(f.fileno(),mode);os.fsync(f.fileno())

def save(path, value):
    write(path,(json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode())

def exact(path, expected):
    raw, row = helper.read(path)
    require(row["sha256"] == expected, "unexpected input identity: " + str(path))
    return raw,row

def run_owned(executable, arguments, input_bytes, directory, *, wall=CHILD_SECONDS,
              expected_rc=0, installed_path=None, pass_fds=()):
    """Same owned-child limits as the pinned helper; pass only explicit ABI capabilities."""
    require(len(set(pass_fds)) == len(pass_fds) and all(type(v) is int and v >= 3 for v in pass_fds),
            "duplicate or invalid declared capability")
    for value in pass_fds:
        os.fstat(value)
    directory.mkdir(mode=0o700)
    write(directory / "stdin.raw", input_bytes)
    record = {"status": "HOLD", "executable": pin(executable),
              "arguments": list(arguments), "stdin": pin(input_bytes),
              "wall_limit_seconds": wall, "cleanup_limit_seconds": CLEANUP_SECONDS,
              "automatic_retry": False, "installed_path": str(installed_path) if installed_path else None}
    stream, input_fd = None, None
    files = {key: (directory / (key + ".raw")).open("xb") for key in ("stdout", "stderr")}
    active, sizes = {}, {"stdout": 0, "stderr": 0}
    selector = selectors.DefaultSelector()
    process, fd = None, None
    started = time.monotonic()
    try:
        require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
                "exclusive child reaping authority unavailable")
        input_fd = os.memfd_create("hia-worker-component-input",
                                   os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
        at = 0
        while at < len(input_bytes):
            written = os.write(input_fd, input_bytes[at:])
            require(written > 0, "short native input capture")
            at += written
        os.fchmod(input_fd, 0o600)
        fcntl.fcntl(input_fd, getattr(fcntl, "F_ADD_SEALS", 1033), 15)
        require(fcntl.fcntl(input_fd, getattr(fcntl, "F_GET_SEALS", 1034)) == 15,
                "native input descriptor was not completely sealed")
        require(os.lseek(input_fd, 0, os.SEEK_SET) == 0, "native input rewind failed")
        record["stdin_descriptor"] = {"sealed": True, "seals": 15, "offset": 0,
                                      "bytes": len(input_bytes)}
        stream = os.fdopen(input_fd, "rb")
        input_fd = None
        if installed_path is None:
            fd = os.memfd_create("hia-worker-component", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
            at = 0
            while at < len(executable):
                written = os.write(fd, executable[at:])
                require(written > 0, "short executable write")
                at += written
            os.fchmod(fd, 0o500)
            fcntl.fcntl(fd, getattr(fcntl, "F_ADD_SEALS", 1033), 15)
            require(fcntl.fcntl(fd, getattr(fcntl, "F_GET_SEALS", 1034)) == 15, "executable seals differ")
            record["sealed_executable"] = True
            command, inherited = ["/proc/self/fd/" + str(fd), *arguments], (fd,)
        else:
            require(exact(installed_path, sha256(executable).hexdigest())[0] == executable,
                    "installed entry changed")
            # The public entry discovers its installation using /proc/self/exe.
            # Its immutable, private, single-link path is intentionally preserved.
            command, inherited = [str(installed_path), *arguments], ()
            record["sealed_executable"] = False
        inherited = tuple(inherited) + tuple(pass_fds)
        require(len(set(inherited)) == len(inherited), "execution descriptor aliases a capability")
        record["declared_pass_fds"] = list(pass_fds)
        record["argv"] = command
        process = subprocess.Popen(command, cwd=directory, env={"PATH": ""},
            stdin=stream, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True, pass_fds=inherited)
        record["pid"] = process.pid
        for key, pipe in (("stdout", process.stdout), ("stderr", process.stderr)):
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, key)
            active[key] = pipe
        while True:
            require(time.monotonic() - started <= wall, "original child deadline expired")
            for key, _ in selector.select(0.02):
                name = key.data
                data = os.read(key.fileobj.fileno(), 65536)
                if not data:
                    selector.unregister(key.fileobj)
                    active.pop(name)
                    continue
                sizes[name] += len(data)
                require(sizes[name] <= OUTPUT_LIMIT, "native output exceeded original audit bound")
                files[name].write(data)
            terminal = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if terminal is not None and not active:
                record["status"] = "exited"
                break
    except BaseException as exc:
        record["error"] = {"type": type(exc).__name__, "message": str(exc)}
    finally:
        cleanup = time.monotonic()
        record["work_seconds"] = cleanup - started
        if process is not None:
            try:
                os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                    record["signal"] = "SIGKILL-before-reap"
                except ProcessLookupError:
                    record["signal"] = "group-absent-before-reap"
                record["returncode"] = process.wait(timeout=max(
                    0.01, CLEANUP_SECONDS - (time.monotonic() - cleanup)))
                try:
                    os.waitpid(process.pid, os.WNOHANG)
                except ChildProcessError:
                    record["exact_child_echild"] = True
                else:
                    raise ValueError("child ownership remains")
                record["cleanup_confirmed"] = True
            except BaseException as exc:
                record["cleanup_error"] = str(exc)
        else:
            record["cleanup_confirmed"] = True
        selector.close()
        if stream is not None:
            stream.close()
        if input_fd is not None:
            os.close(input_fd)
        if process is not None:
            for pipe in (process.stdout, process.stderr):
                if pipe is not None:
                    pipe.close()
        if fd is not None:
            os.close(fd)
        for file in files.values():
            file.flush()
            os.fsync(file.fileno())
            file.close()
        record["cleanup_seconds"] = time.monotonic() - cleanup
        record["streams_complete"] = not active
        record["files"] = {key: pin((directory / (key + ".raw")).read_bytes()) for key in files}
        save(directory / "process.json", record)
    require(record["status"] == "exited" and record.get("cleanup_confirmed") is True
            and record.get("exact_child_echild") is True and record["streams_complete"] is True
            and record["cleanup_seconds"] <= CLEANUP_SECONDS, "native child failed ownership/deadline")
    if expected_rc is None:
        require(type(record.get("returncode")) is int and record["returncode"] > 0,
                "negative native control did not refuse")
    else:
        require(record.get("returncode") == expected_rc and record["files"]["stderr"]["bytes"] == 0,
                "native child refused or wrote stderr")
    if installed_path is not None:
        require(exact(installed_path, sha256(executable).hexdigest())[0] == executable,
                "installed entry changed after call")
    return (directory / "stdout.raw").read_bytes(), record

def expected_root_sections(identities, roots, discovery):
    """Independent byte reader for the pinned native binder's two root records."""
    require(len(roots)<=32 and all(type(p) is str and p.isascii() for p in roots),
            "this diagnostic requires the explicit ASCII root vector")
    identity=helper.encoded(identities)
    count=str(len(roots)).encode("ascii")
    root_digest=sha256(helper.encoded(roots)).hexdigest().encode("ascii")
    bootstrap=(struct.pack("<8s5Q",b"HIADBQ01",0,len(identity),len(count),0,0)
               +identities["catalog_sha256"].encode("ascii")+root_digest+identity+count)
    require(len(discovery)>40 and struct.unpack_from("<Q",discovery)[0]==len(discovery)-8,
            "native Discovery response extent differs")
    digest=sha256(discovery[40:]).hexdigest()
    payload=helper.encoded({"id":"hia-artifact-v1","sha256":digest})
    artifact=(b"HIARAC01"+digest.encode("ascii")
              +struct.pack("<2Q",len(payload),len(roots))+payload+helper.roots_frame(roots)[8:])
    return bootstrap,artifact

def validate_root_rebinding(old_capsule,new_capsule,identities,old_roots,new_roots,old_discovery,new_discovery):
    old_rows,old_parts=helper.capsule_parts(old_capsule)
    rows,parts=helper.capsule_parts(new_capsule)
    old_boot,old_art=expected_root_sections(identities,old_roots,old_discovery)
    new_boot,new_art=expected_root_sections(identities,new_roots,new_discovery)
    require(rows==old_rows,"root binding changed role ordinals, sizes or hashes")
    require(parts[0]==old_parts[0] and parts[2]==old_parts[2],
            "root binding changed the complete dossier or bootstrap documents")
    require(old_parts[1]==old_boot and old_parts[3]==old_art,
            "retained root authority does not match original Discovery")
    require(parts[1]==new_boot and parts[3]==new_art,
            "new bootstrap/artifact root authority differs from exact native ABI")
    return True

def root_rebinding_controls(old_capsule,new_capsule,identities,old_roots,new_roots,old_discovery,new_discovery):
    validate_root_rebinding(old_capsule,new_capsule,identities,old_roots,new_roots,old_discovery,new_discovery)
    h=struct.unpack_from("<8s6Q",new_capsule)
    at=56+h[2]*48
    offsets={"role_hash":56+16,"dossier":at,"bootstrap_header":at+h[3],
             "bootstrap_catalog":at+h[3]+48,"bootstrap_root_digest":at+h[3]+112,
             "bootstrap_identity":at+h[3]+176,"documents":at+h[3]+h[4],
             "artifact_digest":at+h[3]+h[4]+h[5]+8,"artifact_root_path":len(new_capsule)-1}
    result=[]
    for name,offset in offsets.items():
        altered=bytearray(new_capsule);altered[offset]^=1
        try:
            validate_root_rebinding(old_capsule,bytes(altered),identities,old_roots,new_roots,
                                    old_discovery,new_discovery)
        except ValueError:
            result.append(name)
        else:
            raise ValueError("root binding control accepted: "+name)
    bad_discovery=new_discovery[:-1]+bytes([new_discovery[-1]^1])
    try:
        validate_root_rebinding(old_capsule,new_capsule,identities,old_roots,new_roots,
                                old_discovery,bad_discovery)
    except ValueError:
        result.append("wrong_native_discovery")
    else:
        raise ValueError("root binding accepted another Discovery response")
    return result

def retained_preparation(path,expected_sha,source,original):
    raw,row=exact(path/"REPORT.json",expected_sha)
    value=helper.strict_json(raw)
    require(value.get("schema")=="hepta.runtime.e-worker-bootstrap-entry-component.v1"
            and value.get("status")=="PASS" and value.get("product_source")==helper.D6
            and value.get("observer",{}).get("sha256")==HELPER_SHA
            and value.get("old_capsule_reproduced") is True
            and value.get("old_entry_reproduced") is True
            and value.get("inputs_unchanged") is True
            and value.get("native_negative_controls")==4,
            "retained native preparation has no complete original authority")
    require(subprocess.check_output(["git","rev-parse","HEAD"],cwd=source).decode().strip()==helper.D6
            and subprocess.check_output(["git","status","--porcelain"],cwd=source)==b"",
            "retained source donor is not clean D6")
    captured=value["captured_inputs"]
    require(str(original/"hia-agent-worker") in captured
            and captured[str(original/"hia-agent-worker")]["sha256"]==helper.ENTRY,
            "retained native preparation selected another original installation")
    for name,before in captured.items():
        require(helper.read(name)[1]==before,"retained preparation input changed: "+name)
    commands=value["commands"]
    require(len(commands)==188,"retained native preparation lacks a complete call inventory")
    require({c["label"] for c in commands if c["label"].startswith("role-")}
            =={"role-"+str(i).zfill(3) for i in range(1,169)},"retained role controls are incomplete")
    for command in commands:
        require(command["status"]=="exited" and command.get("cleanup_confirmed") is True
                and command.get("exact_child_echild") is True and command.get("streams_complete") is True
                and command["work_seconds"]<=120 and command["cleanup_seconds"]<=3,
                "retained native call lacks original bounded ownership")
        folder=path/"calls"/command["label"]
        for name in ("stdout","stderr"):
            data,_=exact(folder/(name+".raw"),command["files"][name]["sha256"])
            require(len(data)==command["files"][name]["bytes"],"retained native stream size differs")
        input_bytes,_=exact(folder/"stdin.raw",command["stdin"]["sha256"])
        require(len(input_bytes)==command["stdin"]["bytes"],"retained native input size differs")
    candidate=value["candidate"]
    installation=Path(candidate["installation"])
    require(installation==path/"installation","retained entry output changed location")
    for name,key in (("hia-agent-worker","entry"),("worker.json","profile"),
                     ("evaluate-full-worker-capsule.bin","capsule")):
        data,_=exact(installation/name,candidate[key]["sha256"])
        require(len(data)==candidate[key]["bytes"],"retained candidate length differs")
    release=installation/"store"/helper.PACKAGE
    require(sorted(p.name for p in release.iterdir())==sorted(r["name"] for r in candidate["roles"]),
            "retained copied role inventory differs")
    for item in candidate["roles"]:
        data,physical=exact(release/item["name"],item["sha256"])
        require(len(data)==item["bytes"] and stat.S_IMODE(physical["stat"][2])==item["mode"],
                "retained role size/mode differs")
    identities=helper.strict_json(helper.sections((installation/"hia-agent-worker").read_bytes())[1][5])
    return value,row,installation,identities


def prepare(args, report):
    output=args.output.resolve()
    original=args.original.resolve()
    source=args.source.resolve()
    require(not any(output.is_relative_to(p) for p in (source,original,args.base_config.resolve().parent)),
            "component output aliases original inputs")
    base_raw,base_record=exact(args.base_config,BASE_SHA)
    base=helper.strict_json(base_raw)
    original_acceptance=args.base_config.resolve().parent.parent
    report["original_base"]=base_record
    service,service_record=exact(args.service,SERVICE_SHA)
    proof,proof_record=exact(args.service_proof,SERVICE_PROOF_SHA)
    proof_value=helper.strict_json(proof)
    require(proof_value.get("status")=="NATIVE_SERVICE_PACKER_COMPONENT_PASS_PARENT_HOLD"
            and proof_value.get("original_source")==helper.D6
            and proof_value.get("only_config_role_changed") is True
            and proof_value.get("original_pack_reproduces_actual_installed_service") is True
            and proof_value.get("changed",{}).get("service")==pin(service),
            "candidate service has no original native packer authority")
    report["service"]={"path":str(args.service.resolve()),**pin(service)}
    report["service_proof"]=proof_record
    private=output/"private";private.mkdir(mode=0o700)
    (private/"inputs").mkdir(mode=0o700)
    new_install=private/"native-installation"
    if args.entry_preparation is not None:
        stage=args.entry_preparation.resolve()
        require(not output.is_relative_to(stage) and not stage.is_relative_to(output),
                "retained dependency aliases new output")
        stage_report,stage_pin,stage_install,identities=retained_preparation(
            stage,args.expected_entry_preparation_sha256,source,original)
        report["entry_preparation"]={**stage_pin,"status":"PASS","reused_immutable_native_build":True,
            "original_native_calls":188,"native_calls_reexecuted_this_attempt":0,
            "parent_preparation_attempt_status":"HOLD"}
    else:
        stage=output/"entry-preparation";stage.mkdir(mode=0o700)
        (stage/"calls").mkdir(mode=0o700)
        stage_args=SimpleNamespace(source=source,original=original,b3=args.b3,carrier=args.carrier,
            carrier_report=args.carrier_report,output=stage)
        stage_report={"schema":"hepta.runtime.e-worker-bootstrap-entry-component.v1","status":"HOLD",
            "product_source":helper.D6,"observer":pin(Path(helper.__file__).read_bytes()),
            "claims":{"original_E_qualified":False,"same_package_qualified":False,
                      "source_attestation_replaced":False,"production_activated":False,
                      "mcp_business_calls":0,"worker_business_calls":0,"model_requests":0},
            "commands":[],"captured_inputs":{}}
        started=time.monotonic()
        try:
            _,stage_install,identities,_=helper.prepare(stage_args,stage_report,stage_report["captured_inputs"])
            for path,before in stage_report["captured_inputs"].items():
                require(helper.read(path)[1]==before,"preparation input changed: "+path)
            stage_report["inputs_unchanged"]=True
            stage_report["status"]="PASS"
        except BaseException as exc:
            stage_report["error"]={"type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc()}
            raise
        finally:
            stage_report["elapsed_seconds"]=time.monotonic()-started
            helper.save(stage/"REPORT.json",stage_report)
            report["entry_preparation"]={"path":str(stage/"REPORT.json"),**pin((stage/"REPORT.json").read_bytes()),
                                         "status":stage_report["status"]}
    require(stage_report["status"]=="PASS","entry preparation held")
    sys.path.insert(0,str(source))
    from tools.build_hia_source_build import _source_bundle,_named_source_request,_compiled_sources
    from tools.generate_hia_worker_evaluate_launcher import inventory
    from tools.generate_hia_controller_install import ROLES
    from tools.generate_hia_native_filter import read_adapter_binding,verify_adapter
    originals={}
    def capture(path):
        raw,row=helper.read(path);originals[str(path)]=row;return raw
    def src(name):
        return capture(source/name)
    calls=output/"binding-calls";calls.mkdir(mode=0o700)
    def native(name,elf,argv,wire,*,pass_fds=(),expected_rc=0,installed_path=None):
        raw,row=run_owned(elf,argv,wire,calls/name,pass_fds=pass_fds,
                          expected_rc=expected_rc,installed_path=installed_path)
        row["label"]=name;report["commands"].append(row)
        print(json.dumps({"phase":name,"returncode":row["returncode"],"seconds":row["work_seconds"]}),flush=True)
        return raw
    bindings=[]
    oldprefix=str(original_acceptance)
    def relocate(value):
        if isinstance(value,dict):return {k:relocate(v) for k,v in value.items()}
        if isinstance(value,list):return [relocate(v) for v in value]
        if isinstance(value,str) and (value==oldprefix or value.startswith(oldprefix+"/")):
            new=str(output)+value[len(oldprefix):]
            bindings.append({"old":value,"new":new})
            return new
        return value
    fresh=relocate(base)
    require(fresh["hia_worker"]["artifact_roots"]==[str(private/"inputs")]
            and fresh["hia_worker"]["working_directory"]==str(new_install)
            and fresh["hia_worker"]["state_root"]==str(private/"worker-state")
            and fresh["state_dir"]==str(private/"controller-state")
            and fresh["hosts"]["public_native"]["remote_state_dir"]==str(private/"owner-state"),
            "explicit component state relocation differs")
    require(fresh["hia_worker"]["timeout_seconds"]==120
            and fresh["hia_worker"]["memory_max_bytes"]==1<<30
            and fresh["hosts"]["public_native"]["allowed_cwd_prefixes"]==[str(private)]
            and fresh["hosts"]["public_native"]["execution_mode"]=="operator"
            and fresh["hosts"]["public_native"]["ssh_target"]=="localhost",
            "original resource or operator/CWD authority differs")
    fresh_raw=helper.encoded(fresh)+b"\n"
    write(private/"input-runtime-config.json",fresh_raw)
    report["base_config"]={"path":str(private/"input-runtime-config.json"),**pin(fresh_raw)}
    report["relocated_paths"]=bindings
    roots=helper.roots_frame(fresh["hia_worker"]["artifact_roots"])
    binder=capture(stage/"binder.elf")
    checker=capture(stage/"capsule-checker.elf")
    flat=capture(stage/"entry.flat")
    old_entry=capture(stage_install/"hia-agent-worker")
    _,entry_parts=helper.sections(old_entry)
    old_capsule=capture(stage_install/"evaluate-full-worker-capsule.bin")
    old_rows,cap_sections=helper.capsule_parts(old_capsule)
    pins=b"".join(bytes.fromhex(identities[n+"_sha256"]) for n in ("catalog","backend","worker","native_helpers"))
    original_release=stage_install/"store"/helper.PACKAGE
    destination=new_install/"store"/helper.PACKAGE
    destination.mkdir(mode=0o700,parents=True)
    copied=[]
    for p in sorted(original_release.iterdir()):
        raw=capture(p);mode=stat.S_IMODE(p.lstat().st_mode)
        write(destination/p.name,raw,mode)
        require(helper.read(destination/p.name)[0]==raw,"copied role differs")
        copied.append({"name":p.name,"mode":mode,**pin(raw)})
    require(len(copied)==364,"component release membership differs")
    os.chmod(destination,0o500)
    report["release_roles"]=copied
    names=inventory();require(len(names)==168 and len(set(names))==168,"Worker role cardinality differs")
    rows=b""
    for i,n in enumerate(names,1):
        raw=capture(destination/n)
        expected=(i,len(raw),sha256(raw).digest())
        require(expected==old_rows[i-1],"copied native authority differs: "+n)
        rows+=struct.pack("<2Q32s",*expected)
    catalog=src("docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
    require(sha256(catalog).hexdigest()==identities["catalog_sha256"],"catalog differs")
    compat=src("examples/hia_bootstrap/worker_verifier_compat.json")
    discovery_request=native("new-roots-discovery-request",binder,["build"],helper.binder_wire(6,0,pins,roots))
    discovery=native("new-roots-discovery",capture(destination/"hia-agent-discovery"),[],discovery_request)
    cap=native("new-roots-capsule",binder,["build"],
        helper.binder_wire(5,6,pins,catalog,roots,compat,cap_sections[2],discovery,rows))
    new_rows,new_sections=helper.capsule_parts(cap)
    old_roots=stage_report["candidate"]["artifact_roots"]
    old_discovery=capture(stage/"calls"/"discovery"/"stdout.raw")
    report["root_binding_refusals"]=root_rebinding_controls(old_capsule,cap,identities,
        old_roots,fresh["hia_worker"]["artifact_roots"],old_discovery,discovery)
    report["root_binding_exact_fields"]=["all_168_role_rows","complete_dossier","ten_complete_documents",
        "bootstrap_header_catalog_identity_count","bootstrap_root_list_sha256",
        "artifact_native_discovery_sha256","artifact_identifier_payload","complete_artifact_root_vector"]
    native_check=native("new-roots-capsule-authority",checker,["build"],helper.checker_wire(cap,1,0))
    require(native_check==b"HIAWCO01"+sha256(cap).digest(),"new native capsule refused")
    launcher=capture(destination/"hia-agent-evaluate-full-launcher")
    require(launcher==entry_parts[4],"full launcher differs")
    package=bytes.fromhex(helper.PACKAGE)
    descriptor=native("new-roots-capsule-descriptor",binder,["build"],helper.binder_wire(7,6,cap,launcher,package))
    helper.strict_json(descriptor)
    config=native("new-roots-entry-config",binder,["build"],
        helper.binder_wire(3,0,entry_parts[1],cap,launcher,pins,roots,package))
    code=flat+config+struct.pack("<Q",len(config))
    entry=native("new-roots-entry-pack",capture(destination/"hia-installed-worker-entry-pack"),[],
        b"HIAWEP01"+struct.pack("<Q",len(code))+code)
    adapter=read_adapter_binding(src("examples/hia_bootstrap/installed_worker_entry_packer.hepta"),
                                src("tools/hia_installed_worker_entry.S"),calls=3)
    verify_adapter(entry,code,adapter,entries=(0,0,0))
    _,final_parts=helper.sections(entry)
    require(final_parts[1]==entry_parts[1]
            and helper.words(final_parts[3])==["evaluate-full-worker-capsule.bin",sha256(cap).hexdigest()]
            and final_parts[4]==launcher and final_parts[5]==entry_parts[5],
            "entry identity or installed capsule differs")
    before,_=helper.bound_words(final_parts[6])
    observed_roots=[before[i+1] for i,x in enumerate(before) if x=="--artifact-root"]
    require(observed_roots==fresh["hia_worker"]["artifact_roots"],"entry artifact roots differ")
    for name,raw,mode in (("hia-agent-worker",entry,0o500),("worker.json",entry_parts[1],0o400),
             ("evaluate-full-worker-capsule.bin",cap,0o400),("evaluate-full-worker.json",descriptor,0o400)):
        write(new_install/name,raw,mode)
    report["candidate"]={"installation":str(new_install),"entry":pin(entry),"capsule":pin(cap),
                         "profile":pin(entry_parts[1]),"descriptor":pin(descriptor),
                         "artifact_roots":observed_roots,"old_package_name_is_component_path_only":True}
    builder=capture(destination/"hia-source-build")
    compiler=capture(args.b3.resolve())
    require(sha256(builder).hexdigest()==helper.BUILDER and sha256(compiler).hexdigest()==helper.B3,
            "native compiler authority differs")
    common={"selfhost.hepta":src("examples/hia_bootstrap/selfhost.hepta"),
            "source_build_packer.hepta":src("examples/hia_bootstrap/source_build_packer.hepta")}
    composer_sources={"source_build_policy.hepta":src("examples/hia_bootstrap/source_release_kit.hepta"),**common}
    composer_kit=native("composer-compile",builder,["build"],_source_bundle(list(composer_sources.values())))
    compiled=_compiled_sources(composer_kit,composer_sources)
    require(compiled["selfhost.hepta"]==compiler,"composer changed the original compiler")
    composer=native("composer-pack",builder,["pack"],composer_kit)
    require(composer.startswith(b"\x7fELF") and composer.endswith(b"".join(compiled.values())),
            "normal composer pack does not bind its native images")
    write(output/"source-release-composer",composer,0o500)
    config_sources={"source_build_policy.hepta":src("examples/hia_bootstrap/source_filter_member.hepta"),
                    "selfhost.hepta":common["selfhost.hepta"],
                    "source_build_packer.hepta":src("examples/hia_bootstrap/worker_config_bind_packer.hepta")}
    config_kit=native("config-filter-kit",composer,["build"],_named_source_request(config_sources,tag=b"HIAKIT01"))
    require(config_kit.startswith(b"\x7fELF") and compiler in config_kit,
            "config filter did not retain original compiler")
    members={"hia-worker-config-bind.hepta":src("examples/hia_bootstrap/worker_config_bind.hepta"),
             "worker_config_json.hepta":src("examples/hia_bootstrap/worker_config_json.hepta"),
             "sha256_stream.hepta":src("examples/hia_bootstrap/sha256_stream.hepta")}
    flat_bundle=native("config-independent-sources",builder,["sources"],_named_source_request(members))
    member_flats=_compiled_sources(flat_bundle,members)
    packed=native("config-native-member",config_kit,["build"],_named_source_request(members,tag=b"HIAMUL01"))
    require(len(packed)>224,"short config member")
    total,n0,n1,n2,count,magic=struct.unpack("<5Q8s",packed[-48:])
    require(count==3 and magic==b"HIAOBJS1" and 176<=total<=len(packed)
            and total+n0+n1+n2+48==len(packed)
            and [n0,n1,n2]==list(map(len,member_flats.values()))
            and packed[total:-48]==b"".join(member_flats.values()),"native config member footer differs")
    config_elf=packed[:total]
    require(config_elf.startswith(b"\x7fELF\x02\x01\x01")
            and config_elf.endswith(b"".join(member_flats.values()))
            and struct.unpack_from("<Q",config_elf,96)[0]==len(config_elf),
            "config ELF does not bind all independently compiled images")
    write(output/"hia-worker-config-bind",config_elf,0o500)
    report["normal_config_builder"]={"composer":pin(composer),"filter_kit":pin(config_kit),
        "member":pin(packed),"elf":pin(config_elf),"images":{k:pin(v) for k,v in member_flats.items()}}
    # The real native controller installer constructs, probes and publishes the
    # nineteen-role controller package. No synthetic success receipt is used.
    controller=new_install/"controller";controller.mkdir(mode=0o700)
    scratch=output/"controller-scratch";scratch.mkdir(mode=0o700)
    runner=capture(destination/"hia-subprocess")
    tool_blobs=[runner,capture(destination/"hia-directory-package-build"),capture(destination/"hia-release")]
    role_hashes={n:sha256(capture(destination/n)).digest() for n in ROLES}
    require(len(ROLES)==19 and len(set(ROLES))==19,"controller role cardinality differs")
    with ExitStack() as stack:
        def keep(fd):stack.callback(os.close,fd);return fd
        def sealed(name,raw,mode=0o400):
            fd=keep(os.memfd_create(name,os.MFD_ALLOW_SEALING|os.MFD_CLOEXEC))
            at=0
            while at<len(raw):
                n=os.write(fd,raw[at:]);require(n>0,"short capability capture");at+=n
            os.fchmod(fd,mode);fcntl.fcntl(fd,getattr(fcntl,"F_ADD_SEALS",1033),15)
            require(fcntl.fcntl(fd,getattr(fcntl,"F_GET_SEALS",1034))==15,"capability seals differ")
            require(os.lseek(fd,0,0)==0,"capability offset differs")
            return fd
        caps=[keep(os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC))
              for p in (destination,controller,scratch)]
        caps += [sealed("controller-tool",b,0o500) for b in tool_blobs]
        packet=struct.pack("<8s15Q",b"HIACTI01",0,time.monotonic_ns()+90_000_000_000,
                           *caps,len(ROLES),*([0]*6))
        packet+=b"".join(sha256(b).digest() for b in tool_blobs)+b"".join(role_hashes[n] for n in ROLES)
        require(len(packet)==832,"controller ABI packet extent differs")
        receipt=native("controller-native-install",capture(destination/"hia-controller-install"),[],
                       packet,pass_fds=tuple(caps))
        require(len(receipt)==96,"controller receipt extent differs")
        magic,protocol,files,package_id,manifest_pin,reserved=struct.unpack("<8sQQ32s32sQ",receipt)
        require((magic,protocol,files,reserved)==(b"HIACTO01",26,20,0),"controller receipt shape differs")
        published=controller/package_id.hex()
        manifest_expected=helper.encoded({"schema":"hepta.hia.mcp.controller.v26",
                                "files":{n:role_hashes[n].hex() for n in ROLES}})+b"\n"
        manifest=capture(published/"hia-controller.json")
        require(manifest==manifest_expected and sha256(manifest).digest()==manifest_pin,
                "native controller manifest differs")
        require(sorted(p.name for p in published.iterdir())==sorted((*ROLES,"hia-controller.json"))
                and not list(scratch.iterdir()),"controller publication membership or cleanup differs")
        for n in ROLES:
            require(sha256(capture(published/n)).digest()==role_hashes[n],"controller role differs")
        report["controller"]={"package":package_id.hex(),"manifest_sha256":manifest_pin.hex(),
                              "receipt":pin(receipt),"roles":{n:v.hex() for n,v in role_hashes.items()}}
        fd_config=sealed("base-config",fresh_raw)
        fd_roots=sealed("artifact-roots",roots)
        fd_install=keep(os.open(new_install,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC))
        fd_runner=sealed("runner",runner,0o500)
        fd_receipt=sealed("controller-receipt",receipt)
        binding_caps=(fd_config,fd_roots,fd_install,fd_runner,fd_receipt)
        def frame(config_pin):
            return (struct.pack("<8s15Q",b"HIAWCB01",3,0,time.monotonic_ns()+120_000_000_000,
                                *binding_caps,*([0]*7))+config_pin+sha256(runner).digest())
        refused=native("reject-config-authority",config_elf,[],frame(bytes(32)),
                       pass_fds=binding_caps,expected_rc=None)
        require(not refused and not (new_install/"runtime-config.json").exists(),
                "wrong source config was published")
        bound=native("native-runtime-config-bind",config_elf,[],frame(sha256(fresh_raw).digest()),
                     pass_fds=binding_caps)
        require(len(bound)==96,"native configuration receipt extent differs")
        magic,version,size,digest,profile_pin,zero=struct.unpack("<8sQQ32s32sQ",bound)
        config_raw=capture(new_install/"runtime-config.json")
        require((magic,version,size,digest,profile_pin,zero)==
                (b"HIAWCO01",1,len(config_raw),sha256(config_raw).digest(),sha256(entry_parts[1]).digest(),0),
                "native configuration receipt differs")
        require(stat.S_IMODE((new_install/"runtime-config.json").stat().st_mode)==0o600,
                "native config mode differs")
        value=helper.strict_json(config_raw)
        expected=copy.deepcopy(fresh)
        expected["hia_worker"].update(identities,python_executable=str(new_install/"hia-agent-worker"),
                                     native_helpers_manifest=str(new_install/"worker.json"))
        expected["hosts"]["public_native"]["native_jobs"]={
            role:{"executable":str(published/("hia-job-"+suffix)),
                  "sha256":role_hashes["hia-job-"+suffix].hex()}
            for role,suffix in (("entry","entry"),("submit","submit"),("observation","observation"),
                                ("cancel","cancel"),("launcher","launch"))}
        require(value==expected,"native binder changed unrelated source configuration")
        report["runtime_config"]={"path":str(new_install/"runtime-config.json"),**pin(config_raw)}
        report["config_receipt"]=pin(bound)
    require(not (private/"worker-state").exists(),"preparation ran a business/bootstrap request")
    require(not (private/"owner-state").exists(),"preparation ran an outer durable job")
    for path,before in originals.items():
        require(helper.read(path)[1]==before,"captured authority changed during binding: "+path)
    require(exact(args.base_config,BASE_SHA)[0]==base_raw and exact(args.service,SERVICE_SHA)[0]==service
            and exact(args.service_proof,SERVICE_PROOF_SHA)[0]==proof,"original input authority changed")
    report["captured_inputs"]=originals
    report["checks"]={"normal_native_root_binding":True,"native_full_capsule_check":True,
        "normal_native_entry_pack":True,"normal_native_config_filter_builder":True,
        "native_controller_install_and_receipt":True,"native_config_bind_and_receipt":True,
        "all_controller_roles_match":True,"new_state_roots_still_absent":True,
        "original_inputs_unchanged":True,"invalid_config_authority_refused":True}

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("source","original","b3","carrier","carrier-report","base-config",
                 "service","service-proof","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--entry-preparation",type=Path)
    parser.add_argument("--expected-entry-preparation-sha256")
    args=parser.parse_args(argv)
    require(bool(args.entry_preparation)==bool(args.expected_entry_preparation_sha256),
            "retained preparation requires both path and exact full report SHA")
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "observer requires Python -I -B")
    require(sys.platform=="linux" and os.uname().machine=="x86_64" and os.geteuid()!=0,
            "requires non-root Linux x86-64")
    os.umask(0o077)
    global helper
    helper_path=Path(__file__).with_name("hia_e_worker_bootstrap_entry_component.py")
    helper_raw=helper_path.read_bytes()
    require(sha256(helper_raw).hexdigest()==HELPER_SHA,"entry-preparation helper changed")
    spec=importlib.util.spec_from_file_location("frozen_entry_preparer",helper_path)
    helper=importlib.util.module_from_spec(spec)
    exec(compile(helper_raw,str(helper_path),"exec"),helper.__dict__)
    require({n:importlib.metadata.version(n) for n in PINS}==PINS,"audit dependencies differ")
    args.output=args.output.resolve();args.output.mkdir(mode=0o700)
    report={"schema":"hepta.runtime.e-worker-bootstrap-mcp-preparation.v1","status":"HOLD",
        "parent_status":"HOLD","product_source":helper.D6,"observer":pin(Path(__file__).read_bytes()),
        "environment":{"python_executable":sys.executable,"python_version":sys.version,
                       "frozen_dependency_versions":PINS},
        "claims":{"original_E_qualified":False,"same_package_qualified":False,
                  "original_E_modified":False,"mcp_calls":0,"worker_business_calls":0,"model_requests":0},
        "commands":[]}
    began=time.monotonic()
    try:
        prepare(args,report)
        report["status"]="PASS_COMPONENT_NATIVE_BINDING_PARENT_HOLD"
    except BaseException as exc:
        report["error"]={"type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc()}
    finally:
        report["elapsed_seconds"]=time.monotonic()-began
        save(args.output/"REPORT.json",report)
        print(json.dumps({"status":report["status"],"report":str(args.output/"REPORT.json"),
                          "error":report.get("error",{}).get("message")}),flush=True)
    return 0 if report["status"]=="PASS_COMPONENT_NATIVE_BINDING_PARENT_HOLD" else 1

if __name__=="__main__":
    raise SystemExit(main())
