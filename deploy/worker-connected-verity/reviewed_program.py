#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit reviewed HIA-program delivery and fs-verity execution.

No public tool parameter selects this mode. An administrator installs immutable
images and a root-owned operator configuration. Execution and recovery use fixed
keys from that configuration and the original Runtime process owner.
"""
from __future__ import annotations
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time
import types

ROOT = Path(__file__).resolve().parents[2]


def require(value, message):
    if not value:
        raise ValueError("E_HIA_REVIEWED_PROGRAM_CLI: " + message)


def load(raw, name, filename):
    require(name not in sys.modules, "selected module already exists")
    value = types.ModuleType(name)
    value.__file__ = str(filename)
    sys.modules[name] = value
    exec(compile(raw, str(filename), "exec", dont_inherit=True, optimize=0), value.__dict__)
    return value


def current_modules():
    resource_path = ROOT/"src/mcp/runtime/hia_reviewed_program.py"
    host_path = ROOT/"src/mcp/runtime/hia_reviewed_program_host.py"
    resource = load(resource_path.read_bytes(), "_explicit_reviewed_program_resource", resource_path)
    host = load(host_path.read_bytes(), "_explicit_reviewed_program_host", host_path)
    return resource, host


def checked_input(path, expected_sha256, host, deadline):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 16 << 20,
            "bounded regular input required")
    return host.capture(str(path), {"bytes":info.st_size, "sha256":expected_sha256}, deadline)


def create_output(path, raw, host, deadline):
    host.guard(deadline)
    require(path.parent.resolve(strict=True) == path.parent, "output parent is not canonical")
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        host.create_file(directory, path.name, raw)
    finally:
        os.close(directory)


def admit_delivery(plan, resource, host, deadline, output):
    require(type(plan) is dict and set(plan) == {
        "ready", "source_pair", "runtime_binary", "core_root", "runtime_root",
        "producer_root", "cold_report", "compiler", "originals", "driver",
        "import_cache"}, "closed actual producer admission input required")
    require(plan["ready"] is True and plan["runtime_root"] == str(ROOT),
            "fixed actual Runtime source required")
    pair = {name: resource.identity(value) for name,value in plan["source_pair"].items()}
    require(set(pair) == {"runtime","hepta"}
            and set(plan["originals"]) == set(resource.required_names()),
            "complete source pair and all originals required")
    with contextlib.ExitStack() as held:
        original = {}
        for name,row in sorted(plan["originals"].items()):
            require(type(row) is dict and set(row) == {"path","bytes","sha256"},
                    "complete original pin required")
            if name == "producer-input/cold-report.json":
                require(row["path"] == plan["cold_report"], "original cold path differs")
            elif name == "producer-input/B3.bin":
                require(row["path"] == plan["compiler"], "original compiler path differs")
            else:
                require(row["path"] == plan["producer_root"]+"/"+name,
                        "original producer path differs")
            original[name] = held.enter_context(host.capture(row["path"],
                {key:row[key] for key in ("bytes","sha256")}, deadline))
        driver_path = ROOT/"tests/hia_complete_pipeline_mcp_integration.py"
        require(plan["driver"]["path"] == str(driver_path), "fixed original MCP driver required")
        driver_raw = held.enter_context(host.capture(str(driver_path),
            {key:plan["driver"][key] for key in ("bytes","sha256")}, deadline))
        driver = load(driver_raw, "_original_complete_pipeline_driver", driver_path)
        support = driver.load_reviewed_support(ROOT, pair["runtime"]["commit"],
                                              include_object_consumer=True)
        core = Path(plan["core_root"])
        require(support.source_identity(ROOT,pair["runtime"]["commit"]) == pair["runtime"]
                and support.source_identity(core,pair["hepta"]["commit"]) == pair["hepta"],
                "normal source pair differs")
        cache = Path(plan["import_cache"])
        require(not cache.exists(), "source import cache must be a new private location")
        support.prepare_source_imports([core, ROOT], cache)
        sys.path.insert(0,str(core))
        compiler, cold_raw, _cold_binding = support.admit_cold_compiler(core, Path(plan["cold_report"]))
        require(str(compiler) == plan["compiler"]
                and cold_raw == original["producer-input/cold-report.json"],
                "actual current-source cold admission differs")
        reviewed_path = ROOT/"tests/hia_complete_pipeline_object_consumer.py"
        reviewed = load(support.reviewed_object_consumer_source,
                        "_original_reviewed_object_consumer", reviewed_path)
        binary = plan["runtime_binary"]
        runtime_bytes = held.enter_context(host.capture(binary["path"],
            {key:binary[key] for key in ("bytes","sha256")}, deadline))
        programs = resource.admit(original, source_pair=pair,
            runtime_binary_sha256=host.sha(runtime_bytes), reviewed=reviewed, deadline=deadline)
        require(support.source_identity(ROOT,pair["runtime"]["commit"]) == pair["runtime"]
                and support.source_identity(core,pair["hepta"]["commit"]) == pair["hepta"],
                "source pair changed during delivery admission")
        result = {"schema":"hepta.hia.reviewed-program-admission.v1",
            "status":"PASS_REVIEWED_PROGRAM_DELIVERY", "source_pair":pair,
            "runtime_binary":binary, "producer_report":resource.pin(original["report.json"]),
            "originals":{name:resource.pin(raw) for name,raw in original.items()},
            "programs":{value.name:{"descriptor_json":value.descriptor.decode(),
                "image":{"path":plan["producer_root"]+"/object-consumer/"+value.name+".elf",
                         **resource.pin(value.image)}} for value in programs},
            "producer_tool_replay_qualified":True,
            "execution_consumer_recovery_qualified":False,
            "connected_fsverity_execution_qualified":False,
            "whole_business_worker_qualified":False}
    create_output(output, host.canonical(result), host, deadline)
    return result


def authorize(plan, resource, host, deadline, output):
    require(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0
            and os.readlink("/proc/self/ns/user") == os.readlink("/proc/1/ns/user"),
            "explicit initial-user-namespace administrator required")
    require(type(plan) is dict and set(plan) == {"ready","operator","delivery"}
            and plan["ready"] is True, "closed explicit administrator plan required")
    operator = host.validate_operator(plan["operator"],resource)
    with contextlib.ExitStack() as held:
        delivery_pin = plan["delivery"]
        delivery = resource.decode(held.enter_context(host.capture(delivery_pin["path"],
            {key:delivery_pin[key] for key in ("bytes","sha256")}, deadline)))
        require(delivery.get("schema") == "hepta.hia.reviewed-program-admission.v1"
                and delivery.get("status") == "PASS_REVIEWED_PROGRAM_DELIVERY"
                and delivery.get("source_pair") == operator["source_pair"]
                and delivery.get("runtime_binary",{}).get("sha256")
                    == operator["runtime_binary_sha256"]
                and delivery.get("execution_consumer_recovery_qualified") is False
                and delivery.get("connected_fsverity_execution_qualified") is False,
                "actual original delivery admission differs")
        for name in operator["programs"]:
            require(operator["programs"][name]["descriptor_json"]
                    == delivery["programs"][name]["descriptor_json"],
                    "administrator descriptor differs from original admitted program")
        sources = {name:held.enter_context(host.capture(operator["runtime_root"]+"/"+name,
                    expected,deadline)) for name,expected in operator["source_pins"].items()}
        images = load(sources["src/mcp/runtime/hia_worker_verity_image_v1.py"],
                      "_administrator_reviewed_program_images",
                      operator["runtime_root"]+"/src/mcp/runtime/hia_worker_verity_image_v1.py")
        installation_pin = operator["installation"]
        manifest_raw = held.enter_context(host.capture(installation_pin["path"],
            {key:installation_pin[key] for key in ("bytes","sha256")},
            deadline,root_owned=True))
        manifest = images.validate_manifest(images.parse(manifest_raw))
        require(manifest_raw == images.canonical(manifest)
                and installation_pin["path"] == "/etc/hepta-worker-connected-verity/"
                    + manifest["deployment"] + "/manifest.json"
                and manifest["boot_id"] == host.boot_id()
                and manifest["initial_user_namespace"] == os.readlink("/proc/self/ns/user")
                and manifest["uid"] == operator["namespace"]["uid"]
                and manifest["gid"] == operator["namespace"]["gid"]
                and manifest["tools"]["python"] == operator["python"]
                and manifest["runtime_sources"] ==
                    {name:host.pin(sources[name]) for name in host.VERITY_SOURCES},
                "actual administrator installation or source closure differs")
        image_captures = []
        for row in manifest["images"]:
            fd = held.enter_context(images.open_root_path(row["path"],0,0,deadline))
            before = images.capture_image(fd,row,(0,0),deadline)
            image_captures.append((fd,row,before))
        inventory = {(row["bytes"],row["sha256"]) for row in manifest["images"]}
        required = {tuple(resource.decode(row["descriptor_json"].encode("utf-8"))["image"][key]
                          for key in ("bytes","sha256")) for row in operator["programs"].values()}
        require(required <= inventory, "administrator did not install every exact HIA-linked image")
        raw = host.canonical(operator)
        require(output.parent.resolve(strict=True) == output.parent,
                "administrator output parent is not canonical")
        directory = os.open("/",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            for part in str(output.parent).split("/")[1:]:
                next_fd=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,
                                dir_fd=directory)
                os.close(directory);directory=next_fd
                info=os.fstat(directory)
                require(info.st_uid==0 and not info.st_mode&0o022,
                        "administrator output has a writable ancestor")
            host.create_file(directory,output.name,raw,mode=0o444)
            for fd,row,before in image_captures:
                require(images.capture_image(fd,row,(0,0),deadline)==before,
                        "administrator immutable image changed while held")
        finally:
            os.close(directory)
    return {"schema":"hepta.hia.reviewed-program-operator-publication.v1",
        "status":"PASS_CREATE_ONLY_OPERATOR_AUTHORITY","operator":{"path":str(output),**host.pin(raw)},
        "native_executions":0,"whole_business_worker_qualified":False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action",required=True)
    for action in ("admit","authorize"):
        command = sub.add_parser(action)
        command.add_argument("--input",type=Path,required=True)
        command.add_argument("--input-sha256",required=True)
        command.add_argument("--output",type=Path,required=True)
    start = sub.add_parser("start")
    start.add_argument("--operator",type=Path,required=True)
    start.add_argument("--operator-sha256",required=True)
    start.add_argument("--program",choices=("probe_zero","probe_five","probe_eight"),required=True)
    recover = sub.add_parser("recover")
    recover.add_argument("--namespace",required=True)
    recover.add_argument("--owner",required=True)
    recover.add_argument("--key",required=True)
    recover.add_argument("--operator-sha256",required=True)
    args=parser.parse_args(argv)
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "explicit -I -B and original assertions required")
    resource,host=current_modules()
    deadline=time.monotonic()+host.PHASE_SECONDS
    if args.action in ("admit","authorize"):
        with checked_input(args.input,args.input_sha256,host,deadline) as raw:
            plan=resource.decode(raw)
            result=(admit_delivery if args.action=="admit" else authorize)(
                plan,resource,host,deadline,args.output)
    elif args.action=="start":
        info=args.operator.lstat()
        result=host.start(str(args.operator),
            {"bytes":info.st_size,"sha256":args.operator_sha256},
            args.program,resource,deadline)
    else:
        result=host.recover(args.namespace,args.owner,args.key,args.operator_sha256,resource,deadline)
    print(json.dumps(result,sort_keys=True,allow_nan=False))
    if args.action in ("start","recover"):
        # A nonzero expected scalar remains a failed process exit in original
        # STATUS. The separate integration assessor compares it with 37/47/65.
        return 0 if result.get("terminal_publication_confirmed") is True else 3
    return 0


if __name__=="__main__":
    raise SystemExit(main())
