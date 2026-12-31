# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit finite success-policy compiler and 138 ABI controls, never a live lease.

The caller supplies a complete exact Core Git manifest. Native compile calls
retain their original limits; the ABI child uses 20/3 inside one 150/3 owner.
"""
from __future__ import annotations
import argparse,hashlib,importlib,json,os,sys,time,traceback
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from author_success import (AUTHOR_BYTES,AUTHOR_SHA,FAILURE_SOURCE_BYTES,FAILURE_SOURCE_SHA,
    PROFILE,MANAGER_SCOPE,COMPILER_SHA,fixed_source,generate,require)
from prepare_success_sources import prepare
from qualification_io import (Capture,decode,pin,source_snapshot,wire,write_new,
    completed_owner,retain_owner,retained_file)
import author as package
import start_source
START_SHA=start_source.START_SHA
ENV={"PATH":"","LANG":"C","LC_ALL":"C","TZ":"UTC"}
PACKAGE_FILES=('README.md','CONTRACT.json','author.py','author_success.py','start_source.py',
    'prepare_success_sources.py','qualification_io.py','qualify.py','native_success_controls.py',
    'success_policy_cases.py','source_tests.py')


def source_files(runtime):
    root=runtime/'hia/authoring/worker_terminal_success_v1'
    require({p.name for p in root.iterdir()}==set(PACKAGE_FILES),'closed success author package inventory differs')
    result={str((root/name).relative_to(runtime)):retained_file(root,name,2<<20) for name in PACKAGE_FILES}
    old,_=package.inputs(runtime);result.update(old)
    for name,(size,digest) in package.OUTPUT_PINS.items():result[name]=fixed_source(runtime/name,size,digest)
    return result


def core_capture(args):
    raw=retained_file(args.core_rows.parent,args.core_rows.name,4<<20)
    require(pin(raw)=={'bytes':args.core_rows_bytes,'sha256':args.core_rows_sha256},'complete Core manifest pin differs')
    rows=decode(raw)
    before=source_snapshot(args.hepta,rows,args.core_tree,time.monotonic()+20)
    require(len(before)==args.core_files and sum(row['bytes'] for row in before)==args.core_bytes,
            'complete original Core source inventory differs')
    return raw,rows,before


def original_owner(root):
    sys.path.insert(0,str(root))
    module=importlib.import_module('tools.hia_selfhost_process_owner')
    require(module.__file__==str(root/'tools/hia_selfhost_process_owner.py'),'foreign process-owner public import')
    return module


def arguments():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    for name in ('runtime','hepta','compiler','core-rows','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    for name in ('core-rows-bytes','core-files','core-bytes'):
        parser.add_argument('--'+name,type=int,required=True)
    for name in ('core-rows-sha256','core-tree','core-commit'):
        parser.add_argument('--'+name,required=True)
    parser.add_argument('--inner',action='store_true')
    args=parser.parse_args()
    for name in ('runtime','hepta','compiler','core_rows'):
        setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute()
    require(not args.output.is_relative_to(args.runtime) and not args.output.is_relative_to(args.hepta),
            'fresh evidence must be outside both source roots')
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,'isolated -I -B qualifier required')
    require(len(args.core_tree)==40 and len(args.core_commit)==40
            and set(args.core_tree+args.core_commit)<=set('0123456789abcdef'),'exact Core Git identity required')
    return args


def check_compilation(folder,label,compiler_path,source,image_path,receipt,runner_sha):
    original={name:(folder/(label+suffix)).read_bytes() for name,suffix in (
        ("input",".input.bin"),("output",".output.bin"),("request",".request.json"),
        ("receipt",".receipt.json"),("stdout",".stdout.log"),("stderr",".stderr.log"))}
    image=image_path.read_bytes()
    require(original["input"]==source and decode(original["receipt"])==receipt,
        "original compiler input/receipt changed")
    require(receipt["format"]=="flat-x86-64" and receipt["status"]=="returned"
        and type(receipt["abi_status"]) is int and receipt["abi_status"]==0
        and receipt["artifact_sha256"]==receipt["image_sha256"]==COMPILER_SHA
        and receipt["source_sha256"]==receipt["input_sha256"]==pin(source)["sha256"]
        and receipt["input_bytes"]==len(source) and receipt["source_unchanged"] is True
        and receipt["forbidden_compiler_modules_loaded"]==[]
        and receipt["produced_sha256"]==pin(image)["sha256"]
        and all(type(receipt[key]) is int and receipt[key]==len(image)
                for key in ("produced_bytes","core_u32","result_u64"))
        and receipt["runner_sha256"]==runner_sha,"complete fixed B3 compilation receipt differs")
    output=original["output"]
    require(len(output)==1<<20 and pin(output)["sha256"]==receipt["output_sha256"]
        and output[:len(image)]==image and output[len(image):]==b"\xa5"*((1<<20)-len(image)),
        "complete compiler output or untouched tail differs")
    require(decode(original["request"])=={"capacity":1<<20,"format":"flat-x86-64",
        "image":str(compiler_path),"image_sha256":COMPILER_SHA,
        "output":str(folder/(label+".output.bin")),"source":str(folder/(label+".input.bin")),
        "source_sha256":pin(source)["sha256"],"workspace_fill":0,"workspace_size":1<<20},
        "original native compiler request differs")
    require(original["stderr"]==b"" and all(receipt.get(key)==value
        for key,value in decode(original["stdout"]).items()),"original compiler streams differ")
    return {"image":{"path":str(image_path),**pin(image)},"source":pin(source),
        "receipt":receipt,"files":{name:pin(raw) for name,raw in original.items()}}



def manifest(output,label,profile,schema,source_path,image_path):
    result={"schema":schema,"profile":profile,"compiler_sha256":COMPILER_SHA,
        "cold_qualified":False,"whole_stack_closure":False}
    for key,path in (("policy_source",source_path),("policy_image",image_path),
        ("compiler_input",output/(label+".input.bin")),
        ("compiler_output",output/(label+".output.bin")),
        ("compiler_receipt",output/(label+".receipt.json"))):
        result[key]={"path":str(path),"sha256":pin(path.read_bytes())["sha256"]}
    path=output/(label+"-manifest.json")
    write_new(path,wire(result))
    return {"path":str(path),**pin(wire(result))}



def inner(args):
    os.umask(0o077)
    base=Path(__file__).resolve().parent
    CORE={'commit':args.core_commit,'tree':args.core_tree}
    root=args.hepta
    original_sources=source_files(args.runtime)
    closure={name:pin(raw) for name,raw in original_sources.items()}
    rows_raw,rows,before=core_capture(args)
    source_rows={row['path']:row for row in before}
    owner_module=original_owner(root)
    compiler_module=importlib.import_module('tools.qualify_hia_selfhost')
    require(compiler_module.__file__==str(root/'tools/qualify_hia_selfhost.py'),'foreign compiler public import')
    output=args.output/'build';output.mkdir(mode=0o700)
    report={"schema":"hepta.hia.worker-terminal-success-policy-component.v1","passed":False,
        "core_helper":CORE,"source_inputs":closure,"source_after":False,"cleanup_errors":[],
        "compilations":[],"synthetic_policy_controls":False,"manager_invoked":False,
        "lease_acquired":False,"lease_released":False,"live_qualified":False,"whole_stack_closure":False,
        "start_code_rust_execution_verified":False,"cross_catalog_release_qualified":False}
    primary=None;held=[]
    try:
        author=fixed_source(args.runtime/package.AUTHOR_PATH,AUTHOR_BYTES,AUTHOR_SHA)
        failure=fixed_source(args.runtime/package.FAILURE_PATH,FAILURE_SOURCE_BYTES,FAILURE_SOURCE_SHA)
        start_source.capture(args.runtime)
        generated,source_relation=package.generate(args.runtime,args.hepta)
        package.check_outputs(args.runtime,generated)
        success=generated[package.SOURCE_PATH]
        report["source_relation"]=source_relation
        write_new(output/"failure-source.hepta",failure)
        write_new(output/"success-source.hepta",success)
        compiler_path=args.compiler
        captured=Capture(str(compiler_path),{"bytes":628108,"sha256":COMPILER_SHA},time.monotonic()+150)
        held.append(captured)
        runner_sha=source_rows["tools/hia_selfhost_child.py"]["sha256"]
        for label,source in (("failure",failure),("success",success)):
            image_path,receipt=compiler_module.compile_stage(output,label,compiler_path,source)
            relation=check_compilation(output,label,compiler_path,source,image_path,receipt,runner_sha)
            relation["case"]=label;report["compilations"].append(relation)
            captured.check()
        baseline_image=Path(report["compilations"][0]["image"]["path"])
        success_image=Path(report["compilations"][1]["image"]["path"])
        require(report["compilations"][0]["image"]["sha256"]==
            "65e07083bb99c4466ba8e939f1467345e1d8e66a54749ee6799d0c7be35fda8d",
            "old failure source no longer compiles to its original complete image")
        report["baseline_manifest"]=manifest(output,"failure","same-boot-native-terminal-development-v2",
            "hepta.hia.worker-terminal-native-manifest.v1",output/"failure-source.hepta",baseline_image)
        report["success_manifest"]=manifest(output,"success",PROFILE,
            "hepta.hia.worker-terminal-success-native-manifest.v1",output/"success-source.hepta",success_image)
        require(report["compilations"][1]["image"]["bytes"]==54996
            and report["compilations"][1]["image"]["sha256"]==package.IMAGE_SHA,
            "complete separately pinned success image differs")
        generated=prepare(args.runtime,source_sha256=pin(success)["sha256"],
            image_sha256=report["compilations"][1]["image"]["sha256"],start_sha256=START_SHA)
        target=output/"source";target.mkdir(mode=0o700)
        report["generated_sources"]={name:write_new(target/name,raw) for name,raw in generated.items()}
        test_plan={"output":str(output/"NATIVE.json"),"baseline_manifest":report["baseline_manifest"],
                   "success_manifest":report["success_manifest"]}
        mapping={"baseline_native":args.runtime/"src/mcp/runtime/hia_worker_terminal_native.py",
            "baseline_protocol":args.runtime/"hia/authoring/worker_terminal_failure_v1/protocol.py",
            "success_native":target/"hia_native_read_success_policy.py",
            "success_protocol":target/"hia_native_read_success_protocol.py",
            "success_custody":target/"hia_native_read_success_custody.py"}
        for name,path in mapping.items():test_plan[name]={"path":str(path),**pin(path.read_bytes())}
        test_plan_raw=wire(test_plan);write_new(output/"NATIVE_PLAN.json",test_plan_raw)
        stage=output/"native-owner";stage.mkdir(mode=0o700)
        command=[sys.executable,"-I","-S","-B",str(base/"native_success_controls.py"),
            "--plan",str(output/"NATIVE_PLAN.json"),"--plan-bytes",str(len(test_plan_raw)),
            "--plan-sha256",pin(test_plan_raw)["sha256"]]
        result=owner_module.run_owned(command,cwd=stage,env=ENV,stdout_path=stage/"stdout.bin",
            stderr_path=stage/"stderr.bin",receipt_path=stage/"owner.json",qualification_seconds=20,cleanup_seconds=3)
        report["native_owner"]=result
        original,out,err=retain_owner(result,stage,command,20,source_rows["tools/hia_selfhost_process_owner.py"]["sha256"])
        report["native_owner_files"]=original
        require(err==b"","policy control child emitted diagnostics")
        value=decode(out);native_report=decode((output/"NATIVE.json").read_bytes())
        require(value["passed"] is True and value["source_after"] is True
            and native_report["passed"] is True and native_report["source_after"] is True
            and native_report["cleanup_errors"]==[]
            and value["native_calls"]==len(native_report["native_calls"])
            and len(native_report["complete_native_buffers"])==len(native_report["native_calls"]),
            "complete finite policy ABI controls failed")
        for row in native_report["complete_native_buffers"]:
            for name in ("input","output","workspace"):
                item=row[name];fixed_source(Path(item["path"]),item["bytes"],item["sha256"])
        report["native_report"]={"path":str(output/"NATIVE.json"),**pin((output/"NATIVE.json").read_bytes())}
        require(len(native_report["native_calls"])==138
            and sum(row["accepted"] is True for row in native_report["native_calls"])==4
            and all(row["passed"] is True for row in native_report["native_calls"])
            and native_report["cross_domain_decoder_refusals"]==2
            and native_report["cross_domain_outcome_refusals"]==3,
            "complete original 138 ABI and cross-domain controls required")
        report["native_calls"]=len(native_report["native_calls"])
        report["synthetic_policy_controls"]=True
        report["passed"]=True
    except BaseException as error:
        primary=error;report["failure"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
    finally:
        for item in held:
            try:item.check()
            except BaseException as error:
                report["passed"]=False;report["cleanup_errors"].append(repr(error))
                if primary is not None:primary.add_note(repr(error))
                else:primary=error
            try:item.close()
            except BaseException as error:
                report["passed"]=False;report["cleanup_errors"].append(repr(error))
                if primary is not None:primary.add_note(repr(error))
                else:primary=error
        try:
            require(source_files(args.runtime)==original_sources,"success author source closure changed")
            require(source_snapshot(root,rows,CORE["tree"],time.monotonic()+20)==before,
                "complete original Core source changed")
            require(retained_file(args.core_rows.parent,args.core_rows.name,4<<20)==rows_raw,
                "original Core manifest changed")
            report["source_after"]=True
        except BaseException as error:
            report["passed"]=False;report["cleanup_errors"].append(repr(error))
            if primary is not None:primary.add_note(repr(error))
            else:primary=error
        try:write_new(output/"BUILD.json",wire(report),0o600)
        except BaseException as error:
            report["passed"]=False
            if primary is not None:primary.add_note(repr(error))
            else:primary=error
    if primary is not None:raise primary
    print(wire({"passed":report["passed"],"compilations":len(report["compilations"]),
        "native_calls":report["native_calls"],"source_after":report["source_after"],
        "manager_invoked":False,"lease_released":False,"live_qualified":False}).decode(),end="")


def main():
    args=arguments()
    if args.inner:
        inner(args);return
    os.umask(0o077)
    originals=source_files(args.runtime)
    rows_raw,rows,before=core_capture(args)
    source_rows={row['path']:row for row in before}
    owner=original_owner(args.hepta)
    args.output.mkdir(mode=0o700)
    stage=args.output/'outer-owner';stage.mkdir(mode=0o700)
    command=[sys.executable,'-I','-B',str(Path(__file__).resolve()),*sys.argv[1:],'--inner']
    report={'schema':'hepta.runtime.worker-terminal-success.finite-qualification.v1',
        'passed':False,'source_after':False,'cleanup_errors':[],
        'manager_invoked':False,'lease_acquired':False,'lease_released':False,
        'live_qualified':False,'whole_stack_closure':False,'cross_catalog_release_qualified':False}
    primary=None
    try:
        result=owner.run_owned(command,cwd=stage,env=ENV,stdout_path=stage/'stdout.bin',
            stderr_path=stage/'stderr.bin',receipt_path=stage/'owner.json',
            qualification_seconds=150,cleanup_seconds=3)
        report['owner']=result
        retained,out,err=retain_owner(result,stage,command,150,
            source_rows['tools/hia_selfhost_process_owner.py']['sha256'])
        report['owner_files']=retained
        require(err==b'', 'finite qualification child emitted diagnostics')
        value=decode(out)
        require(value=={'passed':True,'compilations':2,'native_calls':138,'source_after':True,
            'manager_invoked':False,'lease_released':False,'live_qualified':False},
            'full finite compiler/control result differs')
        build=retained_file(args.output/'build','BUILD.json',4<<20)
        actual=decode(build)
        require(actual['passed'] is True and actual['source_after'] is True
            and actual['cleanup_errors']==[] and actual['native_calls']==138
            and actual['manager_invoked'] is False and actual['lease_acquired'] is False
            and actual['lease_released'] is False and actual['live_qualified'] is False
            and actual['whole_stack_closure'] is False,'finite component scope differs')
        report['build']={'path':str(args.output/'build/BUILD.json'),**pin(build)}
        report['passed']=True
    except BaseException as error:
        primary=error;report['failure']={'type':type(error).__name__,'message':str(error),
            'traceback':traceback.format_exc()}
    finally:
        try:
            require(source_files(args.runtime)==originals,'Runtime author/input closure changed')
            require(source_snapshot(args.hepta,rows,args.core_tree,time.monotonic()+20)==before,
                'complete Core source changed')
            require(retained_file(args.core_rows.parent,args.core_rows.name,4<<20)==rows_raw,
                'exact Core manifest changed')
            report['source_after']=True
        except BaseException as error:
            report['passed']=False;report['cleanup_errors'].append(repr(error))
            if primary is not None:primary.add_note(repr(error))
            else:primary=error
        try:write_new(args.output/'REPORT.json',wire(report),0o600)
        except BaseException as error:
            report['passed']=False
            if primary is not None:primary.add_note(repr(error))
            else:primary=error
    if primary is not None:raise primary
    print(wire(report).decode(),end='')


if __name__=='__main__':main()
