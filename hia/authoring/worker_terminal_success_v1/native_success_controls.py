# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run finite policy ABI controls in the original isolated 20/3 owner.

Fixtures are synthetic policy inputs. No kernel observation, manager command,
journal, live Worker, release authorization or lease is produced here.
"""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import traceback
import types

sys.path.insert(0,str(Path(__file__).resolve().parent))
from author_success import PROFILE, fixed_source, require
from success_policy_cases import fixture, refusal_cases


def wire(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()


def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}


def load(path,expected,name):
    raw=fixed_source(path,expected["bytes"],expected["sha256"])
    result=types.ModuleType(name);result.__file__=str(path)
    exec(compile(raw,str(path),"exec",dont_inherit=True,optimize=0),result.__dict__)
    return result,raw


def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--plan",type=Path,required=True)
    parser.add_argument("--plan-bytes",type=int,required=True)
    parser.add_argument("--plan-sha256",required=True)
    args=parser.parse_args();os.umask(0o077)
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
        and not sys.flags.optimize,"original isolated native control interpreter required")
    plan_raw=fixed_source(args.plan,args.plan_bytes,args.plan_sha256)
    plan=json.loads(plan_raw)
    output=Path(plan["output"])
    calls_dir=output.parent/"policy-calls"
    calls_dir.mkdir(mode=0o700)
    report={"schema":"hepta.hia.worker-terminal-success-policy-controls.v1","passed":False,
        "native_calls":[],"cleanup_errors":[],"source_after":False,
        "synthetic_inputs_only":True,"kernel_objects_observed":False,"manager_invoked":False,
        "lease_acquired":False,"lease_released":False,"live_qualified":False,"whole_stack_closure":False}
    held=[];policies=[];primary=None;recorded=[]
    def keep(name,raw):
        path=calls_dir/name
        with path.open("xb") as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
        return {"path":str(path),**pin(raw)}
    def selected(key):
        row=plan[key];path=Path(row["path"])
        raw=fixed_source(path,row["bytes"],row["sha256"])
        held.append((path,row,raw));return raw
    def module(key):
        raw=selected(key);mod=types.ModuleType(key);mod.__file__=plan[key]["path"]
        exec(compile(raw,mod.__file__,"exec",dont_inherit=True,optimize=0),mod.__dict__)
        return mod
    try:
        success=module("success_native");baseline=module("baseline_native")
        success_protocol=module("success_protocol");baseline_protocol=module("baseline_protocol")
        custody=module("success_custody")
        custody.p=success_protocol;custody.native=success
        # Functions own the same real module dictionary as these values.
        deadline=time.monotonic()+15
        for kind,loader in (("baseline",baseline),("success",success)):
            raw=selected(kind+"_manifest")
            manifest=json.loads(raw)
            capture={"selection":{"profile":manifest["profile"],
                "manifest":plan[kind+"_manifest"]["path"],"manifest_sha256":pin(raw)["sha256"]},
                "manifest_json":raw.decode()}
            policy=loader.Native(capture,deadline);policies.append(policy)
            original_call=policy.image.call
            def recorded_call(raw,out,work,original_call=original_call,kind=kind):
                index=len(recorded);entry={"index":index,"policy":kind,"returned":False}
                recorded.append(entry)
                entry["input"]=keep(str(index)+".input.bin",raw)
                cause=None
                try:
                    result=original_call(raw,out,work)
                    entry.update(returned=True,result_u64=result)
                    return result
                except BaseException as error:
                    cause=error;raise
                finally:
                    failures=[]
                    for name,buffer in (("output",out),("workspace",work)):
                        try:entry[name]=keep(str(index)+"."+name+".bin",buffer.read())
                        except BaseException as error:failures.append(error)
                    if failures:
                        entry["evidence_errors"]=[repr(error) for error in failures]
                        if cause is not None:
                            for error in failures:cause.add_note("native buffer evidence: "+repr(error))
                        else:raise failures[0]
            policy.image.call=recorded_call
        old,new=policies
        def call(label,raw,*,accept,operation=1,policy=new,protocol=success_protocol):
            result=policy.once(raw,deadline)
            value=protocol.result(result)
            require(value["version"]==1 and value["authority_flags"]==[0,0],"complete result fields differ")
            if accept:
                require(value["status"]==0 and value["action"]==operation
                    and value["operation"]==operation and value["outcome"]==4,
                    "new success policy did not return its closed outcome")
                require(custody.decision(result,raw,operation)==value,
                        "success result/packet/source binding differs")
            else:
                require(value["status"]!=0 and value["action"]==0 and value["outcome"]==0,
                        "invalid terminal policy fixture was accepted: "+label)
                if policy is new:
                    try:custody.decision(result,raw,operation)
                    except ValueError:pass
                    else:raise ValueError("custody accepted a rejected policy result")
            report["native_calls"].append({"case":label,"input":pin(raw),"output":pin(result),
                "policy_source_sha256":policy.pin,"accepted":accept,"operation":operation,
                "result":value,"passed":True})
            return result
        retain=fixture(success.SOURCE_SHA)
        retained=call("successful physical terminal retain",retain,accept=True)
        consume=fixture(success.SOURCE_SHA,2,retained)
        consumed=call("successful physical terminal consume",consume,accept=True,operation=2)
        call("successful removed original unit consume",fixture(success.SOURCE_SHA,2,retained,removed=True),
             accept=True,operation=2)
        require(call("identical original terminal replay",consume,accept=True,operation=2)==consumed,
                "stateless exact replay differs")
        for label,raw in refusal_cases(retain,consume):
            call(label,raw,accept=False,operation=int.from_bytes(raw[16:24],"little"))
        old_success=bytearray(fixture(baseline.SOURCE_SHA));old_success[:8]=b"HHTFRQ01"
        call("original failure policy still rejects rc0",bytes(old_success),accept=False,
             policy=old,protocol=baseline_protocol)
        # Both result decoders reject the other's wire, including complete extents.
        for decoder,raw in ((baseline_protocol.result,retained),
                            (success_protocol.result,b"HHTFRS01"+retained[8:])):
            try:decoder(raw)
            except ValueError:pass
            else:raise ValueError("cross-domain result was accepted")
        for outcome in (1,2,3):
            changed=bytearray(retained);changed[32:40]=outcome.to_bytes(8,"little")
            try:custody.decision(bytes(changed),retain,1)
            except ValueError:pass
            else:raise ValueError("failure outcome entered success custody")
        report["cross_domain_decoder_refusals"]=2
        report["cross_domain_outcome_refusals"]=3
        # Preserve the original six-register ABI and untouched output/workspace on wrong extents.
        for size,capacity,workspace in ((3007,320,64),(3009,320,64),(3008,255,64),(3008,320,63)):
            raw=(retain+bytes(1))[:size]
            out,work=success.Buffer(capacity),success.Buffer(workspace)
            try:
                ctypes.memset(out.address,0xa5,out.size);ctypes.memset(work.address,0x5a,work.size)
                returned=new.image.call(raw,out,work)
                require(returned==0xfffffffd and out.read()==b"\xa5"*capacity
                    and work.read()==b"\x5a"*workspace,"original ABI rejection changed buffers")
                report["native_calls"].append({"case":"ABI extent "+str((size,capacity,workspace)),
                    "input":pin(raw),"output":pin(out.read()),"workspace":pin(work.read()),
                    "returncode":returned,"accepted":False,"passed":True})
            finally:out.close();work.close()
        report["passed"]=True
    except BaseException as error:
        primary=error;report["failure"]={"type":type(error).__name__,"message":str(error),
            "traceback":traceback.format_exc()}
    finally:
        for policy in reversed(policies):
            try:policy.inputs.recheck()
            except BaseException as error:
                report["passed"]=False;report["cleanup_errors"].append(repr(error))
                if primary is not None:primary.add_note(repr(error))
                else:primary=error
            try:policy.close()
            except BaseException as error:
                report["passed"]=False;report["cleanup_errors"].append(repr(error))
                if primary is not None:primary.add_note(repr(error))
                else:primary=error
        try:
            for path,row,raw in held:
                require(fixed_source(path,row["bytes"],row["sha256"])==raw,"original native source changed")
            require(fixed_source(args.plan,args.plan_bytes,args.plan_sha256)==plan_raw,"control plan changed")
            report["source_after"]=True
        except BaseException as error:
            report["passed"]=False;report["cleanup_errors"].append(repr(error))
            if primary is not None:primary.add_note(repr(error))
            else:primary=error
        try:
            report["complete_native_buffers"]=recorded
            with output.open("xb") as stream:stream.write(wire(report));stream.flush();os.fsync(stream.fileno())
        except BaseException as error:
            report["passed"]=False
            if primary is not None:primary.add_note(repr(error))
            else:primary=error
    if primary is not None:raise primary
    print(wire({"passed":report["passed"],"native_calls":len(report["native_calls"]),
        "source_after":report["source_after"],"synthetic_inputs_only":True,
        "manager_invoked":False,"lease_released":False,"whole_stack_closure":False}).decode(),end="")


if __name__=="__main__":main()
