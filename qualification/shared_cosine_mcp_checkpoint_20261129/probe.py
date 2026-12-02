#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One actual source-137 compiler to full PT roundtrip over release MCP; metadata only."""
import argparse
import fcntl
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import select
import signal
import shutil
import stat
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request
import loader

TAR_URL = ("https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/"
           "342921898e8ce2cbb1a1a4a2cb1cbe85a715cbec/"
           "qualification/hcsn_sustained_20261128/rls_edit_raw/basis-parent-137.tar")
TAR_SHA = "012de46ecaf47d330e32b44ad8792b8189777cf58d2cd93c3156d0f9396ddb35"
PT_SHA = "cdf99ad47ae80967a97b861f8d539a073fdeadfb1a9768951e45f5b70f9ef8d4"
BASIS_SHA = "af7f96eaf1e3de6cb997678fea34be8d05e77ac2d0f4fc6074d9daeb6c93cfd2"
STORAGE_SHA = "924d85cd40b5bc7896d15c1ecdc4c8a9274e7bd0c33ede264e88e5bdcb5950c9"
PARENT_HEAD_SHA = "ce4f5c1d22af0c249530d38bba2fd6505e0a7f6b45bd415d7a7da8f7df350dc6"
SELECTED_SHA = "4eb45c76de364257cebc17f1ef04c8f9614d76d8b45f3e64553548c4c0747a24"
COST = {"train_score_contexts":1,"target_ce_gradients":1,"exact_two_sided_jvps":16,
        "svd":1,"symmetric_eigensolves":1,"dev_score_contexts":4,"held_score_contexts":0,
        "optimizer_updates":0,"encoder_forwards":0}
PROFILE = "shared_cosine_cremad96x256_source_compiler_v1"
CHECKPOINT_PROFILE = "shared_cosine_cremad96x256_checkpoint_roundtrip_v1"
CHECKPOINT_SHA = "43324dfc8595ab787a3ed09a8b23adba6c8b88243ac7f52b0589fab57208429a"

def sha(data):
    return hashlib.sha256(data).hexdigest()

def put(path, data):
    fd = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd,"wb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())

def json_out(path, value):
    put(path, (json.dumps(value,sort_keys=True,indent=2)+"\n").encode())

def originals():
    with urllib.request.urlopen(TAR_URL,timeout=30) as response:
        archive=response.read(6_205_441)
    if len(archive)!=6_205_440 or sha(archive)!=TAR_SHA:
        raise RuntimeError("public original tar identity differs")
    parts={}
    with tarfile.open(fileobj=io.BytesIO(archive),mode="r:") as tar:
        for name,expected,cap in [("parent.pt",PT_SHA,3_286_207),("basis.npz",BASIS_SHA,4*1024*1024)]:
            matches=[entry for entry in tar.getmembers() if entry.name==name]
            if len(matches)!=1 or not matches[0].isfile() or not 0<matches[0].size<=cap:
                raise RuntimeError("original member type, count or extent differs")
            data=tar.extractfile(matches[0]).read(cap+1)
            if len(data)!=matches[0].size or sha(data)!=expected:
                raise RuntimeError("complete original member SHA differs")
            parts[name]=data
    return parts

def capsule(parts, reverse=False):
    order=[("parent_pt","parent.pt"),("basis_npz","basis.npz")]
    if reverse:
        order.reverse()
    header={};body=bytearray()
    for tensor,member in order:
        data=parts[member];start=len(body);body.extend(data)
        header[tensor]={"dtype":"U8","shape":[len(data)],"data_offsets":[start,len(body)]}
    encoded=json.dumps(header,sort_keys=True,separators=(",",":")).encode()
    encoded+=b" "*((-len(encoded))%8 + (8 if reverse else 0))
    return len(encoded).to_bytes(8,"little")+encoded+body

def source_head(parent):
    storage=parent[2_493_568:2_493_568+96*256*4]
    if sha(storage)!=STORAGE_SHA:
        raise RuntimeError("original transposed storage differs")
    head=b"".join(storage[(j*96+i)*4:(j*96+i+1)*4] for i in range(96) for j in range(256))
    if sha(head)!=PARENT_HEAD_SHA:
        raise RuntimeError("original head transpose differs")
    return head

def units(payload):
    result=[]
    for i in range(0,len(payload),4):
        bits=int.from_bytes(payload[i:i+4],"little")
        exponent=(bits>>23)&255;fraction=bits&0x7fffff
        if exponent==255:
            raise RuntimeError("nonfinite final F32 head")
        value=fraction if exponent==0 else ((1<<23)|fraction)<<(exponent-1)
        result.append(-value if bits>>31 else value)
    return result

class Observer:
    def __init__(self, client, helper, claim_path):
        self.client=client;self.helper=helper;self.claim_path=claim_path
        self.stop=threading.Event();self.rows={};self.errors=[];self.joined=False
        self.thread=threading.Thread(target=self._run,daemon=True)
    def _run(self):
        while not self.stop.wait(.005):
            try:
                for pid in self.helper.direct_children(self.client.child.pid):
                    if pid in self.rows:
                        continue
                    argv=self.helper.command_line(pid)
                    if b"--source-stdio-v1" not in argv:
                        continue
                    identity=self.helper.identity(pid)
                    if identity is None or identity["ppid"]!=self.client.child.pid:
                        continue
                    pin=os.pidfd_open(pid)
                    try:
                        confirmed=self.helper.identity(pid)
                        if not self.helper.same_identity(confirmed,identity) or confirmed["ppid"]!=self.client.child.pid:
                            raise ProcessLookupError("compiler identity changed before descriptor observation")
                        with open(f"/proc/{pid}/exe","rb") as binary:
                            elf=binary.read(64*1024*1024+1)
                            elf_seals=fcntl.fcntl(binary.fileno(),fcntl.F_GET_SEALS)
                        descriptor=os.open(f"/proc/{pid}/fd/0",os.O_RDONLY)
                        with os.fdopen(descriptor,"rb") as source:
                            frame=source.read(88+3_286_207+4*1024*1024+1)
                            input_seals=fcntl.fcntl(source.fileno(),fcntl.F_GET_SEALS)
                        claim_bytes=self.claim_path.read_bytes()
                        claim=json.loads(claim_bytes)
                        confirmed=self.helper.identity(pid)
                        if not self.helper.same_identity(confirmed,identity) or confirmed["ppid"]!=self.client.child.pid:
                            raise ProcessLookupError("compiler identity changed during descriptor observation")
                    except BaseException:
                        os.close(pin)
                        raise
                    self.rows[pid]={"pid":pid,"ppid":identity["ppid"],
                        "start_ticks":identity["start_ticks"],"elf_sha256":sha(elf),
                        "elf_seals":elf_seals,"input_seals":input_seals,
                        "frame_sha256":sha(frame),"frame_magic_ok":frame[:8]==b"WSPCMP01",
                        "frame_attempt":frame[24:88].decode("ascii"),
                        "claim_present_before_observation":claim["budget_reserved"] is True,
                        "claim_sha256_at_child":sha(claim_bytes),"_pidfd":pin}
            except (FileNotFoundError,ProcessLookupError):
                # A disappearing parser is normal. The compiler positive gate still requires one complete observation.
                continue
            except BaseException as error:
                self.errors.append(type(error).__name__)
                return
    def start(self):
        self.thread.start()
    def finish(self):
        self.stop.set();self.thread.join(timeout=3)
        self.joined=not self.thread.is_alive()
        rows=[]
        for value in self.rows.values():
            row=dict(value);pin=row.pop("_pidfd")
            poll=select.poll();poll.register(pin,select.POLLIN|select.POLLHUP)
            row["pidfd_events_after_response"]=sum(event for _,event in poll.poll(1000))
            os.close(pin);rows.append(row)
        return rows

def main():
    parser=argparse.ArgumentParser()
    for name in ["runtime","runtime-sha256","compiler","compiler-sha256","runtime-source","owned-root","output"]:
        parser.add_argument("--"+name,required=True)
    args=parser.parse_args()
    os.umask(0o077)
    root=Path(args.owned_root).resolve()
    if root.exists():
        raise RuntimeError("qualification root must be new; never retry a consumed attempt")
    root.mkdir(mode=0o700)
    paths={key:root/key for key in ["workspace","state","installed","client-one","client-two"]}
    for path in paths.values():
        path.mkdir(mode=0o700)
    report={"schema":"hepta.real-shared-checkpoint-release-mcp.v1","gates":{},
            "promotion":False,"fresh_holdout":False,"source_original_modified":False,
            "live_model_mutated":False,"candidate_artifact_published":False,
            "held_members_extracted":0,"held_npz_decoded":False,"held_evaluations":0,
            "native_compiler_budget":COST,"partial_compute_counts_unknown":False,
            "initial_execute_submissions":0,"observed_completed_compilers":0}
    clients=[];observers=[]
    def external_deadline(signum,frame):
        raise TimeoutError("outer qualification deadline; no automatic retry")
    signal.signal(signal.SIGTERM,external_deadline)
    try:
        runtime_bytes=Path(args.runtime).read_bytes();compiler_bytes=Path(args.compiler).read_bytes()
        if sha(runtime_bytes)!=args.runtime_sha256 or sha(compiler_bytes)!=args.compiler_sha256:
            raise RuntimeError("exact executable pins differ")
        runtime=paths["installed"]/"hepta-runtime";compiler=paths["installed"]/"compiler"
        put(runtime,runtime_bytes);put(compiler,compiler_bytes)
        runtime.chmod(0o500);compiler.chmod(0o500)
        report["runtime_sha256"]=sha(runtime_bytes);report["compiler_sha256"]=sha(compiler_bytes)
        parts=originals();parent=source_head(parts["parent.pt"])
        first=capsule(parts);second=capsule(parts,True)
        a=paths["workspace"]/"first.safetensors";b=paths["workspace"]/"rewrapped.safetensors"
        put(a,first);put(b,second)
        report["gates"]["wrappers_differ"]=sha(first)!=sha(second)
        config=root/"runtime.json"
        json_out(config,{"state_dir":str(paths["state"]),
            "controller_workspace_roots":[str(paths["workspace"])],
            "hosts":{"denied":{"ssh_target":"never-connect-mcp-qualification",
                "remote_state_dir":str(root/"no-remote"),"allow_execute":False,
                "allow_write":False,"allow_pty":False,"allow_job_network":False}},
            "shared_cosine_compiler":{"executable":str(compiler),"executable_sha256":sha(compiler_bytes)}})
        helper_path=Path(args.runtime_source)/"tests/rea_javascript_cancellation_external.py"
        spec=importlib.util.spec_from_file_location("existing_owned_mcp",helper_path)
        helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
        report["helper_sha256"]=sha(helper_path.read_bytes())
        report["probe_sha256"]=sha(Path(__file__).read_bytes())
        report["loader_sha256"]=sha(Path(loader.__file__).read_bytes())
        report["observation_response_timeout_seconds"]=450
        report["native_child_wall_timeout_seconds"]=75
        request_id=0
        def start(which):
            client=helper.Mcp(runtime,config,paths[which]);clients.append(client)
            client.request(1,"initialize",{"protocolVersion":"2026-07-28","capabilities":{},
                "clientInfo":{"name":"hepta-native-compiler-real-source","version":"1"}})
            client.send({"jsonrpc":"2.0","method":"notifications/initialized","params":{}})
            return client
        def call(client,name,arguments,refuse=False):
            nonlocal request_id
            request_id+=1
            client.send({"jsonrpc":"2.0","id":10+request_id,"method":"tools/call",
                         "params":{"name":name,"arguments":arguments}})
            wire=client.response(10+request_id,timeout=450)
            blocks=wire.get("content",[])
            if len(blocks)!=1 or blocks[0].get("type")!="text":
                raise RuntimeError("typed MCP result differs")
            text=blocks[0]["text"]
            if refuse:
                if not wire.get("isError"):
                    raise RuntimeError("foreign semantic retry was not refused")
                return text
            if wire.get("isError"):
                raise RuntimeError("native MCP refused; response SHA "+sha(text.encode()))
            return json.loads(text)
        def open_source(client,path,content):
            return call(client,"rea_model_session_open",{"path":str(path),"expected_sha256":sha(content)})["session_id"]
        def request(session,content,kind,**fields):
            return {"session_id":session,"capsule_sha256":sha(content),"profile":PROFILE,
                    "operation":{"kind":kind,**fields}}
        one=start("client-one")
        sa=open_source(one,a,first);sb=open_source(one,b,second)
        pa=call(one,"rea_model_session_weight",request(sa,first,"shared_cosine_compiler_prepare"))
        pb=call(one,"rea_model_session_weight",request(sb,second,"shared_cosine_compiler_prepare"))
        attempt=pa["attempt_id"]
        report["attempt_id"]=attempt
        report["gates"]["same_semantic_budget"]=attempt==pb["attempt_id"]
        report["gates"]["prepare_zero_compute"]=pa["prepare_model_forwards"]==0 and pa["prepare_gradient_evaluations"]==0
        claim=paths["state"]/"shared-cosine-compiler-v1"/attempt/"claim.json"
        report["gates"]["prepare_did_not_claim"]=not claim.exists()
        source_request={"session_id":sa,"capsule_sha256":sha(first),"compiler_attempt_id":attempt}
        def checkpoint_request(kind,**fields):
            return {"profile":CHECKPOINT_PROFILE,"operation":{"kind":kind,**fields}}
        refused=call(one,"rea_model_session_weight",checkpoint_request(
            "shared_cosine_checkpoint_prepare",source=source_request),refuse=True)
        report["gates"]["uncompleted_proposal_cannot_publish"]=(
            "attempt unavailable or not authorized" in refused
            and not (paths["state"]/"weight-artifacts-v1").exists()
            and not (paths["state"]/"weight-cohort-journal-v1").exists())
        a.unlink()
        observer=Observer(one,helper,claim);observers.append(observer);observer.start()
        start_time=time.monotonic()
        report["initial_execute_submissions"]=1
        completed=call(one,"rea_model_session_weight",request(sa,first,"shared_cosine_compiler_execute",
                       expected_attempt_id=attempt))
        report["mcp_execute_seconds"]=time.monotonic()-start_time
        report["observed_completed_compilers"]=int(completed.get("status")=="completed_proposal")
        report["completed_reported_cost"]=completed.get("summary",{}).get("compiler_reported_cost")
        report["gates"]["completed_owned_proposal"]=(
            completed["status"]=="completed_proposal"
            and completed["configured_elf_execution_authenticated"] is True
            and completed["server_observed_exit_zero_and_reaped"] is True
            and completed["actual_output_readback_verified"] is True
            and completed["quality_gate_verified"] is False
            and completed["weight_write_authority"] is False
            and completed["promotion"] is False)
        status=call(one,"rea_model_session_weight",request(sb,second,"shared_cosine_compiler_status",attempt_id=attempt))
        again=call(one,"rea_model_session_weight",request(sb,second,"shared_cosine_compiler_execute",expected_attempt_id=attempt))
        report["gates"]["same_attempt_replay_is_receipt_only"]=completed==status==again
        report["gates"]["one_durable_claim"]=len(list((paths["state"]/"shared-cosine-compiler-v1").iterdir()))==1
        def read_artifact(kind):
            result=bytearray();total=None
            while total is None or len(result)<total:
                item=call(one,"rea_model_session_weight",request(sb,second,"shared_cosine_compiler_read",
                    attempt_id=attempt,artifact=kind,offset=len(result),length=16384))
                chunk=bytes.fromhex(item["hex"])
                if len(chunk)!=item["returned_bytes"] or not chunk:
                    raise RuntimeError("native artifact chunk extent differs")
                total=item["total_bytes"];result.extend(chunk)
                if total>98304 or len(result)>total:
                    raise RuntimeError("native artifact exceeded fixed cap")
            if sha(result)!=item["sha256"]:
                raise RuntimeError("complete chunked artifact digest differs")
            return bytes(result)
        selected=read_artifact("candidate");evidence=read_artifact("evidence")
        native=json.loads(evidence)
        p=units(parent);w=units(selected)
        exact=len(w)==24576 and 25*sum((a-b)**2 for a,b in zip(w,p))<=sum(a*a for a in p)
        report["candidate_sha256"]=sha(selected);report["evidence_sha256"]=sha(evidence)
        report["gates"]["actual_selected_matches_frozen_three_parent_reference"]=sha(selected)==SELECTED_SHA
        report["gates"]["independent_integer_radius"]=exact
        report["gates"]["completed_cost_and_choice"]=native["compilation"]["cost"]==COST and native["compilation"]["selection"]["index"]==2
        report["gates"]["original_parent_unchanged"]=(sha(parts["parent.pt"])==PT_SHA
            and sha(b.read_bytes())==sha(second))
        if not (sha(selected)==SELECTED_SHA and exact and native["compilation"]["cost"]==COST):
            raise RuntimeError("new actual compiler differs from the predeclared frozen proposal")
        preparation=call(one,"rea_model_session_weight",checkpoint_request(
            "shared_cosine_checkpoint_prepare",source=source_request))
        if preparation["candidate_sha256"]!=CHECKPOINT_SHA or preparation["status"]!="PLAN_READY":
            raise RuntimeError("complete PT preparation differs from the sealed independent reference")
        report["checkpoint_plan_sha256"]=preparation["plan_sha256"]
        report["checkpoint_journal_id"]=preparation["journal_id"]
        report["gates"]["checkpoint_prepare_zero_compute"]=(
            preparation["journal_written"] is False and preparation["artifact_published"] is False
            and preparation["budget"]["new_compiler_executions"]==0
            and preparation["budget"]["model_forwards"]==0
            and preparation["budget"]["gradient_evaluations"]==0
            and preparation["quality_gate_verified"] is False and preparation["promotion"] is False)
        wrong="0"*64 if preparation["plan_sha256"]!="0"*64 else "1"*64
        refused=call(one,"rea_model_session_weight",checkpoint_request(
            "shared_cosine_checkpoint_roundtrip",source=source_request,
            expected_journal_id=preparation["journal_id"],expected_plan_sha256=wrong),refuse=True)
        report["gates"]["changed_plan_cannot_publish"]=(
            "prepared complete checkpoint differs" in refused
            and not list((paths["state"]/"weight-artifacts-v1").iterdir())
            and not (paths["state"]/"weight-cohort-journal-v1").exists())
        before=time.monotonic()
        trial=call(one,"rea_model_session_weight",checkpoint_request(
            "shared_cosine_checkpoint_roundtrip",source=source_request,
            expected_journal_id=preparation["journal_id"],
            expected_plan_sha256=preparation["plan_sha256"]))
        report["checkpoint_roundtrip_seconds"]=time.monotonic()-before
        report["candidate_artifact_published"]=trial.get("status")=="RESTORED"
        report["gates"]["actual_full_checkpoint_roundtrip"]=(
            trial["status"]=="RESTORED" and trial["restoration_verified"] is True
            and trial["quality_gate_verified"] is False and trial["production_eligible"] is False
            and trial["promotion"] is False and trial["encoder_executed"] is False
            and trial["budget"]["new_compiler_executions"]==0
            and trial["budget"]["durable_inverse_bytes_and_slot_reserved"] is True)
        def retained(role):
            receipt=trial[role]
            path=Path(receipt["artifact_path"])
            expected=(paths["state"]/"weight-artifacts-v1"/receipt["artifact_id"]/"model.pt")
            if path!=expected or path.is_symlink() or path.stat().st_mode&0o777!=0o600:
                raise RuntimeError("owned complete-checkpoint path or privacy differs")
            if set(p.name for p in path.parent.iterdir())!={"model.pt","manifest.json"}:
                raise RuntimeError("complete artifact has more than its two fixed members")
            raw=path.read_bytes()
            manifest_path=path.parent/"manifest.json"
            manifest=json.loads(manifest_path.read_bytes())
            if (len(raw)!=3286207 or sha(raw)!=receipt["sha256"]
                or manifest_path.stat().st_size>512*1024
                or manifest["original_plan_sha256"]!=preparation["plan_sha256"]):
                raise RuntimeError("complete artifact readback or compact manifest differs")
            return path,raw
        candidate_path,candidate_bytes=retained("candidate")
        restored_path,restored_bytes=retained("restoration")
        report["candidate_checkpoint_sha256"]=sha(candidate_bytes)
        report["restored_checkpoint_sha256"]=sha(restored_bytes)
        report["gates"]["actual_complete_bytes_match_frozen_reference"]=(
            sha(candidate_bytes)==CHECKPOINT_SHA and restored_bytes==parts["parent.pt"])
        ranges=preparation["byte_transform"]["allowed_changed_ranges"]
        outside=any(a!=b and not any(at<=i<at+length for at,length in ranges)
                    for i,(a,b) in enumerate(zip(parts["parent.pt"],candidate_bytes)))
        report["gates"]["protected_container_bytes_preserved"]=(
            not outside and sum(a!=b for a,b in zip(parts["parent.pt"],candidate_bytes))==75939)
        if not all(report["gates"].values()):
            raise RuntimeError("full checkpoint structural gates did not all pass")
        original_reference=root/"independent-original-reference.pt"
        put(original_reference,parts["parent.pt"])
        try:
            report["framework_validation"]=loader.validate(original_reference,candidate_path,restored_path,
                selected,preparation["byte_transform"]["member"])
        finally:
            original_reference.unlink()
        report["gates"]["independent_full_state_and_alias_verification"]=(
            report["framework_validation"]["framework_checkpoint_loads"]=={"started":3,"completed":3}
            and report["framework_validation"]["all_other_tensor_bytes_identical"] is True
            and report["framework_validation"]["alias_topology_preserved"] is True)
        # Controlled input deletion in this fresh owned qualification root only.
        # This tests reconciliation of an already restored trial, not a cold inverse.
        snapshots=paths["state"]/"rea-model-sessions-v1"
        if snapshots.is_symlink() or not snapshots.is_dir():
            raise RuntimeError("fixed owned source snapshot directory differs")
        shutil.rmtree(snapshots)
        b.unlink()
        (claim.parent/"candidate.f32").unlink()
        (claim.parent/"evidence.json").unlink()
        compiler.unlink()
        report["source_inputs_and_compiler_removed_before_reconcile"]=True
        recovery_request=checkpoint_request("shared_cosine_checkpoint_recover",
            journal_id=preparation["journal_id"],expected_plan_sha256=preparation["plan_sha256"])
        recovery=call(one,"rea_model_session_weight",recovery_request)
        again_recovery=call(one,"rea_model_session_weight",recovery_request)
        report["gates"]["same_owner_reconcile_without_source_or_compiler"]=(
            recovery["status"]=="RESTORED" and recovery["restoration_verified"] is True
            and recovery==again_recovery and recovery["promotion"] is False
            and restored_path.read_bytes()==parts["parent.pt"]
            and not snapshots.exists() and not a.exists() and not b.exists() and not compiler.exists())
        report["cold_inverse_exercised_by_this_release_probe"]=False
        report["cold_inverse_scope"]="Separate actual SIGKILL native filesystem fixture; this release probe revalidates completed artifacts"
        report["first_owner_shutdown"]=one.close();clients.remove(one)
        observed=observer.finish();observers.remove(observer)
        report["observed_children"]=observed
        required=fcntl.F_SEAL_SEAL|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_WRITE
        report["gates"]["one_actual_sealed_compiler"]=len(observed)==1 and observer.joined and not observer.errors and all(
            row["elf_sha256"]==sha(compiler_bytes) and row["elf_seals"]&required==required
            and row["input_seals"]&required==required and row["frame_magic_ok"]
            and row["frame_attempt"]==attempt and row["claim_present_before_observation"]
            and row["pidfd_events_after_response"]&select.POLLHUP for row in observed)
        report["gates"]["claim_input_matches_observed_child"]=(
            len(observed)==1 and native["input_frame_sha256"]==observed[0]["frame_sha256"]
            and json.loads(claim.read_bytes())["input_frame_sha256"]==observed[0]["frame_sha256"])
        two=start("client-two")
        foreign_observer=Observer(two,helper,claim);observers.append(foreign_observer);foreign_observer.start()
        denied=call(two,"rea_model_session_weight",recovery_request,refuse=True)
        report["gates"]["new_stdio_owner_cannot_recover_foreign_checkpoint"]=(
            "checkpoint trial unavailable or not authorized" in denied and SELECTED_SHA not in denied
            and CHECKPOINT_SHA not in denied and str(paths["state"]) not in denied)
        report["foreign_refusal_sha256"]=sha(denied.encode())
        report["second_owner_shutdown"]=two.close();clients.remove(two)
        foreign_rows=foreign_observer.finish();observers.remove(foreign_observer)
        report["gates"]["foreign_retry_spawned_no_compiler"]=not foreign_rows and foreign_observer.joined and not foreign_observer.errors
        report["all_pass"]=all(report["gates"].values())
    except BaseException as error:
        report["all_pass"]=False
        report["failure_type"]=type(error).__name__
        report["failure_message_sha256"]=sha(str(error).encode())
        report["partial_compute_counts_unknown"]=(report["initial_execute_submissions"]>0
            and report["observed_completed_compilers"]!=1)
    finally:
        for observer in observers:
            observer.finish()
        report["cleanup"]=[client.close() for client in clients]
        shutdowns=report["cleanup"]+[report[key] for key in ["first_owner_shutdown","second_owner_shutdown"] if key in report]
        report["gates"]["all_original_mcp_owners_reaped"]=bool(shutdowns) and all(
            item.get("owner_reaped") and item.get("reader_threads_joined") and not item.get("reader_errors")
            for item in shutdowns)
        report["all_pass"]=report.get("all_pass",False) and all(report["gates"].values())
        report["framework_loads"]=dict(loader.LOADS)
        report["no_raw_source_weights_or_protocol_logs_in_public_artifact"]=True
        json_out(Path(args.output),report)
        print(json.dumps(report,sort_keys=True))
    if not report.get("all_pass"):
        raise SystemExit(1)
if __name__=="__main__":
    main()
