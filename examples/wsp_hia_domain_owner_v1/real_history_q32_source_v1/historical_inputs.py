# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Authenticate completed original evidence; no native/model/DP import or call."""
import gzip,io,stat,struct,zipfile
from pathlib import Path
from axis1_io import need,parse,canonical,identity,sha,checked_read,MiB
from axis1_terminal_audit import audit as original_terminal_audit,model
from axis1_objective import assess,GROUPS,WORLDS,LAWS
from axis1_retained import Authority as OriginalAuthority
from exact_q32 import BINDINGS
TX_ROOT=Path("/home/qian-qi/wsp_axis1_accepted_native_transaction_20261215_5177_v1")
NDU_ROOT=Path("/home/qian-qi/wsp_axis1_native_lpm_20261215_5177_v1")
TX_SOURCE_COMMIT="795c5a3430e936260d82dc0a0d6f7ab73353c5e8"
TX_JOB="1a27b467c82-10ced-1e667"
NDU_JOB="1a27b35b79b-10ced-1e5e3"

def pin_only(pin):
    return {"bytes":pin["bytes"],"sha256":pin["sha256"]}

def exact_h_status(raw,job):
    row=parse(raw)
    need(row["job_id"]==job and row["state"]=="succeeded"
         and type(row["exit_code"]) is int and row["exit_code"]==0,"original H full exit value")
    for name in ("audit_recorded","output_complete","output_durable","terminal_publication_confirmed"):
        need(row[name] is True,"original H completion "+name)
    for name in ("automatic_retry","timed_out","cancelled"):
        need(row[name] is False,"original H no retry/timeout/cancellation "+name)
    need(row["log_errors"]=={"stderr":None,"stdout":None}
         and row["log_synced"]=={"stderr":True,"stdout":True}
         and row["log_truncated"]=={"stderr":False,"stdout":False},"original complete terminal logs")
    return row

def safe_name(name):
    need(type(name) is str and name and not name.startswith("/") and "\\" not in name
         and all(x not in ("",".","..") for x in name.split("/")),"safe original member")
    return name

def source_tree(root,seal_pin,check):
    raw=checked_read(root/"SOURCE_SEAL.json",seal_pin,MiB)
    files=parse(raw)["files"]
    need(type(files) is dict and 1<=len(files)<=64,"bounded source closure")
    out={"SOURCE_SEAL.json":raw}
    for name,pin in sorted(files.items()):
        check();out[safe_name(name)]=checked_read(root/name,pin,MiB)
    return out

def full_evidence(root,manifest_raw,count,total,check):
    manifest=parse(manifest_raw);files=manifest["files"]
    need(type(files) is dict and len(files)==count,"exact original member count")
    present={p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
    need(present==set(files)|{"MANIFEST.json","COMPLETE.json"},"complete original evidence set")
    out={}
    for name,pin in sorted(files.items()):
        check();out[safe_name(name)]=checked_read(root/name,pin,32*MiB)
    need(sum(map(len,out.values()))==sum(p["bytes"] for p in files.values())==total
         ==manifest.get("bytes",manifest.get("stored_bytes")),"whole original byte sum")
    return out

def archived_originals(raw,binding):
    need(identity(raw)=={"bytes":11178397,
      "sha256":"9ed00f5f3d57f3fa70f5c608a5ac3af01fe2be5515becfdfe9120547c5696915"},"whole original archive")
    records=binding["originals"];out={}
    with zipfile.ZipFile(io.BytesIO(raw),"r") as z:
        infos=z.infolist()
        need(len(infos)==len(records)==218,"all original archive roles")
        for info in infos:
            name=info.filename
            need(name in records and name not in out and not info.is_dir()
                 and not info.flag_bits&1 and info.compress_type==zipfile.ZIP_STORED
                 and stat.S_IFMT(info.external_attr>>16) in (0,stat.S_IFREG)
                 and info.file_size==records[name]["bytes"]<=16*MiB,"regular original archive member")
            data=z.read(info)
            need(identity(data)==pin_only(records[name]),"all original roles SHA and ZIP CRC")
            out[name]=data
    need(set(out)==set(records) and sum(map(len,out.values()))==11147085,"full retained218 bytes")
    return out

class RetainedAuthority(OriginalAuthority):
    """Original pure checks with its six reference reads bound to the original retained archive."""
    def role(self,name,decode=True):
        names={"axis_RESULTS","axis_MANIFEST","axis_COMPLETE","axis_OWNER_RESULT",
               "axis_SELECTED_POINTS","axis_REFERENCE_ACTIONS"}
        need(name in names and name not in self.roles_seen,"six retained reference roles only")
        self.check();raw=self.raw["reference/"+name]
        need(identity(raw)==self.role_pins["roles"][name],"original reference role SHA")
        self.roles_seen.add(name)
        self.counts["original_role_files_read"]+=1
        self.counts["original_role_bytes_read"]+=len(raw)
        return parse(raw) if decode else raw

def retained_chain(raw,binding,source,check):
    a=RetainedAuthority.__new__(RetainedAuthority)
    a.binding=binding;a.raw=raw;a.check=check;a.roles_seen=set()
    a.counts={"original_role_files_read":0,"original_role_bytes_read":0,
              "evidence_gzip_decodes":0,"evidence_gzip_decoded_bytes":0}
    a.trusted={name:source[name] for name in binding["prior_authority_files"]}
    for name,pin in binding["prior_authority_files"].items():
        need(identity(a.trusted[name])==pin,"original trusted source authority")
    a.validate_chain()
    return a

def gzip_object(raw):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        decoded=stream.read(16*MiB+1)
    need(len(decoded)<=16*MiB,"bounded original evidence gzip")
    return parse(decoded)

def archive_objective(archive,txraw):
    prior=parse(archive["B/RESULTS.json"])
    roots=gzip_object(archive["B/private/ROOT_RISK_DISTRIBUTIONS.json.gz"])
    counts={"retained_root_mixtures":0,"retained_root_mixture_atom_terms":0}
    objective=assess(prior,roots,counts,True)
    need(canonical(objective)==txraw["FROZEN_OBJECTIVE_RECOMPUTATION.json"],
         "every byte of independently reaggregated original five-gate objective")
    need(counts["retained_root_mixtures"]==8 and counts["retained_root_scalar_aggregates"]==128,
         "exact original finite objective arithmetic")
    return prior,roots,objective

def derive_original_bindings(binding,source,txraw,archive):
    _,pc,pp=model(txraw["private/artifacts/parent_original.bin"])
    _,cc,cp=model(txraw["private/artifacts/candidate_staged.bin"])
    before=struct.unpack("<196Q",pp);after=struct.unpack("<196Q",cp)
    need([i for i in range(196) if before[i]!=after[i]]==[97]
         and f"{after[97]:016x}"=="bf8480383956717e","fixed original one-word candidate")
    support=canonical({"schema":"fit53-physical-head-support-v1",
          "word_dtype":"binary64-little-endian","head_words":196,"indices":[97]})
    forward=struct.pack("<QQQ",97,before[97],after[97])
    inverse=struct.pack("<QQQ",97,after[97],before[97])
    need(txraw["private/FORWARD_PATCH.bin"]==forward and txraw["private/INVERSE_PATCH.bin"]==inverse,
         "exact original forward/inverse serialization")
    pt=[sha(txraw["private/artifacts/parent_original.bin"]),sha(pc),sha(pp)]
    ct=[sha(txraw["private/artifacts/candidate_staged.bin"]),sha(cc),sha(cp)]
    plan=canonical({"schema":"wsp-offline-native-edit-plan-v1","parent":pt,"candidate":ct,
          "support_sha256":sha(support),"forward_patch_sha256":sha(forward),
          "inverse_patch_sha256":sha(inverse),"changed_words":1,
          "container_action":"reuse exact retained target only after native payload and full canonical match",
          "production_adoption":False})
    need(plan==txraw["PLAN.json"],"whole original plan rederived from actual original bytes")
    protocol=parse(source["PROTOCOL_FROZEN.json"])
    context={
      "transaction":sha(canonical({"root":binding["root"],"publication_commit":TX_SOURCE_COMMIT,
                                  "idempotency_key":protocol["idempotency_key"]})),
      "protocol":sha(source["PROTOCOL_FROZEN.json"]),"goal_recipe":sha(source["GOAL_RECIPE.json"]),
      "data_manifest":sha(txraw["private/RETAINED_ORIGINALS.zip"]),
      "model_schema":sha(canonical({"schema":"joint-policy-v1","public_dimensions":43,
                                   "head_dimensions":[85,48,4],"physical_head_bytes":1568})),
      "allowed_support":sha(support),
      "parent_artifact":pt[0],"parent_canonical":pt[1],"parent_payload":pt[2],
      "candidate_artifact":ct[0],"candidate_canonical":ct[1],"candidate_payload":ct[2],
      "plan":sha(plan),"forward_patch":sha(forward),"inverse_patch":sha(inverse),
      "verifier_manifest":sha(txraw["VERIFIER_MANIFEST.json"]),"owner_context":sha(txraw["OWNER_CONTEXT.json"])}
    verifier=canonical({"schema":"axis1-original-retained-verifier-binding-v1",
      "source_seal":identity(source["SOURCE_SEAL.json"]),"native_core_protocol":binding["native"]["core_protocol"],
      "goal_recipe":identity(source["GOAL_RECIPE.json"]),
      "original_root_GO":identity(source["ORIGINAL_ROOT_GO.json"]),
      "historical_H_status":identity(source["ORIGINAL_H_STATUS.json"]),
      "trust":"source-bound original executor and complete retained bytes, not a hash-as-signature assertion"})
    need(verifier==txraw["VERIFIER_MANIFEST.json"],"full original verifier source authority")
    owner=canonical({"schema":"axis1-isolated-owned-evidence-context-v1",
      "verifier_manifest":identity(verifier),"originals_zip":identity(txraw["private/RETAINED_ORIGINALS.zip"]),
      "original_owner":identity(archive["owner/OWNER_RESULT.json"]),
      "candidate_reference_proposal_index":1,"whole_original_parent":pt[0],
      "production_registry_or_watermarks_changed":False})
    need(owner==txraw["OWNER_CONTEXT.json"],"full original owner context")
    need(set(context)==set(BINDINGS[:17]),"first17 exact semantic identities")
    encoded=b"".join(bytes.fromhex(context[name]) for name in BINDINGS[:17])
    controllers=[]
    for i in range(1,12):
        row=parse(txraw["private/native/controller_%02d.json"%i])
        state=bytes.fromhex(row["output_after_hex"]);expected=bytearray(encoded)
        if i==1:expected[9*32:15*32]=bytes(6*32)
        need(state[64:608]==expected,"all17 original bindings derived, never synthetic label hashes")
        controllers.append(state)
    need(txraw["private/FINAL_NATIVE_STATE.bin"]==controllers[10],
         "persisted final state is exact original controller11 output")
    return context,controllers

def original_history(here,pins,check):
    meta={}
    for family,names in (("tx",("RESULTS","MANIFEST","COMPLETE","OWNER_RESULT","TERMINAL_AUDIT","H_STATUS","ACTUAL_H_REQUEST")),
                         ("native192",("RESULTS","MANIFEST","COMPLETE","OWNER_RECEIPT","H_STATUS"))):
        meta[family]={}
        for name in names:
            if name in ("H_STATUS","ACTUAL_H_REQUEST"):
                path=here/"metadata"/family/(name+".json")
            elif family=="native192":
                path=NDU_ROOT/("run/owner/OWNER_RECEIPT.json" if name=="OWNER_RECEIPT" else "run/evidence/"+name+".json")
            else:
                path=TX_ROOT/("attempt_v1/"+name+".json" if name in ("OWNER_RESULT","TERMINAL_AUDIT") else "attempt_v1/evidence/"+name+".json")
            meta[family][name]=checked_read(path,pins["metadata"][family][name],MiB)
    t=meta["tx"];n=meta["native192"]
    exact_h_status(t["H_STATUS"],TX_JOB);exact_h_status(n["H_STATUS"],NDU_JOB)
    paths={"RESULTS":TX_ROOT/"attempt_v1/evidence/RESULTS.json",
      "MANIFEST":TX_ROOT/"attempt_v1/evidence/MANIFEST.json",
      "COMPLETE":TX_ROOT/"attempt_v1/evidence/COMPLETE.json",
      "OWNER_RESULT":TX_ROOT/"attempt_v1/OWNER_RESULT.json",
      "TERMINAL_AUDIT":TX_ROOT/"attempt_v1/TERMINAL_AUDIT.json"}
    for name,path in paths.items():
        need(checked_read(path,identity(t[name]),MiB)==t[name],"original live transaction metadata")
    for name in ("RESULTS","MANIFEST","COMPLETE"):
        need(checked_read(NDU_ROOT/"run/evidence"/(name+".json"),identity(n[name]),MiB)==n[name],
             "original live native192 metadata")
    need(checked_read(NDU_ROOT/"run/owner/OWNER_RECEIPT.json",identity(n["OWNER_RECEIPT"]),MiB)
         ==n["OWNER_RECEIPT"],"original native192 owner receipt")
    owner=parse(t["OWNER_RESULT"]);no=parse(n["OWNER_RECEIPT"])
    need(owner["status"]=="SUCCEEDED_AND_REAPED" and owner["reaped"] is True
         and type(owner["exit_code"]) is int and owner["exit_code"]==0
         and owner["child_started"] is True and owner["child_count_upper_bound"]==1
         and owner["timed_out"] is False and owner["retry_permitted"] is False
         and owner["error"] is None and owner["publication_commit"]==TX_SOURCE_COMMIT
         and owner["terminal_audit"]==identity(t["TERMINAL_AUDIT"]),"full transaction owner completion")
    need(no["status"]=="CHILD_EXIT_ZERO_WITHIN_OWNER_BOUNDARY" and no["accepted"] is True
         and no["child_reaped"] is True and type(no["child_exit_code"]) is int
         and no["child_exit_code"]==0 and no["child_started"] is True and no["reason"] is None
         and no["kill_requested"] is False and no["termination_requested"] is False
         and no["logs_final"] is True and no["request_id"]=="wsp-axis1-native192-lpm-20261215-5177-v1",
         "full native192 owner completion")
    txsource=source_tree(TX_ROOT/"source_v1",pins["tx_source_seal"],check)
    ndusource=source_tree(NDU_ROOT/"source_v1",pins["native192_source_seal"],check)
    binding=parse(txsource["INPUT_BINDING.json"])
    need(owner["binding"]==identity(txsource["INPUT_BINDING.json"])
         and owner["source_seal"]==identity(txsource["SOURCE_SEAL.json"]),"transaction owner-source binding")
    original_binding=checked_read(NDU_ROOT/"workflow/ACTUAL_BINDING.json",pins["native192_actual_binding"],MiB)
    nb=parse(original_binding)
    need(no["actual_binding_sha256"]==sha(original_binding)
         and no["source_seal_sha256"]==sha(ndusource["SOURCE_SEAL.json"])
         and nb["source_seal"]==identity(ndusource["SOURCE_SEAL.json"])
         and nb["protocol"]==identity(ndusource["PROTOCOL_FROZEN.json"])
         and nb["source_directory"]==str(NDU_ROOT/"source_v1")
         and nb["output_directory"]==str(NDU_ROOT/"run/evidence"),"native192 input/owner/source binding")
    request=parse(t["ACTUAL_H_REQUEST"])
    need(request["host"]=="rog" and request["executable"]==binding["python"]["path"]
         and request["idempotency_key"]=="wsp-axis1-native-accept-and-restore-20261215-5177-v1"
         and request["args"][-1]==TX_SOURCE_COMMIT,"original actual transaction H invocation")
    carrier=parse(request["stdin"].encode())
    need(carrier["schema"]=="axis1-native-acceptance-execution-source-carrier-v1"
         and carrier["root"]==str(TX_ROOT),"original H source carrier namespace")
    staged={row["path"]:row["content"].encode() for row in carrier["files"]}
    need(len(staged)==len(carrier["files"]) and staged==txsource,
         "all executed transaction sources equal original H stdin bytes")
    need(sha(request["stdin"].encode())==request["args"][-3]
         and str(len(request["stdin"].encode()))==request["args"][-2],"entire original H stdin identity")
    audit=original_terminal_audit(TX_ROOT/"attempt_v1/evidence",binding)
    need(canonical(audit)==t["TERMINAL_AUDIT"],"complete repeated pure original terminal byte audit")
    txraw=full_evidence(TX_ROOT/"attempt_v1/evidence",t["MANIFEST"],67,12409035,check)
    nduraw=full_evidence(NDU_ROOT/"run/evidence",n["MANIFEST"],1155,7693384,check)
    tc,nc,tr,nr=map(parse,(t["COMPLETE"],n["COMPLETE"],t["RESULTS"],n["RESULTS"]))
    need(tc["manifest"]==identity(t["MANIFEST"]) and tc["results"]==identity(t["RESULTS"])
         and nc["manifest"]==identity(n["MANIFEST"]) and nc["result"]==identity(n["RESULTS"])
         and tr["status"]==tc["status"]=="PASS_ACCEPTED_AXIS1_NATIVE_RESTORATION"
         and nr["status"]==nc["status"]=="COMPLETE_FIXED_192_NATIVE_MEASUREMENT",
         "all actual terminal manifests/results linked")
    need(nr["source_seal"]==identity(ndusource["SOURCE_SEAL.json"])
         and nr["protocol"]==identity(ndusource["PROTOCOL_FROZEN.json"])
         and nr["actual_binding"]==identity(original_binding) and nc["counts"]==nr["counts"],
         "whole native192 source/binding/count identity")
    archive=archived_originals(txraw["private/RETAINED_ORIGINALS.zip"],binding)
    retained_chain(archive,binding,txsource,check)
    prior,roots,objective=archive_objective(archive,txraw)
    context,controllers=derive_original_bindings(binding,txsource,txraw,archive)
    need(nr["prior_actual_result"]==identity(archive["B/RESULTS.json"])
         and nr["actual_authority"]["original_job"]==binding["original_science"]["job_id"]
         and nr["actual_authority"]["original_owner"]==identity(archive["owner/OWNER_RESULT.json"])
         and nr["actual_authority"]["original_request"]==identity(archive["request/ACTUAL_REQUEST.json"])
         and nr["actual_authority"]["original_source_seal"]==identity(archive["source/SOURCE_SEAL.json"])
         and nr["actual_authority"]["original_protocol"]==identity(archive["source/PROTOCOL_FROZEN.json"])
         and nr["actual_authority"]["original_profile"]==parse(archive["B/NUMERIC_PROFILE_BEFORE.json"]),
         "same actual AXIS1 policy execution, source, profile and objective authority")
    selection=parse(ndusource["ACTUAL_INPUT_SELECTION.json"])["files"]
    for name,pin in selection.items():
        need("B/"+name in archive and identity(archive["B/"+name])==pin,
             "all103 native192 actual roles equal transaction-retained original bytes")
    need(len(selection)==103,"fixed native192 actual-input count")
    report={"schema":"wsp-real-history-host-authority-v1","original_transaction":{k:identity(v) for k,v in t.items()},
      "original_native192":{k:identity(v) for k,v in n.items()},
      "original_transaction_audit":audit,"first17_derived_identities":context,
      "original_goal":identity(txsource["GOAL_RECIPE.json"]),
      "exact_goal_reaggregation":identity(canonical(objective)),
      "original_sources":{"transaction":identity(txsource["SOURCE_SEAL.json"]),
                          "native192":identity(ndusource["SOURCE_SEAL.json"])},
      "original_actual_selection_roles":103,"retained_archive_roles":218,
      "root_pinned_original_owner_H_source_trust_required":True,
      "new_all_state_scientific_DP":0,"new_physical_edits":0,"production_adoption":False}
    return {"metadata":meta,"tx_raw":txraw,"native_raw":nduraw,"archive":archive,
      "tx_source":txsource,"native_source":ndusource,"binding":binding,"prior":prior,
      "root_distributions":roots,"objective":objective,"original17":context,
      "controllers":controllers,"report":report,"native_result":nr}
