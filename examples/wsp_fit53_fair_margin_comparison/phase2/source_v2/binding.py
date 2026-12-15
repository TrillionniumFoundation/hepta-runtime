"""Bound Phase1 owners and its sole two candidates; no outcome-based selection."""
from fractions import Fraction as F
from pathlib import Path
from common import Refusal, canonical, digest_string, identity, parse, regular_bytes, sha
from exact import actual_delta, pack_words
from candidate import head, without_Q
from input_snapshot import gunzip
from readout import ARMS

KEYS={"schema","source_seal_sha256","protocol_sha256","phase1_prepared_dir","preparation",
      "phase1_pair_dir","pair","snapshot_path","parent_path","candidates","environment","lp_recovery"}
PREP_KEYS={"input_binding_sha256","complete_sha256","receipt_sha256","manifest_sha256"}
PAIR_KEYS={"results_sha256","complete_sha256","manifest_sha256","run_binding_sha256","environment_sha256"}

def pinned(path,expected,counters,limit=2*1024*1024):
    digest_string(expected)
    counters["metadata_reads_started"]+=1
    raw=regular_bytes(Path(path).absolute(),limit,expected)
    counters["metadata_reads_completed"]+=1
    return raw

def owners(binding,protocol,phase1,counters):
    if set(binding)!=KEYS or binding["schema"]!="fair-margin-phase2-binding-v1":
        raise Refusal("Phase2 binding keys")
    if set(binding["preparation"])!=PREP_KEYS or set(binding["pair"])!=PAIR_KEYS:
        raise Refusal("Phase1 evidence binding keys")
    for table in (binding["preparation"],binding["pair"]):
        for value in table.values():digest_string(value)
    prepared=Path(binding["phase1_prepared_dir"]).absolute()
    pair=Path(binding["phase1_pair_dir"]).absolute()
    p=binding["preparation"];r=binding["pair"]
    pb=pinned(prepared/"INPUT_BINDING.json",p["input_binding_sha256"],counters)
    pc=pinned(prepared/"COMPLETE.json",p["complete_sha256"],counters)
    pr=pinned(prepared/"PREPARATION_RECEIPT.json",p["receipt_sha256"],counters)
    pm=pinned(prepared/"MANIFEST.json",p["manifest_sha256"],counters)
    owner,complete,receipt,manifest=map(parse,(pb,pc,pr,pm))
    if (owner["schema"]!="fair-margin-input-binding-v1"
        or owner["status"]!="INPUTS_BOUND_OPTIMIZERS_NOT_RUN"
        or owner["source_seal_sha256"]!=protocol["phase1"]["source_seal_sha256"]
        or owner["protocol_sha256"]!=protocol["phase1"]["protocol_sha256"]
        or complete["input_binding"]!=identity(pb) or complete["receipt"]!=identity(pr)
        or complete["manifest"]!=identity(pm)
        or receipt["input_binding"]!=identity(pb)
        or manifest["files"]["INPUT_BINDING.json"]!=identity(pb)
        or manifest["files"]["PREPARATION_RECEIPT.json"]!=identity(pr)):
        raise Refusal("Phase1 preparation ownership")
    if owner["full_forward_or_value_quality_evaluated"] is not False:
        raise Refusal("unexpected Phase1 scope")
    rr=pinned(pair/"public/RESULTS.json",r["results_sha256"],counters)
    pair_complete_raw=pinned(pair/"public/COMPLETE.json",r["complete_sha256"],counters)
    pair_manifest_raw=pinned(pair/"public/MANIFEST.json",r["manifest_sha256"],counters)
    re=pinned(pair/"public/OPTIMIZER_ENVIRONMENT.json",r["environment_sha256"],counters)
    result,done,files,environment=map(parse,(rr,pair_complete_raw,pair_manifest_raw,re))
    if (result["status"]!="OPTIMIZER_OBSERVATIONS_ONLY"
        or result["source_seal_sha256"]!=protocol["phase1"]["source_seal_sha256"]
        or result["run_binding_sha256"]!=r["run_binding_sha256"]
        or result["input_binding_sha256"]!=sha(pb)
        or result["packet_sha256"]!=owner["files"]["COMMON_PACKET.zip"]["sha256"]
        or done["status"]!=result["status"] or done["results"]!=identity(rr)
        or done["manifest"]!=identity(pair_manifest_raw)
        or files["files"]["public/RESULTS.json"]!=identity(rr)
        or files["files"]["public/OPTIMIZER_ENVIRONMENT.json"]!=identity(re)
        or result["model_quality_acceptance"] is not False
        or result["production_adoption"] is not False):
        raise Refusal("Phase1 sole pair result ownership")
    expected=phase1["input"]["current_affine_identity"]
    if any(result["problem_identity"][key]!=expected[key]
           for key in ("A_sha256","exact_rhs_sha256","row_metadata_sha256")):
        raise Refusal("Phase1 affine problem differs")
    if set(result["arms"])!=set(ARMS[1:]) or set(binding["candidates"])!=set(ARMS[1:]):
        raise Refusal("exactly the two original optimizer arms required")
    candidates={};recovery_record=None
    for arm in ARMS[1:]:
        declared=binding["candidates"][arm]
        if set(declared)!={"gzip","canonical"}:raise Refusal("candidate binding fields")
        if arm=="direct_lp":
            previous=result["arms"][arm]
            if (previous["worker_status"]!="NO_TIMELY_COMPLETE_WORKER_RESULT"
                or previous["recommendation_available"]is not False or previous["candidate"]is not None):
                raise Refusal("retain original failed LP provenance")
            recovery=binding["lp_recovery"]
            if set(recovery)!={"root","results_sha256","manifest_sha256","complete_sha256"}:
                raise Refusal("explicit endpoint recovery binding")
            recovery_root=Path(recovery["root"]).absolute()
            lr=pinned(recovery_root/"public/RESULTS.json",recovery["results_sha256"],counters)
            lm=pinned(recovery_root/"public/MANIFEST.json",recovery["manifest_sha256"],counters)
            lc=pinned(recovery_root/"public/COMPLETE.json",recovery["complete_sha256"],counters)
            recovered,recovery_manifest_obj,recovery_complete_obj=map(parse,(lr,lm,lc))
            fixed=protocol["lp_recovery"]
            if (recovered["schema"]!="fair-margin-post-failure-lp-endpoint-v1"
                or recovered["status"]!="POST_FAILURE_LP_ENDPOINT_OBSERVED"
                or recovered["source_seal_sha256"]!=fixed["source_seal_sha256"]
                or recovered["protocol_sha256"]!=fixed["protocol_sha256"]
                or recovered["request"]["sha256"]!=fixed["request_sha256"]
                or recovered["original_source_seal_sha256"]!=protocol["phase1"]["source_seal_sha256"]
                or recovered["original_pair_results"]!=identity(rr)
                or recovered["original_output_seal"]["sha256"]!=fixed["original_output_seal_sha256"]
                or recovered["original_worker_success"]is not False
                or recovered["original_worker_status"]!="WORKER_FAILED_NO_RETRY"
                or recovered["original_pair_worker_status"]!="NO_TIMELY_COMPLETE_WORKER_RESULT"
                or recovered["original_records_modified"]is not False
                or recovered["original_candidate_existed_before_recovery"]is not False
                or recovered["additional_LP_calls"]!=0 or recovered["additional_PG_steps"]!=0
                or recovered["new_counters"]["candidate_files_completed"]!=1
                or recovered["new_counters"]["certificate_passes_completed"]!=2
                or any(recovered["new_counters"][k]!=0 for k in
                    ("LP_calls_started","projected_runs_started","gradient_steps_started","model_forwards","DP_calls","native_calls","build_calls"))
                or recovered["original_PG_identity"]!=binding["candidates"]["projected_supergradient"]
                or recovery_complete_obj["status"]!=recovered["status"] or recovery_complete_obj["results"]!=identity(lr)
                or recovery_complete_obj["manifest"]!=identity(lm)
                or recovery_manifest_obj["files"]["public/RESULTS.json"]!=identity(lr)):
                raise Refusal("post-failure endpoint ownership/scope")
            if any(recovered["problem_identity"][k]!=expected[k] for k in
                   ("A_sha256","exact_rhs_sha256","row_metadata_sha256")):
                raise Refusal("recovered endpoint problem differs")
            candidate=recovered["candidate"]
            name="private/direct_lp_RECOVERED_CANDIDATE.json.gz"
            owner_manifest=recovery_manifest_obj["files"];path=recovery_root/name
            recovery_record={"results":identity(lr),"manifest":identity(lm),"complete":identity(lc),
                             "observation":recovered}
            origin="POST_FAILURE_ENDPOINT_FIRST_SERIALIZATION_ORIGINAL_WORKER_STILL_FAILED"
        else:
            observed=result["arms"][arm]
            if not observed["recommendation_available"] or observed["candidate"]is None:
                raise Refusal("missing original PG; no substitution")
            candidate=observed["candidate"];name="private/"+arm+"_CANDIDATE.json.gz"
            owner_manifest=files["files"];path=pair/name
            origin="ORIGINAL_PAIR_CANDIDATE"
        if declared!={"gzip":candidate["candidate_gzip"],"canonical":candidate["candidate_canonical"]}:
            raise Refusal("candidate differs from bound sole artifact")
        if owner_manifest[name]!=declared["gzip"]:
            raise Refusal("candidate manifest identity")
        candidates[arm]={"path":path,**declared,"stored_word_observation":candidate,"origin":origin}
    audit={
        "phase1_source_seal_sha256":protocol["phase1"]["source_seal_sha256"],
        "phase1_input_binding":identity(pb),"phase1_pair_results":identity(rr),
        "phase1_manifest":identity(pair_manifest_raw),"phase1_environment":identity(re),
        "phase1_complete_source_execution_is_trusted_owner_evidence":True,
        "phase1_all_private_worker_members_reread":False,
        "candidate_selection":"Both fixed arm labels, exactly once; no best-of or outcome filter.",
        "phase1_scalar_certificates_and_costs":result,
        "prepared_H_audit":owner["audit"]["worlds"],"post_failure_LP_recovery":recovery_record}
    return candidates,environment,audit

def models(binding,candidates,phase1,counters):
    raw=regular_bytes(Path(binding["parent_path"]).absolute(),2*1024*1024,
                      phase1["input"]["parent"]["gzip_sha256"])
    counters["checkpoint_gzip_reads"]+=1
    counters["checkpoint_JSON_decodes_started"]+=1
    parent=parse(gunzip(raw))
    counters["checkpoint_JSON_decodes_completed"]+=1
    if sha(canonical(parent))!=phase1["input"]["parent"]["canonical_sha256"]:
        raise Refusal("same original A canonical required")
    heads={"A":head(parent)};audit={"A":{"gzip":identity(raw),"canonical":identity(canonical(parent))}}
    counters["head_words_read"]+=196
    outside=without_Q(parent);before=sum(heads["A"][:3],[])
    R0=F(phase1["problem"]["actual_box"])
    cap=F(phase1["problem"]["earlier_frobenius_cap"])
    for arm in ARMS[1:]:
        owned=candidates[arm]
        raw=regular_bytes(owned["path"].absolute(),2*1024*1024,owned["gzip"]["sha256"])
        counters["checkpoint_gzip_reads"]+=1
        if identity(raw)!=owned["gzip"]:raise Refusal("candidate whole bytes")
        counters["checkpoint_JSON_decodes_started"]+=1
        model=parse(gunzip(raw))
        counters["checkpoint_JSON_decodes_completed"]+=1
        if identity(canonical(model))!=owned["canonical"] or without_Q(model)!=outside:
            raise Refusal("candidate canonical/support identity")
        current=head(model);counters["head_words_read"]+=196
        if pack_words(current[3])!=pack_words(heads["A"][3]):
            raise Refusal("Belief words changed")
        delta=actual_delta(before,sum(current[:3],[]))
        counters["actual_Q_word_subtractions"]+=147
        linf=max(map(abs,delta));l2=sum((x*x for x in delta),F(0))
        if linf>R0 or l2>cap*cap:
            raise Refusal("candidate outside original support domain")
        old=owned["stored_word_observation"]
        if str(linf)!=old["actual_delta_linf"] or str(l2)!=old["actual_delta_l2_squared"]:
            raise Refusal("Phase1 stored-word measurement differs")
        heads[arm]=current
        audit[arm]={"gzip":identity(raw),"canonical":identity(canonical(model)),
                    "head_word_sha256":sha(pack_words(sum(current,[]))),"candidate_origin":owned["origin"],
                    "outside_Q_unchanged":True,"Belief_words_unchanged":True,
                    "actual_delta_linf":str(linf),"actual_delta_l2_squared":str(l2)}
    return heads,audit
