"""SOURCE_ONLY saved-execution provenance; no old reader/key impersonation."""
from io_support import need, read_pin, digest
from saved_rows_adapter import metadata

ALL147_KEY = "wsp601614-old33-all147-shared-preimages-20261221-v1"
INV_KEY = "wsp601614-hia-inverse-add64-real18117-20261221-v1"
PROJ_KEY = "wsp601614-hia26-real147-projections-20261221-v1"
PARENT = "563ac58c18ffc34e9f5914ec3ad02fa324622e734f8fb55efc266d69ed748a86"
E6 = "e6e85fcf88331ac130ac08ca2cd0afcf1482d8526abd6542664ee71360de7de4"
H48 = "9ddbf252b21a1d1268279c99503bfc33693d146a2885f702a83f73f9a30dd556"
WORLD = "f9f118b5931dd7f1e57854c8b02893d08b9fe9657cd6a95c60bc84fc6b67206f"
Q32 = "4646d3717b4f1564a9dc91cdd11b5534aa04f5542b5a420fbfc18b92daf2fa8b"
ELF = "02ef2d7c2bb244361ff5d1ca060723ac2fe43a78d6cdd960c19e8c8dbea28739"
OLD_RESULT_SHA = {
    "all147":"09ffb448197cd1eb9dd7fb709656f3c7fda5be78797baeb7322f1b2228dcb12a",
    "inverse18117":"3cb8984d2c3515df87bac03501ad0bc8d2de434a26497ff98c9165dfcf60f257",
    "project9093":"ec6147c4eb89c651b757cef93a6f9dc07de2a2f25bf97985da8bd43d37cb0b71",
    "row36":"59b228b7d3acbb924fc88fbfdf1c690ca164516ddfa24b49c368fea7eae2f5c6"}

def same(a,b,label):
    need(a["bytes"] == b["bytes"] and a["sha256"] == b["sha256"],"original byte pin: "+label)

def bind_history(p):
    """Only frozen originals; no reader is called under a forged historical key."""
    groups = {group:{name:read_pin(pin) for name,pin in pins.items()}
              for group,pins in p["evidence_groups"].items()}
    objs = {group:{name:metadata(raw) for name,raw in blobs.items()
                   if p["evidence_groups"][group][name].get("json",False)}
            for group,blobs in groups.items()}
    for group,expected in OLD_RESULT_SHA.items():
        need(digest(groups[group]["result"]) == expected,"fixed completed prior result: "+group)
    a,inv,pro,rows = (objs[g] for g in ("all147","inverse18117","project9093","row36"))
    ar,ap,ae,admission = a["result"],a["process"],a["entry"],a["admission"]
    need(ar["scientific_key"] == ap["scientific_key"] == ae["scientific_key"] ==
         admission["scientific_key"] == ALL147_KEY and ar["worker_passed"] is True and
         ar["complete_mathematical_compilation"] is True and ar["completed_state_records"] == 319 and
         ar["failures"] == [] and ap["overall_passed"] is True and ap["child_returncode"] == 0 and
         ap["raw_wait4_status"] == 0 and ap["unknown_launch_or_terminal_outcome"] is False and
         ap["errors"] == [] and ap["collection"]["all_collected_members_equal"] is True and
         ae["overall_entry_passed"] is True and ae["worker_passed"] is True and ae["denials"] == [],
         "completed all147 local producer, no relabelled cloud attestation")
    need(ar["shared_input_parent"] == admission["parent_sha256"] == PARENT and
         admission["H48_sha256"] == H48 and admission["world_sha256"] == WORLD and
         ar["ending_input_reference_and_numeric_profile_readback"] is True and
         ar["ending_source_readback"] is True,"same fixed563a/H/world source")
    same(ar["admission"]["receipt"],p["evidence_groups"]["all147"]["admission"],"all147 admission")
    same(ar["admission"]["geometry"],p["row_data"]["geometry"],"geometry")
    retained = {r["path"]:r for r in ar["evidence_before_result"]["complete_readback_files"]}
    need(len(retained) == len(ar["evidence_before_result"]["complete_readback_files"]),
         "unique original completed output namespace")
    for role,name in (("state_index","STATE_PAGE_INDEX.json"),("geometry","GEOMETRY_DOMAINS.json")) + \
            tuple(("state_%02d"%i,"STATE_%02d.bin"%i) for i in range(10)):
        same(p["row_data"][role],retained[name],"actual all147 retained source:"+role)
    need(digest(groups["all147"]["profile"]) == admission["numeric_profile_sha256"],
         "same exact software math profile, not a live hardware profile")
    need(digest(groups["all147"]["protocol"]) == ap["protocol_sha256"] == ae["protocol_sha256"],
         "actual unchanged original scientific protocol")
    old_inputs,data = a["protocol"]["inputs"],p["original59"]
    need(set(data) == set(old_inputs) == set(admission["complete_inputs"]) and len(data) == 59,
         "complete original59 input namespace")
    raw59 = {}
    for role,pin in data.items():
        same(pin,old_inputs[role],"original59 protocol:"+role)
        same(pin,admission["complete_inputs"][role],"completed admission:"+role)
        raw59[role] = read_pin(pin)
    need(sum(len(v) for v in raw59.values()) == 3645400 and
         digest(raw59["family_base_checkpoint"]) == PARENT and digest(raw59["checkpoint"]) == E6 and
         digest(raw59["H48"]) == H48 and digest(raw59["world_gzip"]) == WORLD and
         digest(raw59["family_base_q147_f32"]) == Q32,"complete immutable model/body/storage inputs")
    source = admission["source_numbers"]
    need(source["family_binding"]["family_geometric_baseline_sha256"] == PARENT and
         source["family_binding"]["current_reference_checkpoint_sha256"] == E6 and
         source["family_binding"]["all_noncoordinate_typed_fields_and_number_lexemes_equal"] is True and
         source["R3_binding"]["all_nonQ_typed_fields_and_number_lexemes_equal"] is True and
         source["source_numeric_roundings"] == source["source_F32_integer_lifts"] == 294 and
         source["complete_raw_JSON_spelling_identity_claimed"] is False,
         "prior exact JSON-to-storage qualification, without repeating arithmetic")
    producer = metadata(raw59["producer_result"])
    pp,pe = metadata(raw59["producer_process"]),metadata(raw59["producer_entry"])
    identity = metadata(raw59["H48_identity"])
    pq = metadata(raw59["producer_runtime_qualification"])
    need(producer["scientific_key"] == pp["scientific_key"] == pe["scientific_key"] ==
         "wsp601614-support1-actual-value-fixed177-20261220-v1" and
         producer["scientific_completed"] is pp["scientific_completed"] is pe["scientific_completed"] is True and
         pp["success"] is True and pp["collection_complete"] is True and pp["child_exit_code"] == 0 and
         pp["child_wait4"]["raw_status"] == 0 and pe["entry_exit_code"] == 0 and
         producer["same_call_H48_observed_without_extra_body"] is True,
         "original completed e6 Actor capture, no new body call")
    for field,role in (("H48","H48"),("forward50","forward50"),("actions","actions"),
                       ("candidate","checkpoint"),("world_input","world_gzip")):
        same(identity[field],data[role],"same-call H identity:"+field)
    need(identity["case_id"] == "old33_08_train_07" and identity["ordinal"] == 8 and
         identity["shape"] == [319,48] and identity["same_tanh_return_object"] is True and
         identity["additional_body_or_forward_calls"] == 0 and
         pq["all_nonQ_literal_fields_unchanged"] is True and pq["same_Actor_source_unmodified"] is True and
         pq["actual_profile_binding"]["global_DAZ_FTZ_qualification"] is False and
         "FE_TONEAREST" in pq["actual_profile_binding"]["matched_fields"],
         "source profile scope, explicitly without global DAZ/FTZ qualification")
    need(producer["raw_forward_layout"] == {"record_bytes":400,
         "fields":{"q":[0,6],"belief":[6,7],"logit":[7,8],"mass":[8,41],"bank":[41,50]}},
         "fixed0/4/5 slots bound to the full original50 layout")
    for group,obj,key,n in (("inverse18117",inv,INV_KEY,18117),("project9093",pro,PROJ_KEY,9093)):
        result,launch,complete = obj["result"],obj["launch"],obj["completion"]
        need(result["scientific_key"] == key and result["passed"] is True and result["error"] is None and
             result["counts"]["target_returns"] == n and result["counts"]["target_intents"] == n,
             "completed fixed previous native output:"+group)
        need(launch["passed"] is True and launch["exit_code"] == 0 and
             launch["raw_wait_status"] == 0 and launch["unknown_execution_prefix"] is False,
             "original independent parent terminal:"+group)
        need(complete["passed"] is True,"original complete collection:"+group)
        same(complete["launch_result"],p["evidence_groups"][group]["launch"],"original completion parent:"+group)
        need(digest(groups[group]["protocol"]) == result["protocol_sha256"] ==
             launch["protocol_sha256"],"original protocol chain:"+group)
        original_data = obj["protocol"]["data_pins"]
        original_binding = obj["binding"]["original_data_pins" if group == "inverse18117" else "data_pins"]
        need(original_binding == original_data,"whole old dataset pin set:"+group)
        for role in ("geometry","state_index")+tuple("state_%02d"%i for i in range(10)):
            same(original_data[role],p["row_data"][role],"shared STATE source:"+group+":"+role)
        same(original_data["result"],p["evidence_groups"]["all147"]["result"],"same producer result:"+group)
        retained_parts = result["evidence_before_result"] if group == "inverse18117" else \
                         result["evidence_before_result"]["objects"]
        for part in range(5):
            old_name = "CALLS_%02d.bin"%part if group == "inverse18117" else "FRAMES%02d.bin"%part
            same(p["evidence_groups"][group]["part_%02d"%part],retained_parts[old_name],
                 "actual complete prior raw part:"+group+":"+old_name)
    need(inv["result"]["chain_receipt"]["native_suffix_returns_used_as_later_inputs"] is True and
         inv["result"]["pending_actual_dependency"] is None and
         pro["result"]["all9093_saved_intervals_match"] is True,
         "retained actual suffix handoff and full projection outcome")
    qr,ql = rows["result"],rows["launch"]
    need(qr["passed"] is True and qr["ELF_sha256"] == ELF and ql["passed"] is True and
         ql["child_returncode"] == ql["raw_wait_status"] == 0 and
         ql["unknown_execution_prefix"] is False and rows["completion"]["passed"] is True and
         qr["counters"]["target_returns"] == 36 and qr["counters"]["reference_returns"] == 35 and
         qr["counters"]["saved_reference_reuses"] == 1,"completed corrected narrow fenv qualification")
    elf = read_pin(p["row_elf"])
    same(rows["completion"]["launch_result"],p["evidence_groups"]["row36"]["launch"],"row36 completion parent")
    need(len(elf) == 38432 and digest(elf) == ELF and
         digest(groups["row36"]["protocol"]) == qr["protocol_sha256"] == ql["protocol_sha256"],
         "exact already-built row constructor")
    raw = {role:read_pin(pin) for role,pin in p["row_data"].items()}
    aliases = {"parent_q32":"family_base_q147_f32","hidden":"H48","forward50":"forward50","world":"world_gzip"}
    for role,old in aliases.items():
        need(raw[role] == raw59[old],"unaltered original byte view:"+role)
    receipt = {"original59_bound":59,"original59_bytes":3645400,"all147_key":ALL147_KEY,
        "parent563a_sha256":PARENT,"e6_capture_sha256":E6,"H48_sha256":H48,"world_sha256":WORLD,
        "Q123_source":"software RN64 of common563a Q147 and same saved H48",
        "fixed_0_4_5_source":"original e6 same-call FORWARD50 words",
        "software_math_depends_on_host_fenv":False,"original_Actor_global_DAZ_FTZ_qualified":False,
        "original_Actor_FE_TONEAREST_was_bound":True,"new_native_fenv_gate_separate":True,
        "source_JSON_semantics":"typed structural equality and original number lexemes; no raw JSON spelling claim",
        "new_decimal_RN_or_old_math_or_native_calls":0,
        "old_result_pins":{k:{"bytes":len(groups[k]["result"]),"sha256":digest(groups[k]["result"])}
                           for k in OLD_RESULT_SHA},
        "original_negative_model_quality_results_reclassified":False,
        "full_planner_native_or_production_eligible":False}
    return raw,groups,receipt,elf
