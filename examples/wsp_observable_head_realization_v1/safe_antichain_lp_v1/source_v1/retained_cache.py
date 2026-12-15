"""Load the successful local H cache plus the already-bound original A records.

Loads original values and derives safe tick5 action sets; no model, graph builder, DP or optimizer.
"""
from pathlib import Path
from capture_io import need, parse, read_exact, record, canonical, sha, load_pinned_inputs

WORLDS = tuple(f"{s}_{i:02d}" for s in ("iid", "ood") for i in range(16))
CAPTURE_STATUS = "BASELINE_WORD_GATE_PASS_FEATURE_CACHE_READY_NO_CANDIDATE"

def load(plan, pins, cache_binding, np, c, check):
    cache = Path(cache_binding["directory"])
    result_raw = read_exact(cache / "RESULTS.json", cache_binding["RESULTS.json"])
    manifest_raw = read_exact(cache / "OUTPUT_MANIFEST.json", cache_binding["OUTPUT_MANIFEST.json"])
    result, manifest = parse(result_raw), parse(manifest_raw)
    need(result["status"] == CAPTURE_STATUS and result["eligible_for_later_frozen_Q147_attempt"]
         and result["request_id"] == cache_binding["request_id"]
         and result["source_seal"]["sha256"] == cache_binding["source_seal_sha256"],
         "successful original local capture owner")
    count = result["counts"]
    need(count["complete_A_predict_calls_started"] == count["complete_A_predict_calls_returned"]
         == count["actual_word_gated_rows"] == count["hidden_rows_copied"] == 15066
         and count["target_class_members"] == count["changed_target_label_rows"] == 1
         and count["LP_QP_calls"] == count["model_candidates_created"] == 0
         and not result["same_old_internal_H_claim"], "complete capture gate")
    need(result["profile"] == cache_binding["profile"], "capture local profile identity")
    expected = {"STARTED.json", "ADMISSION.json", "RESULTS.json"}
    for world in WORLDS:
        expected |= {"private/" + world + ".H49.f64", "private/" + world + ".target.i64"}
    need(set(manifest["files"]) == expected and len(expected) == 67
         and manifest["files"]["RESULTS.json"] == cache_binding["RESULTS.json"],
         "complete capture manifest roles")
    need(set(cache_binding["files"])==expected-{"STARTED.json","ADMISSION.json","RESULTS.json"}, "exact64 bound cache roles")
    need([r["world"] for r in result["worlds"]] == list(WORLDS), "capture world order")
    payload, parent, witness = load_pinned_inputs(plan, pins, c, check)
    need(witness["action"] == 1 and witness["fixed_tick"] == 5 and len(witness["members"]) == 1,
         "only original single witness")
    from safe_values import bind_globals,audit_world
    schedules=bind_globals(payload,pins,c)
    owner=witness["owner"]
    need(owner["original_manifest"]==pins["original_manifest"] and
         owner["original_result"]==pins["selected_files"]["RESULTS.json"] and
         owner["original_A_canonical_sha256"]==pins["parent_canonical"]["sha256"] and
         owner["goal"]=="all retained state-law non-drop AND equal-four-group normalized root delta>0" and
         owner["weights"]=="each of64 world-law roots1/64" and
         owner["law"]=="each normalized original point law fixed for whole trajectory",
         "original witness finite objective owner")
    h_parts, q_parts, m_parts, y_parts, a_parts = [], [], [], [], []
    ticks_all,safe_all,adv_all,occ_all,safety_reports,safety_private=[],[],[],[],[],[]
    locations, reports = [], []
    offset = 0
    target_flat = None
    for world, report, schedule in zip(WORLDS, result["worlds"], schedules, strict=True):
        check()
        n = report["states"]
        need(type(n) is int and 0 < n <= 2000 and report["H_shape"] == [n,49]
             and report["H_dtype"] == "<f8" and report["retained_original_A_all_word_gates_passed"],
             "capture row extent and gate")
        hn, yn = "private/" + world + ".H49.f64", "private/" + world + ".target.i64"
        need(manifest["files"][hn] == report["H"] == cache_binding["files"][hn]
             and manifest["files"][yn] == report["target"] == cache_binding["files"][yn],
             "capture report/manifest/pins links")
        c["H_cache_file_reads_started"] += 1
        hraw = read_exact(cache / hn, report["H"])
        h = np.frombuffer(hraw, dtype="<f8").reshape(n,49).copy()
        c["H_cache_file_reads_completed"] += 1
        c["H_cache_numeric_rows_decoded"] += n
        c["H_cache_bytes_read"] += len(hraw)
        c["target_file_reads_started"] += 1
        yraw = read_exact(cache / yn, report["target"])
        y = np.frombuffer(yraw, dtype="<i8").copy()
        c["target_file_reads_completed"] += 1
        c["target_cache_bytes_read"] += len(yraw)
        need(y.shape == (n,) and h.shape == (n,49) and np.isfinite(h).all()
             and np.all(np.abs(h[:,:48]) <= 1)
             and h[:,48].tobytes() == np.ones(n,dtype="<f8").tobytes(), "stored actual H49")
        c["original_INPUTS_JSON_decodes"] += 1
        inp = parse(payload.pop("private/" + world + "/INPUTS.json"))
        c["original_raw_graph_objects_JSON_decoded"] += 2
        need(set(inp) == {"schema","public","states","masks","raw","state_keys"},
             "original INPUTS roles")
        values={}
        for law in ("learned","independent"):
            c["original_VALUES_JSON_decodes"]+=1
            values[law]=parse(payload.pop("private/"+world+"/"+law+"_VALUES.json"))
        c["original_FORWARD_JSON_decodes"] += 1
        old = parse(payload.pop("private/" + world + "/FORWARD.json"))
        summary = parse(payload.pop("worlds/" + world + ".json"))
        c["original_world_summary_JSON_decodes"] += 1
        need(len(inp["states"]) == len(inp["state_keys"]) == len(inp["masks"]) == n
             and summary["states"] == n, "same original state extent")
        need(all(type(r) is list and len(r)==6 and all(type(v) is bool for v in r)
                 for r in inp["masks"]), "original typed masks")
        mask = np.asarray(inp["masks"], dtype=bool)
        q = np.asarray(old["scores"]["A"], dtype="<f8")
        actions = np.asarray(old["actions"]["A"], dtype="<i8")
        need(q.shape==(n,6) and np.isfinite(q).all() and actions.shape==(n,)
             and np.all((0<=actions)&(actions<6)), "original A cache shape")
        need(sha(canonical(inp["state_keys"]).encode()) == report["state_order_sha256"]
             == summary["state_order_sha256"], "H/cache original order")
        need(sha(mask.astype(np.uint8).tobytes()) == summary["mask_sha256"]
             and sha(q.tobytes()) == report["scores_sha256"] ==
                 summary["full_forward"]["scores_sha256"]["A"]
             and sha(actions.tobytes()) == report["actions_sha256"] ==
                 summary["full_forward"]["actions_sha256"]["A"],
             "original masks/readout bind local capture")
        expected_y = actions.copy()
        if world == "iid_00":
            member = witness["members"][0]
            need(member["world"]==world and member["state_index"]==245
                 and member["baseline_action"]==3 and member["selected_action"]==1
                 and int(actions[245])==3 and bool(mask[245,1])
                 and sha(inp["state_keys"][245].encode())==member["state_key_sha256"],
                 "single target original identity")
            expected_y[245] = 1
            target_flat = offset+245
        need(y.tobytes() == expected_y.tobytes(), "all15065 other labels retained A")
        need(np.all(mask[np.arange(n), y]), "all target labels legal")
        need(np.array_equal(np.argmax(np.where(mask,q,-np.inf),axis=1),actions),
             "original A first-legal-index actions")
        c["cached_label_rows_validated"] += n
        checked=audit_world(world,inp,summary,schedule,values,actions,witness,c,check)
        ticks_all.extend(checked["ticks"]);safe_all.extend(checked["safe"])
        adv_all.extend(checked["advantages"]);occ_all.extend(checked["occupancies"])
        safety_reports.append(checked["report"])
        safety_private.append({"world":world,"rows":checked["private_rows"]})
        del values,checked,inp,old,summary
        locations.extend((world, i) for i in range(n))
        h_parts.append(h); q_parts.append(q); m_parts.append(mask)
        y_parts.append(y); a_parts.append(actions)
        reports.append({"world":world,"offset":offset,"states":n,"H":report["H"],
                        "target":report["target"],"state_order_sha256":report["state_order_sha256"]})
        offset += n
    need(offset==15066 and target_flat is not None and not payload
         and c["H_cache_bytes_read"]==5905872, "complete one fixed cache")
    h = np.concatenate(h_parts); q = np.concatenate(q_parts); mask = np.concatenate(m_parts)
    target = np.concatenate(y_parts); original_actions = np.concatenate(a_parts)
    for arr in (h,q,mask,target,original_actions):
        arr.flags.writeable = False
    c["input_binding_complete"] = 1
    return {"H":h,"q":q,"masks":mask,"target":target,"A_actions":original_actions,
            "locations":locations,"worlds":reports,"target_flat":target_flat,
            "parent":parent,"witness":witness,"capture_profile":result["profile"],
            "ticks":tuple(ticks_all),"safe":tuple(safe_all),"adv_T":tuple(adv_all),
            "occ_T":tuple(occ_all),"safety_reports":safety_reports,
            "safety_private":safety_private}
