"""Strict saved-record bridge for Runtime quality results; no execution APIs."""
import hashlib,json,math
from pathlib import Path
ADAPTERS={"original_actual":"source_adapter","stage_actual":"stage_adapter","inverse_actual":"restored_adapter"}
def check(ok,message):
    if not ok: raise AssertionError(message)
def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def digest(value): return hashlib.sha256(canonical(value)).hexdigest()
def pin(raw): return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def file_pin(path): return pin(Path(path).read_bytes())
def envelope(path):
    value=json.loads(Path(path).read_bytes())
    check(set(value)=={"sha256","payload"} and value["sha256"]==digest(value["payload"]),"record envelope differs")
    return value["payload"]
def inner_quality_result(response,retained):
    """Only the documented transport cost wrapper may differ."""
    check(type(response) is dict and type(retained) is dict and "cost" not in retained
          and set(response)==set(retained)|{"cost"},"wire keys must be exactly retained keys plus cost")
    cost=response["cost"]
    check(type(cost) is dict and set(cost)=={"worker_wall_seconds","worker_cpu_seconds",
          "forward_examples_total","patch_candidates_total"},"transport cost schema differs")
    check(all(type(cost[k]) is int and cost[k]==0 for k in ("forward_examples_total","patch_candidates_total")),
          "transport model counters must be exact integer zero")
    check(all(type(cost[k]) is float and math.isfinite(cost[k]) and cost[k]>=0
              for k in ("worker_wall_seconds","worker_cpu_seconds")),"transport timings must be finite nonnegative floats")
    logical={k:v for k,v in response.items() if k!="cost"}
    check(canonical(logical)==canonical(retained),"retained logical result differs from complete wire result")
    return logical
def verify_batch_records(native_root,db,name,request,response,actual,inputs):
    """Bind batch rows through original lifecycle intents to official owner calls."""
    stem="quality-"+digest(request["request_id"])
    intent=envelope(native_root/(stem+".intent.json"))
    done=envelope(native_root/(stem+".done.json"))
    row_record=envelope(native_root/(stem+".rows.json"))
    rows=row_record["rows"]
    inner_request={"session_id":request["session_id"],"request_id":request["request_id"],
       "contract_sha256":request["params"]["expected_contract_sha256"],
       "candidate_key":request["params"]["candidate_ref"]["key"]}
    check(canonical(intent["request"])==canonical(inner_request)
          and type(intent["budget_reserved_before_first_call"]) is int and intent["budget_reserved_before_first_call"]==72,
          "quality intent or whole-batch budget differs")
    expected_ids=["quality."+digest(inner_request)+"."+str(i) for i in range(72)]
    check(intent["row_request_ids"]==expected_ids and done["request_sha256"]==row_record["request_sha256"]==digest(inner_request)
          and len(rows)==72,"retained batch identity differs")
    logical=inner_quality_result(response,done["result"])
    lease=intent["lease"]
    plan=envelope(native_root/"role-plan.json")
    check(plan["session_id"]==request["session_id"] and intent["plan_sha256"]==digest(plan),"original lifecycle plan differs")
    role=plan["profile"]["roles"]["quality"]
    owner=plan["owners"][role["service"]]["owner"]
    acquire_id=plan["acquisition_keys"]["quality"]
    check(lease["artifact"]==role["expected_artifact"] and lease["generation"]==role["expected_generation"]
          and lease["slot"]==role["target_slot"],"original quality lease differs")
    calls={(row["owner"],row["request_id"]):row for row in db["owned_calls"]}
    check(len(calls)==len(db["owned_calls"]),"duplicate official owner/call key")
    links=[]
    for i,identifier in enumerate(expected_ids):
        key=digest(identifier)
        official_id="runtime/"+key
        source=inputs["BASE"][8*i:8*i+8]+inputs["T"][4*i:4*i+4]+inputs[ADAPTERS[name]][728:736]
        params={"role":"quality","function":"act2_b2_rne",
                "arguments":[{"bytes_hex":source.hex()},{"bytes_hex":(b"\xa5"*8).hex()}]}
        native_request={"request_id":identifier,"session_id":request["session_id"],
                        "plan_sha256":digest(plan),"params":params}
        call_intent=envelope(native_root/("call-"+key+".intent.json"))
        call_done=envelope(native_root/("call-"+key+".done.json"))
        check(canonical(call_intent)==canonical(native_request)
              and call_done["request_sha256"]==digest(native_request),"original lifecycle call bridge differs")
        check((owner,official_id) in calls,"official owner/request mapping unavailable")
        saved=calls[(owner,official_id)]
        check(saved["state"]=="complete" and saved["completed_ns"] is not None
              and saved["acquire_request_id"]==acquire_id,"official owned call lacks original complete acquisition")
        args,returned=json.loads(saved["request"]),json.loads(saved["result"])
        expected_args={"acquire_request_id":acquire_id,"lease":lease,"function":"act2_b2_rne","arguments":params["arguments"]}
        check(canonical(args)==canonical(expected_args),"official owned input differs")
        check(canonical(returned)==canonical(call_done["result"]),"native completion and official result differ")
        check(returned["termination_confirmed"] is True and returned["status"]=="returned"
              and returned["values"]==[0] and returned["artifact"]==lease["artifact"]
              and returned["generation"]==lease["generation"],"official owned return differs")
        expected_row={"row":i,"request_id":identifier,"input":pin(source),
                      "output":pin(actual[8*i:8*i+8]),"response_sha256":digest(returned)}
        check(canonical(rows[i])==canonical(expected_row),"actual row trace differs")
        check(type(returned["buffers"]) is list and len(returned["buffers"])==2,"captured buffer extent")
        buffers={row["argument"]:row for row in returned["buffers"]}
        check(set(buffers)=={0,1} and buffers[0]["sha256"]==pin(source)["sha256"]
              and buffers[1]["sha256"]==pin(actual[8*i:8*i+8])["sha256"],"actual retained buffer hashes")
        links.append({"row_request_id":identifier,"official_request_id":official_id,
                      "intent":file_pin(native_root/("call-"+key+".intent.json")),
                      "done":file_pin(native_root/("call-"+key+".done.json"))})
    evaluation=done["evaluation"]
    check(evaluation["logits"]==pin(actual) and evaluation["lease"]==lease
          and digest(evaluation)==logical["evaluation_key"],"evaluation/candidate/lease binding")
    return {"confirmed_rows":72,"official_owner":owner,"explicit_lifecycle_links":72,
            "lifecycle_link_sha256":digest(links),
            "intent_sha256":file_pin(native_root/(stem+".intent.json"))["sha256"],
            "done_sha256":file_pin(native_root/(stem+".done.json"))["sha256"],
            "rows_sha256":file_pin(native_root/(stem+".rows.json"))["sha256"],
            "sole_wire_wrapper":"cost"}
