"""Verify existing build and qualification receipts; never build or qualify."""
import importlib.util,os,platform,sys
from pathlib import Path
from common import need,sha,parse,bound_file

def module(name,path):
    need(name not in sys.modules,"kernel module name collision")
    spec=importlib.util.spec_from_file_location(name,path)
    need(spec is not None and spec.loader is not None,"kernel import specification")
    item=importlib.util.module_from_spec(spec);sys.modules[name]=item
    spec.loader.exec_module(item)
    return item

def bind(p,cost):
    k=p["kernel"];root=Path(k["source_directory"]);target=Path(k["build_directory"])
    need(root.is_absolute() and root.resolve(strict=True)==root
         and target.is_absolute() and target.resolve(strict=True)==target,"fixed existing source/build roots")
    need(sys.platform=="linux" and sys.byteorder=="little" and platform.machine()=="x86_64","native ABI platform")
    executable=Path(sys.executable).resolve(strict=True)
    bound_file(executable,p["python_image"],33554432)
    for name,wanted in k["source_files"].items():
        need(Path(name).name==name,"flat frozen kernel source")
        bound_file(root/name,wanted)
    protocol=parse(bound_file(root/"SOURCE_PROTOCOL.json",k["source_files"]["SOURCE_PROTOCOL.json"]))
    need(k["source_protocol_sha256"]==k["source_files"]["SOURCE_PROTOCOL.json"]["sha256"]
         and protocol["compiler_commit"]==k["compiler_commit"],"kernel source protocol")
    for relative,wanted in k["support_files"].items():
        need(".." not in Path(relative).parts and not Path(relative).is_absolute(),"fixed support relative path")
        bound_file(root.parent/relative,wanted)
    bb=bound_file(target/"BUILD_BINDING.json",k["build_binding"])
    binding=parse(bb)
    need(binding["schema"]=="wsp-ndu-q32-branch-dag-build-binding-v1"
         and binding["source_protocol_sha256"]==k["source_protocol_sha256"]
         and binding["compiler_commit"]==k["compiler_commit"]
         and binding["entry"]==k["entry"]
         and binding["native_image_sha256"]==k["native_image_sha256"]
         and binding["native_calls"]==0 and not binding["qualification_started"],"original immutable build binding")
    need(set(binding["files"])=={"q32_branch_dag.hepta","q32_branch_dag.so","BUILD.json"},"exact build file manifest")
    raw_builds={name:bound_file(target/name,wanted) for name,wanted in binding["files"].items()}
    need(sha(raw_builds["q32_branch_dag.so"])==k["native_image_sha256"],"actual native image")
    build=parse(raw_builds["BUILD.json"])
    need(build["status"]=="BUILT_NOT_QUALIFIED"
         and build["source_protocol_sha256"]==k["source_protocol_sha256"]
         and build["compiler_repository"]==protocol["compiler_repository"]
         and build["compiler_commit"]==protocol["compiler_commit"]
         and build["compiler_source_sha256"]==protocol["compiler_source_sha256"]
         and build["support_sha256"]==protocol["support_sha256"]
         and build["integer_contract"]==protocol["integer_contract"]
         and build["entry"]==k["entry"] and build["build_api_call_intents"]==1
         and build["build_api_calls_returned"]==1 and build["native_calls"]==0
         and build["reference_dp_calls"]==0 and build["budget"]==protocol["build_budget"],"original actual build provenance")
    need(build["build"]["claims"]["direct_machine_code"] and not build["build"]["claims"]["fallback_used"]
         and build["authoring_proof"]["namespace_inverse_ast_exact"]
         and build["authoring_proof"]["retained_q32_function_asts_equal"]==["signed_less","q32_product"],"direct qualified source generation")
    q=k["qualification"]
    need(q["status"]=="ROOT_BOUND_ACTUAL_COMPLETE" and isinstance(q["directory"],str),"actual qualification must be bound before execution")
    qdir=Path(q["directory"])
    need(qdir.is_absolute() and qdir.resolve(strict=True)==qdir,"existing exact qualification directory")
    qr=bound_file(qdir/"RESULT.json",q["result"]);qc=bound_file(qdir/"COMPLETE.json",q["complete"])
    result,complete=parse(qr),parse(qc)
    need(result["status"]==complete["status"]=="PASS_FIXED_SYNTHETIC_MATRIX"
         and result["source_protocol_sha256"]==complete["source_protocol_sha256"]==k["source_protocol_sha256"]
         and result["build_binding_sha256"]==complete["build_binding_sha256"]==sha(bb)
         and result["native_image_sha256"]==k["native_image_sha256"],"qualified actual image/source identity")
    need(complete["result"]=={"bytes":len(qr),"sha256":sha(qr)}
         and complete["accepted_before_cooperative_deadline"]
         and complete["native_calls_returned"]==78 and complete["reference_dp_calls_returned"]==66,"qualification completion hash/counters")
    for key in ("native_call_intents","native_wrapper_attempted_calls","native_calls_returned","completed_operations"):
        need(result[key]==78,"exact prior native qualification count")
    need(result["reference_dp_intents"]==66 and result["reference_dp_calls_returned"]==66
         and result["budget"]==protocol["qualification_budget"]
         and len(result["cases"])==78 and len(result["host_refusals"])==10,"fixed qualified matrix coverage")
    need({kind:sum(x["kind"]==kind for x in result["cases"]) for kind in ("valid","invalid","alias")}
         =={"valid":33,"invalid":43,"alias":2},"qualified case kinds")
    for case in result["cases"]:
        if case["kind"]=="valid":need(case["fraction_oracle_equal"],"prior valid oracle equality")
        elif case["kind"]=="invalid":need(case["sentinel_unchanged"] and case["status"]==case["expected_status"],"prior invalid refusal")
        else:need(case["source_unchanged"] and case["status"]==case["expected_status"],"prior ABI alias refusal")
    need(all(result[x]==0 for x in ("compiler_calls","model_calls","solver_calls","checkpoint_reads","parameter_writes")),"qualification scope")
    for name,wanted in result["files"].items():
        need(Path(name).name==name,"qualification flat retained file")
        bound_file(qdir/name,wanted)
    cost.check()
    contract=module("contract",root/"contract.py")
    need(contract.HIA_CONSTANTS==protocol["integer_contract"],"retained API constants")
    api=module("_wsp_retained_q32_dag_api",root/"api.py")
    return api,binding,{"source_protocol_sha256":k["source_protocol_sha256"],"build_binding_sha256":sha(bb),
        "native_image_sha256":k["native_image_sha256"],"entry":k["entry"],
        "qualification_result_sha256":sha(qr),"qualification_complete_sha256":sha(qc),
        "prior_qualification_native_calls":78,"prior_reference_DP_calls":66,
        "new_builds":0,"new_qualifications":0,"new_native_calls_before_graph_prevalidation":0}
