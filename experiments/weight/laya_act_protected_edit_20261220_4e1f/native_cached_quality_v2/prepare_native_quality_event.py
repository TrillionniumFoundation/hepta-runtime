#!/usr/bin/env python3
"""Freeze a local HIA quality-consumer event without calling owner or native gate."""
import argparse
from pathlib import Path
import native_cached_quality_consumer as n

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ("cached-protocol","cached-consumer","cache-directory","owner-root","hia-root","protocol-output"):
        ap.add_argument("--"+name,type=Path,required=True)
    a=ap.parse_args();here=Path(__file__).absolute().parent
    c=n.load_cached_consumer({"path":str(a.cached_consumer.absolute()),"sha256":n.CACHED_CONSUMER_SHA})
    owner=a.owner_root.absolute();hia=a.hia_root.absolute()
    h=c.load_helper({"path":str(owner/"native_act_transaction.py"),"sha256":c.HELPER_SHA})
    old_raw=h.regular(a.cached_protocol.absolute(),65536)
    h.need(h.sha(old_raw)=="5581c82459842f3f24a155bababb878f2d4fddf49c59f4de515081ab41523bbb","prepared predecessor protocol")
    p=h.decoded(old_raw)
    def pin(path):return {"path":str(path),"sha256":h.sha(h.regular(path,128*1024*1024))}
    paths={"owner":owner/"installed-owner","owner_qualification":owner/"owner-qualification/OWNER_QUALIFICATION.json",
           "profile":owner/"kernels/f32_patch_batch.profile.json","kernel":owner/"kernels/f32_patch_batch.so",
           "source":owner/"actual_source_F32.safetensors","candidate":owner/"actual_protected_F32.safetensors",
           "helper":owner/"native_act_transaction.py"}
    p.update({name:pin(path) for name,path in paths.items()})
    p["cache"]={name:pin(a.cache_directory.absolute()/name) for name in p["cache"]}
    p["schema"]="hepta.act.native-quality-consumer.protocol.v2"
    p["consumer_sha256"]=h.sha(h.regular(here/"native_cached_quality_consumer.py",262144))
    p["cached_consumer"]=pin(a.cached_consumer.absolute())
    p["native_quality"]={name:pin(path) for name,path in {
        "library":hia/"native_result/act_quality_gate.so","source":hia/"public/act_quality_gate.hia",
        "core":hia/"native_result/program.core.json","qualification":hia/"retained_validation_r2/RESULT.json",
        "validation":hia/"retained_validation_r2/VALIDATION.json",
        "validation_protocol":hia/"public/RETAINED_VALIDATION_PROTOCOL_R2.json",
        "runner":here/"native_quality_gate_call.py"}.items()}
    p.update(maximum_native_gate_calls=1,native_gate_timeout_seconds=10,
             allowed_output_parent=str(owner),output_directory=str(owner/"actual-protected-native-quality-reject-v2"),
             scope="LOCAL_EXECUTION_ORIGINAL_POCKET_CACHED_SCIENTIFIC_INPUTS_NO_NEW_MODEL_OR_NORM",
             policy="ACTUAL_HIA_RETURN_WITH_FAIL_CLOSED_INDEPENDENT_EXACT_PYTHON_COMPARISON",
             negative_branch="ORIGINAL_OWNER_RESTORE_ON_NATIVE_REJECT_INVALID_ERROR_OR_DISAGREEMENT",
             execution_environment="LOCAL_EXECUTOR_LINUX_X86_64_NOT_A_REMOTE_POCKET_OR_DESKTOP_EVENT",
             predecessor_python_gate={"protocol_sha256":h.sha(old_raw),"status":"PREPARED_NOT_EXECUTED","owner_calls":0})
    source,candidate=h.pinned(p["source"],16384),h.pinned(p["candidate"],16384)
    _,factors=c.candidate_plan(h,source,candidate)
    cache=c.verify_cache(h,p,source,candidate)
    proof=n.verify_native_qualification(h,p)
    p["identity"]=n.identity(h,p,factors)
    out=a.protocol_output.absolute();receipt=h.write_new(out,p)
    summary={"schema":"hepta.act.native-quality-preparation.v2","protocol":receipt,
             "consumer_sha256":p["consumer_sha256"],"runner_sha256":p["native_quality"]["runner"]["sha256"],
             "cache":c.cache_receipt(cache),"actual_native_arguments":n.native_arguments(cache),
             "native_qualification":proof,"owner_calls":0,"native_gate_calls":0,"model_calls":0}
    h.write_new(out.with_name("NATIVE_PREPARATION.json"),summary)
    print(h.encoded(summary).decode(),end="")

if __name__=="__main__":main()
