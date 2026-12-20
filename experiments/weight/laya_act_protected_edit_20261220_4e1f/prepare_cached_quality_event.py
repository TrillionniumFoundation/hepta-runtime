#!/usr/bin/env python3
"""Prepare pinned transport files, without native execution or remote writes."""
import argparse
import json
from pathlib import Path
import zipfile
import cached_quality_consumer as c

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fixture-directory",type=Path,required=True)
    ap.add_argument("--native-freeze",type=Path,required=True)
    ap.add_argument("--native-result",type=Path,required=True)
    ap.add_argument("--remote-root",type=Path,required=True)
    ap.add_argument("--output-directory",type=Path,required=True)
    args=ap.parse_args()
    here=Path(__file__).absolute().parent
    h=c.load_helper({"path":str(here/"native_act_transaction.py"),"sha256":c.HELPER_SHA})
    native=h.decoded(h.regular(args.native_freeze.absolute(),65536))
    old_result=h.decoded(h.regular(args.native_result.absolute(),65536))
    h.need(old_result["status"]=="PASSED" and old_result["owner_calls"]==4, "completed previous four-call event")
    source=h.regular(args.fixture_directory.absolute()/"source.safetensors",16384)
    candidate=h.regular(args.fixture_directory.absolute()/"protected.safetensors",16384)
    localpins=h.decoded(h.regular(args.fixture_directory.absolute()/"LOCAL_CACHE_PINS.private.json",65536))
    cache=c.verify_cache(h,{"cache":localpins},source,candidate)
    _,factors=c.candidate_plan(h,source,candidate)
    root=args.remote_root
    h.need(root.is_absolute(),"absolute remote root")
    p={"schema":"hepta.act.cached-quality-consumer.protocol.v1",
       "consumer_sha256":h.sha(h.regular(here/"cached_quality_consumer.py",262144)),
       "helper":{"path":str(root/"native_act_transaction.py"),"sha256":c.HELPER_SHA},
       **{k:native["pins"][k] for k in ("owner","owner_qualification","profile","kernel","source")},
       "candidate":{"path":str(root/"actual_protected_F32.safetensors"),"sha256":c.CANDIDATE_SHA},
       "cache":{name:{"path":str(root/"protected-quality-cache-v1"/name),"sha256":pin["sha256"]} for name,pin in localpins.items()},
       "maximum_owner_calls":2,"per_call_timeout_seconds":20,"total_soft_seconds":90,
       "allowed_output_parent":str(root),"output_directory":str(root/"actual-protected-quality-reject-v1"),
       "scope":"RETROSPECTIVE_EXPOSED_ORIGINAL_TORCH_CACHE_NO_NEW_MODEL_OR_NORM_COMPUTATION",
       "policy":"STRICT_COST_IMPROVEMENT_AND_WORD_PROTECTION_AND_ORIGINAL_FULL_BUDGET",
       "positive_branch":"ISOLATED_ARTIFACT_RETENTION_ONLY_NO_PROMOTION",
       "negative_branch":"ORIGINAL_OWNER_RESTORE_USING_RETURNED_ARTIFACT_ID",
       "prior_four_call_event":{"RESULT_sha256":h.sha(args.native_result.read_bytes()),
          "FROZEN_sha256":h.sha(args.native_freeze.read_bytes()),"owner_calls":4,
          "candidate_sha256":old_result["candidate_sha256"],"output_directory":str(root/"actual-transaction")}}
    h.need(p["source"]["sha256"]==c.SOURCE_SHA and old_result["owner_sha256"]==p["owner"]["sha256"],"old/new owner binding")
    for key in ("owner","owner_qualification","profile","kernel","source"):
        h.need(Path(p[key]["path"]).is_relative_to(root),"existing owner root")
    p["identity"]=c.identity(h,p,factors)
    out=args.output_directory.absolute();out.mkdir(mode=0o700,exist_ok=False)
    protocol=h.encoded(p)
    h.write_new(out/"ACT_CACHED_QUALITY_PROTOCOL.json",protocol)
    files={"cached_quality_consumer.py":h.regular(here/"cached_quality_consumer.py",262144),
           "ACT_CACHED_QUALITY_PROTOCOL.json":protocol}
    for name,pin in localpins.items():files["protected-quality-cache-v1/"+name]=h.pinned(pin,2*1024*1024)
    archive=out/"STAGING.private.zip"
    with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for name,raw in sorted(files.items()):
            info=zipfile.ZipInfo(name,date_time=(2026,12,20,0,0,0));info.external_attr=0o100600<<16
            info.compress_type=zipfile.ZIP_DEFLATED;z.writestr(info,raw)
    manifest={"schema":"hepta.act.cached-quality-staging.v1","protocol_sha256":h.sha(protocol),
              "consumer_sha256":p["consumer_sha256"],"remote_root":str(root),
              "files":{name:{"bytes":len(raw),"sha256":h.sha(raw)} for name,raw in sorted(files.items())},
              "archive":{"bytes":archive.stat().st_size,"sha256":h.sha(archive.read_bytes())},
              "prepared_only":True,"native_calls":0,"new_model_calls":0,"cache":c.cache_receipt(cache),"factors":factors}
    h.write_new(out/"STAGING_MANIFEST.private.json",manifest)
    print(json.dumps({k:v for k,v in manifest.items() if k not in ("files","factors","cache")},sort_keys=True))

if __name__=="__main__":main()
