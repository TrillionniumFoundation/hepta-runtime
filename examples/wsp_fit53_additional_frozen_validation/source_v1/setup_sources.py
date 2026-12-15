"""One bounded setup child: unchanged pinned anonymous public source materializer."""
from pathlib import Path
import argparse,json
from common import need,save,sha,verify_sources,write
from fetch_source_bundle import materialize,public_bytes,raw_url
HERE=Path(__file__).resolve().parent

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--destination",type=Path,required=True)
    ap.add_argument("--receipt",type=Path,required=True)
    args=ap.parse_args()
    verify_sources(HERE)
    protocol=json.loads((HERE/"PROTOCOL_FROZEN.json").read_text())
    binding=protocol["source_binding"]
    receipt=materialize(protocol,binding["frozen_research_commit"],args.destination)
    extra=protocol["prior_fresh32"]
    url=raw_url(extra["repository"],extra["commit"],extra["path"])
    data=public_bytes(url)
    need(len(data)==extra["bytes"] and sha(data)==extra["sha256"],"prior32 exclusion source identity")
    write(args.destination/"prior_fresh32.json",data)
    receipt["extra_prior32_exclusions"]={"url":url,"bytes":len(data),"sha256":sha(data)}
    receipt["numerical_imports"]=0
    receipt["old_world_evaluations"]=0
    receipt["package_installations"]=0
    save(args.receipt,receipt)
if __name__=="__main__":main()
