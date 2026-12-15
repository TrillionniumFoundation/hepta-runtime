"""Metadata-only exact phase request; never launches a process/provider."""
from pathlib import Path
import argparse,os
from common import need,parse,read,identity,canonical,syncdir,source_verify
from limits import RESOURCES
def main():
    p=argparse.ArgumentParser();p.add_argument("--context",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();cfg=parse(a.context.read_bytes());here=Path(__file__).resolve().parent
    need(cfg["schema"]=="fresh-holdout-request-context-v1" and cfg["phase"] in RESOURCES,"complete phase context")
    phase=cfg["phase"]
    need(cfg["source_directory"]==str(here) and Path(cfg["run_root"]).is_absolute()
         and not Path(cfg["run_root"]).exists(),"new owned run path")
    seal=identity((here/"SOURCE_SEAL.json").read_bytes());source_verify(here,seal)
    need(type(cfg["CPU"]) is int and cfg["CPU"]>=0 and type(cfg["dependency_paths"]) is list and
         all(type(x) is str and Path(x).is_absolute() for x in cfg["dependency_paths"]),"concrete CPU/dependency paths")
    py=cfg["python"];read(py["path"],{"bytes":py["bytes"],"sha256":py["sha256"]},64*1024*1024)
    need(cfg["execution_context"]["production_adoption"] is False and
         cfg["execution_context"]["kind"] in ("heptacompute-colab","heptacompute-kaggle","H-managed-preseed-fallback"),
         "existing managed route or explicit pre-seed fallback")
    if phase!="QUALIFY":need(cfg["qualification_binding"] is not None,"same-source qualification")
    if phase=="FREEZE":
        for key in ("original_model_paths","prior_report_paths","exposure_paths","original_source_paths"):
            need(cfg[key] and all(type(v) is str and Path(v).is_absolute() for v in cfg[key].values()),"complete original paths")
        need(cfg["runtime_binding"]["numerical_contract"] is not None,"actual pre-entropy runtime manifest")
    if phase in ("ENTROPY","EVALUATE"):
        need(cfg["freeze_binding"] is not None and cfg["root_review"] is not None and
             type(cfg["root_review_path"]) is str,"reviewed actual freeze")
    if phase=="EVALUATE":need(cfg["entropy_binding"] is not None,"one-seed receipt already published")
    request=dict(cfg,schema="fresh-holdout-single-phase-request-v1",limits=RESOURCES[phase],
        source_seal=seal,protocol=identity((here/"PROTOCOL_FROZEN.json").read_bytes()),
        evidence_directory=str(Path(cfg["run_root"])/"evidence"))
    b=canonical(request)+b"\n";a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open("xb") as out:out.write(b);out.flush();os.fsync(out.fileno())
    syncdir(a.output.parent)
    print(canonical({"request":identity(b),"phase":phase,"dispatches":0}).decode())
if __name__=="__main__":main()
