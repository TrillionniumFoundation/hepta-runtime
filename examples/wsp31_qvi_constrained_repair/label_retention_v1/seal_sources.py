"""Deterministic source/qualification sealing only; no solver/model imports."""
from pathlib import Path
import argparse
import json
from bindings import HERE,UPSTREAM,sha,require

SOURCES=('bindings.py','label_case.py','label_certificates.py','label_problem.py',
         'quality_gate.py','retained_baselines.py','run_label_repair.py','qualify_label.py',
         'seal_sources.py','PROTOCOL_TEMPLATE.json','QUALIFICATION_PLAN.json','GATE_AMENDMENT_V2.md')
UPSTREAM_SOURCES=('certificates.py','certificates_v2.py','full_forward.py','highs_adapter_v2.py',
    'input_binding.py','repair_problem.py','PROTOCOL_FROZEN.json',
    'vendor/OLD_PROTOCOL_FROZEN.json','vendor/profile_runtime.py','vendor/qvi_io.py')


def digest_files(root,names):
    result={}
    for name in names:
        p=root/name
        require(p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(root),'Invalid seal source')
        result[name]=sha(p.read_bytes())
    return result


def emit(name,value):
    body=(json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+'\n').encode()
    p=HERE/name
    with p.open('xb') as f:f.write(body)
    print(json.dumps(dict(name=name,bytes=len(body),sha256=sha(body)),sort_keys=True))


def main():
    ap=argparse.ArgumentParser();ap.add_argument('mode',choices=('qualification','protocol'));args=ap.parse_args()
    source=digest_files(HERE,SOURCES);upstream=digest_files(UPSTREAM,UPSTREAM_SOURCES)
    if args.mode=='qualification':
        emit('QUALIFICATION_SOURCE_SEALED.json',dict(schema='wsp31-label-qualification-source-v1',
            source_sha256=source,upstream_sha256=upstream,
            plan_sha256=sha((HERE/'QUALIFICATION_PLAN.json').read_bytes()),
            actual_model_calls_at_freeze=0,actual_solver_calls_at_freeze=0))
        return 0
    raw_seal=(HERE/'QUALIFICATION_SOURCE_SEALED.json').read_bytes();seal=json.loads(raw_seal)
    require(seal['source_sha256']==source and seal['upstream_sha256']==upstream,'Qualified source changed')
    raw_evidence=(HERE/'evidence/QUALIFICATION.json').read_bytes();evidence=json.loads(raw_evidence)
    require(evidence['source_seal_sha256']==sha(raw_seal) and evidence['passed'] is True,
            'No passing source-bound qualification')
    require(evidence['actual_highs_run_calls']==4 and evidence['actual_checkpoint_loads']==0
            and evidence['actual_oracle_calls']==0,'Qualification execution scope differs')
    protocol=json.loads((HERE/'PROTOCOL_TEMPLATE.json').read_bytes())
    protocol.update(status='FROZEN_PENDING_ROOT_DISPATCH',source_sha256=source,upstream_sha256=upstream,
        qualification_evidence_sha256={'QUALIFICATION_SOURCE_SEALED.json':sha(raw_seal),
            'evidence/QUALIFICATION.json':sha(raw_evidence)},
        actual_scientific_checkpoint_loads_at_freeze=0,actual_scientific_oracle_calls_at_freeze=0,
        actual_scientific_solver_calls_at_freeze=0)
    emit('PROTOCOL_FROZEN.json',protocol)
    return 0


if __name__=='__main__':raise SystemExit(main())
