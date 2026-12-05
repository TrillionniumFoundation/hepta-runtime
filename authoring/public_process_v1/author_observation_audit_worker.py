#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author retained HIA lifetime for an already frozen observation audit."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE=Path(__file__).resolve().parent
SOURCE="authoring/public_process_v1/staged/public_process_observation_append_v1.hepta"
COMPOSITION="authoring/public_process_v1/staged/public_process_observation_append_v1_composition.json"
SUPPORT="authoring/public_publication_v1/source_support.py"
REFERENCES={
    SUPPORT:"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    SOURCE:"724fd7868c4087105e608bb7714c3a1a1fd40a9018131f64f231b394543263b0",
    "src/mcp/runtime/jobs.rs":"821a8be6322d641021955f6bf12511c53f7c3a9bd2941012a9e3dd36a5a43204",
}
def derive(runtime,hepta):
    captured={name:(runtime/name).read_bytes() for name in REFERENCES}
    for name,raw in captured.items():
        if hashlib.sha256(raw).hexdigest()!=REFERENCES[name]:
            raise ValueError("Retained observation audit authority differs: "+name)
    captured[COMPOSITION]=(runtime/COMPOSITION).read_bytes()
    support=ModuleType("observation_audit_worker_support")
    exec(compile(captured[SUPPORT],str(runtime/SUPPORT),"exec"),support.__dict__)
    base=json.loads(captured[COMPOSITION])
    support.require(base["source"]==support.identity(captured[SOURCE]),
                    "Complete append composition differs")
    api=support.tools(hepta)
    roots={name:base["aliases"][name] for name in ("put","utf8")}
    roots["load"]=base["aliases"]["read64"]
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,WAIT=0xffffffdf,FIRST_ERROR=0xffff0000,
        REQUEST=support.WORD("PJOAWQ01"),RESPONSE=support.WORD("PJOAWR01"),
        STATE=support.WORD("PJOAWS01"),FROZEN=support.WORD("HPOAQ001"),
        MESSAGE=support.WORD("HRCFGM01"),PREPARED_RESPONSE=support.WORD("PJOAPR01"))
    pseudo=(HERE/"observation_audit_worker.pseudo").read_bytes()
    raw,aliases,proof=support.compile_new(api,captured[SOURCE],roots,pseudo.decode(),constants,
        "runtime_public_process_observation_audit_worker_v1")
    support.require(all((runtime/name).read_bytes()==blob for name,blob in captured.items()),
                    "Retained audit authority changed during authoring")
    proof.update(schema="hepta.runtime.public-process.observation-audit-worker-author.v1",
        aliases=aliases,author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(pseudo),
        original_references={name:support.identity(blob) for name,blob in captured.items()},
        workspace_bytes=256,output_bytes=80,
        original_owner="run_observation_audit",
        original_cases=["observation_audit_releases_the_executor_but_waits_for_the_real_sync_barrier",
            "observation_audits_exceed_old_eight_worker_limit_and_survive_cancellation",
            "observation_audit_append_sync_and_panic_preserve_results_and_redact_errors"],
        caller_drop="detach reply only; retained actual append completes",
        append_resume_decision=2,worker_limit=None,public_route_qualified=False)
    return raw,support.ENCODE(proof)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();raw,proof=derive(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True))
    a.output.mkdir(parents=True)
    prefix=a.output/"public_process_observation_audit_worker_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name+"_composition.json").write_bytes(proof)
if __name__=="__main__":main()

