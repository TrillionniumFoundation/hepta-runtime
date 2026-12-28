# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Explicit frozen baseline for one static Pair8 qualification. No loading, evaluation or adoption."""
import base64
from pathlib import Path
import subprocess
import sys

PREFIX = "pair8-frozen"
COUNT = 52


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def _records(api, native, scalar, rows, pins, *, client=None):
    """Reconstruct the same requests before disconnect and after both private fixtures close."""
    require(len(rows) == (scalar.COUNT if client is not None else COUNT), "unexpected frozen baseline owner count")
    same = lambda a,b: native.same(api,a,b)
    digest = native.digest
    result = lambda i: rows[i]["response"]["result"]
    manifest = api.decode_json(result(1)["content"].encode())
    same(manifest["installation"], pins)
    p = manifest["profiles"]
    i, raw, journal = scalar.COUNT, {}, {}

    def step(tool, label=None, **args):
        nonlocal i
        if label is not None:
            args["request_key"] = PREFIX+"/"+label
        args["catalog_sha256"] = pins["catalog_sha256"]
        if client is not None:
            client.result(tool, args)
        row = rows[i]
        i += 1
        same(row["arguments"], args)
        response = row["response"]
        require(row["tool"] == tool and response["status"] == "completed" and response["request_id"] ==
                "r-"+digest(api.encoded(dict(tool=tool,arguments=args))), "changed frozen baseline request")
        if label is not None and tool != "hia_artifact":
            journal[label] = digest(api.encoded(response))
        return response["result"]

    def read(ref, name, *, prior=None, binary=False):
        if prior is None:
            page = step("hia_read",artifact=ref,max_bytes=65536)
        else:
            page = result(prior)
        same(page, dict(artifact=ref, encoding="base64" if binary else "utf8",content=page["content"],next_cursor=None))
        data = base64.b64decode(page["content"],validate=True) if binary else page["content"].encode()
        require(0 < len(data) <= 65536 and digest(data) == ref["sha256"], "different frozen baseline bytes")
        raw[name] = data
        return api.decode_json(data) if name.endswith(".json") else data

    def upload(name, data):
        response = step("hia_artifact","input-"+name,artifact_profile=p["artifact"],
                        source=dict(kind="utf8",text=data.decode()))
        ref = response["artifact"]
        same(response,dict(artifact=ref,byte_length=str(len(data)),content_admitted_as_program=False,
                           execution_authority_granted=False))
        require(ref["sha256"] == digest(data), "changed baseline input")
        return ref

    sources = {}
    for index, name in enumerate(("base","candidate")):
        ref = result(7+2*index)["candidate"]
        data = read(ref,name+".hepta",prior=12+index)
        sources[name] = upload(name,data)
    cost = upload("cost",api.encoded(dict(schema="hepta.hia.agent.cost-policy.v1",
        external_costs=dict(model_tokens=None,model_wall_ns=None,discovery_wall_ns=None),
        external_costs_complete=False,expected_invocations="0")))
    workload = upload("workload",api.encoded(dict(schema="hepta.hia.agent.workload.v1",warmup_iterations=0,
        repetitions=1,cases=[dict(function="calculate",arguments=[0,0])])))
    objective = upload("objective",api.encoded(dict(schema="hepta.hia.agent.objective.v1",metric="artifact_bytes",
        required_claims=native.CLAIMS,allow_unchanged=True,min_improvement_ratio=0.0)))
    frozen = step("hia_context","context",compiler_profile=p["compiler"],target_profile=p["target"],
        workload=workload,objective=objective,baseline_program=sources["base"],
        budget=dict(max_candidates=2,max_model_tokens=0,max_total_wall_ms=600000,max_native_wall_ms=1000,
                    max_memory_bytes="536870912",cost_policy=cost))
    ctx = frozen["context"]
    require(ctx != result(5)["context"] and ctx["sha256"] == frozen["manifest"]["sha256"]
            and frozen["context_is_execution_authority"] is frozen["resource_reservation_held"] is False,
            "baseline must be freshly frozen with no execution authority")
    programs = {}
    for name, ref in sources.items():
        admitted = step("hia_candidate","admit-"+name,context=ctx,change=dict(kind="import",format="core-json",source=ref))
        programs[name] = admitted["candidate"]
        require(programs[name]["sha256"] == ref["sha256"] and admitted["core_admitted"] is True
                and admitted["adopted"] is admitted["behavior_equivalence_proved"] is False, "wrong baseline admission")
    a, b = programs["base"], programs["candidate"]

    def verify(name, program, claims, *, base=None, subject=None):
        profile = p[scalar.NAME if subject else "validation"]
        selected = subject or dict(kind="core")
        proof = step("hia_verify",name,context=ctx,candidate=program,base_program=base,
                     validation_profile=profile,subject=selected,claims=claims)
        checks, ref = proof["checks"], proof["verification_receipt"]
        same(proof,dict(candidate=program,subject=selected,verification_receipt=ref,checks=checks,adopted=False))
        for check,claim in zip(checks,claims,strict=True):
            same(check["subject"],dict(**selected,context=ctx,candidate=program,base_program=base,
                 candidate_core_sha256=program["sha256"],base_core_sha256=base["sha256"] if base else None,
                 target_profile=p["target"]))
            require(check["claim"] == claim and check["status"] == "proved" and check["profile"] == profile
                    and check["execution_authority_granted"] is check["global_safety_proved"] is False,
                    "wrong frozen baseline proof")
        return ref,checks[-1]

    eq, behavior = verify("equivalence",b,native.CLAIMS[:2],base=a)
    admission,_ = verify("admission",a,["core_admission"])
    codegen = dict(kind="canonical",lowering_profile=p["lowering"])
    emitted = step("hia_emit","build",context=ctx,candidate=a,backend_profile=p["backend"],output_kind="shared",
                   codegen=codegen,verification_receipts=[admission])
    receipt, image = emitted["build_receipt"], emitted["native_artifact"]
    same(emitted,dict(candidate=a,backend_profile=p["backend"],target_profile=p["target"],native_artifact=image,
        build_receipt=receipt,codegen_backend="hia-direct",linker_used=True,llvm_codegen_used=False,
        external_assembler_used=False,native_execution_observed=False,adopted=False))
    refined, machine = verify("refinement",a,["lowering_refinement"],subject=dict(kind="native_artifact",
        backend_profile=p["backend"],native_artifact=image,build_receipt=receipt))
    core = read(behavior["evidence_artifact"],"equivalence.json")
    build = read(receipt,"build.json")
    obj = build["object_artifact"]
    read(obj,"worker.o",binary=True)
    read(image,"worker.so",binary=True)
    ev = read(machine["evidence_artifact"],"evidence.json")
    for check,evidence in ((behavior,core),(machine,ev)):
        same(evidence["proof_binding"],{k:v for k,v in check.items() if k not in ("evidence_artifact","assumptions_artifact")})
    require(build["candidate"] == a and build["verification_receipts"] == [admission] and build["context"] == ctx
            and build["core_sha256"] == a["sha256"] and build["native_artifact"] == image
            and build["object_sha256"] == obj["sha256"] and build["installation"] == pins,
            "different ordinary baseline build")
    require(core["status"] == "verified" and core["base_sha256"] == a["sha256"]
            and core["candidate_sha256"] == b["sha256"] and ev["outcome"] == "proved"
            and ev["deadline_met"] is True and ev["profile"] == native.ORDINARY and ev["service_profile"] == scalar.SERVICE
            and len(ev["queries"]) == 5, "different frozen proof scope")
    for j,(query,obligation) in enumerate(zip(ev["queries"],ev["validation"]["obligations"],strict=True)):
        name = query["name"]
        require(name == obligation["query_file"] == f"{j:02}-{obligation['name']}.smt2" and Path(name).name == name
                and query["sha256"] == query["artifact"]["sha256"] == obligation["query_sha256"], "wrong baseline query")
        # The first two queries are identical, including artifact references, to the earlier Worker proof.
        read(query["artifact"],name,prior=27+j if j < 2 else None)
    require(i == len(rows) == COUNT and len(journal) == 7, "extra or missing frozen baseline operation")
    binding = dict(schema="hepta.hia.pair8-frozen-baseline.v1",baseline_service_profile=scalar.SERVICE,
        ordinary_context_sha256=ctx["sha256"],ordinary_core_proof=dict(context_sha256=ctx["sha256"],
            request_sha256=rows[40]["response"]["request_id"][2:],receipt_sha256=eq["sha256"],
            claims=native.CLAIMS[:2],verification_sha256=core["verification_sha256"]),
        admission_receipt_sha256=admission["sha256"],baseline_core_sha256=a["sha256"],
        baseline_build_receipt_sha256=receipt["sha256"],baseline_refinement_receipt_sha256=refined["sha256"],
        baseline_image_sha256=image["sha256"],baseline_object_sha256=obj["sha256"],
        workload_sha256=workload["sha256"],objective_sha256=objective["sha256"],
        ordinary_journal_sha256=digest(api.encoded(journal)),baseline_machine_query_sha256=[q["sha256"] for q in ev["queries"]],
        eligibility_only=True,execution_authority=False,matched_public_abi=True,matched_frozen_inputs=True,
        specialist_candidate_core_sha256=b["sha256"])
    return raw,binding


def collect(api, native, scalar, client, pins):
    _records(api,native,scalar,client.records,pins,client=client)


def _decision(api, native, prior, binding, specialist):
    """Require both builds to cover the same frozen pair. Preserve every unresolved v1 claim."""
    subjects = prior["subject_sha256"]
    require(prior["schema"] == "hepta.hia.pair8-native-refinement.v1"
            and prior["outstanding"] == ["adoption","baseline_equivalence","future_calls","loaded_bytes"]
            and prior["evaluation_baseline_bound"] is prior["loaded_bytes_bound"] is False
            and prior["execution_authority"] is prior["deployment_authority"] is False
            and prior["release_qualified"] is prior["checked_release_available"] is False
            and prior["slot_adopted"] is prior["native_execution_observed"] is False,
            "wrong prior static boundary")
    require(subjects["base"] == binding["baseline_core_sha256"] and subjects["candidate"]
            == specialist["core_sha256"] == binding["specialist_candidate_core_sha256"]
            and subjects["image"] == specialist["native_artifact"]["sha256"] != binding["baseline_image_sha256"]
            and subjects["object"] == specialist["object_sha256"] != binding["baseline_object_sha256"]
            and specialist["context"]["sha256"] != binding["ordinary_context_sha256"]
            and binding["execution_authority"] is False and binding["eligibility_only"] is True,
            "different baseline or specialist subject")
    native.same(api,specialist["installation"],prior["installation"])
    bound = dict(binding,specialist_context_sha256=specialist["context"]["sha256"],
        specialist_build_receipt_sha256=prior["build_receipt_sha256"],specialist_image_sha256=subjects["image"],
        specialist_refinement_receipt_sha256=prior["refinement_receipt_sha256"])
    return dict(prior,schema="hepta.hia.pair8-native-refinement.v2",evaluation_baseline_bound=True,
                evaluation_performed=False,frozen_baseline=bound,outstanding=["adoption","future_calls","loaded_bytes"])


def recheck(api, custody, native, scalar, hepta, output, private, report, pins):
    require(all(report["checks"][k] is True for k in ("private_ssh_closed_before_client_build",
        "operator_package_fixture_closed","original_core_and_worker_review_required_for_static_publication",
        "restart_exact_responses_original_owners_no_new_jobs","frozen_baseline_equivalence_and_v9_worker_originals",
        "worker_v3_matches_exact_client_elf_and_query_bytes","local_pair8_native_build_receipt_and_refinement_replayed",
        "wrong_native_receipt_pins_refused")), "unclosed fixture or missing retained proof")
    from hepta import hia_safe_core as safe
    from hepta.hia_program import verify_program
    from hia_offline_pair8 import OBLIGATIONS, replay_queries
    require(Path(safe.__file__).resolve() == hepta/"hepta/hia_safe_core.py", "different baseline consumer")
    digest, same = native.digest, lambda a,b: native.same(api,a,b)
    raw,binding = _records(api,native,scalar,report["calls"],pins)
    stage = output/"frozen-baseline"
    stage.mkdir(mode=0o700)
    for name,data in raw.items():
        custody.create(stage/name,data)
    for name in ("base.hepta","candidate.hepta"):
        require(raw[name] == custody.read_original(output/"local"/name), "changed original Core snapshot")
    directory = stage/"queries"
    program = verify_program(raw["base.hepta"])
    proof = safe.validate_safe_core_artifact(program,raw["worker.o"],raw["worker.so"],
                                            profile_version=3,query_directory=directory)
    same(proof["subject"],dict(core_sha256=program.sha256,input_sha256=program.sha256,entry_symbol="calculate",
         object_sha256=digest(raw["worker.o"]),final_image_sha256=digest(raw["worker.so"]),foreign_buffer_exports=[]))
    require(program.canonical_bytes == raw["base.hepta"] and proof["ok"] is proof["complete"] is True
            and proof["validation_mode"] == "independent_supplied_bytes" and proof["status"] == "smt_validated"
            and proof["profile"] == proof["artifact_input_profile"] == native.ORDINARY
            and proof["checker"]["producer_reemission_used"] is False
            and [(r["name"],r["expected"],r["result"]) for r in proof["obligations"]]
                == [(n,a,a) for n,a in OBLIGATIONS], "ordinary baseline failed independent validation")
    same(scalar.identity(proof), scalar.identity(api.decode_json(raw["evidence.json"])["validation"]))
    for row in proof["obligations"]:
        name = row["query_file"]
        require(custody.read_original(directory/name) == raw[name], "different baseline solver input")
    answers = replay_queries(directory,[(r["name"],r["query_sha256"]) for r in proof["obligations"]])
    raw["independent-v3.json"] = api.encoded(proof)+b"\n"
    custody.create(stage/"independent-v3.json",raw["independent-v3.json"])

    prior = report["native_refinement"]["proof"]
    state = output/"native-refinement/build-state"
    original = custody.read_original(state/"artifacts"/prior["build_receipt_sha256"])
    require(digest(original) == prior["build_receipt_sha256"], "changed specialist receipt")
    decision = _decision(api,native,prior,binding,api.decode_json(original))
    artifact, operator = output/"static-publication/checked.json",output/"operator"
    review = report["worker_package"]["expected_review"]
    worker = report["static_publication"]["worker_release_evidence"]
    reviewer = report["worker_package"]["reviewers"][0]
    stdout = operator/"issued-original"/(reviewer["owner"]["id"]+".stdout")
    require(stdout.parent == operator/"issued-original" and digest(custody.read_original(stdout)) == worker["review_sha256"]
            and digest(custody.read_original(artifact)) == review["package_sha256"], "changed publication originals")
    args = [sys.executable,"-B","-E","-s","-m","hepta","--bootstrap","recheck-pair8-package",artifact,
            "--expected-sha256",review["package_sha256"],"--worker-state-root",private/"operator/worker-state",
            "--core-state-root",private/"worker-state","--worker-artifact-root",operator/"inputs",
            "--worker-review-request",operator/"issued-original/stdin.bin","--worker-review-report",stdout,
            "--expected-worker-review-sha256",worker["review_sha256"],
            "--worker-verification-key",report["calls"][10]["arguments"]["request_key"],
            "--expected-core-receipt-sha256",worker["core_verification"]["receipt_sha256"],
            "--expected-linker-sha256",report["local"]["linker_sha256"],"--recheck-native-build-root",state,
            "--expected-build-receipt-sha256",prior["build_receipt_sha256"],
            "--expected-refinement-receipt-sha256",prior["refinement_receipt_sha256"],"--baseline-request-prefix",PREFIX]
    required = dict(equivalence=binding["ordinary_core_proof"]["receipt_sha256"],
                    build=binding["baseline_build_receipt_sha256"],refinement=binding["baseline_refinement_receipt_sha256"])
    failures = dict(equivalence="different Core receipt",build="different baseline build or candidate",
                    refinement="different or unproved baseline refinement")
    env = dict(HOME=str(stage),TMPDIR=str(stage),LC_ALL="C.UTF-8",PATH=str(output/"local/empty"))
    cli = {}
    for label in ("bound",*required,"rechecked"):
        command = list(args)
        for key,pin in required.items():
            command.extend(["--expected-baseline-"+key+"-sha256","0"*64 if key == label else pin])
        proc = subprocess.run(command,cwd=hepta,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=90)
        refusal = label in failures
        require(proc.returncode == (2 if refusal else 0) and not proc.stderr and len(proc.stdout) <= 32768,
                "unexpected baseline process outcome for "+label)
        expected = (dict(ok=False,code="E_HIA_PAIR8_PACKAGE",message="E_HIA_PAIR8_PACKAGE: "+failures[label])
                    if refusal else dict(review,worker_release_evidence=worker,native_build_refinement=decision))
        same(api.decode_json(proc.stdout),expected)
        name = "wrong-"+label if refusal else label
        custody.create(stage/(name+".json"),proc.stdout)
        cli[name] = digest(proc.stdout)
    require(cli["bound"] == cli["rechecked"], "different frozen baseline replay")
    return dict(schema="hepta.runtime.pair8-frozen-baseline.v1",sha256={k:digest(v) for k,v in raw.items()},
                cli_report_sha256=cli,independent_client_results=answers,proof=decision,
                evaluation_performed=False,image_executed=False,execution_authority=False,release_qualified=False)
