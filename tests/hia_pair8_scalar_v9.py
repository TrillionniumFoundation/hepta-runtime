# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Explicit ordinary-Worker v9 review. No new command, execution or state authority."""
from pathlib import Path

COUNT = 32
NAME = "validation_scalar_v9"
SERVICE = "hia.agent.safe-core.scalar-v9-supplied-elf.x86_64.v3"


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def identity(report):
    """Exclude only wall observations that legitimately differ across independent runs."""
    rows = [{k:v for k,v in row.items() if k not in ("elapsed_seconds", "solver_timeout_ms")}
            for row in report["obligations"]]
    return {**{k:v for k,v in report.items() if k != "elapsed_seconds"}, "obligations": rows}


def _records(api, native, rows, pins, *, client=None):
    """Read the issued profile, one proof and all originals using the first 22 bound calls."""
    require(len(rows) == (native.COUNT if client is not None else COUNT), "incorrect v9 owner count")
    same = lambda a,b: native.same(api, a, b)
    result = lambda i: rows[i]["response"]["result"]
    manifest = api.decode_json(result(1)["content"].encode())
    same(manifest["installation"], pins)
    profile = manifest["profiles"][NAME]
    issued = manifest["profile_manifests"][NAME]
    same(profile, dict(id="hia-validation_scalar_v9-v1", sha256=issued["sha256"]))
    i, raw = native.COUNT, {}

    def step(tool, **arguments):
        nonlocal i
        args = dict(catalog_sha256=pins["catalog_sha256"], **arguments)
        if client is not None:
            client.result(tool, args)
        row = rows[i]
        i += 1
        same(row["arguments"], args)
        require(row["tool"] == tool and row["response"]["status"] == "completed"
                and row["response"]["request_id"] == "r-"+native.digest(api.encoded(dict(tool=tool,arguments=args))),
                "different v9 request")
        return row["response"]["result"]

    def read(ref, name):
        page = step("hia_read", artifact=ref, max_bytes=65536)
        same(page, dict(artifact=ref, content=page["content"], next_cursor=None, encoding="utf8"))
        data = page["content"].encode()
        require(len(data) <= 65536 and native.digest(data) == ref["sha256"], "incorrect v9 original")
        raw[name] = data
        return api.decode_json(data) if name.endswith(".json") else data

    selection = read(issued, "profile.json")
    require(selection["implementation"] == pins and selection["service_profile"] == SERVICE
            and selection["artifact_profile"] == native.ORDINARY and selection["claims"] == ["lowering_refinement"]
            and selection["execution_authority_granted"] is selection["evaluation_or_adoption_accepted"] is False
            and selection["default_validation_profile_changed"] is False, "unexpected v9 selection")
    candidate, ctx = result(9)["candidate"], result(5)["context"]
    subject = result(15)["subject"]
    common = dict(candidate=candidate, context=ctx, subject=subject, base_program=None, validation_profile=profile)
    verified = step("hia_verify", **common, request_key="pair8-ordinary/v9", claims=["lowering_refinement"])
    check, = verified["checks"]
    ref = verified["verification_receipt"]
    require(ref != result(15)["verification_receipt"], "v1 and v3 must be distinct")
    same(verified, dict(subject=subject, candidate=candidate, checks=[check], verification_receipt=ref, adopted=False))
    record = read(ref,"verification.json")
    same(record, dict(**common, checks=[check], installation=pins, schema="hepta.hia.agent.verification.v1",
                       candidate_core_sha256=candidate["sha256"], base_core_sha256=None))
    require(check["status"] == "proved" and check["claim"] == "lowering_refinement" and check["profile"] == profile
            and check["checker"]["method"] == native.METHOD and check["checker"]["installation"] == pins
            and check["execution_authority_granted"] is check["global_safety_proved"] is False,
            "the explicit static v9 proof is incomplete or overstated")
    same(check["subject"], result(15)["checks"][1]["subject"])
    evidence = read(check["evidence_artifact"], "evidence.json")
    assumptions = read(check["assumptions_artifact"], "assumptions.json")
    same(evidence["proof_binding"], {k:v for k,v in check.items()
                                     if k not in ("evidence_artifact", "assumptions_artifact")})
    same(assumptions, dict(schema="hepta.hia.agent.proof-assumptions.v1", assumptions_proved_here=False,
         universal_core_to_machine_refinement_proved=False,
         **{key:check[key] for key in ("assumptions","checker","profile","property","subject")}))
    require(evidence["outcome"] == "proved" and evidence["deadline_met"] is True
            and evidence["method"] == native.METHOD and evidence["service_profile"] == SERVICE
            and evidence["profile"] == native.ORDINARY, "incorrect v9 machine proof scope")
    v = evidence["validation"]
    require(v["ok"] is v["complete"] is True and v["profile"] == v["artifact_input_profile"] == native.ORDINARY
            and v["checker"]["producer_reemission_used"] is False and v["core_schema"] == "hepta.hia.program.v9"
            and len(evidence["queries"]) == len(v["obligations"]) == 5, "incorrect v9 checker or obligations")
    for i_query, (q, obligation) in enumerate(zip(evidence["queries"],v["obligations"],strict=True)):
        name = obligation["query_file"]
        require(name == f"{i_query:02}-{obligation['name']}.smt2" and Path(name).name == name
                and q["name"] == name and q["sha256"] == q["artifact"]["sha256"] == obligation["query_sha256"],
                "unexpected v9 machine query")
        read(q["artifact"], name)
    require(i == len(rows) == COUNT, "unexpected v9 operation")
    return raw, selection, check, evidence


def collect(api, native, client, pins):
    _records(api, native, client.records, pins, client=client)


def verify(api, custody, native, output, report, pins, hepta):
    require(all(report["checks"][k] is True for k in ("private_ssh_closed_before_client_build",
            "ordinary_worker_supplied_v9_elf_independent_client_proof",
            "explicit_v9_worker_profile_receipt_and_five_query_reads",
            "restart_exact_responses_original_owners_no_new_jobs")), "missing v9 admission or handoff")
    from hepta import hia_proof_contract as contract
    require(Path(contract.__file__).resolve() == hepta/"hepta/hia_proof_contract.py", "different proof consumer")
    raw, selection, check, evidence = _records(api, native, report["calls"], pins)
    same = lambda a,b: native.same(api, a, b)
    same(selection, contract.scalar_v9_profile(pins))
    same(evidence["proof_binding"], contract.proof_result(claim="lowering_refinement", status="proved",
         domain=contract.SCALAR_V9_DOMAIN, subject=check["subject"], profile=check["profile"],
         installation=pins, evidence=evidence))
    ordinary = output/"ordinary-native"

    def original(name):
        data = custody.read_original(ordinary/name)
        require(native.digest(data) == report["ordinary_native"]["sha256"][name], "changed ordinary evidence")
        return api.decode_json(data)

    independent = original("independent-v3.json")
    same(identity(evidence["validation"]), identity(independent))
    same(evidence["artifact_binding"], original("lowering_refinement.json")["artifact_binding"])
    for row in independent["obligations"]:
        name = row["query_file"]
        require(raw[name] == custody.read_original(ordinary/"queries"/name), "v9 Worker and client queries differ")
    folder = output/"worker-scalar-v9"
    folder.mkdir(mode=0o700)
    for name, data in raw.items():
        custody.create(folder/name, data)
    return dict(schema="hepta.runtime.worker-scalar-v9.v1", service_profile=SERVICE, status="proved",
                sha256={name:native.digest(data) for name,data in raw.items()}, subject=independent["subject"],
                original_build_receipt_sha256=check["subject"]["build_receipt"]["sha256"],
                matching_independent_client_queries=5, default_lowering_refinement="unsupported",
                image_executed=False, deployment_authority=False, execution_authority=False, release_qualified=False)
