# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Check ordinary Rust-routed HIA emission and the separate, explicitly selected Pair8 build."""
import base64
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

COUNT = 22
METHOD = "independent_safe_core_machine_validation"
SERVICE = "hia.agent.pair8.checked-build.x86_64.v1"
ORDINARY = "hia.safe-core.unsigned-acyclic-single-borrow-word64.supplied-elf.x86_64.v3"
CLAIMS = ["core_admission", "behavior_equivalence", "lowering_refinement"]


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def digest(data):
    return sha256(data).hexdigest()


def same(api, left, right):
    require(api.encoded(left) == api.encoded(right), "different typed native evidence")


def _ordinary(api, rows, pins, *, client=None):
    """Derive all eight requests from the original 14 terminals and check them again after cleanup."""
    require(len(rows) == (14 if client is not None else COUNT), "unexpected ordinary call count")
    result = lambda i: rows[i]["response"]["result"]
    manifest = api.decode_json(result(1)["content"].encode())
    same(api, manifest["installation"], pins)
    p = manifest["profiles"]
    context = result(5)["context"]
    candidate = result(9)["candidate"]
    core = result(10)["verification_receipt"]
    common = dict(candidate=candidate, context=context)
    i = 14

    def step(tool, **arguments):
        nonlocal i
        args = dict(catalog_sha256=pins["catalog_sha256"], **arguments)
        if client is not None:
            client.result(tool, args)
        row = rows[i]
        i += 1
        same(api, row["arguments"], args)
        key = digest(api.encoded(dict(tool=tool, arguments=args)))
        require(row["tool"] == tool and row["response"]["status"] == "completed"
                and row["response"]["request_id"] == "r-"+key, "ordinary request changed")
        return row["response"]["result"]

    def read(ref, binary=False):
        page = step("hia_read", artifact=ref, max_bytes=65536)
        same(api, page["artifact"], ref)
        require(page["next_cursor"] is None and page["encoding"] == ("base64" if binary else "utf8"),
                "incomplete ordinary artifact")
        data = base64.b64decode(page["content"], validate=True) if binary else page["content"].encode()
        require(0 < len(data) <= 65536 and digest(data) == ref["sha256"], "changed ordinary bytes")
        return data

    codegen = dict(kind="canonical", lowering_profile=p["lowering"])
    emitted = step("hia_emit", **common, request_key="pair8-ordinary/emit", backend_profile=p["backend"],
                   output_kind="shared", codegen=codegen, verification_receipts=[core])
    artifact, build = emitted["native_artifact"], emitted["build_receipt"]
    subject = dict(kind="native_artifact", backend_profile=p["backend"], native_artifact=artifact,
                   build_receipt=build)
    same(api, emitted, dict(candidate=candidate, backend_profile=p["backend"], target_profile=p["target"],
        native_artifact=artifact, build_receipt=build, codegen_backend="hia-direct", linker_used=True,
        llvm_codegen_used=False, external_assembler_used=False, native_execution_observed=False, adopted=False))
    verified = step("hia_verify", **common, request_key="pair8-ordinary/prove", subject=subject,
                    claims=["encoding_check", "lowering_refinement"], base_program=None, validation_profile=p["validation"])
    checks = verified["checks"]
    ref = verified["verification_receipt"]
    same(api, verified, dict(subject=subject, candidate=candidate, verification_receipt=ref, checks=checks, adopted=False))
    raw = {"build.json":read(build), "verification.json":read(ref)}
    record = api.decode_json(raw["build.json"])
    same(api, api.decode_json(raw["verification.json"]), dict(schema="hepta.hia.agent.verification.v1",
        **common, base_core_sha256=None, base_program=None, candidate_core_sha256=candidate["sha256"],
        subject=subject, checks=checks, installation=pins, validation_profile=p["validation"]))
    expected = dict(**common, schema="hepta.hia.agent.build.v1", core_sha256=candidate["sha256"],
        backend_profile=p["backend"], target_profile=p["target"], installation=pins, output_kind="shared",
        codegen=codegen, native_artifact=artifact, machine_plan=None, foreign_buffer_exports=[],
        verification_receipts=[core], object_sha256=record["object_artifact"]["sha256"])
    same(api, {k:record[k] for k in expected}, expected)
    raw["worker.o"] = read(record["object_artifact"], True)
    raw["worker.so"] = read(artifact, True)
    built = record["native_build"]
    require(built["ok"] is True and built["artifact_sha256"] == artifact["sha256"]
            and built["object_sha256"] == record["object_sha256"] and built["object_artifact"] == record["object_artifact"]
            and built["core_sha256"] == built["input_sha256"] == candidate["sha256"]
            and built["implementation_sha256"] == pins["backend_sha256"]
            and built["claims"]["native_execution_qualified"] is False
            and built["claims"]["backend_refinement_proved"] is False, "ordinary backend binding changed")
    for check, (name, status, method) in zip(checks, (("encoding_check","proved","complete_native_rederivation"),
                ("lowering_refinement","unsupported",METHOD)), strict=True):
        require(check["claim"] == name and check["status"] == status and check["checker"]["method"] == method
                and check["checker"]["installation"] == pins and check["profile"] == p["validation"]
                and check["execution_authority_granted"] is check["global_safety_proved"] is False,
                "ordinary verification overstated its scope")
        same(api, check["subject"], dict(**subject, **common, target_profile=p["target"],
              candidate_core_sha256=candidate["sha256"], base_program=None, base_core_sha256=None))
        raw[name+".json"] = read(check["evidence_artifact"])
        ev = api.decode_json(raw[name+".json"])
        same(api, ev["proof_binding"], {k:v for k,v in check.items() if k not in ("evidence_artifact","assumptions_artifact")})
        if name == "encoding_check":
            require(ev["method"] == method and ev["actual_sha256"] == ev["rederived_sha256"] == artifact["sha256"]
                    and ev["bytes_equal"] is ev["object_identity_equal"] is ev["no_llvm_or_external_assembler"] is True,
                    "ordinary rederivation changed")
        else:
            same(api, ev["artifact_binding"], dict(native_artifact=artifact, build_receipt=build,
                candidate_core_sha256=candidate["sha256"], input_sha256=candidate["sha256"],
                entry_symbols=["calculate"], foreign_buffer_exports=[], output_kind="shared",
                object_artifact=record["object_artifact"], object_sha256=record["object_sha256"],
                final_image_sha256=artifact["sha256"]))
            require(ev["method"] == method and ev["outcome"] == "unsupported" and ev["queries"] == []
                    and ev["validation"] is ev["solver"] is None
                    and ev["reason"] == "E_HIA_SAFE_CORE: Safe Core admits exactly one primitive function",
                    "the pinned ordinary v1 checker does not admit this v9 Core")
    require(i == len(rows) == COUNT, "extra ordinary calls")
    return raw


def collect(api, client, pins):
    _ordinary(api, client.records, pins, client=client)


def verify_ordinary(api, custody, output, report, pins, hepta):
    """Use the explicit v3 consumer on actual Worker bytes. Preserve the v1 refusal."""
    require(report["checks"]["private_ssh_closed_before_client_build"] is True, "fixture still active")
    if str(hepta) not in sys.path:
        sys.path.insert(0, str(hepta))
    from hepta import hia_safe_core as safe
    from hepta.hia_program import verify_program
    from hia_offline_pair8 import OBLIGATIONS, replay_queries
    require(Path(safe.__file__).resolve() == hepta/"hepta/hia_safe_core.py", "different v3 consumer")
    raw = _ordinary(api, report["calls"], pins)
    folder = output/"ordinary-native"
    folder.mkdir(mode=0o700)
    for name, data in raw.items():
        custody.create(folder/name, data)
    local = report["local"]["sha256"]
    core = custody.read_original(output/"local/candidate.hepta")
    checked = verify_program(core)
    obj, image = raw["worker.o"], raw["worker.so"]
    require(core == checked.canonical_bytes and digest(core) == local["candidate"]
            and digest(obj) != local["object"] and digest(image) != local["image"], "mixed backend subjects")
    directory = folder/"queries"
    proof = safe.validate_safe_core_artifact(checked, obj, image, profile_version=3, query_directory=directory)
    same(api, proof["subject"], dict(core_sha256=local["candidate"], input_sha256=local["candidate"],
        entry_symbol="calculate", object_sha256=digest(obj), final_image_sha256=digest(image), foreign_buffer_exports=[]))
    require(proof["profile"] == proof["artifact_input_profile"] == ORDINARY
            and proof["ok"] is proof["complete"] is True and proof["status"] == "smt_validated"
            and proof["validation_mode"] == "independent_supplied_bytes"
            and proof["checker"]["producer_reemission_used"] is False
            and [(r["name"],r["expected"],r["result"]) for r in proof["obligations"]]
               == [(n,a,a) for n,a in OBLIGATIONS], "ordinary supplied ELF failed v3")
    answers = replay_queries(directory, [(r["name"],r["query_sha256"]) for r in proof["obligations"]])
    raw["independent-v3.json"] = api.encoded(proof)+b"\n"
    custody.create(folder/"independent-v3.json", raw["independent-v3.json"])
    return dict(schema="hepta.runtime.ordinary-native-witness.v1", sha256={k:digest(v) for k,v in raw.items()},
                core_sha256=digest(core), ordinary_encoding_check="proved", ordinary_lowering_refinement="unsupported",
                independent_client_profile=ORDINARY, independent_client_results=answers,
                image_executed=False, deployment_authority=False, release_qualified=False)


def check_result(api, review, worker, proof, pins, linker, producer, queries):
    selection = dict(profile=SERVICE, linker_sha256=linker, producer_sha256=producer,
                     package_sha256=review["package_sha256"], worker_evidence_sha256=digest(api.encoded(worker)))
    backend = digest(api.encoded(dict(ordinary=pins, selection=selection)))
    receipt_fields = ("core_receipt_sha256", "build_receipt_sha256", "refinement_receipt_sha256")
    refs = {k:proof[k] for k in receipt_fields}
    require(len(set(refs.values())) == 3 and all(len(v) == 64 and bytes.fromhex(v).hex() == v
            for v in refs.values()), "different native receipt identities required")
    same(api, proof, dict(schema="hepta.hia.pair8-native-refinement.v1", profile=SERVICE, method=METHOD,
        installation=dict(pins, backend_sha256=backend), selection=selection, subject_sha256=review["subject_sha256"],
        **refs, required_claims_checked=CLAIMS, machine_query_sha256=queries,
        checked_release_profile="hia-checked-release-v1", checked_release_available=False,
        outstanding=["adoption","baseline_equivalence","future_calls","loaded_bytes"],
        native_build_receipt_checked=True, evaluation_baseline_bound=False, loaded_bytes_bound=False,
        native_execution_observed=False, slot_adopted=False, execution_authority=False, deployment_authority=False,
        release_qualified=False))


def issue_and_recheck(api, custody, hepta, output, private, report, pins):
    """Only the private operator CLI has the dedicated Pair8 build profile. No Runtime calls here."""
    require(all(report["checks"][k] is True for k in ("private_ssh_closed_before_client_build",
            "operator_package_fixture_closed","original_core_and_worker_review_required_for_static_publication",
            "ordinary_worker_supplied_v9_elf_independent_client_proof")), "prior qualification incomplete")
    from hepta.hia_pair8_checked import _producer_identity
    stage, operator = output/"native-refinement", output/"operator"
    stage.mkdir(mode=0o700)
    state = stage/"build-state"
    artifact = output/"static-publication/checked.json"
    link = report["local"]["linker_sha256"]
    review = report["worker_package"]["expected_review"]
    worker = report["static_publication"]["worker_release_evidence"]
    original = report["worker_package"]["reviewers"][0]
    stdout = operator/"issued-original"/(original["owner"]["id"]+".stdout")
    require(stdout.parent == operator/"issued-original" and digest(custody.read_original(stdout)) == worker["review_sha256"]
            and digest(custody.read_original(artifact)) == review["package_sha256"], "changed publication originals")
    args = [sys.executable, "-B", "-E", "-s", "-m", "hepta", "--bootstrap",
            "recheck-pair8-package", artifact, "--expected-sha256", review["package_sha256"],
            "--worker-state-root", private/"operator/worker-state", "--core-state-root", private/"worker-state",
            "--worker-artifact-root", operator/"inputs", "--worker-review-request", operator/"issued-original/stdin.bin",
            "--worker-review-report", stdout, "--expected-worker-review-sha256", worker["review_sha256"],
            "--worker-verification-key", report["calls"][10]["arguments"]["request_key"],
            "--expected-core-receipt-sha256", worker["core_verification"]["receipt_sha256"],
            "--expected-linker-sha256", link]
    results = {}

    def invoke(name, *, build=None, refinement=None, refusal=False):
        options = (["--new-native-build-root", state] if build is None else [
            "--recheck-native-build-root", state, "--expected-build-receipt-sha256", build,
            "--expected-refinement-receipt-sha256", refinement])
        env = dict(HOME=str(stage), TMPDIR=str(stage), LC_ALL="C.UTF-8",
                   PATH="/usr/bin:/bin" if build is None else str(output/"local/empty"))
        proc = subprocess.run([*args, *options], cwd=hepta, env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=90)
        require(proc.returncode == (2 if refusal else 0) and not proc.stderr and len(proc.stdout) <= 16384,
                "unexpected native build process result for "+name)
        custody.create(stage/(name+".json"), proc.stdout)
        results[name] = digest(proc.stdout)
        body = api.decode_json(proc.stdout)
        if refusal:
            same(api, body, dict(ok=False, code="E_HIA_PAIR8_PACKAGE",
                 message="E_HIA_PAIR8_PACKAGE: incorrect build or native proof pin"))
            return None
        actual = body.pop("native_build_refinement")
        same(api, body, dict(review, worker_release_evidence=worker))
        check_result(api, review, worker, actual, pins, link, _producer_identity(),
                     [r["query_sha256"] for r in report["local"]["results"]])
        return actual

    issued = invoke("issued")
    build, refinement = issued["build_receipt_sha256"], issued["refinement_receipt_sha256"]
    invoke("wrong-build", build="0"*64, refinement=refinement, refusal=True)
    invoke("wrong-refinement", build=build, refinement="0"*64, refusal=True)
    same(api, issued, invoke("rechecked", build=build, refinement=refinement))
    require(results["issued"] == results["rechecked"] and
            digest(custody.read_original(artifact)) == review["package_sha256"], "changed native review result")
    return dict(schema="hepta.runtime.pair8-operator-refinement.v1", cli_report_sha256=results,
                proof=issued, operator_local_only=True, execution_authority=False, release_qualified=False)
