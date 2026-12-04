"""Bind the current ledger to reviewed F16/D16/R8 and retain original outcomes."""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import re
from pathlib import Path

ROOT = Path(__file__).parent
REPO = "TrillionniumFoundation/hepta-runtime"
BASE = "https://api.github.com/repos/" + REPO + "/git/blobs/"
SOURCE = "f407afdc6c19bc08ad8d87441ebac761e1fffa55"
DELIVERY = "fc526f913dc38bbeca037711df48863363449f92"
RUNTIME = "6f91f697f1025281f428267b1a871d46bc71fdec"
U17 = "779ca2d40da86b7e80e5cd73951fae31b859c6d7"


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def main():
    spec = importlib.util.spec_from_file_location("unchanged_status", ROOT / "hia_current_status.py")
    renderer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(renderer)
    prior_raw = (ROOT / "prior-input-v20.json").read_bytes()
    assert hashlib.sha1(b"blob " + str(len(prior_raw)).encode() + b"\0" + prior_raw).hexdigest() == "f89578c80350858ca702b8722fdf8d065e5dea0d"
    prior = json.loads(prior_raw)
    data = copy.deepcopy(prior)
    responses = json.loads((ROOT / "fresh-api-responses.json").read_bytes())
    data["frozen"]["repositories"] = {"Hepta": DELIVERY, "hepta-runtime": RUNTIME}
    assert data["frozen"]["artifacts"] == prior["frozen"]["artifacts"]
    assert data["frozen"]["artifacts"]["checker"] is None
    assert data["frozen"]["artifacts"]["runtime_image"] is None
    assert data["frozen"]["artifacts"]["worker_sources"] is None
    data["github_tracks"] = [
        {"repository": "Hepta", "candidate_pr": 1153,
         "run_ids": [47227855777, 47239777010, 47239777021, 47239777107]},
        {"repository": "hepta-runtime", "candidate_pr": 369,
         "run_ids": [47237870595, 47237816883, 47239181793, 47237870470]},
    ]
    for track in prior["github_tracks"]:
        old = data["retained_additional_workflow_ids"][track["repository"]]
        # Existing retained entries can be structured rows; do not rewrite them.
        for run in track["run_ids"]:
            if run not in old:
                old.append(run)
    data = renderer.refresh_github(data, fetch=lambda path: copy.deepcopy(responses[path]))
    capture = json.loads((ROOT / "snapshot-capture.json").read_bytes())
    data["observed_at"] = capture["read_started_at"]
    data["github_snapshot_capture"] = capture
    assert all(v["complete"] for v in data["github_snapshot"].values())
    assert all(data["github_snapshot"][r]["candidate_head"] == c
               for r, c in data["frozen"]["repositories"].items())
    prior_record = {
        "published_commit": "b6b85f54a893ab04c19583f9aff4198702b1dd2c",
        "git_blob": "f89578c80350858ca702b8722fdf8d065e5dea0d",
        "input_bytes": len(prior_raw), "input_sha256": hashlib.sha256(prior_raw).hexdigest(),
        "url": "https://github.com/" + REPO + "/blob/b6b85f54a893ab04c19583f9aff4198702b1dd2c/docs/HIA_CURRENT_STATUS_INPUT.json",
        "scope": "Complete prior D93/R7 baseline and all component observations, retained without transferring a PASS to F16/D16/R8.",
    }
    data["retained_prior_ledgers"].append(prior_record)
    data["retained_status_commits"].append({"commit": prior_record["published_commit"],
        "input_git_blob": prior_record["git_blob"], "input_bytes": len(prior_raw),
        "input_sha256": prior_record["input_sha256"], "observed_at": prior["observed_at"]})
    data["corrections"].append({"corrected_commit": prior_record["published_commit"],
        "input_sha256": prior_record["input_sha256"], "observed_at": data["observed_at"],
        "object": "Bind the explicit F16/D16/R8 candidate and preserve mixed original cold outcomes",
        "reason": "Move the status baseline from D93/R7 to the independently read F16/D16/R8 tuple. The source-derived delivery now has its own isolated draft PR1153 and Runtime remains PR369. All32 gate identities and original budgets are unchanged. Keep actual native180 failures, scoped original successes, current-job cancellation labels and unknown installed-image identity explicit. Do not relabel the live Worker/backend source identities as loaded machine-image digests."})

    by_id = {g["id"]: g for g in data["gates"]}
    def observe(name, conclusion, detail, evidence=None, digest=None, elapsed=None):
        gate = by_id[name]
        gate["retained_previous_observation"] = copy.deepcopy(next(g for g in prior["gates"] if g["id"] == name))
        gate.update(conclusion=conclusion, complete=False, frozen_sha256=None,
                    detail=detail, elapsed_seconds=elapsed)
        if evidence is not None:
            gate["evidence"] = evidence
        if digest is not None:
            gate["evidence_sha256"] = digest

    observe("source_bindings", "in_progress",
        "The explicit source/delivery/Runtime tuple is F16 f407afdc, D16 fc526f91 and R8 6f91f697. D16 is a sole child of F16 and changes exactly two generated manifests; all13 delivery files are fully read. R8 has29901files/1186144215B/canonical88062f48e2e26a08d2faf2d49457eaa20432cfed41e662027c8b101a7e7a37ef. Its original current admission has14 control groups/388 tests OK, separately from195 composition controls. The actual live catalog61325aad differs from frozenbc2f7371; checker/runtime_image/worker_sources remain explicitly unknown for the complete installed tuple. Both candidate PR heads now match the frozen repositories.",
        BASE + "5abf7e45d1646b43968f41d6ddfc8c1b00faed61", "10ea9a582471d6a5bd72b4165a1e54d88dcf86107511e1c514b1ba7d3c89a61e")
    observe("native_cold", "unknown",
        "R8 original push47237816883 has native180.001695203/180 timeout, cleanup0.033005390/3, all6 captured children terminal by PID/starttime, empty final scan and ECHILD. Outer197.699126140/360 did not time out. All1897 native source hashes and all60 plan hashes exactly match F16 verified PASS145.287909037/180. Separate R8 PR47237870595 reports success on merge9418382 whose full tree equals R8; its large original artifact is under complete readback. F17 formal and Core cold report original success, while F17 verified native cold genuinely times out180.011134421/180 with cleanup0.035724386/3. Stable complete original-domain cold closure is not claimed.",
        BASE + "5e42a488967ca0a709214d70da5c49abe30881b6", "d80573adf8e898408cfcc3978d34fdd290a48c6f00b8fc9af0c0a3ab9e341fb2")
    observe("runtime_prepare", "success",
        "R8 current47239181793 original prepare144727202737 reports SUCCESS under the unchanged900-second owner. The overall run is CANCELLED after two native partition job labels; that does not establish a prepare timeout. Original full receipts and all prepared inputs remain required for this gate's complete evidence binding.",
        "https://github.com/" + REPO + "/actions/runs/47239181793/job/144727202737")
    by_id["runtime_prepare"]["evidence_sha256"] = None
    observe("runtime_collect", "skipped",
        "The original current run's eleven native partitions have nine API successes and two API cancellations (system/execution). Their complete logs report completed native owners, uploaded artifacts and successful cleanup; exact receipts must resolve the mismatch. The collect900 owner, eight full original groups and final installation are SKIPPED in this attempt. No API label is silently rewritten and no prior component PASS is inherited.",
        "https://github.com/" + REPO + "/actions/runs/47239181793")
    by_id["runtime_collect"]["evidence_sha256"] = None
    observe("payload_state", "in_progress",
        "The combined Runtime source is now the exact frozen R8 whole tree, with195 composition controls and388 current admission controls independently retained. Complete original interface, collect, cold, default Worker and installation gates still belong to their original owners; the two cancelled labels and downstream skips prevent whole closure.",
        BASE + "5abf7e45d1646b43968f41d6ddfc8c1b00faed61", "10ea9a582471d6a5bd72b4165a1e54d88dcf86107511e1c514b1ba7d3c89a61e")
    observe("combined_interfaces", "in_progress",
        "R8 has complete source-bound admission and the common PR log reports all17 original stages and11 integration checks successful on a tree exactly equal to R8. The 1429105955-byte official artifact is being read in full before promoting those reports to complete evidence. Current's eight original full recipe groups remain skipped after partition job cancellations.",
        "https://github.com/" + REPO + "/actions/runs/47237870595")
    by_id["combined_interfaces"]["evidence_sha256"] = None
    for name in ("clean_build_install", "combined_install", "installed_source_rebuild", "public_tool_calls"):
        observe(name, "unknown",
            "The R8 common PR original log reports success on exact Runtime tree16636b86, including its post-cold release/integration stages; complete source/install/rebuild/MCP artifacts are being read. This observation is separate from the current full default Worker14/installed16 path, which remains skipped after two cancelled native partition labels, and from the older Worker publication collision. No loaded production image or full default-Worker closure is claimed.",
            "https://github.com/" + REPO + "/actions/runs/47237870595")
        by_id[name]["evidence_sha256"] = None
    observe("combined_cold", "unknown", by_id["native_cold"]["detail"],
        by_id["native_cold"]["evidence"], by_id["native_cold"]["evidence_sha256"])
    observe("process_inventory", "in_progress",
        "R8 source already contains bounded pagination and its original control evidence is retained. Actual installed process_list still reports a durable inventory source entry bound, so deployment closure is open. Candidate0602 initially failed cargo fmt and never passed its new Rust controls. Successor b3657375 removes post-lease-commit blocking cache retirement while retaining reservation charges; witnessc4ff05f3 and fixed candidate await their exact original Rust gates. A remaining post-commit deadline-check boundary is under independent review; the unchanged30-second request budget remains mandatory.",
        "https://github.com/" + REPO + "/commit/b3657375fc10fd389eac838e23f27fbfeb867ccf")
    by_id["process_inventory"]["evidence_sha256"] = None
    observe("pty_metadata", "in_progress",
        "The R8 source includes command/time/source identity fields, while the actually installed public PTY output still lacks the complete metadata contract. New source composition or a source-tree digest alone does not establish installed behavior. The final native Runtime and installed-source gates remain required.",
        BASE + "42ceb8e7d48a4cb441f3ccdc5b789c49784a10a8")
    by_id["pty_metadata"]["evidence_sha256"] = None
    observe("dispatch_read", "in_progress",
        "A real public hia_read accepted operation x230/1a23ea21298-e37d-6dbf then completed exit0. All1451 stdout bytes were read through the same operation to exact EOF; stderr is empty and the514-byte compiler profile hash matches94bfd4ff8f4710cbbcebcdbec9fc4bc509ddae5e1bf29c22f401dca129bdcc06. This proves that scoped read, not complete R8 installed routing or recovery. Full raw request/status/read and live manifest are retained.",
        BASE + "6575f993c9f19b12d0524203fa973566301503ff")
    by_id["dispatch_read"]["evidence_sha256"] = None

    new_observations = [
        {"object": "Current reviewed F16/D16/R8 tuple and separate F17 test repair",
         "detail": "Status now binds D16 fc526f913dc38bbeca037711df48863363449f92 and Runtime R8 6f91f697f1025281f428267b1a871d46bc71fdec. The source of D16 is sole parent F16 f407afdc6c19bc08ad8d87441ebac761e1fffa55. Isolated draft Hepta#1153 targets F16 and changes only two generated manifests; Runtime#369 targets R7. Full tree/payload identities remain as recorded in the source custody. F17 779ca2d40da86b7e80e5cd73951fae31b859c6d7 changes exactly one development test, preserves all11 original methods and adds2 methods/8 negatives; the native1897 sources and13 delivery artifacts are unchanged. No D17 delivery has been derived or substituted."},
        {"object": "Actual original U16 source derivation with unchanged180 plus3",
         "detail": "Original run47227855777/job144686816013 completed seven stages/4818nodes, native109.484657909/180 and cleanup0.009320934/3. All13 delivery files,1897 native source files and1902 export bindings were read in full. D16 changes only bootstrap manifest2ba6743c40577ce97aa5dfa0c5dec8401c22792c and frontend manifest199bc49d44e8edd4c231b41957d25987b7b9c255; the other11 delivery files equal F16. Root report0442eb42a5893a153ffb618978896633e8aceb18 does not claim full native delivery or installation qualification."},
        {"object": "R8 complete source admission and exact original current controls",
         "detail": "Original artifact15790383387 is21654B/9117f3cdc61ccf8e82a8fbb569d1f505d03615610f75c8268930ebcdb8e5fcec. All30 members/73030 decoded bytes and14 control stderr streams are retained in full; their original totals are29/64/12/35/8/33/27/33/24/26/21/29/12/35, total388, each terminal OK. This is separate from the prior195 composition controls81.370890030/300. Admission10404B/49635dfa089afc004d4bf537be67033db0f795e537033e9ffb06cc73d15d9911 and selection4311B/261b3fb00292285e65c44ab3a756d4d8a8421b2fab6848ea37fa9c868f6ff571 retain ADMITTED_NOT_QUALIFIED and SELECTED_NOT_QUALIFIED. Full root custody commitafd4088fa6edd015ad04506f23983de274777863 includes the complete1589185-byte observer log and reversible capsules."},
        {"object": "Independent original R8 push cold failure classification",
         "detail": by_id["native_cold"]["detail"] + " The full original321628213-byte ZIP SHA0be88f3c8909c0a5fbab96811651feea9da8419a987754c9f68e287fe0510c1a has2237members/1356623093 decoded bytes. Root independently decoded and verified80 complete retained members/11186259B, including the9632990-byte trace. All6 child identities have terminal events. The35journals/32archives are presence observations; their complete node counts are not claimed by this reader. CPU/pressure causation is not established."},
        {"object": "F17 original formal success and distinct verified cold timeout",
         "detail": "Formal47239777021/job144728132884 completed60 cold phases with B1/B2/B3 allacb6478d1a466d17210611c5fcbbd5aeec3109b0813e917f0bb5c8419f3c33a9,87 tests/22.378s and3 loaded-qualification cases/5.607231844s. Root read the complete58071-byte log SHA976876c5bba088d13e62412d3138c00e7c75a073e656beb65d93955ec6eaa6e6. Separate verified47239777107/job144728149542 fails original native-owner: toolchain63.471453824/180 passes, then cold180.011134421/180 times out; cleanup0.035724386/3 is complete. Full317793459B ZIP877ae16945975937873c17f61f50dfd9b0e630d9749bb319807bf8afcf305653 has2116members/1338341426decodedB. Root decoded the actual owner receipts independently. Later verification gates were not executed in this attempt; this is not F16's earlier10-minute cancellation."},
        {"object": "Actual installed identities and successful public artifact read",
         "detail": "The complete live manifest is7048B/d05cf5c78bed8da1cb9486f307097e4a2303780dd76da1c7ee44bafbee08969c. It reports catalog61325aadc2fa6740c84037227c9410f5e299267d908cfbbd0be6b05eedfbfbf8, backend929d12c5e99c8df5cc8c138aad7e9d527560b31dd8953126beec0a2920f0febe and Worker7f767953145e722f4cf62cbb4e3617fa2f9b388f3940ad926b5bb9a7309ae642. Reviewed candidate source defines Worker identity over an installed source manifest and backend identity over implementation inputs; neither is directly a loaded ELF digest. That source definition does not prove its version is installed. Actual x230 hia_read operation completed1451 stdout bytes/f00f3797b97386ea822a50c2d7e0dd4a333c0f256eec8b8b930abec11943d276, exit0 and exact EOF. Entire packet279983B is Git6575f993c9f19b12d0524203fa973566301503ff, custody8bb00cb735c52b1a7d83ebc32f43d56c91aa1f69."},
        {"object": "Original Source48 VM timeout has a concrete progress frontier",
         "detail": "F16 Source48 executed all3 methods:00 PASS,01 FAIL,02 PASS. Method01 exhausted its unchanged1800-second complete owner; the derived7574 independent VM lane had1696.367245082 seconds remaining and used1696.395289851 before termination. It completed6453/7574 cases and entered derived.base.lease-check.outer1.event29.SystemExit. Cleanup0.023711909/5 is complete. The two full original derived lanes and original248 VM lane ran first. This remains a pure independent development-VM performance task; the blocked native-alias experiment is not restarted or substituted."},
        {"object": "Pending metadata fix and unchanged platform blocks",
         "detail": "The0602 candidate failed original cargo fmt before its19 Rust gates;9 new controls are not inherited as PASS. Candidateb3657375 and witnessc4ff05f3 retain exact original scope for a post-lease-commit cache-lock regression. The proposed nonblocking retirement retains charges while busy and retires after last active Arc; actual original CI has been prepared under deliveryaa2debf13ad85b3751b76ff7eb1bec91523b5bcc and has not yet been read as passed. An independent review also requires a correct post-commit deadline boundary. The prior platform-rejected43-case Worker experiment and dynamic write-domain audit remain NOT_RUN/OPEN. No alternative execution route is used for them."},
    ]
    new_observations.insert(0, {
        "object": "F17 original cold-construction assertion gate actually passed",
        "detail": "Fresh complete original Core source job144728129484 API evidence records step10, Original cold construction and added qualification helper controls, completed SUCCESS on F17. This closes the original KeyError assertion regression at that same-domain gate. The exact original job remains in progress and its later gates are not inherited as passed; the complete terminal unittest stream will be retained when available. The previously completed13 local tests are distinct evidence."
    })
    new_observations.append({
        "object": "Metadata delivery rejected before Rust execution; post-commit deadline review continues",
        "detail": "The dedicated metadata deliveryaa2debf13ad85b3751b76ff7eb1bec91523b5bcc received run47245243546 FAILURE with no jobs. That is a workflow admission failure, not a passing or running Rust test. The proposed b365 nonblocking cleanup still permits an outer deadline error after lease publication; a shared monotone invalidation fence is being designed for both consumed validation and first-page publication. Production30 seconds and original Rust commands remain unchanged; no successor control is recorded as passed."
    })
    data["observations"] = new_observations + data["observations"]
    extra_pins_path = ROOT / "new-evidence-pins.json"
    if extra_pins_path.exists():
        extra_pins = json.loads(extra_pins_path.read_bytes())
        assert all({"repo", "path", "git_blob", "bytes", "sha256"} <= set(row) for row in extra_pins)
        data["new_complete_report_pins"].extend(extra_pins)
    assert [g["id"] for g in data["gates"]] == [g["id"] for g in prior["gates"]]
    for old, new in zip(prior["gates"], data["gates"]):
        for field in ("original_budget_seconds", "effective_budget_seconds"):
            assert old.get(field) == new.get(field), (old["id"], field)
    result = renderer.assess(data)
    assert len(result["requirements"]) == 10 and not result["all_blockers_closed"]
    assert not result["identity_complete"]
    target = ROOT / "HIA_CURRENT_STATUS_INPUT.json"
    target.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    (ROOT / "HIA_CURRENT_STATUS.md").write_text(renderer.render(data, result))
    (ROOT / "HIA_CURRENT_STATUS_RESULT.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps({"observed_at": data["observed_at"], "frozen": data["frozen"],
                      "gates": len(data["gates"]), "requirements": len(result["requirements"]),
                      "all_blockers_closed": result["all_blockers_closed"],
                      "files": {p.name: pin(p.read_bytes()) for p in
                                (target, ROOT / "HIA_CURRENT_STATUS.md", ROOT / "HIA_CURRENT_STATUS_RESULT.json")}}))


if __name__ == "__main__":
    main()
