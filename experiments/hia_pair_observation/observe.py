# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Separate Rust MCP registration, default Worker discovery and local execution."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from check_hia_source_pair import PAIR, check_pair, read_pair
from sync_hia_catalog import DEPLOY_CONTRACT, RUNTIME_CATALOG
from hia_mcp_catalog import verify_native

CANDIDATE = "780d89b6dd175fb9fbec183119b9fe23742c4c0b"
REVISIONS = {
    CANDIDATE: "candidate.json",
    "13127fddfeb53bae9c595f2df8f5b1cc92237fd9": "portable.json",
    "b02a624f1e3d387968b826433644f0ba6c47061b": "arm64_caller.json",
    "ed420bcb02e64655a74f8b9b7da2a14124d73dc7": "emitter.json",
}
BINARY = ROOT / "target/debug/hepta-runtime"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def discovery(hepta, scratch, revision=CANDIDATE):
    """Use the original byte checker with a temporary candidate input tree."""
    for relative in (RUNTIME_CATALOG, DEPLOY_CONTRACT, PAIR):
        source = HERE / REVISIONS[revision] if relative == PAIR else ROOT / relative
        destination = scratch / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
    require(read_pair(scratch / PAIR)["hepta_source_sha"] == revision, "unexpected candidate")
    return check_pair(hepta, runtime_root=scratch, observe_agent_discovery=True)


def registration(hepta, pins, scratch, selected):
    """Only initialize, list and inspect local policy. No SSH destination is contacted."""
    from tools.hia_agent_native_transport import MCPStdio

    state = scratch / "state"
    host = {"platform": "linux", "ssh_target": "ssh://127.0.0.1:1", "execution_mode": "isolated",
            "remote_state_dir": str(scratch / "offline"), "allow_execute": selected,
            "allow_write": selected, "allow_job_network": False, "allow_detached_fallback": False,
            "protected_argument_substrings": ["/"], "denied_executables": ["python3"],
            "allowed_read_path_prefixes": [str(hepta), str(state), "/usr/bin/python3"],
            "allowed_write_path_prefixes": [str(state)], "allowed_cwd_prefixes": [str(hepta)]}
    config = {"state_dir": str(scratch / "controller"), "hosts": {"fixture": host}}
    if selected:
        config["hia_worker"] = {"host": "fixture", "python_executable": "/usr/bin/python3",
                                "working_directory": str(hepta), "state_root": str(state),
                                "artifact_roots": [], **pins}
    path = scratch / "config.json"
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    env = {"HOME": str(scratch), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
    with MCPStdio([str(BINARY), "mcp", "--runtime-config", str(path)], cwd=scratch,
                  env=env, timeout=60) as client:
        tools = client.list_tools()
        names = sorted(t["name"] for t in tools if t["name"].startswith("hia_"))
        if selected:
            require(len(verify_native(tools)) == 12, "Rust MCP catalog mismatch")
        else:
            require(not names, "HIA advertised without selection")
        response = client.rpc("tools/call", {"name": "effective_config", "arguments": {}})
        require(not response.get("isError"), "effective_config failed")
        policy = json.loads(response["content"][0]["text"])
        require(("hia_worker" in policy) == selected and policy["target_probe_performed"] is False,
                "unexpected policy observation")
        if selected:
            worker = policy["hia_worker"]
            require(worker["worker_probe_performed"] is False and worker["installed_identity_verified"] is False
                    and worker["registered_contract"] == "default", "unexpected Worker selection")
        return {"selected": selected, "tools": len(tools), "hia_tools": names,
                "protocol": client.initialized["protocolVersion"], "catalog_compared": selected}


def local_execution(pins, scratch):
    """Run the original scene, then verify its exact retained candidate separately."""
    from hepta.hia_agent_service import HIAAgentService
    from tools.hia_agent_native_qualification import Session, ToolClient, scripted_loop

    service = HIAAgentService(scratch)
    try:
        client = ToolClient(service.call)
        session = Session(client, prefix="candidate-local")
        require(session.manifest["installation"] == pins, "local service identity changed")
        scene = scripted_loop(session, source_format="hia-asm.v2")
        calls = len(client.records)
        program, built = scene["candidate"], scene["candidate_build"]
        claims = []
        for record in client.records:
            if record["tool"] == "hia_verify" and record["arguments"]["candidate"] == program:
                for check in record["response"]["result"]["checks"]:
                    require(check["status"] == "proved", "original candidate check failed")
                    if check["claim"] == "behavior_equivalence":
                        require(record["arguments"]["base_program"] == scene["baseline"], "baseline changed")
                    claims.append(check["claim"])
        require(sorted(claims) == ["behavior_equivalence", "core_admission", "encoding_check"],
                "original verification claims differ")
        measured = scene["measurements"]
        for role in ("baseline", "candidate"):
            native = measured["native_runs"][role]["normal"]["report"]
            require(native["complete"] and native["artifact_sha256"] == scene[role + "_build"]["native_artifact"]["sha256"]
                    and native["completed_cases"] == len(native["observations"]) == 256
                    and all(row["mismatch"] is False and row["values"] == [(x + 7) % 256]
                            for x, row in enumerate(native["observations"])), "u8 native outputs differ")
        refined = session.verify(program, claims=["lowering_refinement"], subject={
            "kind": "native_artifact", "backend_profile": session.backend,
            "native_artifact": built["native_artifact"], "build_receipt": built["build_receipt"]})
        check, = refined["checks"]
        require(check["status"] == "proved" and check["global_safety_proved"] is False
                and check["execution_authority_granted"] is False, "unexpected machine check")
        evidence = session.read_json(check["evidence_artifact"])
        binding, validation = evidence["artifact_binding"], evidence["validation"]
        require(binding["candidate_core_sha256"] == program["sha256"]
                and binding["native_artifact"] == built["native_artifact"]
                and binding["build_receipt"] == built["build_receipt"]
                and binding["final_image_sha256"] == built["native_artifact"]["sha256"]
                and validation["checker"]["producer_reemission_used"] is False
                and validation["claims"]["all_input_refinement_in_independent_model"] is True,
                "independent proof binding differs")
        return {"scope": "in_process_domain_service", "original_calls": calls,
                "additional_calls": len(client.records) - calls, "source_format": scene["source_format"],
                "original_candidate_checks": claims, "candidate_core_sha256": program["sha256"],
                "candidate_image_sha256": binding["final_image_sha256"], "native_cases_each": 256,
                "metric": measured["metric"], "baseline_value": measured["baseline_value"],
                "candidate_value": measured["candidate_value"], "outcome": measured["outcome"],
                "adopted": scene["adoption"]["current"], "stale": scene["stale_adoption"]["error"]["code"],
                "rolled_back": scene["slot_status"]["current"],
                "net_benefit_proved": scene["full_cost_ledger"]["net_optimization_benefit_proved"],
                "after_rollback": {"method": evidence["method"], "profile": evidence["profile"],
                    "solver": evidence["solver"]["version"], "claim": check["claim"], "status": check["status"],
                    "queries": {r["name"]: r["result"] for r in validation["obligations"]}}}
    finally:
        service.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", choices=tuple(REVISIONS), default=CANDIDATE)
    parser.add_argument("--hepta-root", type=Path, required=True)
    parser.add_argument("--expected-binary-sha256", required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode, "run with python -I -B")
    hepta = args.hepta_root.resolve(strict=True)
    original = (ROOT / PAIR).read_bytes()
    require(sha256(BINARY.read_bytes()).hexdigest() == args.expected_binary_sha256, "binary differs")
    with tempfile.TemporaryDirectory(prefix="hia-observation-") as name:
        scratch = Path(name)
        checked = discovery(hepta, scratch / "pair", args.revision)
        pins = checked["default_worker_installation"]
        sys.path.insert(0, str(hepta))
        listed = []
        for selected in (False, True):
            directory = scratch / ("selected" if selected else "disabled")
            directory.mkdir(mode=0o700)
            listed.append(registration(hepta, pins, directory, selected))
        execution = local_execution(pins, scratch / "local")
    require((ROOT / PAIR).read_bytes() == original, "default pairing changed")
    require(sha256(BINARY.read_bytes()).hexdigest() == args.expected_binary_sha256, "binary changed")
    print(json.dumps({"schema": "hepta.runtime.isolated-pair-observation.v1",
                      "default_pair_sha256": sha256(original).hexdigest(), "candidate_source": args.revision,
                      "binary_sha256": args.expected_binary_sha256, "rust_stdio_registration": listed,
                      "worker_discovery": checked, "local_execution": execution,
                      "rust_to_worker_execution_observed": False, "production_activated": False},
                     indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
