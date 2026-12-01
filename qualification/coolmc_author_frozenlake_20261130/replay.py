# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One frozen, public COOL-MC policy replay through unchanged author functions."""
import hashlib
import importlib.metadata
import importlib.util
import json
import math
import os
from pathlib import Path
import platform
import resource
import struct
import subprocess
import sys
import time
import traceback

START_CPU, START_WALL = time.process_time(), time.monotonic()
HERE = Path(__file__).resolve().parent
PROTOCOL = json.loads((HERE / "PROTOCOL.json").read_bytes())
AUTHOR = Path(sys.argv[1]).resolve()
OUT = Path.cwd()
resource.setrlimit(resource.RLIMIT_CPU, (60, 61))
COUNTS = {}
RESULT = {
    "schema": "hepta-coolmc-public-author-artifact-result-v1",
    "status": "STARTED",
    "protocol_sha256": hashlib.sha256((HERE / "PROTOCOL.json").read_bytes()).hexdigest(),
    "author_commit": PROTOCOL["author"]["commit"],
    "private_inputs": 0,
    "old_unknown_requests_retried": 0,
    "candidate_selection": False,
}
def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def put(name, raw):
    with (OUT / name).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
def event(name, detail=None):
    row = {"stage": name, "cpu_seconds": time.process_time() - START_CPU,
           "wall_seconds": time.monotonic() - START_WALL, "call_counts": dict(COUNTS),
           "detail": detail}
    with (OUT / "EXECUTION.jsonl").open("ab") as stream:
        stream.write(canonical(row) + b"\n")
        stream.flush()
        os.fsync(stream.fileno())
def verify_author():
    seen = {}
    for name, pin in PROTOCOL["source_pins"].items():
        path = AUTHOR / name
        if not path.is_file() or path.is_symlink():
            raise ValueError("missing/aliased original file: " + name)
        raw = path.read_bytes()
        actual = {"bytes": len(raw), "sha256": sha(raw)}
        if actual != {"bytes": pin["bytes"], "sha256": pin["sha256"]}:
            raise ValueError("changed original source: " + name)
        seen[name] = actual
    return seen
def version_profile():
    required = PROTOCOL["dependencies"]
    if platform.python_version() != required["python"]:
        raise ValueError("frozen Python version")
    versions = {name: importlib.metadata.version(name) for name in required if name != "python"}
    for name, version in versions.items():
        if version != required[name]:
            raise ValueError("dependency version: " + name)
    return {"python": platform.python_version(), "packages": versions,
            "machine": platform.machine(), "platform": platform.platform(),
            "libc": platform.libc_ver(), "byteorder": sys.byteorder}

put("STARTED.json", canonical(RESULT))
try:
    event("SOURCE_ADMISSION_STARTED")
    original_pins = verify_author()
    head = subprocess.run(["git", "-C", str(AUTHOR), "rev-parse", "HEAD"],
                          capture_output=True, check=True, timeout=10).stdout.decode().strip()
    if head != PROTOCOL["author"]["commit"]:
        raise ValueError("author checkout commit")
    RESULT["profile"] = version_profile()
    if platform.machine() != "x86_64" or sys.byteorder != "little":
        raise ValueError("frozen little-endian x86_64 replay")
    put("AUTHOR_INPUT_PINS.json", canonical(original_pins))
    import numpy as np
    import torch
    import stormpy
    torch.set_num_threads(1)
    torch.set_num_interop_threads(1)
    if torch.cuda.is_available() or torch.version.cuda is not None:
        raise ValueError("CPU-only Torch requirement")
    RESULT["torch_cpu_build"] = torch.__version__
    RESULT["torch_threads"] = [torch.get_num_threads(), torch.get_num_interop_threads()]
    RESULT["stormpy_module_version"] = str(getattr(stormpy, "__version__", "not exposed"))
    spec = importlib.util.spec_from_file_location("frozen_author_wsp_evaluate", AUTHOR / "examples/wsp_evaluate.py")
    if spec is None or spec.loader is None:
        raise ValueError("author module loader")
    evaluation = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(evaluation)
    from common.agents.weight_space_programming_agent import WeightSpaceProgrammingAgent
    from common.agents.bc_nn_agent import BCNetwork
    from common.utilities.helper import DEVICE
    if str(DEVICE) != "cpu":
        raise ValueError("author DEVICE must remain CPU")
    run = json.loads((AUTHOR / PROTOCOL["run_metadata"]).read_bytes())
    if (run["constants"] != PROTOCOL["constants"] or run["prop"] != PROTOCOL["property"]
            or run["layers"] != 1 or run["neurons"] != 16 or run["seed"] != 1
            or run["model"] != "deepseek-v4-pro:cloud"):
        raise ValueError("original selected run contract")
    best = json.loads((AUTHOR / PROTOCOL["selected_artifact"]).read_bytes())
    if best["result"] != PROTOCOL["expected"]["published_policy_query"]:
        raise ValueError("published result provenance")
    code_names = {
        evaluation.query.__code__: "author_policy_query",
        evaluation.mdp_optimum.__code__: "author_mdp_optimum",
        WeightSpaceProgrammingAgent.select_action.__code__: "author_select_action",
        BCNetwork.forward.__code__: "author_network_forward",
        WeightSpaceProgrammingAgent._chat.__code__: "forbidden_llm_chat",
        WeightSpaceProgrammingAgent.load_env.__code__: "forbidden_llm_creation",
        WeightSpaceProgrammingAgent.behavioral_cloning.__code__: "forbidden_dataset_repair",
        WeightSpaceProgrammingAgent.model_checking_learn.__code__: "forbidden_llm_repair",
        torch.autograd.backward.__code__: "forbidden_backward",
        torch.optim.Adam.step.__code__: "forbidden_optimizer_step",
    }
    def observe(frame, kind, argument):
        if kind == "call":
            name = code_names.get(frame.f_code)
            if name is not None:
                COUNTS[name] = COUNTS.get(name, 0) + 1
                if name.startswith("forbidden_"):
                    raise RuntimeError("unregistered author training/LLM call: " + name)
    sys.setprofile(observe)
    event("ORIGINAL_ENV_AND_CONSTRUCTOR_STARTED")
    env = evaluation.get_env(str(AUTHOR / PROTOCOL["prism"]), run["constants"], run["reward_flag"])
    agent = evaluation.make_agent(env, run, run["prop"])
    layers = evaluation.load_layers(str(AUTHOR / PROTOCOL["selected_artifact"]))
    agent.set_weights(layers)
    if agent.action_names != ["a0_left", "a1_down", "a2_right", "a3_up"]:
        raise ValueError("original sorted action mapping")
    expected_shapes = [((16, 1), (16,)), ((4, 16), (4,))]
    if len(layers) != 2:
        raise ValueError("two original layers")
    def words(current):
        if len(current) != 2:
            raise ValueError("complete original parameter layer set")
        answer = []
        for index, ((weight, bias), shapes) in enumerate(zip(current, expected_shapes)):
            for kind, array, shape in (("W", weight, shapes[0]), ("b", bias, shapes[1])):
                array = np.asarray(array)
                if array.shape != shape or array.dtype != np.dtype("<f4") or not np.isfinite(array).all():
                    raise ValueError("complete finite original F32 shape")
                flat = np.ascontiguousarray(array).view("<u4").reshape(-1)
                answer.append({"layer": index, "kind": kind, "shape": list(shape),
                               "words_hex": [format(int(word), "08x") for word in flat]})
        return answer
    expected_words = words(layers)
    before_words = words(agent.get_weights())
    if before_words != expected_words:
        raise ValueError("all original stored words must load exactly")
    count = sum(len(row["words_hex"]) for row in before_words)
    if count != 100:
        raise ValueError("exact100-parameter artifact")
    if any(parameter.grad is not None for parameter in agent.network.parameters()):
        raise ValueError("unexpected pre-query gradient")
    put("ORIGINAL_PARAMETER_WORDS.json", canonical(before_words))
    event("AUTHOR_POLICY_QUERY_STARTED", {"loaded_parameter_words": count, "constructor_initialization_is_not_training": True})
    q = evaluation.query(env, agent, run["constants"], run["prop"])
    event("AUTHOR_POLICY_QUERY_COMPLETED", {"query": q})
    drn = OUT / "test.drn"
    if not drn.is_file() or drn.stat().st_size > 4 * 1024 * 1024:
        raise ValueError("original induced-chain DRN output")
    drn_pin = {"bytes": drn.stat().st_size, "sha256": sha(drn.read_bytes())}
    event("AUTHOR_MDP_OPTIMUM_STARTED")
    optimum, states = evaluation.mdp_optimum(str(AUTHOR / PROTOCOL["prism"]), run["constants"], run["prop"])
    event("AUTHOR_MDP_OPTIMUM_COMPLETED", {"query": optimum, "states": states})
    sys.setprofile(None)
    after_words = words(agent.get_weights())
    put("FINAL_PARAMETER_WORDS.json", canonical(after_words))
    if before_words != after_words or verify_author() != original_pins:
        raise ValueError("source/weights changed during replay")
    if any(parameter.grad is not None for parameter in agent.network.parameters()):
        raise ValueError("unexpected gradient after replay")
    expected = PROTOCOL["expected"]
    checks = {
        "finite_policy_probability": math.isfinite(q) and 0 <= q <= 1,
        "finite_optimum_probability": math.isfinite(optimum) and 0 <= optimum <= 1,
        "same_mdp_state_count": states == expected["published_mdp_states"],
        "policy_agrees_with_published_numeric_result": abs(q - expected["published_policy_query"]) <= expected["policy_consistency_abs_tolerance"],
        "optimum_agrees_with_published_numeric_result": abs(optimum - expected["published_mdp_optimum"]) <= expected["mdp_consistency_abs_tolerance"],
        "original_paper_requirement_satisfied": q >= expected["published_threshold"],
        "policy_within_original_optimality_tolerance": abs(q - optimum) <= expected["policy_vs_recomputed_optimum_abs_tolerance"],
        "one_author_policy_query": COUNTS.get("author_policy_query") == 1,
        "one_author_optimum_query": COUNTS.get("author_mdp_optimum") == 1,
        "no_forbidden_llm_or_gradient_calls": not any(name.startswith("forbidden_") and value for name, value in COUNTS.items()),
        "original_agent_call_journal_empty": agent.calls == [],
        "actual_original_network_was_evaluated": COUNTS.get("author_network_forward", 0) > 0,
        "all100_parameter_words_preserved": before_words == after_words,
    }
    RESULT.update(status="PASS" if all(checks.values()) else "FAIL", checks=checks,
                  policy_query=q, policy_query_f64_bits=struct.pack("<d", q).hex(),
                  mdp_optimum=optimum, mdp_optimum_f64_bits=struct.pack("<d", optimum).hex(),
                  mdp_states=states, induced_chain_drn=drn_pin,
                  raw_selected_actions_observed_by_author_agent=[
                      {"state": list(state), "action_index": int(action)}
                      for state, action in sorted(agent.visited.items())],
                  parameter_words=100, raw_parameter_words_preserved=True,
                  constructor_initialization_and_adam_allocation_occurred=True,
                  gradient_training_updates=0, llm_calls=0,
                  guarantee_scope="Original public PRISM, fixed F32 policy, and numeric Storm query only. No exact-rational/real-market/transaction/fresh-population claim.")
except BaseException as error:
    sys.setprofile(None)
    RESULT.update(status="FAIL", error_type=type(error).__name__, error=str(error),
                  traceback=traceback.format_exc())
finally:
    RESULT.update(call_counts=dict(COUNTS), cpu_seconds=time.process_time() - START_CPU,
                  wall_seconds=time.monotonic() - START_WALL,
                  maxrss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    event("TERMINAL", {"status": RESULT["status"]})
    put("RESULT.json", canonical(RESULT))
    print(json.dumps(RESULT, sort_keys=True), flush=True)
raise SystemExit(0 if RESULT["status"] == "PASS" else 2)
