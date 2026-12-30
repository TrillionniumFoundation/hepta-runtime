# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit opt-in handoff to an already initialized, separate portable MCP client."""
from guide import RULES, call, require, sha

TOOLS = "7519440507ff8a4968fec7da693f26c9aedf5a65b298f757c64a5e41acffcbb5"
X64 = "856609eaee76c54f2e11013c2853db5398c25b3525ae1d5f90a3d8e0fcef71ec"
ARM = "2c8a62155e0b6ebf1a92ac7dc04b8ff128a31741de2dce1497374f27b28fe5ef"


def collect(rpc, plan, source):
    """Validate all requested objects before releasing any bytes to the caller."""
    config = RULES["portable"]
    require(plan["status"] == "separate_endpoint" and plan["tool"] == config["assemble"]
            and plan["discover"] == config["discover"], "explicit portable plan required")
    tools = rpc("tools/list", {})["tools"]
    require({t["name"] for t in tools} == {config["assemble"], config["discover"]}, "wrong endpoint")
    desc = call(rpc, config["discover"], {})
    profiles = {item["target"]: item for item in desc["profiles"]}
    require(desc["status"] == "ready" and desc["toolchain_sha256"] == TOOLS
            and set(profiles) == set(config["targets"]) and desc["max_source_bytes"] == 4096
            and desc["max_object_bytes"] == 4096 and desc["max_operations"] == 64,
            "unexpected portable profile")
    targets = [r["target"] for r in plan["targets"]]
    require(plan["targets"] == [{"target": t} for t in targets]
            and 1 <= len(targets) == len(set(targets)) <= 5 and set(targets) <= profiles.keys(),
            "invalid target list")
    require(type(source) is str and 1 <= len(source.encode()) <= 4096 and "\0" not in source, "source")
    payload = call(rpc, config["assemble"], dict(source=source, targets=plan["targets"]))
    if payload["status"] == "rejected":
        require(set(payload) == {"status", "reason", "target"}, "unexpected refusal payload")
        return payload, None
    require(payload["status"] == "assembled" and payload["toolchain_sha256"] == TOOLS
            and payload["source_sha256"] == sha(source.encode()) and payload["deployability"] == "unknown"
            and all(payload[k] is False for k in
                    ("device_verified", "linked", "execution_authorized", "executed", "proof_included")),
            "unbound portable response")
    images = {}
    metadata = {}
    for target, item in zip(targets, payload["objects"], strict=True):
        data = bytes.fromhex(item["bytes_hex"])
        require(item["target"] == target and item["object_format"] == profiles[target]["object_format"]
                and item["emitter_sha256"] == (X64 if target == RULES["target"] else ARM)
                and item["device"] is None and item["declaration"] == "unspecified"
                and 1 <= len(data) == item["size"] <= 4096 and sha(data) == item["sha256"],
                "portable object mismatch")
        images[target] = data
        metadata[target] = {key: item[key] for key in ("size", "sha256", "object_format")}
    return dict(status="assembled", source_sha256=payload["source_sha256"], objects=metadata,
                execution_authorized=False, deployability="unknown"), images
