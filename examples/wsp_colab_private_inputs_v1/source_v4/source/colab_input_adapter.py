# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Wire private byte staging into the existing verified Colab Engine.

This module receives an Engine whose factory is OfficialSDKProvider. It never
loads credentials or changes account/profile configuration. The inherited router
account flock and the original queued job are mandatory for all input operations.
"""
from pathlib import Path
from colab_input_stage import (Stage, need, read_regular, read_manifest, parse,
    digest, check_context, require_router_lease, private_dir, MAX_MANIFEST,
    MAX_STATE, remote_root)

HEADER = "# HEPTA_COLAB_PRIVATE_INPUT_V1 "

def declaration(code):
    if not code.startswith(HEADER):
        return None
    import base64
    line = code.split("\n", 1)[0][len(HEADER):]
    need(0 < len(line) <= 65536, "INPUT_CODE_HEADER_LIMIT")
    try:
        raw = base64.b64decode(line, validate=True)
    except (ValueError, TypeError):
        raise ValueError("INPUT_CODE_HEADER_ENCODING") from None
    d = parse(raw)
    need(isinstance(d, dict) and d.get("schema") == "hepta-colab-input-declaration-v1",
         "INPUT_CODE_HEADER_SCHEMA")
    need(d["remote_root"] == remote_root(d["task_id"], d["manifest_sha256"]),
         "INPUT_CODE_HEADER_ROOT")
    return d

def stage(engine, job_id, manifest_path, manifest_sha, context_path,
          context_sha, lease_fd, observe_only=False):
    raw = read_regular(context_path, MAX_MANIFEST)
    need(digest(raw) == context_sha, "INPUT_CONTEXT_HASH")
    context = parse(raw)
    require_router_lease(context, lease_fd)
    job = engine._job(job_id)
    check_context(context, job, engine.profile, manifest_sha)
    manifest_raw, manifest = read_manifest(manifest_path, manifest_sha,
                                           context["task_id"])
    d = declaration(job["code"])
    need(d is not None and d["task_id"] == context["task_id"]
         and d["manifest_sha256"] == manifest_sha
         and d["files"] == [{k: r[k] for k in ("name", "bytes", "sha256")}
                            for r in manifest["files"]],
         "INPUT_SOURCE_DECLARATION_MISMATCH")
    parent = engine.ledger.root / "private-inputs"
    if not parent.exists():
        need(not observe_only, "INPUT_STAGE_NOT_PREPARED")
        private_dir(parent, create=True)
    private_dir(parent)
    provider = engine.provider_factory(engine.profile)
    try:
        # This is the existing adapter's bounded official ContentsClient,
        # not the unbounded upstream CLI and not a manually extracted token.
        need(hasattr(provider, "contents"), "INPUT_BOUNDED_CONTENTS_REQUIRED")
        task = Stage(parent / job_id, context, manifest_raw, manifest,
                     provider.contents)
        return task.advance(observe_only=observe_only)
    finally:
        provider.close()

def require_ready(engine, job):
    d = declaration(job["code"])
    if d is None:
        return
    root = engine.ledger.root / "private-inputs" / job["job_id"]
    state = parse(read_regular(root / "STATE.json", MAX_STATE))
    need(state.get("status") == "READY_FOR_EXECUTION", "INPUT_STAGE_NOT_READY")
    c = state.get("context")
    check_context(c, job, engine.profile, d["manifest_sha256"])
    need(state.get("manifest_sha256") == d["manifest_sha256"]
         and state.get("remote_root") == d["remote_root"],
         "INPUT_STAGE_READY_IDENTITY")
    expected = {"__directory__", "OWNER.json"} | {r["name"] for r in d["files"]}
    effects = state.get("effects")
    need(isinstance(effects, dict) and set(effects) == expected
         and all(e.get("status") == "confirmed" and e.get("write_attempts") == 1
                 for e in effects.values()), "INPUT_STAGE_READY_EFFECTS")
    # The cloud guard still checks exact current bytes and its own job identity.

