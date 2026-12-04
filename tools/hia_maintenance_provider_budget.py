#!/usr/bin/env python3
"""Audit the frozen provider budget; never launch or authorize a provider.

The pinned official CLI has a post-usage stop, not the original full-token
in-flight bound. Observed usage is retained even when admission/qualification
is HOLD. Missing, default-zero or malformed usage is never invented as zero.
"""
from __future__ import annotations
import argparse
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("hia_maintenance_adapter", HERE / "hia_maintenance_adapter.py")
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)

OFFICIAL_SOURCE_COMMIT = "44918ea10c0f99151c6710411b4322c2f5c96bea"
OFFICIAL_ELF_SHA256 = "a96f944d1a596dbfb7fdd84f482be5c50e34b04bb371126840d873e4ebf26902"
SOURCE_BLOBS = {
    "codex-rs/core/src/rollout_budget.rs": "334e9e73a585abf1a1a0ea0cbd5840d195ec6baf",
    "codex-rs/core/src/session/rollout_budget.rs": "1ab5afb0fe50aaf5548150f4e6724ebbcbf46fdd",
    "codex-rs/core/src/session/mod.rs": "9339413b3337f6fda665d3428d94af39192ed636",
    "codex-rs/core/config.schema.json": "fb4d8740ba772fa6d5d0b00ebcf38c376f923a02",
    "codex-rs/app-server-protocol/src/protocol/v2/turn.rs": "af99b4b2e72501c50795df51481f32f11111f0a9",
    "codex-rs/app-server-protocol/src/protocol/v2/thread.rs": "367a4a64c8f22552ecb964b9af07a4b81ab097a2",
    "codex-rs/exec/src/exec_events.rs": "078a876ef488efd9b17016ad50df360eb9b6fa67",
    "codex-rs/exec/src/event_processor_with_jsonl_output.rs": "fb9325e5b9a57384440bee8cc0bd187e7edfc8bc",
}
USAGE_FIELDS = ("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_output_tokens")


def official_cli_admission():
    return {"schema": "hepta.runtime.maintenance-provider-admission.v1",
        "status": "HOLD", "provider_requests_authorized": False,
        "profile": "official-codex-0.144.1", "official_source_commit": OFFICIAL_SOURCE_COMMIT,
        "observed_official_elf_sha256": OFFICIAL_ELF_SHA256, "source_blobs": SOURCE_BLOBS,
        "model": "gpt-6.1-sol", "reasoning_effort": "high",
        "cells": 16, "tokens_per_cell": 125000, "tokens_total": 2000000,
        "decision_rounds_per_cell": 4, "cell_wall_seconds": 1800, "cleanup_seconds": 3,
        "budget_reallocation": False, "failed_attempt_replacement": False,
        "accounting": "input_tokens + output_tokens + reasoning_output_tokens; cached input is not subtracted",
        "largest_inflight_full_tokens_upper_bound": None,
        "verified_pre_request_full_token_limit": False,
        "official_rollout_stop_is_post_usage": True,
        "official_rollout_formula_matches_frozen_accounting": False,
        "reason": "No verified pre-request bound on full charged input plus output plus reasoning for this exact official CLI profile",
        "model_requests_started_by_this_audit": 0, "money": None,
        "real_model_comparison_qualified": False}


def observe_exec_jsonl(raw):
    """Read actual fresh-thread JSONL without summing cumulative snapshots.

    This is evidence accounting only. Even complete below-limit observed usage
    cannot authorize a request retroactively or establish an in-flight bound.
    The official JSONL processor may default all four fields to zero when no
    usage update was received, so that value remains ambiguous here.
    """
    a.require(type(raw) is bytes and len(raw) <= 64 << 20, "bounded raw CLI event bytes required")
    events = [a.strict_json(line) for line in raw.splitlines() if line.strip()]
    a.require(all(type(event) is dict for event in events), "CLI event must be an object")
    starts = [event for event in events if event.get("type") == "thread.started"]
    completions = [event for event in events if event.get("type") == "turn.completed"]
    failures = [event for event in events if event.get("type") in ("turn.failed", "error")]
    output = {"schema": "hepta.runtime.maintenance-observed-provider-usage.v1",
        "raw_events_sha256": a.digest(raw), "raw_events_bytes": len(raw),
        "thread_starts": len(starts), "turn_completions": len(completions),
        "failure_events": len(failures), "raw_usage_snapshots": [event.get("usage") for event in completions],
        "status": "HOLD", "usage_known": False, "conservative_observed_tokens": None,
        "full_attempt_usage_complete": False,
        "observed_tokens_within_cell_budget": None, "strict_inflight_limit_established": False,
        "provider_admitted": False, "money": None}
    if len(starts) != 1 or type(starts[0].get("thread_id")) is not str or not starts[0]["thread_id"]:
        output["reason"] = "exactly one independently fresh thread identity is required"
        return output
    output["thread_id"] = starts[0]["thread_id"]
    if not completions:
        output["reason"] = "terminal usage is absent; any in-flight spend remains unknown"
        return output
    snapshots = []
    try:
        for event in completions:
            value = event.get("usage")
            a.require(type(value) is dict and set(value) == set(USAGE_FIELDS),
                      "the original four usage fields must all be present")
            row = {name: a.uint(value[name]) for name in USAGE_FIELDS}
            a.require(row["cached_input_tokens"] <= row["input_tokens"], "cached input cannot exceed all input")
            if snapshots:
                a.require(all(row[name] >= snapshots[-1][name] for name in USAGE_FIELDS),
                          "fresh-thread cumulative usage went backwards")
            snapshots.append(row)
    except (TypeError, ValueError) as error:
        output["reason"] = str(error)
        return output
    final = snapshots[-1]
    output["final_cumulative_usage"] = final
    if not any(final.values()):
        output["reason"] = "all-zero JSONL usage can be the official default for a missing usage update"
        return output
    amount = final["input_tokens"] + final["output_tokens"] + final["reasoning_output_tokens"]
    output.update(usage_known=True, conservative_observed_tokens=amount,
                  observed_tokens_within_cell_budget=amount <= 125000,
                  observed_budget_violation=amount > 125000)
    output["reason"] = ("observed original cell budget was exceeded; retain all spend and no replacement"
                        if amount > 125000 else
                        "observed counters do not establish a pre-request full-token bound")
    if failures:
        output["reason"] += "; failure events also remain part of this original attempt"
    return output


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--events", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = official_cli_admission()
    if args.events is not None:
        result["observed_attempt"] = observe_exec_jsonl(a.ordinary(args.events, 64 << 20))
    a.save_new(args.output, result)
    print(a.encoded(result).decode())


if __name__ == "__main__":
    main()
