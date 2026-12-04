#!/usr/bin/env python3
"""Independent, fail-closed readback of the bounded CLI's delivery evidence.

This module never opens authentication state, counts tokens, calls a provider,
or grants model execution. It validates original bytes produced by a future
versioned execution adapter before an MCP consumer may consider a tool call.
The frozen inspection-only CLI and control-only MCP remain unchanged.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import re

MODEL = "gpt-6.1-sol"
EFFORT = "high"
LIMIT = 125000
MAX_RECORD = 8 << 20
MAX_JOURNAL = 32 << 20
NAMESPACE = "mcp__hia_maintenance"
TOOLS = tuple("maintenance_" + name for name in
              ("describe", "read", "plan", "candidate", "probe", "check", "finish", "status"))
IDENTITY_KEYS = {
    "campaign_sha256", "cohort_sha256", "task_index", "task_id", "parent_commit",
    "public_requirement_sha256", "private_oracle_authority_sha256", "runtime_commit",
    "derived_cli_sha256", "native_evaluator_sha256", "arm", "model", "reasoning_effort",
    "token_limit", "feedback_rounds", "work_seconds", "cleanup_seconds",
}
INPUT_FIELDS = {"model", "instructions", "input", "tools", "tool_choice",
                "parallel_tool_calls", "reasoning", "text"}
DELIVERY_FIELDS = {"store", "stream", "include", "service_tier", "prompt_cache_key"}
EXTERNAL_KEYS = {"conversation", "previous_response_id", "file_id", "file_url",
                 "image_url", "audio_url", "video_url"}
EXTERNAL_TYPES = {"item_reference", "input_file", "input_image", "web_search",
                  "web_search_preview", "file_search", "code_interpreter", "computer",
                  "mcp", "tool_search"}


class Refused(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise Refused(message)


def sha(raw):
    need(type(raw) is bytes, "digest input is not exact bytes")
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def strict(raw, maximum=MAX_RECORD):
    need(type(raw) is bytes and 0 < len(raw) <= maximum, "JSON byte bound")
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out, "duplicate JSON member")
            out[key] = value
        return out
    def number(text):
        value = float(text)
        need(math.isfinite(value), "non-finite JSON number")
        return value
    def constant(_text):
        raise Refused("non-finite JSON literal")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                          parse_float=number, parse_constant=constant)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise Refused("invalid bounded JSON") from error


def same_json(left, right):
    """JSON booleans, integers and floating-point numbers are distinct authorities."""
    return encoded(left) == encoded(right)


def uint(value, limit=(1 << 64) - 1):
    need(type(value) is int and 0 <= value <= limit, "unsigned integer required")
    return value


def text(value, maximum=4096):
    need(type(value) is str and 0 < len(value.encode("utf-8")) <= maximum,
         "bounded nonempty string required")
    return value


def exact(value, keys, message):
    need(type(value) is dict and set(value) == set(keys), message)


def hexsha(value, length=64):
    need(type(value) is str and re.fullmatch("[0-9a-f]{" + str(length) + "}", value),
         "noncanonical digest")
    return value


def validate_identity(value):
    exact(value, IDENTITY_KEYS, "cell identity fields differ")
    for key in ("campaign_sha256", "cohort_sha256", "public_requirement_sha256",
                "private_oracle_authority_sha256", "derived_cli_sha256",
                "native_evaluator_sha256"):
        hexsha(value[key])
    for key in ("parent_commit", "runtime_commit"):
        hexsha(value[key], 40)
    uint(value["task_index"], 7)
    text(value["task_id"], 120)
    need(value["arm"] in ("ordinary", "ndu"), "unknown arm")
    need(value["model"] == MODEL and value["reasoning_effort"] == EFFORT,
         "frozen model changed")
    for key, expected in (("token_limit", LIMIT), ("feedback_rounds", 4),
                          ("work_seconds", 1800), ("cleanup_seconds", 3)):
        need(uint(value[key]) == expected, "frozen experiment bound changed")


def external(value):
    if type(value) is dict:
        kind = value.get("type")
        return (bool(set(value) & EXTERNAL_KEYS)
                or (type(kind) is str and kind in EXTERNAL_TYPES)
                or any(external(child) for child in value.values()))
    if type(value) is list:
        return any(external(child) for child in value)
    return False


def validate_tools(tools):
    need(type(tools) is list and len(tools) == 1, "exact single namespace required")
    namespace = tools[0]
    exact(namespace, {"type", "name", "description", "tools"}, "namespace fields differ")
    need(namespace["type"] == "namespace" and namespace["name"] == NAMESPACE
         and type(namespace["description"]) is str, "namespace identity differs")
    members = namespace["tools"]
    need(type(members) is list and len(members) == 8, "all eight schemas required")
    names = []
    for member in members:
        need(type(member) is dict and member.get("type") == "function"
             and type(member.get("parameters")) is dict, "explicit function schema required")
        need(type(member.get("name")) is str, "tool name must be a string")
        names.append(member["name"])
    need(len(set(names)) == 8 and set(names) == set(TOOLS), "tool names differ")


def count_body(original, expected_tools):
    need(type(original) is dict and set(original) <= INPUT_FIELDS | DELIVERY_FIELDS,
         "unsupported input or delivery field")
    need(type(original.get("reasoning")) is dict, "reasoning object required")
    need(original.get("model") == MODEL and original["reasoning"].get("effort") == EFFORT
         and original.get("store") is False and original.get("stream") is True
         and type(original.get("input")) is list, "original request profile differs")
    need(same_json(original.get("tools"), expected_tools), "complete frozen tool schemas differ")
    need(not external(original), "external or implicit input is forbidden")
    return {**{key: copy.deepcopy(original[key]) for key in INPUT_FIELDS if key in original},
            "truncation": "disabled"}


def observed_usage(usage, input_limit, output_limit):
    need(type(usage) is dict, "complete usage object required")
    try:
        values = (usage["input_tokens"], usage["input_tokens_details"]["cached_tokens"],
                  usage["output_tokens"], usage["output_tokens_details"]["reasoning_tokens"])
    except (KeyError, TypeError) as error:
        raise Refused("missing cached-input or reasoning-output usage") from error
    input_tokens, cached, output, reasoning = (uint(value) for value in values)
    charge = input_tokens + output + reasoning
    need(input_tokens <= input_limit and cached <= input_tokens and output <= output_limit
         and reasoning <= output and 0 < input_tokens + output
         and charge <= input_limit + 2 * output_limit, "usage exceeds original reservation")
    if "total_tokens" in usage:
        need(uint(usage["total_tokens"]) == input_tokens + output, "provider total differs")
    return {"input_tokens": input_tokens, "cached_input_tokens": cached,
            "output_tokens": output, "reasoning_output_tokens": reasoning,
            "conservative_charge": charge}


def read_budget(raw, expected_identity, expected_tools):
    """Validate the complete original Rust JSONL; no resumption is authorized."""
    validate_identity(expected_identity)
    validate_tools(expected_tools)
    need(type(raw) is bytes and 0 < len(raw) <= MAX_JOURNAL and raw.endswith(b"\n"),
         "missing, partial or oversized journal")
    state, last_elapsed, last_round, charged, held = "unclaimed", 0, 0, 0, 0
    request = reservation = None
    completed = []
    response_ids = set()
    offset = 0
    lines = raw[:-1].split(b"\n")
    for index, line in enumerate(lines):
        record = strict(line)
        exact(record, {"sequence", "elapsed_ns", "event"}, "journal record fields differ")
        need(uint(record["sequence"]) == index, "journal sequence gap/replay")
        elapsed = uint(record["elapsed_ns"], (1 << 128) - 1)
        need(last_elapsed <= elapsed <= 1800 * 1000000000, "journal clock exceeds original bound")
        last_elapsed = elapsed
        event = record["event"]
        need(type(event) is dict, "journal event object required")
        kind = event.get("kind")
        offset += len(line) + 1
        if kind == "claim":
            exact(event, {"kind", "identity"}, "claim fields differ")
            need(index == 0 and state == "unclaimed" and same_json(event["identity"], expected_identity),
                 "foreign, duplicate or late cell claim")
            state = "idle"
        elif kind == "request":
            exact(event, {"kind", "round", "original"}, "request fields differ")
            next_round = uint(event["round"], 4)
            need(state == "idle" and 1 <= next_round and last_round <= next_round <= last_round + 1,
                 "request overlaps, skips or repeats a completed round")
            count_body(event["original"], expected_tools)
            request = {"request_sequence": index, "round": next_round,
                       "original": event["original"], "request_elapsed_ns": elapsed}
            last_round, state = next_round, "counting"
        elif kind == "reserved":
            exact(event, {"kind", "count", "wire_body", "maximum_charge"}, "reservation fields differ")
            need(state == "counting", "reservation without a unique request")
            count = event["count"]
            need(type(count) is dict and count.get("object") == "response.input_tokens",
                 "missing authenticated count response")
            counted = uint(count.get("input_tokens"))
            need(counted > 0, "zero or missing input token count")
            wire = event["wire_body"]
            need(type(wire) is dict, "generation body required")
            cap = uint(wire.get("max_output_tokens"))
            need(16 <= cap, "output bound missing or too small")
            expected = {**request["original"], "max_output_tokens": cap, "truncation": "disabled"}
            need(same_json(wire, expected), "counted input changed before generation")
            held = counted + 2 * cap
            need(uint(event["maximum_charge"]) == held and charged + held <= LIMIT,
                 "reservation exceeds original all-token allowance")
            reservation = {"input_limit": counted, "output_limit": cap, "wire_body": wire,
                           "count": count, "maximum_charge": held}
            state = "reserved"
        elif kind == "completed":
            exact(event, {"kind", "response_id", "usage", "conservative_charge"}, "completion fields differ")
            need(state == "reserved", "completion without original reservation")
            response_id = text(event["response_id"], 512)
            need(response_id not in response_ids, "provider response replay")
            response_ids.add(response_id)
            usage = observed_usage(event["usage"], reservation["input_limit"], reservation["output_limit"])
            need(uint(event["conservative_charge"]) == usage["conservative_charge"],
                 "journal charge differs from complete usage")
            charged += usage["conservative_charge"]
            need(charged <= LIMIT, "cell token allowance exceeded")
            completed.append({**request, **reservation, "response_id": response_id,
                "usage": event["usage"], "observed_usage": usage, "cumulative_charge": charged,
                "completed_sequence": index, "completion_elapsed_ns": elapsed,
                "journal_prefix_bytes": offset, "journal_prefix_sha256": sha(raw[:offset])})
            held, state = 0, "idle"
        elif kind == "halted":
            exact(event, {"kind"}, "halt fields differ")
            need(state not in ("unclaimed", "halted"), "invalid or repeated halt")
            state = "halted"
        else:
            raise Refused("unknown journal event")
    return {"state": state, "charged": charged, "held": held, "held_or_charged": charged + held,
            "completed": completed, "round": last_round, "records": len(lines),
            "journal_sha256": sha(raw), "generation_admitted": False}


def sse_events(raw):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_RECORD, "response byte bound")
    try:
        value = raw.decode("utf-8")
    except UnicodeError as error:
        raise Refused("non-UTF8 response stream") from error
    need("\x00" not in value and not value.startswith("\ufeff"), "unsupported SSE encoding")
    value = value.replace("\r\n", "\n")
    need("\r" not in value and value.endswith("\n\n"), "partial SSE frame")
    result = []
    for frame in value.split("\n\n"):
        if not frame:
            continue
        data, event = [], None
        for line in frame.split("\n"):
            if not line or line.startswith(":"):
                continue
            key, colon, body = line.partition(":")
            need(bool(colon) and key in ("data", "event", "id", "retry"), "unsupported SSE field")
            if body.startswith(" "):
                body = body[1:]
            if key == "data":
                data.append(body)
            elif key == "event":
                need(event is None, "duplicate SSE event field")
                event = body
            elif key == "retry":
                need(body.isascii() and body.isdigit(), "invalid SSE retry field")
        if data:
            joined = "\n".join(data)
            result.append((event, joined))
    need(result and len(result) <= 65536, "missing or excessive SSE events")
    return result


def terminal_stream(raw, completion, expected_context):
    """Bind every executable original output_item.done to the full terminal."""
    created = terminal = None
    done_marker = False
    added, done_items = {}, {}
    for event_name, data in sse_events(raw):
        if data == "[DONE]":
            need(terminal is not None and not done_marker, "early or duplicate stream DONE")
            done_marker = True
            continue
        need(not done_marker and terminal is None, "event after terminal evidence")
        item = strict(data.encode("utf-8"))
        need(type(item) is dict and type(item.get("type")) is str, "typed SSE event required")
        kind = item["type"]
        need(event_name in (None, "", "message", kind), "SSE event/data type mismatch")
        if kind == "response.created":
            need(created is None, "duplicate response creation")
            created = item.get("response")
            need(type(created) is dict and created.get("id") == completion["response_id"]
                 and created.get("model") == MODEL and created.get("status") == "in_progress",
                 "foreign response creation")
            continue
        need(created is not None and kind.startswith("response.")
             and kind not in ("response.failed", "response.error"), "unbound or failed response event")
        if kind in ("response.output_item.added", "response.output_item.done"):
            index = uint(item.get("output_index"), 1023)
            output = item.get("item")
            need(type(output) is dict and output.get("type") in ("message", "reasoning", "function_call"),
                 "unregistered executable output kind")
            target = added if kind.endswith(".added") else done_items
            need(index not in target, "duplicate output item")
            target[index] = output
        elif kind in ("response.completed", "response.incomplete"):
            terminal = item.get("response")
            need(type(terminal) is dict and terminal.get("id") == completion["response_id"]
                 and terminal.get("model") == MODEL
                 and terminal.get("reasoning", {}).get("effort") == EFFORT
                 and terminal.get("max_output_tokens") == completion["output_limit"],
                 "terminal response identity or cap differs")
            need((kind == "response.completed" and terminal.get("status") == "completed")
                 or (kind == "response.incomplete" and terminal.get("status") == "incomplete"
                     and terminal.get("incomplete_details", {}).get("reason") == "max_output_tokens"),
                 "unsupported terminal status")
            need(same_json(terminal.get("usage"), completion["usage"]), "terminal/journal usage differs")
    need(terminal is not None, "missing terminal usage")
    outputs = terminal.get("output")
    need(type(outputs) is list and len(outputs) <= 1024
         and set(done_items) == set(range(len(outputs))), "terminal omits or adds original done output")
    need(set(added) <= set(done_items), "uncompleted added output cannot be delivered")
    permits, call_ids, item_ids, keys = [], set(), set(), set()
    for index, output in enumerate(outputs):
        need(same_json(done_items[index], output), "original streamed output differs from terminal")
        if index in added:
            initial = added[index]
            need(initial.get("type") == output.get("type") and initial.get("id") == output.get("id"),
                 "output identity changed during stream")
            if output.get("type") == "function_call":
                for field in ("name", "namespace", "call_id"):
                    need(initial.get(field) == output.get(field), "tool identity changed during stream")
                prefix = initial.get("arguments", "")
                need(type(prefix) is str and output.get("arguments", "").startswith(prefix),
                     "initial arguments disagree with complete tool call")
        if output.get("type") != "function_call":
            continue
        need(output.get("namespace") == NAMESPACE and output.get("name") in TOOLS,
             "output requests an unregistered tool")
        call_id, item_id = text(output.get("call_id"), 512), text(output.get("id"), 512)
        need(call_id not in call_ids and item_id not in item_ids, "duplicate executable item identity")
        call_ids.add(call_id); item_ids.add(item_id)
        arguments = strict(text(output.get("arguments"), 2 << 20).encode("utf-8"), 2 << 20)
        need(type(arguments) is dict, "tool arguments must be an object")
        key = arguments.get("idempotency_key")
        need(type(key) is str and re.fullmatch(r"[a-zA-Z0-9_.:-]{1,160}", key)
             and key not in keys, "duplicate or invalid tool idempotency key")
        keys.add(key)
        if output["name"] != "maintenance_describe":
            need(arguments.get("context") == expected_context, "foreign maintenance context")
        permits.append({"call_id": call_id, "item_id": item_id, "name": output["name"],
                        "arguments": arguments, "output_index": index})
    need(sum(row["name"] == "maintenance_plan" for row in permits) <= 1,
         "one response cannot consume multiple adaptive decision rounds")
    need(sum(row["name"] == "maintenance_finish" for row in permits) <= 1,
         "duplicate terminal decision")
    return terminal, permits


BUNDLE_NAMES = {"journal", "original_request", "count_request", "count_response",
                "generation_request", "generation_response", "receipt"}
RECEIPT_KEYS = {
    "schema", "identity_sha256", "original_request_sha256", "adapted_request_sha256",
    "count_request_sha256", "count_response_sha256", "generation_request_sha256",
    "generation_response_sha256", "journal_prefix_sha256", "journal_prefix_bytes",
    "request_sequence", "completed_sequence", "response_id", "observed_charge",
    "cumulative_charge", "completion_elapsed_ns",
}


def verify_delivery(bundle, expected_identity, expected_tools, expected_context):
    """Pure original-byte consumer. A PASS is not endpoint or execution qualification."""
    exact(bundle, BUNDLE_NAMES, "delivery bundle members differ")
    for name, raw in bundle.items():
        maximum = MAX_JOURNAL if name == "journal" else 65536 if name in ("receipt", "count_response") else MAX_RECORD
        need(type(raw) is bytes and 0 < len(raw) <= maximum, "bundle byte bound")
    receipt = strict(bundle["receipt"], 65536)
    exact(receipt, RECEIPT_KEYS, "delivery receipt fields differ")
    need(receipt["schema"] == "hepta.runtime.maintenance-execution-delivery.v1"
         and receipt["identity_sha256"] == sha(encoded(expected_identity)), "foreign delivery authority")
    for key in ("journal_prefix_bytes", "request_sequence", "completed_sequence",
                "observed_charge", "cumulative_charge", "completion_elapsed_ns"):
        uint(receipt[key], (1 << 128) - 1)
    budget = read_budget(bundle["journal"], expected_identity, expected_tools)
    need(budget["state"] == "idle" and budget["completed"], "incomplete/held journal cannot release tool output")
    completion = budget["completed"][-1]
    for key in ("request_sequence", "completed_sequence", "response_id", "cumulative_charge",
                "completion_elapsed_ns", "journal_prefix_bytes", "journal_prefix_sha256"):
        need(receipt[key] == completion[key], "delivery differs from original terminal journal")
    need(completion["journal_prefix_bytes"] == len(bundle["journal"])
         and receipt["observed_charge"] == completion["observed_usage"]["conservative_charge"],
         "delivery is not the latest fully charged completion")
    for name in ("original_request", "count_request", "count_response",
                 "generation_request", "generation_response"):
        need(receipt[name + "_sha256"] == sha(bundle[name]), "original wire bytes changed")
    original = strict(bundle["original_request"])
    need(type(original) is dict, "original request object required")
    adapted = {key: value for key, value in original.items() if key not in ("client_metadata", "stream_options")}
    need(same_json(adapted, completion["original"])
         and receipt["adapted_request_sha256"] == sha(encoded(adapted)),
         "adaptation changed model input or counted tools")
    need(same_json(strict(bundle["count_request"]), count_body(adapted, expected_tools))
         and same_json(strict(bundle["count_response"], 65536), completion["count"])
         and same_json(strict(bundle["generation_request"]), completion["wire_body"]),
         "count/generation exact body or response differs")
    terminal, permits = terminal_stream(bundle["generation_response"], completion, expected_context)
    for permit in permits:
        permit["permit_sha256"] = sha(encoded({"identity": expected_identity,
            "request_sequence": completion["request_sequence"], "response_id": completion["response_id"],
            "generation_response_sha256": receipt["generation_response_sha256"], "call": permit}))
    return {"schema": "hepta.runtime.maintenance-execution-delivery-readback.v1",
            "status": "PASS_ORIGINAL_BYTES_ONLY", "provider_qualification": False,
            "generation_admitted": False, "identity_sha256": receipt["identity_sha256"],
            "receipt_sha256": sha(bundle["receipt"]), "journal_sha256": sha(bundle["journal"]),
            "request_sequence": completion["request_sequence"], "response_id": terminal["id"],
            "observed_usage": completion["observed_usage"], "cumulative_charge": budget["charged"],
            "remaining_tokens": LIMIT - budget["charged"], "round": budget["round"],
            "permits": permits, "money": None}
