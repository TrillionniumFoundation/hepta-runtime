# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Test the slot SDK, argument validator and response validator as isolated native modules."""
from copy import deepcopy
import ctypes
from hashlib import sha256
import json
import struct
import subprocess

from compare_slot import CATALOG, RETIRED, read, require
from wide_slot import COMMANDS, SOURCES

# Flat images are independent of linker versions. Each retained Runtime module
# is rebuilt from its original source. Current Hepta images come from native.sh.
MODULES = {
    "sdk_request": ("mcp_sdk_request", "72c86ddbac090e193aadb40370853c95dcc2d8f9a781ca8bfd798a6508cd2900"),
    "input_schema": ("mcp_input_diagnostic", "9f87066b6a6d71cfa1098e6193d4a07cf8e2ea198468d956c6313e4eb5e07c04"),
    "output_schema": ("agent_response_schema", "7e85466aade69eda178a175da278c3585a3b0403ae3b7710d37c490441e7c5dc"),
}
PROFILE_REJECTED = 4294967293


def load(runtime, hepta, commands):
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    def call(name, data):
        path = commands / name
        read(path, COMMANDS[name])
        result = subprocess.run([path], input=data, capture_output=True, timeout=20,
                                env={"LANG": "C", "PATH": ""})
        require(result.returncode == 0 and not result.stderr and result.stdout, name + " failed")
        return result.stdout

    raw = read(hepta / "experiments/hia_wide_direct/native.list",
               "f8cf254f984ac241abe9e12f7c1121a51418eccd9416b1f2c7aeb923b28497d0")
    inventory = {name: (profile, source, flat) for name, profile, source, flat, obj
                 in (row.split() for row in raw.decode().splitlines())}
    images, bindings = {}, {}
    for role, (name, expected) in MODULES.items():
        retained_name = "public_hia_slot_service_" + role + "_v1.hepta"
        retained = read(runtime / "hia/native" / retained_name, SOURCES[retained_name])
        profile, source_sha, current_sha = inventory[name]
        current = read(hepta / "examples/hia_bootstrap" / (name + ".hepta"), source_sha)
        flag = b"f" if role == "output_schema" else b"F"
        require(profile == ("ordinary" if flag == b"f" else "HBR1"), "unexpected profile")
        for label, source, digest in (("runtime", retained, expected), ("hepta", current, current_sha)):
            request = call("selector", flag + source)
            require(request == call("selector-again", flag + source)
                    and request == (b"HBR1" if flag == b"F" else b"") + source,
                    "framing mismatch")
            image = call("bounded3", request)
            if label == "hepta":
                require(image == read(commands / (name + ".raw"), digest), "current product differs")
            images[label, role] = NativeHiaJsonImage(image, digest)
            bindings[label + "_" + role] = {"source": sha256(source).hexdigest(), "flat": digest}
    return images, bindings


def invoke(image, data, role, catalog):
    output_size, scratch_size = (160, 32768) if role == "sdk_request" else (8389120, 33554432)
    guard = bytes(range(64))
    source = ctypes.create_string_buffer(data + guard)
    output = ctypes.create_string_buffer(output_size + len(guard))
    scratch = ctypes.create_string_buffer(scratch_size + len(guard))
    output[output_size:] = scratch[scratch_size:] = guard
    if role != "sdk_request":
        struct.pack_into("<Q64s", scratch, 0, 12, catalog.encode())
    returned = image._entry(source, len(data), output, output_size, scratch, scratch_size)
    require(source.raw == data + guard + b"\0" and output[output_size:] == scratch[scratch_size:] == guard,
            "native module changed input or buffer extent")
    return returned, bytes(output[:returned]) if 0 < returned <= output_size else b""


def schemas(images, arguments, result, previous):
    from hepta.hia_agent_store import wire
    packet = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
              "params": {"name": "hia_slot_status", "arguments": arguments}}
    unknown = deepcopy(packet)
    unknown["params"]["name"] = "no_such_tool"
    request = wire(packet)
    # Python supplies the framing around actual result bytes. No Rust request
    # owner, Worker journal or network is represented by this fixture.
    report = {}
    for label, catalog, other, body in (("hepta", CATALOG, RETIRED, result),
                                        ("runtime", RETIRED, CATALOG, previous)):
        def cycle(role, data, binding=catalog):
            return invoke(images[label, role], data, role, binding)

        length, sdk = cycle("sdk_request", request)
        require(length == 160 and sdk[:8] == b"HIASDK01", "invalid SDK projection")
        words = struct.unpack("<20Q", sdk)
        span = words[6]
        fragment = request[(span & 0xffffff) - 1:(span >> 24) & 0xffffff]
        require(words[1:3] == (1, 5) and words[7] == 15 and fragment == wire(arguments),
                "slot projection or argument span differs")
        size, unrecognized = cycle("sdk_request", wire(unknown))
        require(size == 160 and struct.unpack_from("<Q", unrecognized, 56)[0] == 0,
                "unknown tool incorrectly projected")
        payload = wire({**arguments, "catalog_sha256": catalog})
        no_key = wire({k: v for k, v in json.loads(payload).items() if k != "request_key"})
        envelope = {"contract_version": "hepta.hia.agent-native.v1", "status": "completed",
                    "request_id": "slot-local", "result": body}
        wrong = deepcopy(envelope)
        wrong["result"]["snapshot_is_adoption_authority"] = True
        require(cycle("input_schema", payload)[0] == 0 and cycle("output_schema", wire(envelope))[0] == 0,
                "schema rejected matching fixtures")
        size, failure = cycle("input_schema", no_key)
        require(0 < size == len(failure) and json.loads(failure)["code"] == -32602
                and "request_key" in json.loads(failure)["message"], "missing-key diagnostic differs")
        require(cycle("output_schema", wire(wrong))[0] == 1, "authority marker was accepted")
        for role, data in (("input_schema", payload), ("output_schema", wire(envelope))):
            require(cycle(role, data, other)[0] == PROFILE_REJECTED, "other catalog was accepted")
        report[label] = {"sdk_tool_ordinal": words[7], "schema_tool_ordinal": 12,
                         "sdk_arguments_preserved": True, "unknown_tool_ordinal": 0,
                         "input": 0, "missing_key": -32602, "output": 0, "authority_true": 1,
                         "other_input_catalog": PROFILE_REJECTED, "other_output_catalog": PROFILE_REJECTED}
    return report
