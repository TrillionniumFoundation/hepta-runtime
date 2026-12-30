# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Collect an agent's new object in memory without a precomputed object hash."""
from hashlib import sha256


def require(ok):
    if not ok:
        raise ValueError("MCP object unavailable or inconsistent")


def assemble_bytes(rpc, arguments, expected_toolchain_sha256):
    """rpc(method, params) returns the JSON-RPC result. This never saves or executes bytes."""
    def call(name, args):
        result = rpc("tools/call", {"name": name, "arguments": args})
        require(result["isError"] is False)
        return result["structuredContent"]

    first = call("hia_inventory_assemble", arguments)
    expected = sha256(arguments["source"].encode("utf-8")).hexdigest()
    size = first["total_bytes"]
    require(first["status"] == "assembled" and first["source_sha256"] == expected
            and first["toolchain_sha256"] == expected_toolchain_sha256
            and first["mode"] == arguments["mode"] and first["target"] == "x86_64-unknown-linux-gnu"
            and first["exports"] == arguments.get("exports")
            and first["max_bytes_per_buffer"] == arguments.get("max_bytes_per_buffer")
            and first["executed"] is False and first["proof_included"] is False
            and type(size) is int and 1 <= size <= 1048576)
    metadata = {k: v for k, v in first.items() if k not in {"bytes_hex", "offset", "next_offset"}}
    request = {k: first[k] for k in ("generation", "source_sha256", "sha256")}
    page = first
    output = bytearray()
    while True:
        require(all(page[k] == v for k, v in metadata.items()) and page["offset"] == len(output))
        limit = arguments.get("length", 32768) if page is first else 32768
        count = min(size-len(output), limit)
        require(1 <= count <= 32768 and len(page["bytes_hex"]) == 2*count)
        chunk = bytes.fromhex(page["bytes_hex"])
        require(len(chunk) == count)
        output.extend(chunk)
        if len(output) == size:
            require(page["next_offset"] is None and sha256(output).hexdigest() == first["sha256"])
            return bytes(output), metadata
        require(page["next_offset"] == len(output))
        page = call("hia_inventory_read", dict(request, offset=len(output)))
