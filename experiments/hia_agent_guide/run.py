# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Standalone stdio client for one trusted installation of the static MCP experiment."""
import argparse
import asyncio
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from diagnostics import invalid_constant, unique
from guide import APP, Guide, require, sha

PINS = {
    "hia-mcp": "be1e783b05c2a5852fb4c9e0df3a049222404ca3bde0dd156a1f127cd6899741",
    "SHA256SUMS": "19c154697f1f9f947d3de3f2f656d3f6be639c89147bc3039ceb0c67dd6c15fb",
    "session/server": "23951c86b74327178042f6ef26904988e98bca888eada4066ba4cf538d0fdaa4",
    "session/bin/hia-all": APP,
}


def checked(path, digest):
    require(path.is_file() and not path.is_symlink() and sha(path.read_bytes()) == digest,
            "unexpected local component " + path.name)


def host_parser(root):
    require(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "clear host selectors")
    root = root.resolve(strict=True)
    checked(root / "hepta/hia_agent_assembly.py", "2c7c2a62ec3a118f7118bc586adc6dd53ce38c9a51f7997548a0f887c9b6f2a7")
    checked(root / "hepta/hia_diagnostics.py", "41a95831631ea04d0fc1708567a6271a3f5a37f8e52cb98eaa1a76a3b3becdee")
    sys.path.insert(0, str(root))
    from hepta.hia_agent_assembly import diagnose_assembly
    return diagnose_assembly


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid_constant)


class Client:
    """One synchronous request at a time. Every connection uses the pinned launcher."""
    def __init__(self, installation):
        self.root = installation.resolve(strict=True)
        for name, pin in PINS.items():
            checked(self.root / name, pin)
        self.runner = asyncio.Runner()
        self.count = 0

    def __enter__(self):
        self.process = self.runner.run(asyncio.create_subprocess_exec(
            str(self.root / "hia-mcp"), cwd=self.root, env={"PATH": "", "LC_ALL": "C"},
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, limit=524288))
        try:
            info = self.rpc("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                            "clientInfo": {"name": "hia-guide", "version": "1"}})
            require(info["protocolVersion"] == "2025-03-26", "MCP negotiation")
            self.runner.run(self.exchange("notifications/initialized", {}, notify=True))
            return self
        except BaseException:
            self.__exit__()
            raise

    async def exchange(self, method, params, notify=False):
        request = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notify:
            self.count += 1
            request["id"] = self.count
        raw = json.dumps(request, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
        require(len(raw) < 8388608, "MCP line limit")
        async with asyncio.timeout(140):
            self.process.stdin.write(raw + b"\n")
            await self.process.stdin.drain()
            if notify:
                return
            response = decode(await self.process.stdout.readline())
        require(response["jsonrpc"] == "2.0" and response["id"] == self.count, "unmatched RPC response")
        require("error" not in response, "server declined RPC")
        return response["result"]

    def rpc(self, method, params):
        return self.runner.run(self.exchange(method, params))

    def __exit__(self, *_):
        self.process.stdin.close()
        try:
            code = self.runner.run(asyncio.wait_for(self.process.wait(), 10))
            require(code == 0, "MCP exit status")
        except TimeoutError:
            self.process.kill()
            self.runner.run(self.process.wait())
            raise
        finally:
            self.runner.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("discover", "select", "assemble"))
    parser.add_argument("--install", type=Path, required=True)
    parser.add_argument("--hepta-root", type=Path, help="trusted optional hosted diagnostics checkout")
    parser.add_argument("--hex", action="store_true", help="include verified object hex in an assembly response")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode, "use python3 -IB")
    if args.action != "discover":
        request = sys.stdin.buffer.read(8388609)
        require(len(request) <= 8388608, "request too large")
        request = decode(request)
    hosted = host_parser(args.hepta_root) if args.hepta_root else None
    with Client(args.install) as client:
        guide = Guide(client.rpc, diagnose_assembly=hosted)
        if args.action == "discover":
            return guide.describe()
        if args.action == "select":
            return guide.select(request)
        result, data = guide.assemble(request)
        if args.hex and data is not None:
            result["bytes_hex"] = data.hex()
        return result


if __name__ == "__main__":
    try:
        result = main()
    except (ValueError, TypeError, KeyError, OSError, ImportError, RecursionError) as exc:
        result = dict(status="client_error", reason=str(exc)[:250], adoption=False)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    if result["status"] in ("client_error", "unsupported", "rejected"):
        raise SystemExit(2)
