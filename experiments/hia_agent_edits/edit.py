# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One private local editor per stdio client. Never publish source, link or execute its output."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
MANIFEST = "8cdd480297a389ffc8f271bf59dacbcf1cdefd72c7af53e1ce3cdc1686d4fbdb"
HEPTA = {
    "hia_agent_assembly.py": "2c7c2a62ec3a118f7118bc586adc6dd53ce38c9a51f7997548a0f887c9b6f2a7",
    "hia_program.py": "be01d89f00518a23ebd229a6fa906fec9fac00607f4b451b501a37c8b61ede11",
    "hia_program_tools.py": "ab6b1916832b3a2e5b3e32f39cb2255a9e9d7616b9ef7880e767975aad0377fd",
    "hia_opcodes.py": "89b65445d62f2b2c1476a8b70bb7dddf432aedba9bc021793c66cdcb5e705a75",
    "hia_source_map.py": "a1cb584ada1ca3c77984318a835cd6e333df495f4a2f32c0cc385de5c4752a93",
    "hia_edit_query.py": "d9f553f7f4fad0f0e1c39bb66bb33068f29c14e5a4e5fc0f49ed73efcb5f938c",
    "hia_edit_batch.py": "7aedff21b35289f3bed175db833fb13a5947a0c1491a54ab318af1f89732b949",
}
POLICY = {
    "machine.py": "a9efc051845025f717f3fb246e0535a21d3cb8c5a43e52e1200b6147a51c63eb",
    "source.py": "e6febebe36feebd504f612b14e3eca506ac2686f4ec39906e49e9c1e6ab92518",
    "policy.py": "eb6950604950bd8dc8e996cf23a8618aea8509aef8906dbe136dbf535cc9dd22",
}


def check(path, expected):
    if path.is_symlink() or sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError("changed input " + path.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install", type=Path, required=True)
    parser.add_argument("--hepta-root", type=Path, required=True)
    parser.add_argument("--policy", type=Path, default=HERE.parent / "hia_x64_policy")
    args = parser.parse_args()
    if not sys.flags.isolated or not sys.dont_write_bytecode or sys.flags.optimize:
        raise ValueError("use python -IB")
    if any(k.startswith("HEPTA_HIA_") for k in os.environ):
        raise ValueError("clear HEPTA_HIA_* selectors")
    home, root, policy = (p.resolve(strict=True) for p in (args.install, args.hepta_root, args.policy))
    check(home / "SHA256SUMS", MANIFEST)
    subprocess.run(["/usr/bin/sha256sum", "--strict", "--quiet", "-c", "SHA256SUMS"], cwd=home, check=True)
    for directory, pins in ((root / "hepta", HEPTA), (policy, POLICY)):
        for name, pin in pins.items():
            check(directory / name, pin)
    sys.path[:0] = list(map(str, (HERE, home / "guide", root, policy)))
    from run import Guide, Client
    from hepta.hia_program_tools import decode_json
    from session import Editor
    import z3

    if z3.get_version_string() != "4.15.4":
        raise ValueError("expected z3-solver 4.15.4.0")
    with Client(home) as client:
        editor = Editor(Guide(client.rpc))
        for _ in range(128):
            raw = sys.stdin.buffer.readline(524289)
            if not raw:
                break
            if len(raw) > 524288:
                raise ValueError("request exceeds 512 KiB")
            try:
                request = decode_json(raw)
            except ValueError:
                result = dict(status="rejected", phase="wire", code="invalid_json")
            else:
                result = editor.dispatch(request)
            result.update(adoption=False, published=False, executed=False, mcp_requests=client.count)
            print(json.dumps(result, sort_keys=True, ensure_ascii=True, allow_nan=False), flush=True)


if __name__ == "__main__":
    main()
