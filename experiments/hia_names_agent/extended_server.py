# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Use ordinary FRAMES for larger generated Core in the nine-tool payload service."""
import argparse
import asyncio
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import payload_server as base
from server import Rejected, digest

BASE = "8cc1c62f1d9aab677774300b82146d9aa949a22efb8d7d4d67a05fa195617ead"
DRIVER = "31ddb5ae88ba548d2a4e9e13aa09f7a97f8a3030fadccef318df6093e329d088"


def options(trial=False):
    if not trial:
        return base.options()
    cli = argparse.ArgumentParser(description=__doc__)
    for key in (*base.PATHS, "fixture"):
        cli.add_argument("--" + key, type=Path, required=True)
    cli.add_argument("--transport", choices=["json", "mcp", "both"], default="both")
    return cli.parse_args()


class Engine(base.Engine):
    def __init__(self, opts):
        base.api.server.verify(HERE / "payload_server.py", BASE)
        super().__init__(opts)
        self.pins[opts.author.resolve(strict=True) / "payload_extended.py"] = DRIVER
        self.check()
        import payload_extended
        self.compare_direct = payload_extended.compare
        self.max_generated_core = payload_extended.MAX_GENERATED_CORE
        self.identity = dict(self.identity, extended_driver_sha256=DRIVER,
                             extended_server_sha256=digest(Path(__file__).read_bytes()))

    def guide(self):
        data = super().guide()
        limits = data["payload_limits"]
        limits["assembly_bytes"] = limits.pop("packet_bytes")
        limits["generated_core_bytes"] = self.max_generated_core
        limits["compiler_sha256"] = base.order.COMPILER
        data["payload_steps"].extend([
            "Keep inputs=all for generated canonical Core above 1 MiB and up to 8 MiB.",
            "The same ordinary FRAMES compiler receives all three forms. Other shape limits still apply.",
            "Source commands and both assembly packets remain limited to 1 MiB."])
        return data


if __name__ == "__main__":
    try:
        opts = options()
        engine = Engine(opts)
        if opts.transport == "json":
            base.api.server.json_stdio(engine)
        else:
            asyncio.run(base.mcp_stdio(engine))
    except Rejected as exc:
        raise SystemExit(str(exc))
