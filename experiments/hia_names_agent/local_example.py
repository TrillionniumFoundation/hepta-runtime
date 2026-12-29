# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Discover the example from the guide, preview a version correction, and edit three instructions."""
import asyncio
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from local_trial import connect, need, s


async def example(opts):
    async with connect(opts, opts.transport) as (send, starter, _):
        async def ask(tool, arguments):
            body = await send(tool, arguments)
            need(body["ok"], body["result"].get("reason"))
            return body["result"]

        guide = await ask(starter, {})
        request = guide["diagnose"]
        diagnosis = await ask(**request)
        source = request["arguments"]["source"]
        fix = diagnosis["header_preview"]
        header = await ask(fix["tool"], dict(fix["arguments"], source=source))
        changes = guide["edit_fields"]
        candidate = await ask(changes["tool"], dict(changes["arguments"], source=header["source"],
                                                   source_sha256=header["source_sha256"]))
        check = await ask(request["tool"], dict(source=candidate["source"]))
        need(check["original"]["accepted"] and check["original"]["core_sha256"] == candidate["core_sha256"],
             "recheck")
        return dict(original_error=diagnosis["original"]["diagnostic"]["code"], notes=diagnosis["notes"],
                    header=header["edit"], changed_tokens=candidate["edits"], source=candidate["source"],
                    exact_inverse=candidate["exact_inverse"], core_sha256=candidate["core_sha256"],
                    equivalence_proved=candidate["equivalence_proved"])


if __name__ == "__main__":
    print(json.dumps(asyncio.run(example(s.options())), ensure_ascii=False, sort_keys=True, indent=2))
