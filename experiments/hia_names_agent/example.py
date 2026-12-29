# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""A JSON Lines client starting with no program, selection or known HIA names."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def main():
    # The four operator paths go to the process launcher. No tool request
    # accepts a filesystem path or asks the server to install an edit.
    with subprocess.Popen([sys.executable, "-IB", str(HERE / "server.py"), *sys.argv[1:],
                           "--transport", "json"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True, encoding="utf-8") as process:
        def ask(tool, args):
            message = dict(tool=tool, arguments=args)
            process.stdin.write(json.dumps(message) + "\n")
            process.stdin.flush()
            reply = json.loads(process.stdout.readline())
            if not reply["ok"]:
                raise ValueError(reply["result"])
            return reply["result"]

        try:
            guide = ask("hia_bindings", {})
            example = guide["examples"][0]
            choice = guide["example_choice"]
            table = ask("hia_bindings", example)
            row = next(x for x in table["items"] if x["name"] == choice["old"]
                       and x["function"] == choice["function"])
            proposal = ask("hia_rename", dict(source=example["source"], **row["selection"],
                                             new=choice["new"]))
            after = ask("hia_bindings", dict(source=proposal["source"],
                                             source_sha256=proposal["source_sha256"]))
            if not (proposal["alpha_checked"] and proposal["requires_review"]
                    and proposal["original_core_sha256"] == table["core_sha256"]
                    and proposal["core_sha256"] == after["core_sha256"]
                    and any(x["name"] == choice["new"] for x in after["items"])):
                raise ValueError("preview readback")
            print(proposal["source"], end="")
        finally:
            process.stdin.close()
        if process.wait(timeout=30):
            raise ValueError("JSON process failed")


if __name__ == "__main__":
    main()
