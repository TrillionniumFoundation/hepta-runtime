# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Two independent MCP clients, one pinned authoring corpus, no Worker."""
import asyncio
from collections import Counter
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

HERE = Path(__file__).resolve().parent
SERVER = HERE / "server.py"
SERVER_SHA = "43e4911aa7137233110672552b519c96523ee16bc2369ee2aa16e61e968a0c43"
HELP = "hia_opcode_help"
REPAIR = "hia_opcode_repair"
EMPTY = "0"*64


def need(ok, detail):
    if not ok:
        raise AssertionError(detail)


def digest(raw):
    return sha256(raw).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"),
                      allow_nan=False).encode()


def command(opts, author):
    return ["-IB", str(SERVER), "--hepta", str(opts.hepta.resolve(strict=True)),
            "--author", str(author.resolve(strict=True)), "--g3", str(opts.g3.resolve(strict=True))]


def invalid_start(opts, api):
    with TemporaryDirectory() as temp:
        here = Path(temp)
        for name, pin in api["PINS"].items():
            body = (opts.author / name).read_bytes()
            need(digest(body) == pin, "wrong author base")
            (here / name).write_bytes(body + (b"\n" if name == "spelling.hepta" else b""))
        rejected = subprocess.run([sys.executable, *command(opts, here)], env={"PATH": "/usr/bin:/bin"},
                                  input=b"", capture_output=True, timeout=60, cwd=here)
        need(rejected.returncode == 1 and not rejected.stdout and b"source_identity" in rejected.stderr,
             "untrusted author file must prevent startup")


async def session(opts, api, previous):
    from hepta import hia_agent_assembly as asm
    logs, confirmations, identity = [], [], None
    counts = Counter()
    async def invoke(client, tool, args, status, reason=None):
        nonlocal identity
        reply = await client.call_tool(tool, args)
        body = reply.structuredContent
        need(body is not None and len(reply.content) == 1 and
             json.loads(reply.content[0].text) == body and
             reply.content[0].text.encode() == encode(body), "wire and structured result differ")
        need(body["schema"] == "hepta.runtime.hia-author.v1" and
             body["authority"] == api["AUTHORITY"] and body["status"] == status and
             bool(reply.isError) == (status == "rejected"), (tool, status, body["status"]))
        if identity is None:
            identity = body["identity"]
        need(identity == body["identity"] and identity["hepta"] == api["HEPTA"]
             and identity["author"] == api["AUTHOR"] and identity["g3_sha256"] == api["G3"]
             and identity["sources"] == api["PINS"], "owner identity")
        data = body["result"]
        if reason:
            need(data == {"reason": reason}, (reason, data))
        counts[reason or status] += 1
        logs.append([tool, digest(encode(args)), digest(encode(body))])
        return data

    with TemporaryDirectory() as temp:
        instance = StdioServerParameters(command=sys.executable, cwd=temp, env={"PATH": "/usr/bin:/bin"},
                                         args=command(opts, opts.author))
        async with stdio_client(instance) as streams, ClientSession(*streams) as sdk:
            info = await sdk.initialize()
            tools = (await sdk.list_tools()).tools
            catalog = [tool.name for tool in tools]
            need(catalog == [HELP, REPAIR] and all(
                t.annotations.readOnlyHint and t.annotations.idempotentHint and
                not t.annotations.destructiveHint and not t.annotations.openWorldHint and
                t.inputSchema["additionalProperties"] is False and t.outputSchema for t in tools),
                "unexpected tool authority")

            async def review(source):
                report = await invoke(sdk, HELP, {"source": source}, "diagnosis")
                direct = asm.diagnose_assembly(source)
                need(report["source_sha256"] == digest(source.encode()) and
                     report["accepted"] == direct["accepted"] and not report["auto_apply"], "diagnosis")
                if direct["accepted"]:
                    need(direct["core_sha256"] == report["core_sha256"], "Core mismatch")
                else:
                    need(direct["diagnostic"]["code"] == report["diagnostic"]["code"], "lost diagnostic")
                return report

            async def preview(source, option):
                confirmation = option["confirmation"]
                index = len(confirmations)
                confirmations.append(confirmation)
                if previous is not None:
                    need(previous[index] == confirmation, "different restart choice")
                    confirmation = previous[index]
                result = await invoke(sdk, REPAIR, dict(confirmation, source=source), "preview")
                raw = source.encode()
                left, right = option["span"]["start_byte"], option["span"]["end_byte"]
                expected = raw[:left]+confirmation["replacement"].encode()+raw[right:]
                need(result["source"].encode() == expected and
                     result["source_sha256"] == option["revised_sha256"] == digest(expected)
                     and result["original_sha256"] == digest(raw) and result["requires_review"]
                     and result["choice_sha256"] == confirmation["choice_sha256"]
                     and result["old"]["text"].encode() == raw[left:right]
                     and result["new"]["text"] == confirmation["replacement"], "wrong preview")
                checked = asm.assemble_program(expected)
                need(checked.sha256 == result["core_sha256"] and
                     checked.as_dict()["schema"] == result["core_schema"], "independent admission")
                fresh = await review(result["source"])
                need(fresh["accepted"] and not fresh["choices"], "preview still invalid")
                return result

            guide = await invoke(sdk, HELP, {}, "guide")
            first, second, plus = (request["source"] for request in guide["examples"])
            accepted = guide["accepted_example"]
            need((await review(accepted))["accepted"], "invalid example")
            before = await review(first)
            need(len(before["choices"]) == len(before["blocked"]) == 1 and
                 before["blocked"][0]["code"] == "E_HIA_EFFECT" and
                 before["choices"][0]["confirmation"]["replacement"] == "int.add.wrap"
                 and "confirmation" not in before["blocked"][0], "undeclared trap")
            wrapped = await preview(first, before["choices"][0])
            need(wrapped["source"] == accepted, "checked example")
            declared = await review(second)
            modes = {x["confirmation"]["replacement"]: x for x in declared["choices"]}
            need(set(modes) == {"int.add.checked", "int.add.wrap"} and
                 modes["int.add.checked"]["definition"]["effects"] == ["trap"] and
                 not declared["blocked"], "explicit choice")
            checked = await preview(second, modes["int.add.checked"])
            also = await preview(second, modes["int.add.wrap"])
            need(checked["core_sha256"] != also["core_sha256"], "modes collapsed")
            decorated = ("# \u539f\u6587\n"+plus.replace("ret(answer)", "ret(answer) # kept")).replace(
                "\n", "\r\n").rstrip()
            literal = await review(decorated)
            corrected = await preview(decorated, literal["choices"][0])
            need(corrected["source"] == decorated.replace("+1", "1"), "lost formatting")
            legacy = accepted.replace("hia-asm.v2", "hia-asm.v1")
            header = await review(legacy)
            need((await preview(legacy, header["choices"][0]))["source"] == accepted, "wrong version")
            misspelled = accepted.replace("int.add.wrap", "int.add.warp")
            typo = await review(misspelled)
            need((await preview(misspelled, typo["choices"][0]))["source"] == accepted, "wrong opcode")

            async def deny(name, args, reason):
                await invoke(sdk, name, args, "rejected", reason)

            request = dict(before["choices"][0]["confirmation"], source=first)
            changed = first+"# another source\n"
            await deny(HELP, {"source": first, "source_sha256": EMPTY}, "stale_source")
            await deny(HELP, {"source_sha256": EMPTY}, "arguments")
            await deny(HELP, {"source": "\u4e2d"*22000}, "source_bytes")
            await deny(REPAIR, dict(request, source=changed), "stale_source")
            await deny(REPAIR, dict(request, source=changed, source_sha256=digest(changed.encode())),
                       "choice_unavailable")
            await deny(REPAIR, dict(request, choice_sha256=EMPTY), "choice_unavailable")
            await deny(REPAIR, dict(request, replacement="int.add.checked"), "replacement_changed")
            await deny(REPAIR, dict(request, source=accepted, source_sha256=digest(accepted.encode())),
                       "choice_unavailable")
            await deny(REPAIR, {"source": first}, "arguments")
            await deny(REPAIR, dict(request, publish=True), "arguments")
            await deny(HELP, {"source": first, "path": "unused"}, "arguments")
            await deny(HELP, {"source": first, "command": "unused"}, "arguments")
            await deny("hia_adopt", {}, "unknown_tool")
            await deny("hia_emit", {}, "unknown_tool")
            need(await review(first) == before, "request mutated original state")
        need(not list(Path(temp).iterdir()), "unexpected server file")
    return dict(protocol=info.protocolVersion, tools=catalog, calls=len(logs), counts=dict(counts),
                transcript_sha256=digest(encode(logs)), identity=identity,
                confirmations=len(confirmations)), confirmations


async def main():
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "run Python -IB")
    need(not SERVER.is_symlink() and digest(SERVER.read_bytes()) == SERVER_SHA, "wrong server")
    api = runpy.run_path(str(SERVER))
    opts = api["options"]()
    root = opts.hepta.resolve(strict=True)
    api["clean"](root)
    sys.path.insert(0, str(root))
    invalid_start(opts, api)
    first, confirmations = await session(opts, api, None)
    second, again = await session(opts, api, confirmations)
    need(first == second and again == confirmations, "restart replay")
    api["clean"](root)
    return dict(schema="hepta.runtime.hia-author-trial.v1", sdk=version("mcp"), sessions=2,
                requests=2*first["calls"], first=first, identical_after_restart=True,
                wrong_input_pin_refused=True, authority=api["AUTHORITY"],
                server_sha256=SERVER_SHA, trial_sha256=digest(Path(__file__).read_bytes()))


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main()), indent=2, sort_keys=True))
