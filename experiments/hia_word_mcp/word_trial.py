"""Exercise the actual HIA word service via four independent local MCP sessions."""
from __future__ import annotations

import asyncio
from base64 import b64decode
from copy import deepcopy
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

HERE = Path(__file__).resolve().parent
SERVER = HERE/"word_service.py"
METHODS = ["hia_word_guide", "hia_word_plan", "hia_word_build", "hia_word_check"]
X = "f53305e5a323337b8cd9c845fde25efbc2f52c1b7e30e831cd88f32004323a7a"
FRAMES = "358139bfd33e803577c05c7913ccf1304984b3a7901862955a35ba9caecc29db"


def need(ok, why):
    if not ok:
        raise AssertionError(why)


def digest(data):
    if type(data) is not bytes:
        data = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    return sha256(data).hexdigest()


async def session(root, compiler, identity):
    need(digest(compiler.read_bytes()) == identity, "bootstrap")
    path = root/"experiments/hia_portable_word"
    rows = json.loads((path/"windows.json").read_bytes())["rows"]
    known = {r["name"]: r["targets"] for r in rows}
    transcript, products = [], []
    with TemporaryDirectory() as tmp:
        params = StdioServerParameters(command=sys.executable, cwd=tmp, env={"PATH": ""},
            args=["-IB", str(SERVER), "--hepta", str(root), "--compiler", str(compiler)])
        async with stdio_client(params) as streams, ClientSession(*streams) as sdk:
            info = await sdk.initialize()
            tools = (await sdk.list_tools()).tools
            need([t.name for t in tools] == METHODS, "catalog")

            async def call(index, args, status):
                name = METHODS[index] if index < len(METHODS) else "hia_word_install"
                reply = await sdk.call_tool(name, args)
                result = reply.structuredContent
                need(bool(reply.isError) == (status == "retain"),
                     (len(transcript), name, status, reply.content[0].text[:110]))
                if result is not None or status != "retain":
                    need(json.loads(reply.content[0].text) == result and result["status"] == status
                         and result["tools"]["bootstrap"] == identity
                         and result["tools"]["service"] == digest(SERVER.read_bytes()), "structured result")
                    need(result["fallback"] == "original" and not any(result[k] for k in
                         ("deployment_authorized", "product_executed", "replacement_enabled",
                          "measured_speedup", "device_probed")), "no execution authority")
                if status == "retain":
                    need(not result or "product" not in result, "no bytes")
                transcript.append([index, digest(args), status, digest(result)])
                return result

            guide = await call(0, {}, "guide")
            need(len(guide["targets"]) == 5 and len(guide["sources"]) == 4, "examples")
            for target in guide["targets"]:
                for filename, source in guide["sources"].items():
                    key = Path(filename).stem
                    need(source == (path/filename).read_text(), "source bytes")
                    if key == "weighted":
                        request = dict(guide["example"], target=target)
                    else:
                        request = dict(original=source, proposal=source, target=target)
                    plan = await call(1, request, "planned")
                    need(not plan["equivalence_checked"] and digest(plan["plan"]) == plan["plan_key"],
                         "no early admission")
                    args = dict(request, plan_key=plan["plan_key"])
                    answer = await call(2, args, "checked_object")
                    product = answer["product"]
                    receipt = product["receipt"]
                    raw = b64decode(product["object_b64"], validate=True)
                    need(receipt["plan"] == plan["plan"] and receipt["plan_key"] == plan["plan_key"] and
                         receipt["object_bytes"] == len(raw) and
                         receipt["object_sha256"] == digest(raw) == known[key][target]["object_sha256"] and
                         digest(product) == answer["product_sha256"], "direct product")
                    for label in ("original", "proposed"):
                        spec = plan["plan"]["proposal" if label == "proposed" else "original"]
                        proof = receipt[label]
                        need(proof["result"] == "unsat" and proof["object_sha256"] == digest(raw) and
                             proof["core_sha256"] == spec["core_sha256"], "two specifications")
                    checked = await call(3, dict(args, product=product), "rechecked")
                    need(answer["product_sha256"] == checked["product_sha256"], "rebuild")
                    products.append([target, key, digest(raw), plan["plan"]["original"]["text_bytes"],
                                     plan["plan"]["proposal"]["text_bytes"]])

                # Both versions are legal HIA programs. Equivalence is essential.
                gray = guide["sources"]["gray8.hepta"]
                changed = gray.replace("const 32640", "const 32639")
                different = dict(original=gray, proposal=changed, target=target)
                p = await call(1, different, "planned")
                await call(2, dict(different, plan_key=p["plan_key"]), "retain")
                same = dict(different, original=changed)
                valid = await call(1, same, "planned")
                await call(2, dict(same, plan_key=valid["plan_key"]), "checked_object")
                await call(2, dict(different, plan_key=valid["plan_key"]), "retain")
                await call(1, dict(different, proposal=gray.replace("const 65280", "const 0")), "retain")
                await call(1, dict(different, proposal=guide["sources"]["channel.hepta"]), "retain")
                altered = deepcopy(product)
                altered["receipt"]["object_bytes"] += 1
                await call(3, dict(args, product=altered), "retain")
                altered = dict(product, object_b64=product["object_b64"][4:])
                await call(3, dict(args, product=altered), "retain")
                need(await call(2, args, "checked_object") == answer, "recovery")
            await call(1, dict(guide["example"], target="unknown"), "retain")
            await call(1, dict(guide["example"], compiler="new"), "retain")
            await call(4, {}, "retain")
            need(len(products) == 20 and not list(Path(tmp).iterdir()), "client directory")
            return dict(compiler=identity, methods=METHODS, protocol=info.protocolVersion, examples=products,
                        requests=len(transcript), refused=sum(r[2] == "retain" for r in transcript),
                        successful=sum(r[2] != "retain" for r in transcript),
                        transcript_sha256=digest(transcript), objects_index=digest(products))


async def main():
    need(len(sys.argv) == 4, "usage: word_trial.py HEPTA X FRAMES")
    root, x, frames = [Path(n).resolve(strict=True) for n in sys.argv[1:]]
    results = []
    for compiler, identity in ((x, X), (frames, FRAMES)):
        left = await session(root, compiler, identity)
        need(left == await session(root, compiler, identity), "independent restart")
        results.append(left)
    need(results[0]["examples"] == results[1]["examples"], "two compiler product agreement")
    return dict(schema="hepta.runtime.hia-word-trial.v1", sessions_per_compiler=2,
                sdk=version("mcp"), driver=digest(Path(__file__).read_bytes()),
                service=digest(SERVER.read_bytes()), results=results, target_execution=False,
                deployment_authorized=False)


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main()), indent=2, sort_keys=True))
