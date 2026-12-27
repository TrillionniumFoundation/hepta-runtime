"""Official Python MCP ClientSession over real stdio. No user inputs except trusted roots."""

import asyncio
from datetime import timedelta
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import sys

from jsonschema import Draft202012Validator
from mcp import ClientSession, McpError, StdioServerParameters
from mcp.client.stdio import stdio_client

HERE = Path(__file__).resolve().parent
LOCK = json.loads((HERE / "dependencies.json").read_bytes())
PREFIX = "hia_leaf_"
ACTIONS = ("profile", "describe", "check", "choices", "apply", "locate")
PARAMS = StdioServerParameters(
    command=sys.executable,
    args=["-I", "-S", "-B", str(HERE / "server.py"), *sys.argv[1:]],
    env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
)
assert (
    __debug__
    and sys.flags.isolated
    and sys.dont_write_bytecode
    and (__name__ != "__main__" or len(sys.argv) == 4)
)
assert all(version(name) == v for name, v in LOCK["client"].items())


def sample(name):
    return (HERE / "samples" / name).read_text()


def digest(v):
    data = json.dumps(
        v, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode()
    return sha256(data).hexdigest()


def no_object(value):
    if type(value) is list:
        for v in value:
            no_object(v)
    elif type(value) is dict:
        assert not set(value) & {
            "object",
            "hex",
            "object_hex",
            "raw",
            "bytes",
            "elf",
            "machine_code",
            "decoded",
        }
        for v in value.values():
            no_object(v)


class Connection:
    def __init__(self, session):
        self.session = session
        self.checked_calls = 0

    async def discover(self, actions=ACTIONS):
        intro = await self.session.initialize()
        assert (
            intro.serverInfo.name == "hia-leaf-plan-review"
            and intro.protocolVersion == "2025-11-25"
        )
        listing = (await self.session.list_tools()).tools
        assert [t.name for t in listing] == [PREFIX + a for a in actions]
        self.inputs = {}
        self.outputs = {}
        for t in listing:
            assert t.annotations.readOnlyHint and t.annotations.idempotentHint
            assert not t.annotations.destructiveHint and not t.annotations.openWorldHint
            Draft202012Validator.check_schema(t.inputSchema)
            Draft202012Validator.check_schema(t.outputSchema)
            self.inputs[t.name] = Draft202012Validator(t.inputSchema)
            self.outputs[t.name] = Draft202012Validator(t.outputSchema)
        return digest([t.model_dump(mode="json", exclude_none=True) for t in listing])

    async def call(self, action, args, expected=True, progress=False):
        tool = PREFIX + action
        self.inputs[tool].validate(args)
        notices = []

        async def note(count, total, message):
            notices.append((count, total))

        reply = await self.session.call_tool(
            tool, args, progress_callback=note if progress else None
        )
        assert not progress or notices == [(1, 2)]
        out = reply.structuredContent
        self.outputs[tool].validate(out)
        assert len(reply.content) == 1 and json.loads(reply.content[0].text) == out
        assert out["ok"] is expected and reply.isError is (not expected), (
            action,
            out.get("diagnostic", {}).get("code"),
        )
        assert out["hepta"] == LOCK["source"]["head"]
        assert all(
            out[k] is False for k in ("executed", "published", "deployment_authority")
        )
        no_object(out)
        self.checked_calls += 1
        return out["result" if expected else "diagnostic"]

    async def invalid(self, action, args):
        name = PREFIX + action
        assert not self.inputs[name].is_valid(args)
        try:
            await self.session.call_tool(name, args)
        except McpError as exc:
            assert exc.error.code == -32602
            return
        raise AssertionError("Invalid tool arguments accepted")


async def exercise():
    async with (
        stdio_client(PARAMS) as (reader, writer),
        ClientSession(reader, writer, timedelta(seconds=145)) as session,
    ):
        client = Connection(session)
        catalogue = await client.discover()
        profile = await client.call("profile", {}, progress=True)
        nxt = profile["next_call"]
        assert nxt == {
            "name": "hia_leaf_describe",
            "arguments": {"source": sample("weighted.hepta")},
        }
        info = await client.call("describe", nxt["arguments"])
        plan = profile["example_plan"]
        assert plan == sample("weighted.plan") and plan.startswith(info["plan_prefix"])
        assert info["core_sha256"] == LOCK["leaf"]["weighted"]["core_sha256"]
        w = {**nxt["arguments"], "plan": plan}
        # Intentionally wrong last operation. Worker must refuse, not silently fix it.
        wrong = {**w, "plan": plan.replace("sub rax rcx", "add rax rcx")}
        bad, alt = await asyncio.gather(
            client.call("check", wrong, False),
            client.call("check", {**w, "plan": sample("weighted.alt.plan")}),
        )
        assert (
            bad["code"] == "not_equivalent"
            and bad["plan_line"] == 13
            and bad["origin"]["source"]["line"] == 6
        )
        assert alt["receipt"] == LOCK["leaf"]["alternative"]
        choices = await client.call("choices", {**wrong, "line": bad["plan_line"]})
        assert (
            choices["selected"] is None
            and len(choices["accepted"]) == 1
            and len(choices["rejected"]) == 6
        )
        choice = choices["accepted"][0]
        p = choice["patch"]
        assert p["new"] == "sub rax rcx => result"
        fixed, stale = await asyncio.gather(
            client.call("apply", {**wrong, "patch": p}),
            client.call("apply", {**w, "patch": p}, False),
        )
        assert stale["code"] == "stale_patch" and fixed["checked_edit"] == p
        lines = wrong["plan"].splitlines()
        assert lines[p["line"] - 1] == p["old"]
        lines[p["line"] - 1] = p["new"]
        repaired = "\n".join(lines) + "\n"
        assert repaired == plan
        w["plan"] = repaired
        checked = await client.call("check", w)
        receipt = checked["receipt"]
        assert (
            receipt
            == choice["receipt"]
            == fixed["receipt"]
            == profile["example_receipt"]
            == LOCK["leaf"]["weighted"]
        )
        assert receipt["object_sha256"] != alt["receipt"]["object_sha256"]
        where = {**w, "receipt": receipt, "object_offset": receipt["text_offset"] + 11}
        hit, refusal = await asyncio.gather(
            client.call("locate", where),
            client.call("locate", {**where, "source": "# new\n" + w["source"]}, False),
        )
        assert (
            hit["instruction"]["plan_line"] == 13 and hit["instruction"]["op"] == "sub"
        )
        assert (
            hit["direct_origin"]["source"]["line"] == 6
            and hit["byte_in_instruction"] == 1
        )
        assert refusal["code"] == "stale_receipt"
        clock = {
            "source": sample("wsp_clock_select.hepta"),
            "plan": sample("wsp_clock_select.plan"),
        }
        c = await client.call("check", clock)
        support = await client.call(
            "locate", {**clock, "receipt": c["receipt"], "object_offset": 70}
        )
        assert (
            support["instruction"]["role"] == "support"
            and support["direct_origin"] is None
        )
        assert support["consumer_origins"][0]["source"]["line"] == 11
        forbidden = (
            "path",
            "output",
            "execution",
            "object",
            "raw",
            "environment",
            "argv",
            "argv0",
            "command",
            "action",
        )
        for key in forbidden:
            await client.invalid("check", {**w, key: "unavailable"})
        await client.invalid("choices", {**wrong, "line": True})
        await client.invalid(
            "choices", {**wrong, "line": 13, "alternatives": ["line\nbreak"]}
        )
        await client.invalid("check", {**w, "source": "x" * 32769})
        await client.invalid(
            "locate", {**where, "receipt": {**receipt, "file": "not allowed"}}
        )
        calls = client.checked_calls

    async with (
        stdio_client(PARAMS) as (reader, writer),
        ClientSession(reader, writer, timedelta(seconds=145)) as session,
    ):
        cold = Connection(session)
        assert await cold.discover() == catalogue
        replay, located = await asyncio.gather(
            cold.call("check", w), cold.call("locate", where)
        )
        assert replay == checked and located == hit
    return {
        "hepta": LOCK["source"]["head"],
        "tools": [PREFIX + a for a in ACTIONS],
        "client": LOCK["client"],
        "protocol": "2025-11-25",
        "catalogue_sha256": catalogue,
        "checked_calls": calls + cold.checked_calls,
        "schema_refusals": len(forbidden) + 4,
        "proof_refusal": bad,
        "stale_edit": stale,
        "stale_receipt": refusal,
        "accepted": choice,
        "rejected_alternatives": len(choices["rejected"]),
        "independent_fixture": alt["receipt"],
        "file_offset": where["object_offset"],
        "located": hit,
        "support_only": support,
        "two_sessions_identical": True,
        "executed": False,
        "published": False,
        "deployment_authority": False,
    }


if __name__ == "__main__":
    print(json.dumps(asyncio.run(exercise()), sort_keys=True, indent=2))
