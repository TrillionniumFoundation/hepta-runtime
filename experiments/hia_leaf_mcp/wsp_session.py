"""Official MCP ClientSession, with two clean server lifetimes and user-side edits."""

import asyncio
from datetime import timedelta
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import session as sdk  # noqa: E402

assert len(sys.argv) == 7 and sys.argv[4] == "--evidence" and sys.argv[6] == "--wsp"
ROOT = Path(sys.argv[5])
OBS = json.loads((ROOT / "v5-arm-complete/observed.json").read_bytes())["cases"]
LOCK = json.loads((HERE / "wsp.lock.json").read_bytes())
PLANS, EDIT, LOCATE, CHECK, CHOICES = (
    "wsp_plans",
    "wsp_edit",
    "wsp_locate",
    "contract_check",
    "contract_choices",
)
ACTIONS = (*sdk.ACTIONS, "contract_profile", CHECK, CHOICES, PLANS, EDIT, LOCATE)
RULES = ("quality", "fosd")
X86 = "x86_64-unknown-linux-gnu"
CONFIG = {
    "quality": (
        "wsp_quality_gate",
        (211, 52),
        (132, 33),
        (152, 38),
        20,
        "ccmp.lo x11 x7",
        "aarch64-linux-android",
        39,
    ),
    "fosd": (
        "wsp_local_fosd_select",
        (98, 23),
        (72, 18),
        (84, 21),
        25,
        "ccmp.ls x7 @three",
        "arm64-apple-ios16-simulator",
        62,
    ),
}


def plans(rule, previous=False):
    name, x, a, p, *_ = CONFIG[rule]

    def cap(size, ins):
        return dict(text_bytes=size, instructions=ins)

    return dict(
        rule=rule,
        syntax="v2",
        budgets=dict(x86_64=cap(*x), aarch64=cap(*(p if previous else a))),
    )


def valid(result, q):
    r = result["receipt"]
    assert result["receipt_sha256"] == sdk.digest(r) and result[
        "request_sha256"
    ] == sdk.digest(q)
    assert r["ok"] and not r["executed"] and len(r["objects"]) == 6
    assert r["proof"]["assertions"] == 7
    for p in (*r["proof"]["groups"].values(), *r["named_values"].values()):
        assert p["z3"] == p["cvc5"] == "unsat"
    assert list(map(str, r["witness"])) == result["witness_decimal"]
    return r


def request(row, i):
    call = row["next_call"]
    assert call["name"] == "hia_leaf_contract_choices"
    args = call["arguments"]
    q = dict(source=args["source"], contract=args["contract"], **args["candidates"][i])
    assert (
        q["source"].startswith("hia-asm.v2 ") and "\nrequires true\n" in q["contract"]
    )
    return q


def edit(q, rule, before, after):
    line, stem = CONFIG[rule][4:6]
    old = f"{stem} {before} => -"
    assert q["aarch64"].splitlines()[line - 1] == old
    return dict(
        **q,
        request_sha256=sdk.digest(q),
        arch="aarch64",
        line=line,
        old=old,
        new=f"{stem} {after} => -",
    )


def client_text(attempt):
    q = {k: attempt[k] for k in ("source", "contract", "x86_64", "aarch64")}
    assert attempt["request_sha256"] == sdk.digest(q)
    lines = q["aarch64"].split("\n")
    assert lines[attempt["line"] - 1] == attempt["old"]
    lines[attempt["line"] - 1] = attempt["new"]
    q["aarch64"] = "\n".join(lines)
    return q


def inspect_location(row, q, checked, target, pc):
    arch = "x86_64" if target == X86 else "aarch64"
    receipt = checked["receipt"]
    assert row["request_sha256"] == sdk.digest(q) and row[
        "receipt_sha256"
    ] == sdk.digest(receipt)
    assert row["object_sha256"] == receipt["objects"][target]
    assert row["map_sha256"] == receipt["maps"][arch]
    assert row["pc"] == pc and row["target"] == target
    a, b = row["instruction_pc"]
    assert a <= pc < b and pc - a == row["byte_in_instruction"]
    assert row["object_range"] == [a + row["text_offset"], b + row["text_offset"]]
    span = row["plan_span"]
    assert (
        row["plan_text"]
        == q[arch].encode()[span["byte_start"] : span["byte_end"]].decode()
    )
    assert row["direct"] or row["consumers"]
    for ref in [row["direct"]] if row["direct"] else row["consumers"]:
        site = ref["source"]
        assert site["path"] == ref["path"] and site["line"] >= 1
        assert q["source"].encode()[site["byte_start"] : site["byte_end"]].strip()


async def exercise():
    protocols = 0
    log = {}
    async with (
        sdk.stdio_client(sdk.PARAMS) as pipes,
        sdk.ClientSession(*pipes, timedelta(seconds=155)) as session,
    ):
        c = sdk.Connection(session)
        catalogue = await c.discover(ACTIONS)

        async def both(make):
            return dict(
                zip(RULES, await asyncio.gather(*(make(k) for k in RULES)), strict=True)
            )

        tight = await both(lambda k: c.call(PLANS, plans(k), progress=k == "quality"))
        relaxed = await both(lambda k: c.call(PLANS, plans(k, True)))
        base = {}
        for k in RULES:
            name, x, a, p, *_ = CONFIG[k]
            good = tight[k]
            assert good["evidence_revision"] == LOCK["evidence_revision"]
            assert good["selected"] is None and [
                v["index"] for v in good["accepted"]
            ] == [1]
            assert (
                good["candidate_labels"] == ["previous", "short"]
                and good["aarch64_changed_lines"]
            )
            assert good["budgets"] == plans(k)["budgets"] and good["entry"] == name
            q = base[k] = request(good, 1)
            accepted = good["accepted"][0]
            r = valid(accepted, q)
            assert accepted["receipt_sha256"] == OBS[name]["v2_reply"]
            assert r["usage"] == dict(x86_64=list(x), aarch64=list(a))
            assert (
                r["core"] == good["core"]
                and r["objects"] == OBS[name]["receipt"]["objects"]
            )
            assert [v["index"] for v in good["rejected"]] == [0]
            d = good["rejected"][0]["diagnostic"]
            assert (
                d["code"] == "resource" and d["field"] == "contract" and d["line"] == 6
            )
            assert d["request_sha256"] == sdk.digest(request(good, 0))
            assert d["observed"] == list(p) and d["allowed"] == list(a)
            for key in ("text_bytes", "instructions"):
                first = d["first_excess"][key]
                assert first["pc"] == a[0] and first["index"] == a[1]
            wide = relaxed[k]
            assert not wide["rejected"] and wide["selected"] is None
            assert [v["index"] for v in wide["accepted"]] == [0, 1]
            old, short = [
                valid(v, request(wide, i)) for i, v in enumerate(wide["accepted"])
            ]
            assert (
                old["core"] == short["core"] == r["core"]
                and short["objects"] == r["objects"]
            )
            assert old["usage"]["aarch64"] == list(p)
            assert all(
                (old["objects"][t] == short["objects"][t]) == (t == X86)
                for t in old["objects"]
            )
            log[k] = dict(
                entry=name,
                core=r["core"],
                tight_budgets=good["budgets"],
                short_receipt=accepted["receipt_sha256"],
                previous_refusal=d,
                relaxed_budgets=wide["budgets"],
                previous_receipt=wide["accepted"][0]["receipt_sha256"],
                relaxed_short_receipt=wide["accepted"][1]["receipt_sha256"],
                changed_line_ranges=good["aarch64_changed_lines"],
            )
        choices = await both(
            lambda k: c.call(CHOICES, tight[k]["next_call"]["arguments"])
        )
        for k in RULES:
            assert all(choices[k][field] == tight[k][field] for field in choices[k])
        qbad = plans("quality")
        qbad["budgets"]["x86_64"]["instructions"] -= 1
        fbad = plans("fosd")
        fbad["budgets"]["aarch64"]["text_bytes"] -= 1
        none = await asyncio.gather(c.call(PLANS, qbad), c.call(PLANS, fbad))
        for k, row, key in zip(
            RULES, none, ("instructions", "text_bytes"), strict=True
        ):
            assert (
                row["selected"] is None
                and not row["accepted"]
                and len(row["rejected"]) == 2
            )
            d = row["rejected"][1]["diagnostic"]
            assert (
                d["exceeded"] == [key]
                and d["first_excess"][key]["end"] == d["observed"][0]
            )
            log[k]["both_refused"] = d
        # Show an actual downstream failure and the distinct changed producer.
        wrong = {k: edit(base[k], k, 2, 0) for k in RULES}
        failures = await both(lambda k: c.call(EDIT, wrong[k], False))
        proposed = {}
        for k in RULES:
            invalid = client_text(wrong[k])
            d = failures[k]
            assert d["field"] == "aarch64" and d["code"] == "not_equivalent"
            delta = d["single_line_difference"]
            assert d["request_sha256"] == sdk.digest(invalid)
            assert (
                delta["plan_span"]["line"] == CONFIG[k][4]
                and delta["reference_line"] == wrong[k]["old"]
            )
            assert d["attempted_edit"]["line"] == CONFIG[k][4]
            # The user chooses NZCV=3, different from both the failed 0 and pinned 2.
            proposed[k] = edit(invalid, k, 0, 3)
            log[k]["incorrect_edit"] = d
        proved = await both(lambda k: c.call(EDIT, proposed[k]))
        selected = {k: client_text(proposed[k]) for k in RULES}
        for k in RULES:
            r = valid(proved[k], selected[k])
            reference = tight[k]["accepted"][0]["receipt"]
            assert proved[k]["selected"] is None and r["core"] == reference["core"]
            assert r["usage"] == reference["usage"]
            assert all(
                (r["objects"][t] == reference["objects"][t]) == (t == X86)
                for t in r["objects"]
            )
            assert proved[k]["next_call"] == dict(
                name=sdk.PREFIX + CHECK, arguments=selected[k]
            )
            log[k]["explicit_edit"] = proved[k]["checked_edit"]
            log[k]["changed_receipt"] = r
        checked = await both(lambda k: c.call(CHECK, selected[k]))
        locate = {}
        for k in RULES:
            assert checked[k]["receipt"] == proved[k]["receipt"]
            target, pc = CONFIG[k][-2:]
            locate[k] = dict(
                **selected[k],
                receipt_sha256=checked[k]["receipt_sha256"],
                target=target,
                pc=pc,
            )
        arm = await both(lambda k: c.call(LOCATE, locate[k]))
        x86 = await both(lambda k: c.call(LOCATE, dict(locate[k], target=X86, pc=7)))
        for k in RULES:
            inspect_location(arm[k], selected[k], checked[k], *CONFIG[k][-2:])
            inspect_location(x86[k], selected[k], checked[k], X86, 7)
            assert arm[k]["direct"] is None and arm[k]["consumers"]
            assert arm[k]["plan_text"] == proposed[k]["new"]
            log[k].update(arm_pc=arm[k], x86_pc=x86[k])
        assert (
            x86["quality"]["instruction_pc"] == [4, 9]
            and x86["quality"]["plan_span"]["line"] == 13
        )
        assert x86["fosd"]["instruction_pc"] == [3, 13] and x86["fosd"]["direct"]
        stale, end = await asyncio.gather(
            c.call(
                LOCATE,
                dict(
                    locate["quality"],
                    receipt_sha256=tight["quality"]["accepted"][0]["receipt_sha256"],
                ),
                False,
            ),
            c.call(LOCATE, dict(locate["fosd"], pc=72), False),
        )
        assert stale["code"] == "stale_receipt" and end["code"] == "pc_outside_text"
        stale_edit, mismatch = await asyncio.gather(
            c.call(
                EDIT,
                dict(proposed["quality"], request_sha256=sdk.digest(base["quality"])),
                False,
            ),
            c.call(EDIT, dict(proposed["fosd"], old="wrong input"), False),
        )
        assert (
            stale_edit["code"] == "stale_request" and mismatch["code"] == "stale_line"
        )
        bad_core = dict(base["quality"], contract=base["fosd"]["contract"])
        drift = dict(base["fosd"], aarch64=base["quality"]["aarch64"])
        core, identity = await asyncio.gather(
            c.call(CHECK, bad_core, False), c.call(CHECK, drift, False)
        )
        assert core["code"] == "core" and identity["code"] == "identity"
        changed, clock = await asyncio.gather(
            c.call(
                LOCATE,
                dict(
                    locate["quality"],
                    contract=(
                        ROOT / "v5-arm-complete/quality_clear.contract"
                    ).read_text(),
                ),
                False,
            ),
            c.call("contract_profile", {}),
        )
        assert changed["code"] == "full_contract_required"
        assert clock["receipt"] == json.loads(
            (ROOT / "v5-leaf-contract/reply.json").read_bytes()
        )
        assert clock["wsp"]["rules"] == {k: CONFIG[k][0] for k in RULES}
        # Derive a genuinely different Core through the public HIA reader.
        # Updating all three identities together must not enroll it.
        altered = base["quality"]["source"].replace('{"value":64}', '{"value":128}')
        describe, v1 = await asyncio.gather(
            c.call("describe", dict(source=altered)),
            c.call(PLANS, dict(rule="fosd", syntax="v1")),
        )
        original = tight["quality"]["core"]
        newcore = describe["core_sha256"]
        assert newcore != original
        unreviewed = {**base["quality"], "source": altered}
        for field in ("contract", "x86_64", "aarch64"):
            unreviewed[field] = unreviewed[field].replace(original, newcore)
        v1_proof = v1["accepted"][0]["receipt"]
        assert v1_proof == OBS[CONFIG["fosd"][0]]["receipt"]
        assert (
            v1_proof["inputs"]["source"]
            != tight["fosd"]["accepted"][0]["receipt"]["inputs"]["source"]
        )
        assert v1_proof["objects"] == tight["fosd"]["accepted"][0]["receipt"]["objects"]
        rebind, header = await asyncio.gather(
            c.call(CHECK, unreviewed, False),
            c.call(
                EDIT,
                dict(
                    proposed["quality"],
                    line=2,
                    old="target aarch64 aapcs64",
                    new="target x86_64 sysv-amd64",
                ),
                False,
            ),
        )
        assert rebind["code"] == "unreviewed_core" and rebind["required"] == original
        assert header["code"] == "instruction_only"
        for act, arg in (
            (PLANS, dict(rule="other")),
            (PLANS, dict(rule="quality", syntax="v3")),
            (PLANS, dict(rule="quality", budgets={})),
            (
                PLANS,
                dict(
                    rule="quality",
                    budgets=dict(x86_64=dict(text_bytes=211, instructions=52)),
                ),
            ),
            (
                PLANS,
                dict(
                    rule="quality",
                    budgets=dict(
                        x86_64=dict(text_bytes=0, instructions=1),
                        aarch64=dict(text_bytes=1, instructions=1),
                    ),
                ),
            ),
            (EDIT, dict(proposed["quality"], new="ret\nret")),
            (EDIT, dict(proposed["quality"], line=0)),
            (EDIT, dict(proposed["quality"], execute=True)),
            (EDIT, dict(proposed["quality"], path="none")),
            (LOCATE, dict(locate["fosd"], target="arm64-other")),
            (LOCATE, dict(locate["quality"], pc=-1)),
            (LOCATE, dict(locate["quality"], object="forbidden")),
        ):
            await c.invalid(act, arg)
            protocols += 1
        count = c.checked_calls
    async with (
        sdk.stdio_client(sdk.PARAMS) as pipes,
        sdk.ClientSession(*pipes, timedelta(seconds=155)) as session,
    ):
        cold = sdk.Connection(session)
        assert await cold.discover(ACTIONS) == catalogue
        assert list(arm.values()) == list(
            await asyncio.gather(*(cold.call(LOCATE, locate[k]) for k in RULES))
        )
        assert list(checked.values()) == list(
            await asyncio.gather(*(cold.call(CHECK, selected[k]) for k in RULES))
        )
        count += cold.checked_calls
    return dict(
        client=sdk.LOCK["client"],
        tools=[sdk.PREFIX + n for n in ACTIONS],
        hepta=sdk.LOCK["source"]["head"],
        evidence=LOCK["evidence_revision"],
        catalogue_sha256=catalogue,
        protocol="2025-11-25",
        tool_calls=count,
        parallel_pairs=count // 2,
        schema_refusals=protocols,
        negative=[
            stale,
            end,
            stale_edit,
            mismatch,
            core,
            identity,
            changed,
            rebind,
            header,
        ],
        refused_rebound_core=newcore,
        fosd_v1_receipt_sha256=sdk.digest(v1_proof),
        cases=log,
        selected=None,
        cold_identical=True,
        executed=False,
        published=False,
        deployment_authority=False,
    )


if __name__ == "__main__":
    print(json.dumps(asyncio.run(exercise()), sort_keys=True, indent=2))
