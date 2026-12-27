"""Real SDK interoperability test. Only the caller chooses a candidate."""

import asyncio
from datetime import timedelta
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import session as sdk  # noqa: E402

assert len(sys.argv) == 6 and sys.argv[4] == "--evidence"
ROOT = Path(sys.argv[5])
EXPECTED = json.loads((ROOT / "v5-leaf-contract/reply.json").read_bytes())
SAMPLE = json.loads((ROOT / "v5-leaf-contract/request.json").read_bytes())
PROFILE = "contract_profile"
CHECK = "contract_check"
CHOICES = "contract_choices"
ACTIONS = (*sdk.ACTIONS, PROFILE, CHECK, CHOICES)


def report(result):
    receipt = result["receipt"]
    assert sdk.digest(receipt) == result["receipt_sha256"]
    assert receipt["ok"] and not receipt["executed"] and len(receipt["objects"]) == 6
    assert receipt["proof"]["assertions"] == 7
    assert receipt["proof"]["z3"] == receipt["proof"]["cvc5"] == "unsat"
    assert [str(n) for n in receipt["witness"]] == result["witness_decimal"]
    return receipt


def changed(q, key, old, new):
    assert q[key].count(old) == 1
    return {**q, key: q[key].replace(old, new)}


async def exercise():
    async with (
        sdk.stdio_client(sdk.PARAMS) as pipes,
        sdk.ClientSession(*pipes, timedelta(seconds=150)) as session,
    ):
        user = sdk.Connection(session)
        catalogue = await user.discover(ACTIONS)
        profile, weighted = await asyncio.gather(
            user.call(PROFILE, {}, progress=True),
            user.call(PROFILE, {"example": "weighted"}),
        )
        assert report(profile) == EXPECTED
        assert profile["next_call"] == {
            "name": "hia_leaf_contract_check",
            "arguments": SAMPLE,
        }
        w = weighted["next_call"]["arguments"]
        assert (
            w["source"].startswith("hia-asm.v2 ")
            and report(weighted)["witness"][0] == 2**64 - 1
        )
        assert weighted["witness_decimal"][0] == "18446744073709551615"
        checked, x = await asyncio.gather(
            user.call(CHECK, SAMPLE),
            user.call("check", dict(source=SAMPLE["source"], plan=SAMPLE["x86_64"])),
        )
        assert report(checked) == EXPECTED
        assert (
            EXPECTED["objects"]["x86_64-unknown-linux-gnu"]
            == x["receipt"]["object_sha256"]
        )
        v2 = (
            SAMPLE["source"]
            .replace("hia-asm.v1", "hia-asm.v2")
            .replace(
                "block entry(parent_word:u64,candidate_word:u64,actual_tick:u64,target_tick:u64)",
                "block entry(*)",
            )
        )
        v2check, long = await asyncio.gather(
            user.call(CHECK, {**SAMPLE, "source": v2}),
            user.call(PROFILE, {"example": "clock"}),
        )
        normal = report(v2check)
        simple = report(long)
        assert normal["inputs"]["source"] != EXPECTED["inputs"]["source"]
        assert all(
            normal[k] == EXPECTED[k]
            for k in ("objects", "core", "canonical_sha256", "usage")
        )
        assert simple["core"] == normal["core"] and simple["usage"]["aarch64"] == [
            20,
            5,
        ]
        pair = {k: SAMPLE[k] for k in ("x86_64", "aarch64")}
        wide = changed(pair, "x86_64", "cmp.i8", "cmp.i32")
        full = {**pair, "aarch64": long["next_call"]["arguments"]["aarch64"]}
        wrong = changed(pair, "x86_64", "cmov.a", "cmov.b")
        wrong_arm = changed(SAMPLE, "aarch64", "@last_tick 2", "@last_tick 0")
        candidates = dict(
            source=SAMPLE["source"],
            contract=SAMPLE["contract"],
            candidates=[wide, full, wrong, pair],
        )
        choice, arm_failure = await asyncio.gather(
            user.call(CHOICES, candidates), user.call(CHECK, wrong_arm, False)
        )
        assert (
            arm_failure["field"] == "aarch64"
            and arm_failure["code"] == "not_equivalent"
        )
        assert choice["selected"] is None and [
            p["index"] for p in choice["accepted"]
        ] == [3]
        assert report(choice["accepted"][0]) == EXPECTED
        rejected = [v["diagnostic"] for v in choice["rejected"]]
        assert [
            (v["arch"], v["observed"], v["allowed"], v["line"]) for v in rejected[:2]
        ] == [("x86_64", [22, 6], [20, 6], 5), ("aarch64", [20, 5], [16, 4], 6)]
        assert [v["exceeded"] for v in rejected[:2]] == [
            ["text_bytes"],
            ["text_bytes", "instructions"],
        ]
        assert (
            rejected[2]["field"] == "x86_64" and rejected[2]["code"] == "not_equivalent"
        )
        post = changed(
            SAMPLE, "contract", "all ule $actual_tick 6 ule $target_tick 6", "true"
        )
        witness = changed(SAMPLE, "contract", "0 1 6 6", "0 1 6 7")
        no_witness, bad_post = await asyncio.gather(
            user.call(CHECK, witness, False), user.call(CHECK, post, False)
        )
        assert no_witness["code"] == "witness_invalid" and no_witness["line"] == 9
        assert (
            bad_post["code"] == "not_equivalent" and bad_post["edit_span"]["line"] == 8
        )
        bad_lang, bad_header = await asyncio.gather(
            user.call(
                CHECK, changed(SAMPLE, "source", "hia-asm.v1", "hia-asm.v3"), False
            ),
            user.call(
                CHECK,
                changed(
                    SAMPLE, "contract", "hia-leaf-contract.v1", "hia-leaf-contract.v2"
                ),
                False,
            ),
        )
        assert bad_lang["field"] == "source" and bad_header["code"] == "header"
        for key in (
            "path",
            "output",
            "execution",
            "object",
            "raw",
            "environment",
            "argv",
            "command",
            "evidence",
            "action",
        ):
            await user.invalid(CHECK, {**SAMPLE, key: "forbidden"})
        await user.invalid(CHOICES, {**candidates, "candidates": [pair, pair]})
        await user.invalid(
            CHOICES, {**candidates, "candidates": [{**pair, "path": "no"}]}
        )
        await user.invalid(CHOICES, {**candidates, "candidates": []})
        await user.invalid(PROFILE, {"example": "../not-a-sample"})
        await user.invalid(CHECK, {**SAMPLE, "contract": "x" * 4097})
        await user.invalid(CHECK, {**SAMPLE, "aarch64": "x" * 16385})
        old_calls = user.checked_calls

    async with (
        sdk.stdio_client(sdk.PARAMS) as pipes,
        sdk.ClientSession(*pipes, timedelta(seconds=150)) as session,
    ):
        cold = sdk.Connection(session)
        assert await cold.discover(ACTIONS) == catalogue
        replay, edits = await asyncio.gather(
            cold.call(CHECK, SAMPLE), cold.call(CHOICES, candidates)
        )
        assert replay == checked and edits == choice
    return dict(
        hepta=sdk.LOCK["source"]["head"],
        evidence_revision=profile["evidence_revision"],
        evidence_sha256=profile["lock_sha256"],
        tools=[sdk.PREFIX + v for v in ACTIONS],
        client=sdk.LOCK["client"],
        catalogue_sha256=catalogue,
        protocol="2025-11-25",
        calls=old_calls + cold.checked_calls,
        parallel_pairs=(old_calls + cold.checked_calls) // 2,
        parameter_refusals=16,
        cold_identical=True,
        v1_v2_objects_equal=True,
        reference_reply_identical=True,
        weighted_witness_decimal=weighted["witness_decimal"],
        weighted_receipt_sha256=weighted["receipt_sha256"],
        example_receipt=EXPECTED,
        accepted_index=choice["accepted"][0]["index"],
        rejected_candidates=rejected,
        invalid_arm=arm_failure,
        invalid_precondition_witness=no_witness,
        invalid_postcondition=bad_post,
        invalid_syntax=bad_lang,
        invalid_contract=bad_header,
        executed=False,
        published=False,
        deployment_authority=False,
    )


if __name__ == "__main__":
    print(json.dumps(asyncio.run(exercise()), sort_keys=True, indent=2))
