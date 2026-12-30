# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Real discovery, object collection and deliberate repair without executing products."""
import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guide import Guide, READ, RULES, call, require, sha
from run import Client, checked, host_parser
from portable import collect


def recover(plain, guide, edited, known, source):
    # A malformed author edit. Use the individually verified byte span, never a guessed line.
    literal = re.search(r"const ([0-9]+)", source)
    damaged = source[:literal.start(1)] + hex(int(literal[1])) + source[literal.end(1):]
    failure, data = plain.assemble(dict(edited, source=damaged))
    require(data is None and failure["status"] == "rejected", "hex constant admission")
    location = failure["diagnostic"]["location"]
    require(location["kind"] == "literal", "expected literal evidence")
    damaged_bytes = damaged.encode()
    start, end = location["byte_start"], location["byte_end"]
    replacement = str(int(damaged_bytes[start:end], 16)).encode()
    revised = (damaged_bytes[:start] + replacement + damaged_bytes[end:]).decode()
    require(revised == source, "unintended source edit")
    restored, data = plain.assemble(dict(edited, source=revised))
    require(data == known, "repaired source differs")

    # Exercise a multibyte comment so UTF-8 offsets and character indices differ.
    changed = "# 位置\n" + source
    name = re.search(r"fn \w+\((\w+):u8", source)[1]
    damaged = changed.replace("wrap(" + name + ",", "wrap(missing_value,", 1)
    refusal, data = guide.assemble(dict(edited, source=damaged))
    require(data is None and refusal["status"] == "rejected", "undeclared value")
    stale = call(guide.rpc, READ, {k: restored[k] for k in ("generation", "source_sha256", "sha256")}
                 | {"offset": 0})
    require(stale == dict(status="rejected", reason="no_matching_artifact"), "stale object")
    evidence = refusal["diagnostic"]
    span = evidence["location"]
    require(span["kind"] == "instruction", "host did not identify an instruction")
    a, b, raw = span["byte_start"], span["byte_end"], damaged.encode()
    require(raw[a:b].count(b"missing_value") == 1, "ambiguous correction")
    corrected = raw[:a] + raw[a:b].replace(b"missing_value", name.encode()) + raw[b:]
    require(corrected == changed.encode(), "changed bytes outside the instruction")
    fixed, data = guide.assemble(dict(edited, source=corrected.decode()))
    require(data == known, "removing a typo changed the emitted bytes")
    return dict(local=failure["diagnostic"], hosted=evidence, stale=stale["reason"],
                after_correction=fixed["sha256"])


def probes(client, host, legacy):
    from hepta.hia_agent_assembly import canonicalize_assembly
    guide = Guide(client.rpc, diagnose_assembly=host)
    plain = Guide(client.rpc)
    target = [RULES["target"]]
    ambiguous = guide.select(dict(targets=target, input="text", product="object"))
    require(ambiguous["status"] == "needs_choice", "guessed ABI")
    require(guide.select(dict(targets=["aarch64-linux-android"], abi="embedded"))["status"]
            == "unsupported", "unexpected target fallback")
    count = client.count
    invalid = {
        "unknown_field": dict(guide.examples["elf"], path="ignored"),
        "unknown_mode": dict(guide.examples["elf"], mode="auto"),
        "duplicate_export": dict(guide.examples["exports"], exports=["x", "x"]),
        "missing_bound": {k: v for k, v in guide.examples["core-exports"].items()
                          if k != "max_bytes_per_buffer"},
        "foreign_export_field": dict(guide.examples["flat"], exports=["f"]),
        "over_framed_limit": dict(guide.examples["bounded-flat"], source=" " * 1048573),
    }
    for label, args in invalid.items():
        try:
            guide.assemble(args)
        except ValueError:
            continue
        raise ValueError("failed client preflight " + label)
    require(count == client.count, "unexpected backend request")
    examples = {}
    for row in RULES["routes"]:
        goal = {k: row[k] for k in ("abi", "input", "product")} | {"targets": target}
        plan = guide.select(goal)
        require(plan["status"] == "selected" and plan["arguments"]["mode"] == row["mode"], "selector")
        meta, obj = guide.assemble(plan["arguments"])
        examples[row["mode"]] = dict(bytes=len(obj), sha256=sha(obj), pages=meta["pages"])
    require(examples["elf"] == examples["core-elf"] and examples["exports"] == examples["core-exports"],
            "equivalent live examples")
    large, data = guide.assemble(dict(mode="core-elf", source=legacy))
    require(large["pages"] >= 3 and large["sha256"] == sha(data), "Core pagination")

    template = guide.examples["elf"]
    original = template["source"]
    match = re.search(r"const ([0-9]+)", original)
    next_value = (int(match[1]) + 17) % 256
    source = original[:match.start(1)] + str(next_value) + original[match.end(1):]
    edited = dict(template, source=source, length=37)
    result, obj = guide.assemble(edited)
    require(result["pages"] > 1 and sha(obj) != examples["elf"]["sha256"], "edit not observed")
    corrections = recover(plain, guide, edited, obj, source)
    migration = canonicalize_assembly(source)
    v1, first = guide.assemble(dict(edited, source=migration["source"]))
    require(migration["canonical_core_bytes_equal"] and first == obj, "canonical migration")
    core = json.loads(guide.examples["core-elf"]["source"])
    core["functions"][0]["blocks"][0]["ops"][0]["attrs"]["value"] = next_value
    wire = json.dumps(core, separators=(",", ":"))
    bad, missing = guide.assemble(dict(mode="core-elf", source=wire[:-1]))
    cursor = bad["diagnostic"]["location"]
    require(missing is None and cursor["kind"] == "cursor"
            and cursor["byte_start"] == len(wire[:-1].encode()), "JSON evidence")
    fixed, other = guide.assemble(dict(mode="core-elf", source=wire))
    require(other == obj, "edited Core/text emitters disagree")

    returned = re.search(r"ret\((\w+)\)", source)[1]
    call_source = source.replace(f"ret({returned})", f"copy:u8 = call step({returned})\n  ret(copy)")
    call_source += "fn step(x:u8) -> (u8) effects() entry(start)\nblock start(*)\n  ret(x)\nend\n"
    _, called = guide.assemble(dict(mode="elf", source=call_source))
    _, canonical = guide.assemble(dict(mode="elf", source=canonicalize_assembly(call_source)["source"]))
    require(called and called == canonical, "v2 call round trip")

    issues = {}
    for name, mode, text in (
        ("syntax", "elf", source.replace("block start(*)", "block elsewhere(*)")),
        ("range", "elf", source.replace(f"const {next_value}", "const 256")),
        ("abi", "flat", source),
        ("json", "core-elf", "{}"),
    ):
        denied, missing = guide.assemble(dict(mode=mode, source=text))
        require(missing is None and denied["status"] == "rejected", name)
        issues[name] = denied["diagnostic"]
    require(issues["syntax"]["location"]["kind"] == "source_line"
            and "column" not in issues["syntax"]["location"] and issues["range"]["location"]
            and issues["abi"]["code"] == "host_accepted" and issues["abi"]["location"] is None
            and issues["json"]["location"] is None, "reported an unevidenced position")
    _, fallback = guide.assemble(template)
    require(sha(fallback) == examples["elf"]["sha256"], "explicit restoration")
    report = dict(examples=examples, client_requests=client.count, diagnostics=issues,
                  client_refusals=sorted(invalid),
                  repairs=corrections, json_error=bad["diagnostic"], explicit_restore=sha(fallback),
                  edited=dict(source_sha256=sha(source.encode()), pages=result["pages"], v2=sha(obj),
                              canonical_v1=v1["sha256"], core_json=fixed["sha256"], call_pair=sha(called)),
                  large_core=dict(source_bytes=len(legacy.encode()), bytes=large["total_bytes"],
                                  sha256=large["sha256"], pages=large["pages"]))
    portable = guide.select(dict(targets=RULES["portable"]["targets"], abi="portable-scalar",
                                 input="text", product="object"))
    return report, portable, source, guide.examples["flat"]["source"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install", type=Path, required=True)
    parser.add_argument("--hepta-root", type=Path, required=True)
    parser.add_argument("--portable-session", type=Path)
    parser.add_argument("--portable-server-sha256")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode, "use python -IB")
    require(bool(args.portable_session) == bool(args.portable_server_sha256), "provide both portable options")
    host = host_parser(args.hepta_root)
    with Client(args.install) as client:
        legacy = (client.root / "examples/legacy_core.json").read_text()
        report, plan, source, outside = probes(client, host, legacy)
    report.update(schema="hia.agent-guide.v1", artifact_execution=False, deployment=False)
    if args.portable_session:
        root = args.hepta_root.resolve(strict=True)
        checked(root / "tools/hia_agent_native_transport.py",
                "86c100d949c1740f040e2aa3759b2709a0e5fb153a6c9860931fc67720e06dc4")
        from tools.hia_agent_native_transport import MCPStdio
        folder = args.portable_session.resolve(strict=True)
        checked(folder / "server", args.portable_server_sha256)
        with MCPStdio([str(folder / "server")], cwd=folder, env={"PATH": ""}, timeout=55) as portable:
            refused, images = collect(portable.rpc, plan, outside)
            require(images is None and refused["reason"] == "outside_portable_subset", "unexpected handoff")
            result, images = collect(portable.rpc, plan, source)
            require(len(images) == 5 and result["source_sha256"] == report["edited"]["source_sha256"],
                    "same-source handoff failed")
            require(sha(images[RULES["target"]]) == report["edited"]["v2"], "x86-64 comparison")
            report.update(portable=result, portable_requests=portable.counter, portable_refusal=refused["reason"])
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
