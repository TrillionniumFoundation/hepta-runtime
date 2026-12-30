# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise a trusted, relocated offline release with the real Hepta stdio client and the bundled SDK."""
import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib

from jsonschema import Draft202012Validator

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from inventory import authorize, checked, require
from assemble import APP, DERIVED, NAME

CLIENT = "86c100d949c1740f040e2aa3759b2709a0e5fb153a6c9860931fc67720e06dc4"
RECORDS = "56e7dceffa11ea6171d8e4a9e86de7a48c00e1eeab049fb18b5af90a23723fac"
ENUM = "c38a5f4a5d5e846b8904d87cd0722c55e17e4f39a67c766bc355a8c146327b8d"
CHAIN = "37017da4a145635e58b618b57906615000003a79f68622582d88297659cc9990"
BUFFER = "34f415cf5fbfc7077316807da0c0bb02a654ccd08f7ca9668694fb28a7d32943"
BASE = "bc15a6f78780179fa0d4572d7c0ba23cd4c14aac9164eafaf4163aaabf8d9c53"
PRODUCTS = "f0829d5cbc20382ce5e8597b04e1d25438cfc44092940a5ce4fd6210713f38f1"
NOMINAL = ("nominal-core", "nominal-elf")
REFUSAL = "nominal_admission_or_assembly_refused"


def sha(raw):
    return sha256(raw).hexdigest()


def install(args):
    work, archive = args.work.resolve(), args.archive.resolve(strict=True)
    checked(archive, args.sha256)
    os.umask(0o077)
    work.mkdir()
    subprocess.run(["/usr/bin/tar", "-xJf", archive, "--no-same-owner"], cwd=work, check=True)
    before, home = work / "initial", work / "新 位置"
    config = json.loads(subprocess.check_output([work / NAME / "install.sh", before], cwd=work))
    require(config["mcpServers"]["hia"] == dict(command=str(before / "hia-mcp"), args=[]), "initial config")
    before.rename(home)
    digest = sha((work / NAME / "SHA256SUMS").read_bytes())
    authorize(home, digest)
    checked(home / "session/bin/hia-complete", APP)
    for fmt, decode, key in [("--json", json.loads, "mcpServers"), ("--toml", tomllib.loads, "mcp_servers")]:
        data = decode(subprocess.check_output([home / "config.sh", fmt], text=True))
        require(data[key]["hia"] == dict(command=str(home / "hia-mcp"), args=[]), "relocated config")
    lines = subprocess.check_output([home / "selftest.sh"], text=True, timeout=200).splitlines()
    require(len(lines) == 7 and lines[-1] == "HIA MCP offline check passed", "offline smoke")
    return home, dict(archive_sha256=args.sha256, manifest_sha256=digest, assembler_sha256=APP,
                      relocated=True, smoke=lines, deployment=False, artifacts_executed=False)


class Wire:
    """Check the live schemas and all typed successes and refusals, including later pages."""
    def __init__(self, client):
        self.client, self.validators, self.calls = client, {}, Counter()

    def rpc(self, method, params):
        if method == "tools/call":
            tool = params["name"]
            self.validators[tool]["inputSchema"].validate(params["arguments"])
            self.calls[tool] += 1
        result = self.client.rpc(method, params)
        self.client.protocol_records.clear()
        if method == "tools/list":
            tools = result["tools"]
            pins = dict(line.split()[::-1] for line in checked(HERE / "derived.sha256", DERIVED).decode().splitlines())
            require(sha((json.dumps(tools, sort_keys=True, indent=2)+"\n").encode()) == pins["tools.json"],
                    "unexpected live tool definitions")
            for t in tools:
                validators = self.validators[t["name"]] = {}
                for field in ("inputSchema", "outputSchema"):
                    Draft202012Validator.check_schema(t[field])
                    validators[field] = Draft202012Validator(t[field])
        else:
            self.validators[tool]["outputSchema"].validate(result["structuredContent"])
        return result

    def expect_error(self, name, arguments, code):
        from tools.hia_agent_native_transport import QualificationFailure

        try:
            self.client.rpc("tools/call", dict(name=name, arguments=arguments))
        except QualificationFailure:
            result = self.client.protocol_records.pop()["response"]
            require(result["error"]["code"] == code and "result" not in result, "wrong RPC error")
        else:
            raise ValueError("expected RPC error")


def discover(guide, previous):
    rules = guide.describe()
    output = {}
    validator = Draft202012Validator(rules["selection_schema"])
    for row in rules["syntax"]["routes"]:
        goal = {k: row[k] for k in ("input", "product", "abi")} | {"targets": [rules["syntax"]["target"]]}
        validator.validate(goal)
        selection = guide.select(goal)
        mode = row["mode"]
        require(selection["status"] == "selected" and selection["arguments"] == guide.examples[mode], "selection")
        meta, data = guide.assemble(selection["arguments"])
        require(data is not None, "example rejected: " + mode)
        output[mode] = dict(source_sha256=meta["source_sha256"], sha256=meta["sha256"], bytes=len(data),
                            format=meta["format"])
        if mode not in NOMINAL:
            for key in ("source_sha256", "sha256", "bytes"):
                require(output[mode][key] == previous["examples"][mode][key], "legacy mismatch " + mode)
    require(set(output) == set(previous["examples"]) | set(NOMINAL), "mode coverage")
    return output


def load_cases(args, root):
    for folder, name, pin in [(args.records, "cases.py", RECORDS), (args.enums, "enum_cases.py", ENUM),
                              (args.chains, "chain_cases.py", CHAIN), (args.complete, "buffer_cases.py", BUFFER)]:
        checked(folder / name, pin)
        sys.path.insert(0, str(folder.resolve(strict=True)))
    import cases, enum_cases, buffer_cases, chain_cases

    items = json.loads(checked(args.products, PRODUCTS))["products"]
    refs = {p["source_sha256"]: p for p in items if p["profile"].startswith("hepta.hia.composite.")}
    sources = {Path(r["path"]).stem: checked(root / r["path"], pin) for pin, r in refs.items()}
    groups = [("record", cases, [sources["partial_record"], sources["stored_loan_record"]]),
              ("enum", enum_cases, [sources["generic_owned_enum"]]),
              ("chain", chain_cases, [sources["composite_v2"]]),
              ("buffer", buffer_cases, [sources["cooperative_task"]])]
    good, bad = [], []
    for suite, module, params in groups:
        for name, raw in module.positives(*params, *([chain_cases] if module == buffer_cases else [])):
            good.append((suite + "/" + name, raw))
        for name, raw in module.negatives(*params):
            bad.append((suite + "/" + name, raw))
    require(len(good) == 138 and len(bad) == 127 and len({sha(r) for _, r in good+bad}) == 265,
            "unexpected native test corpus")
    return good, bad, refs, sources


def validate(guide, home, corpus, reference):
    from hepta.hia_program import verify_program, HIAProgramRejected

    positives, negatives, refs, sources = corpus
    actual, rejected, direct, captured = [], {}, [], {}
    pages, sizes = Counter(), Counter()
    for i, (label, raw) in enumerate(positives):
        core, obj = [guide.assemble(dict(mode=mode, source=raw.decode(), length=97)) for mode in NOMINAL]
        require(core[1] is not None and obj[1] is not None, "nominal rejection " + label)
        expected = verify_program(raw).canonical_bytes
        require(expected == core[1] == verify_program(core[1]).canonical_bytes, "Core disagreement " + label)
        prior = guide.assemble(dict(mode="core-elf", source=core[1].decode()))
        require(obj[1] == prior[1], "HBC1 / HBJ1 disagreement " + label)
        for meta, data in (core, obj, prior):
            pages[meta["mode"]] += meta["pages"]
            sizes[meta["mode"]] += len(data)
        key = sha(raw)
        if key in refs:
            r = refs[key]
            require(sha(core[1]) == r["payload_sha256"] and sha(obj[1]) == r["sha256"]
                    and len(obj[1]) == r["bytes"], "prior source disagreement")
            captured[Path(r["path"]).stem] = dict(core_sha256=sha(core[1]), object_sha256=sha(obj[1]),
                                                 core_pages=core[0]["pages"], object_pages=obj[0]["pages"],
                                                 core_bytes=len(core[1]), object_bytes=len(obj[1]))
        actual.append(dict(name=label, source=key, core=sha(core[1]), core_bytes=len(core[1]),
                           object=sha(obj[1]), object_bytes=len(obj[1])))
        if i % 30 == 29:
            print("positives", i+1, file=sys.stderr, flush=True)
    require(len(captured) == 5, "original coverage")
    by_name = {r["name"]: r for r in reference["matched"]}
    require(len(actual) == len(by_name) and all(all(by_name[r["name"]][k] == v for k, v in r.items())
                                               for r in actual), "direct native comparison")
    for label, raw in negatives:
        try:
            verify_program(raw)
        except HIAProgramRejected as err:
            rejected[label] = err.code
        else:
            raise ValueError("unexpected acceptance " + label)
        try:
            source = raw.decode()
        except UnicodeDecodeError:
            # MCP uses Unicode strings. Test these two byte sequences only through the pinned CLI.
            direct.append(label)
            for magic in (b"HBC0", b"HBC1"):
                child = subprocess.run(["/usr/bin/prlimit", "--as=134217728", "--cpu=6", "--core=0",
                                        "--nofile=64", "--fsize=0", "--", home / "session/bin/hia-complete"],
                                       env={}, input=magic+raw, capture_output=True, timeout=120)
                require(child.returncode == 2 and not child.stdout and not child.stderr, "CLI invalid UTF-8")
            continue
        for mode in NOMINAL:
            result, data = guide.assemble(dict(mode=mode, source=source))
            require(data is None and result["reason"] == REFUSAL, "expected refusal " + label)
    require(rejected == reference["rejected"] and len(direct) == 2, "refusal coverage")
    return dict(positive_sources=len(actual), prior_and_core_matches=len(actual), originals=captured,
                positive_receipts_sha256=sha(json.dumps(actual, sort_keys=True).encode()),
                positive_pages=pages, positive_bytes=sizes, mcp_negative_sources=len(negatives)-len(direct),
                mcp_negative_assemblies=2*(len(negatives)-len(direct)), cli_only_non_utf8=direct)


def controls(guide, wire, sources):
    from guide import ASSEMBLE, READ, call
    from hepta.hia_program import verify_program
    import chain_cases as tasks

    raw = sources["partial_record"]
    source = raw.decode()
    result, artifact = guide.assemble(dict(mode="nominal-core", source=source, length=73))
    cursor = {k: result[k] for k in ("generation", "source_sha256", "sha256")} | dict(offset=0)
    require(artifact and result["pages"] == 2, "cache seed")
    page = call(wire.rpc, READ, cursor | dict(offset=37, length=79))
    require(bytes.fromhex(page["bytes_hex"]) == artifact[37:116], "nonsequential read")
    for extra, expected in [(dict(source_sha256="0"*64), "no_matching_artifact"),
                            (dict(sha256="0"*64), "no_matching_artifact"),
                            (dict(generation=result["generation"]+1), "no_matching_artifact"),
                            (dict(offset=len(artifact)), "offset_out_of_range")]:
        require(call(wire.rpc, READ, cursor | extra) == dict(status="rejected", reason=expected), "invalid cursor")
    meta, obj = guide.assemble(dict(mode="nominal-core", source="{"))
    require(obj is None and meta["reason"] == REFUSAL and meta["diagnostic"]["code"] == "invalid_json"
            and meta["diagnostic"]["location"]["byte_start"] == 1, "syntax diagnostic")
    require(call(wire.rpc, READ, cursor) == dict(status="rejected", reason="no_matching_artifact"),
            "stale page after rejection")
    require(guide.assemble(dict(mode="nominal-core", source=source))[1] == artifact, "resubmission")

    wrong = [("elf", "HBC1"+source, "source_or_mode_rejected"),
             ("core-elf", source, "core_admission_or_assembly_refused"),
             ("nominal-elf", artifact.decode(), REFUSAL),
             ("nominal-core", "HBJ1"+source, REFUSAL),
             ("nominal-elf", "HBC0"+source, REFUSAL)]
    base = tasks.make("u64", "u8", "start poll join")
    base["types"].append(dict(name="More", kind="record", params=[],
                              fields=[tasks.val(f"c{i}", "chain") for i in range(7)]))
    extra = [tasks.wire(base)]
    base["types"].pop()
    base["functions"].extend(tasks.fn(f"extra{i}", [], [], [], [], []) for i in range(22))
    extra.append(tasks.wire(base))
    for data in extra:
        verify_program(data)
        for mode in NOMINAL:
            wrong.append((mode, data.decode(), REFUSAL))
    for mode, body, expected in wrong:
        meta, data = guide.assemble(dict(mode=mode, source=body))
        require(data is None and meta["reason"] == expected, "wrong-route or unsupported-profile control")
    oversized = source + " "*(131073-len(raw))
    require(verify_program(oversized.encode()).canonical_bytes == artifact, "source padding")
    controls = [dict(mode="nominal-core", source=oversized),
                dict(mode="nominal-elf", source="é"*65537),
                dict(mode="nominal-core", source=source, exports=["entry"], max_bytes_per_buffer=32),
                dict(mode="nominal-elf", source=source, length=32769),
                dict(mode="nominal-exports", source=source),
                dict(mode="nominal-core", source="\x00"),
                dict(mode="elf", source=" " * 1048577),
                dict(mode="core-elf", source=" " * 262145)]
    for args in controls:
        try:
            guide.validate(args)
        except ValueError:
            pass
        else:
            raise ValueError("SDK should decline invalid request")
        wire.expect_error(ASSEMBLE, args, -32602)
    wire.expect_error("hia_other", {}, -32601)
    return dict(cache_random_access=True, cursor_refusals=5, corrected_after_error=True,
                incompatible_and_unsupported=len(wrong), invalid_params=len(controls), unknown_tool=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "hepta-root", "work", "products", "records", "chains", "enums", "complete"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--static", type=Path, default=HERE.parent / "hia_static_mcp")
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python -IB")
    root = args.hepta_root.resolve(strict=True)
    checked(root / "tools/hia_agent_native_transport.py", CLIENT)
    previous = json.loads(checked(args.static / "quick.json", BASE))
    reference_pin = "878666fb246d35b1dad90e2f86e7acaec8638f9d468d8ab862b4f430536bbaed"
    reference = json.loads(checked(args.complete / "report.json", reference_pin))
    require(reference["pipeline_sha256"] == APP, "expected same native executable")
    home, report = install(args)
    from guide import Guide
    sys.path.insert(0, str(root))
    from tools.hia_agent_native_transport import MCPStdio

    samples = load_cases(args, root)
    with MCPStdio([str(home / "hia-mcp")], cwd=home.parent, env={"PATH": ""}, timeout=150) as client:
        wire = Wire(client)
        guide = Guide(wire.rpc)
        report["examples"] = discover(guide, previous)
        report["controls"] = controls(guide, wire, samples[3])
        report["nominal"] = validate(guide, home, samples, reference)
        report.update(tool_calls=wire.calls, rpc_count=client.counter,
                      native_reference_sha256=reference_pin, prior_reference_sha256=BASE)
        require(not client.stderr(), "unexpected stderr")
    require(client.process.returncode == 0, "MCP shutdown")
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
