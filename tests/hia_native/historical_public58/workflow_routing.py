"""Bind current CI routing to the unchanged public190 source readers.

Only three workflow files are restored in a separate source directory. Product
sources, historical authorities, reader implementations, test cases and budgets
remain byte-for-byte unchanged. The original complete public190 admission runs
on that directory before any lower-generation reader may consume it.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import types


PREFIX = Path("tests/hia_native/historical_public58")
PROFILE = PREFIX / "WORKFLOW_ROUTING.json"
PROFILE_SHA256 = "55f7e0dd5a251210346d0e19f7bb24445766939b656cb2b60fe81fc15b8bc09f"
READER = PREFIX / "public_routes_projection.py"
READER_SHA256 = "9ddec48957574652f8746ee34c2265b9ca00668f8d268a3c7bfaea4b16627ad1"
BINDING_SHA256 = "92b176999326cab4980dedfdebd96c6ee64ec609ef46ce06905bf15aef84751f"
RECEIPT = "WORKFLOW_ROUTING_SOURCE.json"
WORKFLOWS = frozenset(".github/workflows/" + name for name in (
    "hia-historical-source-custody.yml", "hia-public-current.yml", "hia-runtime-native.yml"))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def reader(source):
    path = source / READER
    require(path.resolve(strict=True) == path and path.is_file(), "ordinary public reader required")
    raw = path.read_bytes()
    require(digest(raw) == READER_SHA256, "original public reader changed")
    module = types.ModuleType("original_public_routes_for_workflows")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def authority(source):
    routes = reader(source)
    writer, stable, retained, _ = routes.manifest(source)
    raw = stable.read(source, PROFILE)
    require(digest(raw) == PROFILE_SHA256, "workflow routing authority changed")
    value = json.loads(raw)
    require(value["schema"] == "hepta.historical-public58.workflow-routing.v1"
            and value["base_commit"] == "aa989b36d8b4fd9bc738de95dbfb72edc8520021"
            and value["current_binding_sha256"] == BINDING_SHA256,
            "workflow routing source authority changed")
    require(set(value["restore"]) == WORKFLOWS, "workflow routing domain changed")
    fixture = source / PREFIX / "workflow_routing_source"
    require({p.relative_to(fixture).as_posix() for p in fixture.rglob("*") if p.is_file()}
            == WORKFLOWS, "workflow fixture inventory changed")
    captured = {PROFILE.as_posix(): raw}
    for name, row in value["restore"].items():
        require(row["fixture"] == (PREFIX / "workflow_routing_source" / name).as_posix()
                and row["retained"] == retained["workflow_inputs"][name]
                and row["mode"] == 0o644, "original workflow identity changed")
        raw, mode = stable.regular(source, row["fixture"])
        require(stable.pin(raw) == row["retained"] and mode == row["mode"],
                "original workflow bytes or mode changed: " + name)
        captured[row["fixture"]] = raw
    for name, raw in captured.items():
        require(stable.read(source, name) == raw, "workflow authority changed at terminal readback")
    return routes, writer, stable, value


def needs_projection(source):
    routes, writer, stable, value = authority(source)
    actual = {name: stable.pin(stable.read(source, name)) for name in WORKFLOWS}
    if all(actual[name] == row["retained"] for name, row in value["restore"].items()):
        return False
    require(all(actual[name] == row["current"] for name, row in value["restore"].items()),
            "current workflow preimage changed or generations are mixed")
    return True


def project(source, output):
    source, output = source.absolute(), output.absolute()
    require(source.resolve(strict=True) == source, "ordinary workflow source root required")
    routes, writer, stable, value = authority(source)
    require(needs_projection(source), "workflow source is already retained")
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_relative_to(source), "fresh independent workflow output required")
    original = writer.snapshot(source, stable)
    require(original["native/runtime_mcp_sources.json"]["sha256"] == BINDING_SHA256,
            "current product source binding changed")
    expected = dict(original)
    output.mkdir(mode=0o700)
    for name, identity in original.items():
        raw, mode = stable.regular(source, name)
        require({**stable.pin(raw), "mode": mode} == identity,
                "source changed before workflow copy: " + name)
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(mode)
    for name, row in value["restore"].items():
        require(original[name] == {**row["current"], "mode": row["mode"]},
                "current workflow bytes or mode changed: " + name)
        raw = stable.read(source, row["fixture"])
        require(stable.pin(raw) == row["retained"], "workflow fixture changed before restore")
        (output / name).write_bytes(raw)
        expected[name] = {**row["retained"], "mode": row["mode"]}
    require(writer.snapshot(output, stable) == expected, "undeclared workflow projection change")
    require(writer.snapshot(source, stable) == original, "current source changed during workflow projection")
    routes.admit(output)
    receipt = dict(schema="hepta.historical-public58.workflow-routing-receipt.v1",
        status="WORKFLOW_SOURCE_PROJECTED", authority_sha256=PROFILE_SHA256,
        input_source=str(source), output_source=str(output), input_files=original,
        projected_files=expected, restored_paths=sorted(WORKFLOWS),
        product_sources_unchanged=True, historical_pass_relabelled=False,
        native_or_rust_executed=False, whole_runtime_replaced=False, old_path_removed=False)
    with (output / RECEIPT).open("x") as stream:
        json.dump(receipt, stream, sort_keys=True, indent=2)
        stream.write("\n")
    verify(source, output)
    return receipt


def verify(source, output):
    source, output = source.absolute(), output.absolute()
    routes, writer, stable, value = authority(source)
    require(source.resolve(strict=True) == source and output.resolve(strict=True) == output,
            "ordinary workflow receipt roots required")
    receipt = json.loads(stable.read(output, RECEIPT))
    require(receipt["schema"] == "hepta.historical-public58.workflow-routing-receipt.v1"
            and receipt["status"] == "WORKFLOW_SOURCE_PROJECTED"
            and receipt["authority_sha256"] == PROFILE_SHA256
            and receipt["input_source"] == str(source) and receipt["output_source"] == str(output)
            and receipt["restored_paths"] == sorted(WORKFLOWS), "workflow receipt authority changed")
    require(receipt["product_sources_unchanged"] is True
            and all(receipt[key] is False for key in ("historical_pass_relabelled",
                "native_or_rust_executed", "whole_runtime_replaced", "old_path_removed")),
            "workflow source receipt cannot qualify execution")
    original = writer.snapshot(source, stable)
    require(receipt["input_files"] == original and needs_projection(source), "workflow source drifted")
    expected = dict(original)
    for name, row in value["restore"].items():
        require(original[name] == {**row["current"], "mode": row["mode"]}, "workflow preimage drifted")
        expected[name] = {**row["retained"], "mode": row["mode"]}
    require(receipt["projected_files"] == expected and writer.snapshot(output, stable) == expected,
            "complete workflow output bytes, modes or receipt changed")
    routes.admit(output)
    require(writer.snapshot(source, stable) == original and writer.snapshot(output, stable) == expected,
            "workflow source changed at terminal readback")
    return dict(status="WORKFLOW_SOURCE_PROJECTION_VERIFIED", restored_workflows=len(WORKFLOWS),
        authority_sha256=PROFILE_SHA256, native_or_rust_executed=False,
        historical_pass_relabelled=False, product_sources_unchanged=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--target", choices=("writer", "profile"), required=True)
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
            "workflow routing requires -I -B and assertions")
    source, output = args.source.absolute(), args.output.absolute()
    staged = output.with_name(output.name + ".workflow-source")
    project(source, staged)
    routes = reader(staged)
    writer_root = output if args.target == "writer" else output.with_name(output.name + ".public-writer")
    routes.project(staged, writer_root)
    routes.verify(staged, writer_root)
    if args.target == "profile":
        command = [sys.executable, "-I", "-B", str(writer_root / routes.READER),
                   "--source", str(writer_root), "--output", str(output), "--project-profile"]
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        (staged / "retained.stdout").write_bytes(result.stdout)
        (staged / "retained.stderr").write_bytes(result.stderr)
        require(result.returncode == 0, "original profile projection failed: " + result.stderr.decode(errors="replace"))
        routes.verify(staged, writer_root)
    proof = verify(source, staged)
    print(json.dumps(dict(source_root=str(output), target=args.target, workflow_projection=proof), sort_keys=True))


if __name__ == "__main__":
    main()
