"""Admit the complete public190 source before the unchanged historical readers.

The independent output restores the exact public175 graph and workflow. No
current product file is edited. The existing writer, read and historical58
readers then consume their original complete authorities and actual files.
This operation establishes source custody only, never execution qualification.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types


PREFIX = Path("tests/hia_native/historical_public58")
PROFILE = PREFIX / "PUBLIC_ROUTES_PROJECTION.json"
PROFILE_PIN = {'bytes': 16335, 'sha256': '67ad106783db2223f8d962498c7dd997322fbd61996862f9d642cd995108bc52', 'git_blob': '6626cf21b22dfb43a7967f09b34beec51fe1185b'}
READER = PREFIX / "writer_projection.py"
READER_SHA256 = "87814848731d6c3fee2173ad0421a41ade3956753320616fffd8c791851b6bef"
CURRENT_BINDING_SHA256 = "92b176999326cab4980dedfdebd96c6ee64ec609ef46ce06905bf15aef84751f"
RETAINED_BINDING_SHA256 = "2e02569c77e019ae707719680e3d17dd05955fa3a2e2e25024bcb26b955a11ae"
RECEIPT = "PUBLIC_ROUTES_SOURCE_PROJECTION.json"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def old_reader(source):
    path = source / READER
    require(path.resolve(strict=True) == path and path.is_file(),
            "ordinary retained writer projection reader required")
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == READER_SHA256,
            "complete original writer projection reader changed")
    module = types.ModuleType("retained_writer_projection")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def manifest(source):
    writer = old_reader(source)
    reader, retained = writer.manifest(source)
    raw = reader.read(source, PROFILE)
    require(reader.pin(raw) == PROFILE_PIN, "public routes projection authority changed")
    value = json.loads(raw)
    require(value["schema"] == "hepta.historical-public58.public-routes-source-projection.v1",
            "public routes projection schema changed")
    require(value["current_binding"]["sha256"] == CURRENT_BINDING_SHA256
            and value["retained_binding"]["sha256"] == RETAINED_BINDING_SHA256
            and value["current_bound_sources"] == 1214 and value["retained_bound_sources"] == 1062
            and value["current_runtime_hia_images"] == 190 and value["retained_runtime_hia_images"] == 175
            and value["current_native_sources"] == 283 and value["retained_native_sources"] == 261,
            "complete public and retained source extents changed")
    require(len(value["restore"]) == 16 and len(value["exclude_native_sources"]) == 22
            and not set(value["restore"]) & set(value["exclude_native_sources"]),
            "public routes projection domains changed")
    require(value["historical_writer_reader"] == {"path": READER.as_posix(),
            **reader.pin(reader.read(source, READER))}, "original writer reader identity changed")
    require(all(value[name] is False for name in ("whole_runtime_replaced", "production_activated",
            "old_stack_removal_qualified", "historical_pass_relabelled")),
            "source projection cannot qualify runtime behavior")
    require(set(value["workflow_inputs"]) == set(retained["workflow_inputs"]),
            "complete original workflow domain changed")
    return writer, reader, value, retained


def admit(source):
    require(source.resolve(strict=True) == source, "ordinary public source root required")
    writer, reader, value, retained_profile = manifest(source)
    captured = {}

    def capture(name, identity):
        raw = reader.read(source, name)
        actual = reader.pin(raw)
        require(all(actual[key] == expected for key, expected in identity.items()),
                "public routes projection preimage changed: " + str(name))
        require(str(name) not in captured or captured[str(name)] == raw,
                "public source changed between captures: " + str(name))
        captured[str(name)] = raw
        return raw

    for field, count in (("current_binding", 1214), ("retained_binding", 1062)):
        row = value[field]
        binding = json.loads(capture(row["path"],
            {key: row[key] for key in ("bytes", "sha256", "git_blob")}))
        require(len(binding["sources"]) == count, "complete public source closure changed")
        for name, identity in binding["sources"].items():
            selected = value["restore"].get(name, {}).get("fixture", name) if field == "retained_binding" else name
            capture(selected, identity)

    old = reader.manifest(source)
    retained_native = {**old["current_native_sources"], **retained_profile["exclude_native_sources"]}
    require(len(retained_native) == 261 and not set(retained_native) & set(value["exclude_native_sources"]),
            "retained and added native source domains overlap")
    native = {path.relative_to(source).as_posix() for path in (source / "native").rglob("*.hepta")}
    require(native == set(retained_native) | set(value["exclude_native_sources"]) and len(native) == 283,
            "complete public native inventory changed")
    for name, identity in {**retained_native, **value["exclude_native_sources"]}.items():
        capture(name, identity)
    for name, row in value["restore"].items():
        capture(name, row["current"])
        capture(row["fixture"], row["retained"])
    for name, identity in value["workflow_inputs"].items():
        capture(name, identity)
        capture(value["restore"].get(name, {}).get("fixture", name), retained_profile["workflow_inputs"][name])
    fixtures = source / PREFIX / "public_routes_projection_source"
    require({path.relative_to(fixtures).as_posix() for path in fixtures.rglob("*") if path.is_file()}
            == {".github/workflows/hia-runtime-native.yml"}, "public workflow fixture inventory changed")
    for name, raw in captured.items():
        require(reader.read(source, name) == raw, "public source changed at terminal readback: " + name)
    require({path.relative_to(source).as_posix() for path in (source / "native").rglob("*.hepta")} == native,
            "public native inventory changed at terminal readback")
    return writer, reader, value


def project(source, output):
    require(sys.flags.optimize == 0, "public source projection requires assertions enabled")
    source = source.absolute()
    writer, reader, value = admit(source)
    output = output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_relative_to(source), "fresh independent public projection output required")
    original = writer.snapshot(source, reader)
    expected = dict(original)
    output.mkdir(mode=0o700)
    for name, identity in original.items():
        raw, mode = reader.regular(source, name)
        require({**reader.pin(raw), "mode": mode} == identity, "public source changed before copy: " + name)
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(mode)
    for name, row in value["restore"].items():
        require(reader.pin(reader.read(output, name)) == row["current"], "public restore preimage changed")
        raw = reader.read(source, row["fixture"])
        require(reader.pin(raw) == row["retained"], "public retained source changed")
        (output / name).write_bytes(raw)
        expected[name] = {**row["retained"], "mode": original[name]["mode"]}
    for name, identity in value["exclude_native_sources"].items():
        require(reader.pin(reader.read(output, name)) == identity, "public exclusion preimage changed")
        (output / name).unlink()
        del expected[name]
    require(writer.snapshot(output, reader) == expected, "undeclared public projection bytes or modes changed")
    require(writer.snapshot(source, reader) == original, "current public source changed during projection")
    writer.admit(output)
    admit(source)
    receipt = dict(schema="hepta.historical-public58.public-routes-source-projection-receipt.v1",
        status="PUBLIC_ROUTES_SOURCE_PROJECTED", authority=PROFILE_PIN,
        input_source=str(source), output_source=str(output), input_files=original, projected_files=expected,
        restored_paths=sorted(value["restore"]), excluded_native_paths=sorted(value["exclude_native_sources"]),
        current_runtime_hia_images=190, retained_runtime_hia_images=175,
        current_bound_sources=1214, retained_bound_sources=1062,
        native_or_rust_executed=False, historical_pass_relabelled=False,
        current_production_sources_unchanged=True, whole_runtime_replaced=False, old_path_removed=False)
    with (output / RECEIPT).open("x") as stream:
        json.dump(receipt, stream, sort_keys=True, indent=2)
        stream.write("\n")
    verify(source, output)
    return receipt


def verify(source, output):
    source, output = source.absolute(), output.absolute()
    require(output.resolve(strict=True) == output, "ordinary projected source root required")
    writer, reader, value = admit(source)
    receipt = json.loads(reader.read(output, RECEIPT))
    require(receipt["schema"] == "hepta.historical-public58.public-routes-source-projection-receipt.v1"
            and receipt["status"] == "PUBLIC_ROUTES_SOURCE_PROJECTED" and receipt["authority"] == PROFILE_PIN,
            "public projection receipt authority changed")
    require(receipt["input_source"] == str(source) and receipt["output_source"] == str(output),
            "public projection receipt belongs to another root")
    require(receipt["restored_paths"] == sorted(value["restore"])
            and receipt["excluded_native_paths"] == sorted(value["exclude_native_sources"]),
            "public projection receipt scope changed")
    require(receipt["current_runtime_hia_images"] == 190 and receipt["retained_runtime_hia_images"] == 175
            and receipt["current_bound_sources"] == 1214 and receipt["retained_bound_sources"] == 1062,
            "public projection receipt source extents changed")
    require(all(receipt[name] is False for name in ("native_or_rust_executed", "historical_pass_relabelled",
            "whole_runtime_replaced", "old_path_removed")) and receipt["current_production_sources_unchanged"] is True,
            "source receipt falsely qualifies runtime behavior")
    original = writer.snapshot(source, reader)
    require(receipt["input_files"] == original, "public projection source drifted")
    expected = dict(original)
    for name, row in value["restore"].items():
        expected[name] = {**row["retained"], "mode": original[name]["mode"]}
    for name in value["exclude_native_sources"]:
        del expected[name]
    require(receipt["projected_files"] == expected and writer.snapshot(output, reader) == expected,
            "complete public projected receipt or files changed")
    writer.admit(output)
    require(writer.snapshot(source, reader) == original and writer.snapshot(output, reader) == expected,
            "public projection changed at terminal readback")
    return dict(status="PUBLIC_ROUTES_SOURCE_PROJECTION_VERIFIED", restored_paths=16,
        excluded_native_paths=22, current_runtime_hia_images=190, retained_runtime_hia_images=175,
        current_bound_sources=1214, retained_bound_sources=1062,
        native_or_rust_executed=False, historical_pass_relabelled=False)


def matches(source):
    return (source / PROFILE).is_file() and hashlib.sha256(
        (source / "native/runtime_mcp_sources.json").read_bytes()).hexdigest() == CURRENT_BINDING_SHA256


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check-only", action="store_true")
    modes.add_argument("--project-writer", action="store_true")
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
            "public source projection must run with -I -B and assertions enabled")
    source = args.source.absolute()

    def compose(output, check=False):
        current = output if args.project_writer else output.with_name(output.name + ".public-writer")
        project(source, current)
        if args.project_writer:
            result = verify(source, current)
            result["source_root"] = str(current)
            return result
        command = [sys.executable, "-I", "-B", str(current / READER), "--source", str(current)]
        command += ["--check-only"] if check else ["--output", str(output)]
        completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        (current / "retained.stdout").write_bytes(completed.stdout)
        (current / "retained.stderr").write_bytes(completed.stderr)
        require(completed.returncode == 0, "unchanged original writer projection failed: "
                + completed.stderr.decode(errors="replace"))
        verify(source, current)
        result = json.loads(completed.stdout)
        result["public_routes_source_projection"] = dict(authority=PROFILE_PIN,
            current_source=str(source), retained_source=str(current), current_runtime_hia_images=190,
            retained_runtime_hia_images=175, native_or_rust_executed=False, historical_pass_relabelled=False)
        return result

    if args.check_only:
        with tempfile.TemporaryDirectory(prefix="hia-public-routes-profile-") as directory:
            result = compose(Path(directory) / "profile", check=True)
    else:
        require(args.output is not None, "public source projection output is required")
        result = compose(args.output.absolute())
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
