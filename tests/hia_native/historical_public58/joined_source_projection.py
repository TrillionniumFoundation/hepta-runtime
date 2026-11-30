"""Join the fixed public249 source and fixed Session qualification generations.

All original readers remain byte-for-byte inputs.  A complete public190 view
receives the seven fixed Session entry files before that original reader runs;
no historical receipt or completed source inventory is rewritten afterward.
Current-only namespace sources retain their complete bytes and modes in
physical preimages outside the exact old native inventory.
"""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import types


PREFIX = Path("tests/hia_native/historical_public58")
SELF = PREFIX / "joined_source_projection.py"
PROFILE = PREFIX / "JOINED_SOURCE_PROFILE.json"
FIXTURE = PREFIX / "joined_source_projection_source"
PREIMAGES = PREFIX / "joined_source_projection_preimages"
MATERIALIZER = PREFIX / "materialize.py"
SESSION = PREFIX / "session_routing_projection.py"
INODE = PREFIX / "inode_source_projection.py"
BINDING = "native/runtime_mcp_sources.json"
PRODUCT = "6a4b29ab7cf21111b4dcf5769bdb73ace07c6e62"
SESSION_COMMIT = "1f067edf636061b5c54bebc5cde8be3d0342b1ab"
PUBLIC190 = "aa989b36d8b4fd9bc738de95dbfb72edc8520021"
PRODUCT_BINDING = "a890e50040e5101278cae6323cff43bb76f8a1d297459c5d3affb0efaa54745b"
PUBLIC190_BINDING = "92b176999326cab4980dedfdebd96c6ee64ec609ef46ce06905bf15aef84751f"
PROFILE_PIN = {'bytes': 39469, 'sha256': 'b92f6507ee08b4b3fa78ad37408c5b2510aa8c32733a5744397886b5eba3b1ff', 'git_blob': '3ec53730435b0b6670625bf52c38f24274b5a84d'}
FALSE_FLAGS = ("native_or_rust_executed", "historical_pass_relabelled",
               "whole_runtime_replaced", "production_activated", "old_path_removed")
FILES = {
    ".github/workflows/hia-historical-source-custody.yml",
    ".github/workflows/hia-public-current.yml",
    ".github/workflows/hia-runtime-native.yml",
    ".github/workflows/hia-runtime-original-shard.yml",
    "scripts/qualify_hia_runtime_native.py",
    "scripts/compare_hia_runtime_rust.py",
    MATERIALIZER.as_posix(),
}
CONTRIBUTION = "c2daa6c57dcc3aef99ea478efcef82db3bdde3d5"
CONTRIBUTION_PAYLOAD = "ed39e18b5bb9371bfb55642ec91dbe14dfb62cd95db6482cdef908db21db412d"
CURRENT_ONLY = {
    ".github/workflows/hia-native-namespace-metadata.yml",
    "asm/namespace_metadata.S",
    "authoring/namespace_metadata/ABI.md",
    "authoring/namespace_metadata/author.py",
    "authoring/namespace_metadata/policy.pseudo",
    "authoring/namespace_metadata/qualify.py",
    "authoring/namespace_metadata/reference/COPYING.glibc",
    "authoring/namespace_metadata/reference/actual.rs",
    "authoring/namespace_metadata/reference/glibc-statx-generic.c",
    "authoring/namespace_metadata/reference/glibc-statx.c",
    "authoring/namespace_metadata/reference/rust195-unix.rs",
    "authoring/namespace_metadata/run.py",
    "native/namespace_metadata.hepta",
    "native/namespace_metadata_composition.json",
    "qualification/namespace_metadata/v1/verification.json",
    "scripts/hia_native_namespace_metadata.py",
}
EXTERNAL_INPUTS = {
    "docs/qualification/NATIVE_EVIDENCE_TRANSPORT.md",
}
CONTRIBUTION_RELOCATIONS = {
    "archives/repository-history/runtime-c2daa-generation-bound-sources.json":
        "runtime_support/c2daa_generation_sources.json",
}
CONTRIBUTION_FIXTURES = PREFIX / "joined_contribution_source"
CONTRIBUTION_WORKFLOW_ORIGINALS = {
    ".github/workflows/hia-native-namespace-metadata.yml": {
        "bytes": 2684,
        "sha256": "7b37d5da86551d183d03d0b8553ba01ae9cecfd6e72c55ad8fd9de2275c9d857",
        "git_blob": "829c34e12e9f89976cf3a7fad131c22b4662547d",
    },
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())


def regular(root, name):
    relative = Path(name)
    require(not relative.is_absolute() and ".." not in relative.parts, "ordinary relative source path required")
    path = root / relative
    require(path.resolve(strict=True) == path and not path.is_symlink()
            and stat.S_ISREG(path.stat().st_mode), "ordinary source file required: " + str(name))
    return path.read_bytes(), stat.S_IMODE(path.stat().st_mode)


def identity(root, name):
    raw, mode = regular(root, name)
    return {**pin(raw), "mode": mode}


def inventory(root, folder):
    path = root / folder
    require(path.resolve(strict=True) == path and path.is_dir(), "ordinary fixture directory required")
    names = set()
    for child in path.rglob("*"):
        require(not child.is_symlink(), "source fixture refuses symbolic links")
        if not child.is_dir():
            require(stat.S_ISREG(child.stat().st_mode), "source fixture requires regular files")
            names.add(child.relative_to(root).as_posix())
    return names


def load_original(root, name, expected):
    raw, mode = regular(root, name)
    require(pin(raw) == expected and mode == 0o644, "fixed original reader changed: " + str(name))
    module = types.ModuleType("joined_retained_" + Path(name).stem)
    module.__file__ = str(root / name)
    exec(compile(raw, module.__file__, "exec"), module.__dict__)
    return module


def materializer_bytes(original, reader_sha256):
    marker = b'if __name__=="__main__":main()\n'
    require(original.count(marker) == 1, "fixed Session materializer entry changed")
    suffix = f'''# The complete public249 predecessor and Session entry have separate authorities.
_joined_previous_main = main
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    source = args.source.absolute()
    if hashlib.sha256((source / "{BINDING}").read_bytes()).hexdigest() != "{PRODUCT_BINDING}":
        return _joined_previous_main()
    import types
    path = source / "{SELF.as_posix()}"
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != "{reader_sha256}":
        raise ValueError("complete joined source reader changed")
    module = types.ModuleType("current_joined_source_boundary")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module.materialize_current(source, args.output, args.check_only)

'''.encode()
    return original.replace(marker, suffix + marker)


def authority(root):
    root = root.resolve(strict=True)
    raw, mode = regular(root, PROFILE)
    require(pin(raw) == PROFILE_PIN and mode == 0o644, "joined source authority changed")
    value = json.loads(raw)
    require(value["schema"] == "hepta.runtime.joined-public249-session-source.v2"
            and value["product_commit"] == PRODUCT and value["session_commit"] == SESSION_COMMIT
            and value["public190_commit"] == PUBLIC190 and set(value["files"]) == FILES,
            "joined source generation domain changed")
    require(value["contribution_commit"] == CONTRIBUTION
            and value["contribution_payload_sha256"] == CONTRIBUTION_PAYLOAD
            and set(value["current_only"]) == CURRENT_ONLY
            and len(value["carried_inputs"]) == 24
            and set(value["preserved_external_paths"]) == EXTERNAL_INPUTS
            and EXTERNAL_INPUTS <= set(value["carried_inputs"])
            and value["contribution_path_relocations"] == CONTRIBUTION_RELOCATIONS
            and set(value["contribution_workflow_overrides"]) == set(CONTRIBUTION_WORKFLOW_ORIGINALS),
            "current-only contribution source domain changed")
    require(all(value[name] is False for name in FALSE_FLAGS), "source mapping cannot qualify execution")
    require(value["product_binding"]["sha256"] == PRODUCT_BINDING
            and value["public190_binding"]["sha256"] == PUBLIC190_BINDING
            and value["product_bound_sources"] == 1539 and value["public190_bound_sources"] == 1214,
            "joined product source scope changed")
    captured = {PROFILE.as_posix(): (raw, mode)}
    fixtures = set()
    for name, row in value["files"].items():
        require(row["mode"] == 0o644, "entry mode changed")
        for generation in ("product249", "public190", "session190"):
            item = row[generation]
            require(item["fixture"] == (FIXTURE / generation / name).as_posix(),
                    "undeclared fixture mapping")
            data = regular(root, item["fixture"])
            require(pin(data[0]) == item["identity"] and data[1] == row["mode"],
                    "complete original entry fixture changed: " + item["fixture"])
            captured[item["fixture"]] = data
            fixtures.add(item["fixture"])
    require(inventory(root, FIXTURE) == fixtures, "complete joined fixture inventory changed")
    for name, expected in {**value["original_inputs"], **value["controls"]}.items():
        data = regular(root, name)
        require(pin(data[0]) == expected and data[1] == 0o644, "fixed original source changed: " + name)
        captured[name] = data
    contribution_fixtures = set()
    for name, expected in CONTRIBUTION_WORKFLOW_ORIGINALS.items():
        row = value["contribution_workflow_overrides"][name]
        fixture = (CONTRIBUTION_FIXTURES / name).as_posix()
        require(row["original_commit"] == CONTRIBUTION and row["fixture"] == fixture
                and row["original"] == expected and row["current"] == value["current_only"][name],
                "contribution workflow override identity changed")
        data = regular(root, fixture)
        require(pin(data[0]) == expected and data[1] == 0o644,
                "original contribution workflow preimage changed")
        captured[fixture] = data
        contribution_fixtures.add(fixture)
    require(inventory(root, CONTRIBUTION_FIXTURES) == contribution_fixtures,
            "complete contribution workflow preimages changed")
    for old_name, current_name in CONTRIBUTION_RELOCATIONS.items():
        require(current_name in value["carried_inputs"]
                and not (root / old_name).exists() and not (root / old_name).is_symlink(),
                "contribution explanation returned to a reserved history schema directory")
    current_inputs = {**value["current_only"], **value["carried_inputs"]}
    require(len(current_inputs) == 40 and not set(current_inputs) & (
        FILES | set(value["original_inputs"]) | set(value["controls"]) | {str(PROFILE), str(SELF)}),
        "contribution source overlaps a retained authority")
    for name, expected in current_inputs.items():
        data = regular(root, name)
        require({**pin(data[0]), "mode": data[1]} == expected,
                "current contribution source changed: " + name)
        captured[name] = data
    own = regular(root, SELF)
    require(own[1] == 0o644 and Path(__file__).resolve(strict=True) == Path(__file__)
            and Path(__file__).read_bytes() == own[0], "executing joined source reader differs")
    captured[SELF.as_posix()] = own
    for name, data in captured.items():
        require(regular(root, name) == data, "source authority changed during complete admission: " + name)
    return value


def current_rows(root, value):
    result = {}
    for name, row in value["files"].items():
        before = row.get("joined")
        if name == MATERIALIZER.as_posix():
            original = regular(root, row["session190"]["fixture"])[0]
            before = pin(materializer_bytes(original, pin(regular(root, SELF)[0])["sha256"]))
        require(before is not None, "missing joined current source identity")
        result[name] = dict(before=before, after=row["product249"]["identity"],
                            fixture=row["product249"]["fixture"], mode=row["mode"])
    removed = {**value["current_only"],
               **{name: value["carried_inputs"][name] for name in EXTERNAL_INPUTS}}
    for name, row in removed.items():
        result[name] = dict(before={key: row[key] for key in ("bytes", "sha256", "git_blob")},
                            after=None, fixture=None, mode=row["mode"])
    return result


def bridge_rows(value):
    return {name: dict(before=row["public190"]["identity"], after=row["session190"]["identity"],
                       fixture=row["session190"]["fixture"], mode=row["mode"])
            for name, row in value["files"].items()}


def admit_joined(root):
    value = authority(root)
    require(pin(regular(root, BINDING)[0]) == value["product_binding"], "current public249 binding changed")
    for name, row in current_rows(root, value).items():
        require(identity(root, name) == {**row["before"], "mode": row["mode"]},
                "joined current entry changed or mixed: " + name)
    old_native = set(json.loads(regular(root, PREFIX / "INODE_PROJECTION.json")[0])["current_native_sources"])
    permitted_native = old_native | {name for name in CURRENT_ONLY
                                     if name.startswith("native/") and name.endswith(".hepta")}
    require({path.relative_to(root).as_posix() for path in (root / "native").rglob("*.hepta")}
            <= permitted_native, "undeclared native source in current namespace")
    # Full old native completeness and all 1539 source bodies are admitted by
    # the unchanged inode reader only after this outer inverse is materialized.
    return value


def paths(output, role):
    return (output.with_name(output.name + ".joined-" + role + "-receipt.json"),
            PREIMAGES / role)


def independent_output(source, output):
    require(source.resolve(strict=True) == source and source.is_dir(), "ordinary complete source root required")
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(source)
            and not source.is_relative_to(output), "fresh independent output required")


def projection_source_snapshot(source, role, reader):
    """Extend only the outer current input universe; never change an old reader."""
    result = reader.snapshot(source)
    if role == "product249":
        for name in EXTERNAL_INPUTS:
            require(name not in result, "external contribution entered the retained snapshot domain")
            result[name] = identity(source, name)
    return result


def copy_projection(authority_root, source, output, role, value, rows, reader):
    """Copy a complete declared source universe and preserve each changed preimage."""
    source, output = source.absolute(), output.absolute()
    independent_output(source, output)
    receipt_path, preimages = paths(output, role)
    require(not receipt_path.exists() and not receipt_path.is_symlink(), "joined receipt already exists")
    require(not (source / preimages).exists(), "joined preimage namespace already populated")
    before = projection_source_snapshot(source, role, reader)
    expected = dict(before)
    for name, row in rows.items():
        require(before.get(name) == {**row["before"], "mode": row["mode"]},
                "complete joined projection preimage changed: " + name)
        if row["after"] is None:
            require(role == "product249" and name in CURRENT_ONLY | EXTERNAL_INPUTS
                    and row["fixture"] is None,
                    "undeclared current-only source removal")
            del expected[name]
        else:
            require(identity(authority_root, row["fixture"]) == {**row["after"], "mode": row["mode"]},
                    "fixed joined projection fixture changed")
            expected[name] = {**row["after"], "mode": row["mode"]}
        expected[(preimages / name).as_posix()] = before[name]
    output.mkdir(mode=0o700)
    for name, expected_before in sorted(before.items()):
        raw, mode = regular(source, name)
        require({**pin(raw), "mode": mode} == expected_before, "source changed before copy: " + name)
        if name in rows:
            saved = output / preimages / name
            saved.parent.mkdir(parents=True, exist_ok=True)
            with saved.open("xb") as stream:
                stream.write(raw)
            saved.chmod(mode)
            if rows[name]["after"] is None:
                continue
            raw, mode = regular(authority_root, rows[name]["fixture"])
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(mode)
    require(projection_source_snapshot(source, role, reader) == before
            and reader.snapshot(output) == expected,
            "complete joined source bytes or modes changed")
    restored = sorted(name for name, row in rows.items() if row["after"] is not None)
    removed = sorted(name for name, row in rows.items()
                     if row["after"] is None and name in CURRENT_ONLY)
    external = sorted(name for name, row in rows.items()
                      if row["after"] is None and name in EXTERNAL_INPUTS)
    receipt = dict(schema="hepta.runtime.joined-source-physical-inverse.v2", role=role,
        status="COMPLETE_SOURCE_PROJECTED", authority=PROFILE_PIN,
        source=str(source), output=str(output), restored_paths=restored,
        removed_current_only_paths=removed,
        preserved_external_paths=external,
        input_files=before, projected_files=expected, preimages=preimages.as_posix(),
        **{name: False for name in FALSE_FLAGS})
    with receipt_path.open("x") as stream:
        json.dump(receipt, stream, sort_keys=True, indent=2)
        stream.write("\n")
    verify_projection(authority_root, source, output, role, value, rows, reader)
    return dict(status=receipt["status"], role=role, source=str(source), output=str(output),
                source_files=len(before), projected_files=len(expected), restored_paths=restored,
                removed_current_only_paths=removed,
                preserved_external_paths=external,
                receipt={"path": str(receipt_path), **pin(receipt_path.read_bytes())},
                **{name: False for name in FALSE_FLAGS})


def verify_projection(authority_root, source, output, role, value, rows, reader):
    receipt_path, preimages = paths(output, role)
    require(receipt_path.resolve(strict=True) == receipt_path and not receipt_path.is_symlink(),
            "ordinary joined receipt required")
    receipt_raw = receipt_path.read_bytes()
    receipt = json.loads(receipt_raw)
    require(receipt["schema"] == "hepta.runtime.joined-source-physical-inverse.v2"
            and receipt["status"] == "COMPLETE_SOURCE_PROJECTED" and receipt["role"] == role
            and receipt["authority"] == PROFILE_PIN and receipt["source"] == str(source)
            and receipt["output"] == str(output)
            and receipt["restored_paths"] == sorted(name for name, row in rows.items() if row["after"] is not None)
            and receipt["removed_current_only_paths"] == sorted(name for name, row in rows.items()
                if row["after"] is None and name in CURRENT_ONLY)
            and receipt["preserved_external_paths"] == sorted(name for name, row in rows.items()
                if row["after"] is None and name in EXTERNAL_INPUTS)
            and receipt["preimages"] == preimages.as_posix(), "joined source receipt domain changed")
    require(all(receipt[name] is False for name in FALSE_FLAGS), "joined source receipt falsely claims execution")
    original = projection_source_snapshot(source, role, reader)
    actual = reader.snapshot(output)
    inverse = dict(actual)
    require(inventory(output, preimages) == {(preimages / name).as_posix() for name in rows},
            "complete joined physical preimages changed")
    for name, row in rows.items():
        saved = (preimages / name).as_posix()
        if row["after"] is None:
            require(role == "product249" and name in CURRENT_ONLY | EXTERNAL_INPUTS
                    and name not in actual
                    and not (output / name).exists() and not (output / name).is_symlink(),
                    "current-only source returned to retained native inventory")
        else:
            require(actual.get(name) == {**row["after"], "mode": row["mode"]},
                    "retained entry source changed")
        require(actual.get(saved) == {**row["before"], "mode": row["mode"]}
                and regular(output, saved) == regular(source, name), "joined source physical inverse changed")
        inverse[name] = inverse.pop(saved)
    require(inverse == original == receipt["input_files"] and actual == receipt["projected_files"],
            "complete joined source snapshot or mode changed")
    require(authority(authority_root) == value, "joined authority changed at terminal readback")
    require(receipt_path.read_bytes() == receipt_raw
            and projection_source_snapshot(source, role, reader) == original
            and reader.snapshot(output) == actual, "joined source changed during terminal readback")
    return dict(status="COMPLETE_SOURCE_INVERSE_VERIFIED", role=role, source_files=len(original),
                authority=PROFILE_PIN, **{name: False for name in FALSE_FLAGS})


def run(source, output, target, check_only=False):
    source, output = source.absolute(), output.absolute()
    value = admit_joined(source)
    require(target in ("current", "writer", "profile", "historical")
            and (not check_only or target == "historical"), "unsupported joined source target")
    independent_output(source, output)
    roots = {role: output.with_name(output.name + ".joined-" + role)
             for role in ("product249", "inode207", "workflow207", "public190", "session190")}
    require(all(not p.exists() and not p.is_symlink() for p in roots.values()),
            "joined source generation already exists")
    inode = load_original(source, INODE, value["original_inputs"][INODE.as_posix()])
    product_proof = copy_projection(source, source, roots["product249"], "product249", value,
                                    current_rows(source, value), inode)
    product = roots["product249"]
    original_inode = load_original(product, INODE, value["original_inputs"][INODE.as_posix()])
    profile, _, _ = original_inode.admit(product)
    inode_proof = original_inode.project(product, roots["inode207"])
    retained = original_inode.load_retained_workflow(roots["inode207"], profile)
    workflow_proof = retained.normalize(roots["inode207"], roots["workflow207"])
    upload, routes, writer, stable = retained.readers(roots["workflow207"])
    upload_proof = upload.project(roots["workflow207"], roots["public190"])
    upload.verify(roots["workflow207"], roots["public190"])
    require(pin(regular(roots["public190"], BINDING)[0]) == value["public190_binding"],
            "actual original public190 source binding changed")
    routes.admit(roots["public190"])
    session_bridge = copy_projection(source, roots["public190"], roots["session190"], "session190",
                                     value, bridge_rows(value), inode)
    session = load_original(roots["session190"], SESSION,
                            value["original_inputs"][SESSION.as_posix()])
    session.authority(roots["session190"])
    command = [sys.executable, "-I", "-B", str(roots["session190"] / SESSION),
               "--source", str(roots["session190"]), "--output", str(output), "--target", target]
    if check_only:
        command.append("--check-only")
    completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    for suffix, raw in (("stdout", completed.stdout), ("stderr", completed.stderr)):
        with output.with_name(output.name + ".joined-session." + suffix).open("xb") as stream:
            stream.write(raw)
    require(completed.returncode == 0, "unchanged original Session source projection failed: "
            + completed.stderr.decode(errors="replace"))
    predecessor = json.loads(completed.stdout)
    session.authority(roots["session190"])
    verify_projection(source, roots["public190"], roots["session190"], "session190", value,
                      bridge_rows(value), inode)
    upload.verify(roots["workflow207"], roots["public190"])
    retained.verify_normalized(roots["inode207"], roots["workflow207"])
    original_inode.verify(product, roots["inode207"])
    verify_projection(source, source, product, "product249", value, current_rows(source, value), inode)
    require(admit_joined(source) == value, "current joined source changed during retained execution")
    result = dict(schema="hepta.runtime.joined-source-chain.v2", status="COMPLETE_JOINED_SOURCE_CHAIN_VERIFIED",
        target=target, check_only=check_only, source_root=predecessor["source_root"],
        session_authority_source=str(roots["session190"]), joined_projection=product_proof,
        inode_projection=inode_proof, workflow_projection=workflow_proof,
        upload_projection={key: upload_proof[key] for key in ("status", "authority")},
        session_bridge=session_bridge, original_session_projection=predecessor,
        **{name: False for name in FALSE_FLAGS})
    receipt = output.with_name(output.name + ".joined-source-chain.json")
    with receipt.open("x") as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write("\n")
    return result


def materialize_current(source, output, check_only):
    if check_only:
        with tempfile.TemporaryDirectory(prefix="hia-joined-source-profile-") as directory:
            result = run(source, Path(directory) / "profile", "historical", True)
    else:
        require(output is not None, "joined materializer output is required")
        result = run(source, output, "historical")
    print(json.dumps(result, sort_keys=True))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--target", choices=("current", "writer", "profile", "historical"), required=True)
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
            "joined source projection requires -I -B and assertions")
    print(json.dumps(run(args.source, args.output, args.target, args.check_only), sort_keys=True))


if __name__ == "__main__":
    main()
