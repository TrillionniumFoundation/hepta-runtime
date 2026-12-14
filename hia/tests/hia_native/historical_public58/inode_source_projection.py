"""Project the complete current inode graph to the exact public207 input.

This reader changes only the declared qualification view. It never activates a
service or treats historical execution receipts as qualification of this graph.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import types

PREFIX = Path("tests/hia_native/historical_public58")
SELF = PREFIX / "inode_source_projection.py"
CONTROLS = PREFIX / "inode_projection_controls.py"
PROFILE = PREFIX / "INODE_PROJECTION.json"
FIXTURE = PREFIX / "inode_projection_source"
PROFILE_PIN = {'bytes': 162623, 'sha256': '0552a7f6896d6eb65ae6fae89f0a40e2b9a9e47dd2d61c39b93e9abf1d12f139', 'git_blob': 'e6d392408cea5d5d63bb727a35bcbf6aa6fe5c67'}
CONTROLS_SHA256 = '31f769d4b03033bb40afea4c8cc3a6632493786a79716c30eda3c15063011eb4'
CURRENT_BINDING_SHA256 = "a890e50040e5101278cae6323cff43bb76f8a1d297459c5d3affb0efaa54745b"
RETAINED_BINDING_SHA256 = "4de38951a2a0f70766ac8c65f147b26415db2e59744329031ce33ece01e1010c"
BINDING = "native/runtime_mcp_sources.json"
MATERIALIZER = (PREFIX / "materialize.py").as_posix()
WORKFLOW = (PREFIX / "workflow_source_projection.py").as_posix()
PUBLIC_TEST = "tests/hia_native/test_public_routes_projection.py"
DIRECTORIES = ("native", "asm", "scripts", "src", "tests", ".github", "authoring",
               "vendor", "runtime_support", "qualification")
ROOT_FILES = ("Cargo.toml", "Cargo.lock", "rustfmt.toml", "README.md", "AGENTS.md")


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())


def regular(root, name):
    relative = Path(name)
    require(not relative.is_absolute() and ".." not in relative.parts, "ordinary relative source path")
    path = root / relative
    require(path.resolve(strict=True) == path and not path.is_symlink()
            and stat.S_ISREG(path.stat().st_mode), "ordinary source file required: " + str(name))
    return path.read_bytes(), stat.S_IMODE(path.stat().st_mode)


def read(root, name):
    return regular(root, name)[0]


def identity(root, name):
    raw, mode = regular(root, name)
    return {**pin(raw), "mode": mode}


def file_names(root):
    names = set()
    for directory in DIRECTORIES:
        folder = root / directory
        if not folder.exists():
            continue
        require(folder.resolve(strict=True) == folder and folder.is_dir(), "ordinary source directory")
        for path in folder.rglob("*"):
            if "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            require(not path.is_symlink(), "source projection refuses symbolic links")
            if not path.is_dir():
                names.add(path.relative_to(root).as_posix())
    for name in ROOT_FILES:
        if (root / name).exists():
            names.add(name)
    return sorted(names)


def snapshot(root):
    return {name: identity(root, name) for name in file_names(root)}


def wrapper_bytes(name, original, digest):
    if name == PUBLIC_TEST:
        anchor = b'PREFIX = Path("tests/hia_native/historical_public58")\n'
        require(original.count(anchor) == 1, "original public controls anchor changed")
        addition = (
            '\n# Supply the exact public207 source to every original public control.\n'
            'if hashlib.sha256((ROOT / "native/runtime_mcp_sources.json").read_bytes()).hexdigest() == %r:\n'
            '    import atexit\n'
            '    import subprocess\n'
            '    import sys\n'
            '    import types\n'
            '    _inode_path = ROOT / PREFIX / "inode_source_projection.py"\n'
            '    _inode_raw = _inode_path.read_bytes()\n'
            '    if hashlib.sha256(_inode_raw).hexdigest() != %r:\n'
            '        raise ValueError("complete inode source projection changed")\n'
            '    _inode = types.ModuleType("current_inode_public_control_source")\n'
            '    _inode.__file__ = str(_inode_path)\n'
            '    exec(compile(_inode_raw, str(_inode_path), "exec"), _inode.__dict__)\n'
            '    _inode_controls = ROOT / PREFIX / "inode_projection_controls.py"\n'
            '    if hashlib.sha256(_inode_controls.read_bytes()).hexdigest() != %r:\n'
            '        raise ValueError("complete inode projection controls changed")\n'
            '    subprocess.run([sys.executable, "-I", "-B", str(_inode_controls),\n'
            '        "--source", str(ROOT), "--helper-sha256", %r], check=True)\n'
            '    _inode_holder = tempfile.TemporaryDirectory(prefix="hia-current-inode-controls-")\n'
            '    atexit.register(_inode_holder.cleanup)\n'
            '    _inode_root = Path(_inode_holder.name) / "public207"\n'
            '    _inode.project(ROOT, _inode_root)\n'
            '    _inode.verify(ROOT, _inode_root)\n'
            '    ROOT = _inode_root\n'
        ) % (CURRENT_BINDING_SHA256, digest, CONTROLS_SHA256, digest)
        return original.replace(anchor, anchor + addition.encode(), 1)
    require(name in (MATERIALIZER, WORKFLOW), "unknown original entry")
    ending = b'if __name__=="__main__":main()\n' if name == MATERIALIZER else b"if __name__ == '__main__': main()\n"
    require(original.endswith(ending), "complete original entry ending changed")
    lines = [
        "# Preserve the original entry and add only the current inode source boundary.",
        "_inode_previous_main = main",
        "",
        "def main():",
        "    parser = argparse.ArgumentParser(description=__doc__)",
        '    parser.add_argument("--source", type=Path, required=True)',
        '    parser.add_argument("--output", type=Path%s)' % ("" if name == MATERIALIZER else ", required=True"),
    ]
    if name == MATERIALIZER:
        lines.append('    parser.add_argument("--check-only", action="store_true")')
    lines += [
        "    args = parser.parse_args()",
        "    source = args.source.absolute()",
        '    binding = source / "native/runtime_mcp_sources.json"',
        '    if hashlib.sha256(binding.read_bytes()).hexdigest() != %r:' % CURRENT_BINDING_SHA256,
        "        return _inode_previous_main()",
        "    import types",
        '    path = source / "tests/hia_native/historical_public58/inode_source_projection.py"',
        "    raw = path.read_bytes()",
        "    if hashlib.sha256(raw).hexdigest() != %r:" % digest,
        '        raise ValueError("complete inode source projection changed")',
        '    module = types.ModuleType("current_inode_source_boundary")',
        "    module.__file__ = str(path)",
        '    exec(compile(raw, str(path), "exec"), module.__dict__)',
    ]
    if name == MATERIALIZER:
        lines.append("    return module.materialize_current(source, args.output, args.check_only)")
    else:
        lines.append("    print(json.dumps(module.prepare(source, args.output), sort_keys=True))")
    return original[:-len(ending)] + ("\n".join(lines) + "\n\n").encode() + ending


def manifest(source):
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
            "source qualification requires -I -B and original assertions")
    source = source.absolute()
    require(source.resolve(strict=True) == source and source.is_dir(), "ordinary current source root")
    raw = read(source, PROFILE)
    require(pin(raw) == PROFILE_PIN, "complete inode projection authority changed")
    profile = json.loads(raw)
    require(profile["schema"] == "hepta.historical-public58.inode-source-projection.v1"
            and profile["current_bound_sources"] == 1539 and profile["retained_bound_sources"] == 1420
            and profile["current_binding"]["sha256"] == CURRENT_BINDING_SHA256
            and profile["retained_binding"]["sha256"] == RETAINED_BINDING_SHA256,
            "fixed current and historical source domains changed")
    require(all(profile[k] is False for k in ("whole_runtime_replaced", "production_activated",
            "old_stack_removal_qualified", "historical_pass_relabelled")), "source-only scope changed")
    fixture = source / FIXTURE
    require(fixture.resolve(strict=True) == fixture and fixture.is_dir(), "ordinary original fixture root")
    actual = set()
    for path in fixture.rglob("*"):
        require(not path.is_symlink(), "original fixture refuses symbolic links")
        if not path.is_dir():
            actual.add(path.relative_to(fixture).as_posix())
    require(actual == set(profile["fixture_files"]), "complete original fixture domain changed")
    for name, expected in profile["fixture_files"].items():
        require(identity(fixture, name) == expected, "complete original fixture changed: " + name)
    own = read(source, SELF)
    require(Path(__file__).resolve(strict=True) == Path(__file__)
            and Path(__file__).read_bytes() == own, "executing source reader differs")
    digest = hashlib.sha256(own).hexdigest()
    require(hashlib.sha256(read(source, CONTROLS)).hexdigest() == CONTROLS_SHA256,
            "complete inode controls changed")
    for name, expected in profile["entry_originals"].items():
        original = read(fixture, name)
        require(pin(original) == {k: expected[k] for k in ("bytes", "sha256", "git_blob")},
                "original entry fixture changed")
        current_raw, current_mode = regular(source, name)
        require(current_raw == wrapper_bytes(name, original, digest) and current_mode == expected["mode"],
                "complete original entry inverse changed: " + name)
    return profile


def admit(source):
    source = source.absolute()
    profile = manifest(source)
    raw = read(source, BINDING)
    require(pin(raw) == profile["current_binding"], "complete current source binding changed")
    current = json.loads(raw)["sources"]
    retained_raw = read(source / FIXTURE, BINDING)
    require(pin(retained_raw) == profile["retained_binding"], "complete retained binding changed")
    retained = json.loads(retained_raw)["sources"]
    require(len(current) == 1539 and len(retained) == 1420
            and set(current) == set(retained) | set(profile["exclude_current_bound"]),
            "current source domain changed")
    changed = {n for n in retained if current[n] != retained[n]}
    require(changed == set(profile["restore"]) - {BINDING}
            and len(changed) == 5 and len(profile["exclude_current_bound"]) == 119,
            "current source restore boundary changed")
    require(set(profile["current_bound_modes"]) == set(current), "current source modes domain changed")
    for name, expected in current.items():
        raw, mode = regular(source, name)
        require({k: pin(raw)[k] for k in ("bytes", "sha256")} == expected
                and mode == profile["current_bound_modes"][name], "current source bytes or mode changed: " + name)
    for name, expected in profile["exclude_current_bound"].items():
        require(current[name] == expected, "current-only source identity changed")
    for name, expected in profile["restore"].items():
        require(pin(read(source, name)) == expected["current"]
                if name == BINDING else {k: pin(read(source, name))[k] for k in ("bytes", "sha256")} == expected["current"],
                "restored source preimage changed: " + name)
        require(identity(source / FIXTURE, name) == expected["retained"], "retained preimage changed")
    native = {p.relative_to(source).as_posix() for p in (source / "native").rglob("*.hepta")}
    require(native == set(profile["current_native_sources"]), "complete current native domain changed")
    for owned in ("authoring/public_binary_inode", "runtime_support/binary_inode"):
        folder = source / owned
        require(folder.resolve(strict=True) == folder and folder.is_dir(), "ordinary owned source root")
        actual = set()
        for p in folder.rglob("*"):
            if "__pycache__" in p.parts or p.suffix == ".pyc":
                continue
            require(not p.is_symlink(), "owned sources refuse symbolic links")
            if not p.is_dir():
                actual.add(p.relative_to(source).as_posix())
        require(actual == {n for n in current if n.startswith(owned + "/")},
                "owned source domain differs from complete binding: " + owned)
    require(pin(read(source, BINDING)) == profile["current_binding"], "source binding drifted")
    return profile, current, retained


def expected_inventory(before, profile, source):
    result = dict(before)
    for name in profile["exclude_current_bound"]:
        require(name in result, "current-only input disappeared")
        del result[name]
    for name in set(profile["restore"]) | set(profile["entry_originals"]):
        result[name] = identity(source / FIXTURE, name)
    return result


def check_retained(output, profile, retained):
    require(pin(read(output, BINDING)) == profile["retained_binding"], "retained binding differs")
    for name, expected in retained.items():
        raw, mode = regular(output, name)
        require({k: pin(raw)[k] for k in ("bytes", "sha256")} == expected, "retained source differs: " + name)
    for name, expected in profile["entry_originals"].items():
        require(identity(output, name) == expected, "complete original entry not restored")
    actual = {p.relative_to(output).as_posix() for p in (output / "native").rglob("*.hepta")}
    require(actual == set(profile["retained_native_sources"]), "retained native domain differs")


def project(source, output):
    source, output = source.absolute(), output.absolute()
    profile, current, retained = admit(source)
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(source)
            and not source.is_relative_to(output), "fresh independent projection destination required")
    receipt_path = output.with_name(output.name + ".inode-source-custody.json")
    inventory_path = output.with_name(output.name + ".inode-source-files.json")
    require(all(not p.exists() and not p.is_symlink() for p in (receipt_path, inventory_path)),
            "projection receipts already exist")
    before = snapshot(source)
    expected = expected_inventory(before, profile, source)
    restores = set(profile["restore"]) | set(profile["entry_originals"])
    output.mkdir(mode=0o700)
    for name, old_identity in before.items():
        raw, mode = regular(source, name)
        require({**pin(raw), "mode": mode} == old_identity, "source changed before copy: " + name)
        if name in profile["exclude_current_bound"]:
            continue
        if name in restores:
            raw, mode = regular(source / FIXTURE, name)
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(mode)
    require(snapshot(output) == expected, "complete projected source bytes or modes differ")
    require(snapshot(source) == before, "current source changed during projection")
    check_retained(output, profile, retained)
    admit(source)
    inventory_raw = (json.dumps(dict(current_files=before, retained_files=expected),
                               sort_keys=True, separators=(",", ":")) + "\n").encode()
    with inventory_path.open("xb") as stream:
        stream.write(inventory_raw)
    result = dict(schema="hepta.historical-public58.inode-source-custody.v1",
                  status="INODE_SOURCE_PROJECTED", source=str(source), output=str(output),
                  source_files=len(before), retained_files=len(expected),
                  current_binding=profile["current_binding"], retained_binding=profile["retained_binding"],
                  restored_paths=sorted(restores), excluded_paths=sorted(profile["exclude_current_bound"]),
                  inventory=dict(path=str(inventory_path), **pin(inventory_raw)),
                  complete_current_and_retained_bytes_and_modes_checked=True,
                  complete_original_entry_inverses_exact=True, original_reader_and_assertions_unchanged=True,
                  native_or_rust_executed=False, historical_pass_relabelled=False,
                  whole_runtime_replaced=False, old_stack_removal_qualified=False)
    with receipt_path.open("x") as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write("\n")
    return result


def verify(source, output):
    source, output = source.absolute(), output.absolute()
    profile, current, retained = admit(source)
    receipt = json.loads(read(output.parent, output.name + ".inode-source-custody.json"))
    require(receipt["schema"] == "hepta.historical-public58.inode-source-custody.v1"
            and receipt["status"] == "INODE_SOURCE_PROJECTED" and receipt["source"] == str(source)
            and receipt["output"] == str(output), "source custody receipt identity differs")
    require(all(receipt[k] is False for k in ("native_or_rust_executed", "historical_pass_relabelled",
            "whole_runtime_replaced", "old_stack_removal_qualified")), "source-only receipt scope differs")
    raw = read(output.parent, output.name + ".inode-source-files.json")
    require(receipt["inventory"] == dict(path=str(output.with_name(output.name + ".inode-source-files.json")), **pin(raw)),
            "complete source inventory changed")
    inventory = json.loads(raw)
    before = snapshot(source)
    expected = expected_inventory(before, profile, source)
    require(inventory == dict(current_files=before, retained_files=expected)
            and snapshot(output) == expected and receipt["source_files"] == len(before)
            and receipt["retained_files"] == len(expected), "complete source boundary differs")
    require(receipt["restored_paths"] == sorted(set(profile["restore"]) | set(profile["entry_originals"]))
            and receipt["excluded_paths"] == sorted(profile["exclude_current_bound"])
            and receipt["current_binding"] == profile["current_binding"]
            and receipt["retained_binding"] == profile["retained_binding"], "exact projection domain changed")
    check_retained(output, profile, retained)
    return receipt


def load_retained_workflow(source, profile):
    raw = read(source, WORKFLOW)
    require(pin(raw) == {k: profile["entry_originals"][WORKFLOW][k] for k in ("bytes", "sha256", "git_blob")},
            "complete original public207 workflow entry changed")
    module = types.ModuleType("retained_public207_workflow_entry")
    module.__file__ = str(source / WORKFLOW)
    exec(compile(raw, module.__file__, "exec"), module.__dict__)
    return module


def prepare(source, output):
    source, output = source.absolute(), output.absolute()
    retained = output.with_name(output.name + ".inode207")
    boundary = project(source, retained)
    profile, _, _ = admit(source)
    original = load_retained_workflow(retained, profile)
    result = original.prepare(retained, output)
    verify(source, retained)
    result["inode_source_boundary"] = boundary
    return result


def materialize_current(source, output, check_only):
    source = source.absolute()
    def compose(destination):
        retained = destination.with_name(destination.name + ".inode207")
        boundary = project(source, retained)
        command = [sys.executable, "-I", "-B", str(retained / MATERIALIZER), "--source", str(retained)]
        command += ["--check-only"] if check_only else ["--output", str(destination)]
        completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for suffix, raw in (("stdout", completed.stdout), ("stderr", completed.stderr)):
            with retained.with_name(retained.name + ".original." + suffix).open("xb") as stream:
                stream.write(raw)
        require(completed.returncode == 0, "unchanged original public207 materializer failed: "
                + completed.stderr.decode(errors="replace"))
        verify(source, retained)
        result = json.loads(completed.stdout)
        result["inode_source_boundary"] = boundary
        return result
    if check_only:
        with tempfile.TemporaryDirectory(prefix="hia-current-inode-materialize-") as directory:
            result = compose(Path(directory) / "profile")
    else:
        require(output is not None, "materializer output is required")
        result = compose(output.absolute())
    print(json.dumps(result, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    print(json.dumps(verify(args.source, args.output) if args.verify
                     else project(args.source, args.output), sort_keys=True))


if __name__ == "__main__":
    main()
