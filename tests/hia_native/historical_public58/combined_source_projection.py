"""Supply the complete original public249 view before its unchanged readers run.

The current 259-image build keeps its own source binding. This boundary restores
the separately retained 1539-source domain, preserves every replaced or removed
current file, and then runs the original joined qualification entry. No result
from this historical view qualifies execution of the current combined graph.
"""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import sys
import types


PREFIX = Path("tests/hia_native/historical_public58")
SELF = PREFIX / "combined_source_projection.py"
JOINED = PREFIX / "joined_source_projection.py"
FIXTURES = PREFIX / "combined_source_projection_source"
PREIMAGES = PREFIX / "combined_source_projection_preimages"
NATIVE_PROFILE = PREFIX / "combined_native_source_profile.json"
NATIVE_PROFILE_PIN = {"bytes": 105714, "sha256": "84c5034c8f2aba4cd4875a088a689a7352c07d9afd7ae762ceee2a6b031623e7"}
BINDING = "native/runtime_mcp_sources.json"
CURRENT_BINDING = {"bytes": 502241, "sha256": "1daab7bb0ca01b63bf1883a7c16fa31732395cf16c4a7f6a861c706f0b6a2477"}
READERS = {
    "scripts/public_filebytes_build.py": "5fa7cac162794d7add2b13a90d9a18c13a90834086fd1426a5dedae1bea77b04",
    JOINED.as_posix(): "c5ad18f6e258359c7660b6f26e0cf7bc243928f83a12f5b2c54dc0dcf2094950",
    (PREFIX / "inode_source_projection.py").as_posix(): "ab9bcb80d18a9d6a9eba4da46ca26ecdd130ef451dfef2fbfd4a8d68de6c0bfc",
}
WORKFLOWS = (
    ".github/workflows/hia-historical-source-custody.yml",
    ".github/workflows/hia-public-current.yml",
    ".github/workflows/hia-runtime-native.yml",
    ".github/workflows/hia-runtime-original-shard.yml",
    ".github/workflows/hia-runtime-shell-process.yml",
    ".github/workflows/hia-runtime-shell.yml",
    ".github/workflows/hia-local-text-body-native.yml",
)
FOLLOWUP_WORKFLOW_ORIGINALS = {
    ".github/workflows/hia-runtime-shell-process.yml": {
        "bytes": 6704, "sha256": "d5fb86d87b33125dfc4612ec4b4312b66963602a03410b22448f2256506a09a8",
        "git_blob": "a70ad33fa4067375d25ee2cc6a5283bfa85eb2d1",
    },
    ".github/workflows/hia-runtime-shell.yml": {
        "bytes": 3907, "sha256": "4abe0e8533892c91ea064abd58dc880162514032fb5e475a3daaf3a0ed976343",
        "git_blob": "7f018499a05f4355a686dcbc76db97893413bc61",
    },
    ".github/workflows/hia-local-text-body-native.yml": {
        "bytes": 5855, "sha256": "8ff149397b6b9b19c01c5034949337323f3782745712978b41625c24f45a88ec",
        "git_blob": "3e427dc501d54594b5462dbd678ea3fbb37c399f",
    },
}
FALSE_FLAGS = ("native_or_rust_executed", "historical_pass_relabelled",
               "whole_runtime_replaced", "production_activated", "old_path_removed")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def regular(root, name):
    relative = Path(name)
    require(not relative.is_absolute() and str(relative) == str(name)
            and all(part not in ("", ".", "..") for part in str(name).split("/")),
            "ordinary relative source path required")
    path = root / relative
    require(path.resolve(strict=True) == path and not path.is_symlink(),
            "ordinary physical source required: " + str(name))
    before = path.stat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            "single-link regular source required: " + str(name))
    raw = path.read_bytes()
    after = path.stat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, key) == getattr(after, key) for key in fields)
            and len(raw) == after.st_size, "source changed during read: " + str(name))
    return raw, stat.S_IMODE(after.st_mode)


def identity(root, name):
    raw, mode = regular(root, name)
    return {**pin(raw), "mode": mode}


def load_reader(root, name):
    raw, mode = regular(root, name)
    require(hashlib.sha256(raw).hexdigest() == READERS[name] and mode == 0o644,
            "complete original reader changed: " + name)
    module = types.ModuleType("combined_retained_" + Path(name).stem)
    module.__file__ = str(root / name)
    exec(compile(raw, module.__file__, "exec"), module.__dict__)
    return module


def workflow_source_bytes(name, original):
    """Only select the new source boundary; preserve every original test body."""
    old = JOINED.as_posix().encode()
    new = SELF.as_posix().encode()
    if name.endswith("hia-runtime-original-shard.yml") or name in FOLLOWUP_WORKFLOW_ORIGINALS:
        old = (PREFIX / "materialize.py").as_posix().encode()
        require(original.count(old) == 1, "original shard source entry changed")
        current = original.replace(old, new, 1)
        anchor = b'--output "$RUNNER_TEMP/hia-historical-public58" >'
        require(current.count(anchor) == 1, "original shard output entry changed")
        current = current.replace(anchor, anchor[:-2] + b' --target historical >', 1)
        if name.endswith("hia-runtime-shell-process.yml"):
            anchor = b'"$HIA_QUALIFICATION_SOURCE"/scripts/hia_native_failure_evidence.py'
            require(current.count(anchor) == 1, "original shell failure collector entry changed")
            current = current.replace(anchor,
                b'"$GITHUB_WORKSPACE/runtime/scripts/hia_native_failure_evidence.py"', 1)
        elif name in FOLLOWUP_WORKFLOW_ORIGINALS:
            anchor = b"            qualification\n"
            require(current.count(anchor) == 1, "original focused source checkout changed")
            current = current.replace(anchor, anchor + b"            docs/qualification\n", 1)
            anchor = ("      - '" + name + "'\n").encode()
            require(current.count(anchor) == 2, "original focused workflow path filters changed")
            current = current.replace(anchor,
                anchor + b"      - 'tests/hia_native/historical_public58/**'\n")
        return current
    require(original.count(old) >= 1, "original joined source entry missing")
    current = original.replace(old, new)
    if name.endswith("hia-historical-source-custody.yml"):
        anchor = b"run: python3 -I -B tests/hia_native/test_joined_source_projection.py -v"
        require(current.count(anchor) == 1, "original joined control entry changed")
        current = current.replace(anchor, b"run: python3 -I -B tests/hia_native/test_combined_source_projection.py -v", 1)
        anchor = b"      - name: Check original Session controls on their complete physical source\n"
        require(current.count(anchor) == 1, "original Session control entry changed")
        current = current.replace(anchor,
            b"      - name: Check unchanged joined controls on their complete original source\n"
            b"        run: python3 -I -B \"$RUNNER_TEMP/hia-retained-writer.combined-joined/tests/hia_native/test_joined_source_projection.py\" -v\n"
            + anchor, 1)
    elif name.endswith("hia-runtime-native.yml"):
        anchor = b"python3 -I -B runtime/tests/hia_native/test_joined_source_projection.py"
        require(current.count(anchor) == 1, "original native joined control entry changed")
        current = current.replace(anchor,
            b'python3 -I -B "$RUNNER_TEMP/hia-historical-public58.combined-joined/tests/hia_native/test_joined_source_projection.py"', 1)
    return current


def workflow_bytes(name, original):
    current = workflow_source_bytes(name, original)
    old_suffix = b".joined-source-chain.json"
    new_suffix = b".combined-joined.combined-projection.json"
    if old_suffix in current:
        lines = []
        for line in current.splitlines(keepends=True):
            lines.append(line)
            if line.rstrip().endswith(old_suffix):
                lines.append(line.replace(old_suffix, new_suffix))
        return b"".join(lines)
    if name in FOLLOWUP_WORKFLOW_ORIGINALS:
        stem = "hia-historical-public58"
        artifact = (Path(name).stem + "-source-custody-${{ github.event.pull_request.head.sha || github.sha }}-${{ github.run_attempt }}")
    elif name.endswith("hia-runtime-original-shard.yml"):
        stem = "hia-historical-public58"
        artifact = "hia-original-source-custody-${{ inputs.runtime-sha }}-${{ inputs.invocation }}-${{ inputs.group }}"
    else:
        require(name.endswith("hia-historical-source-custody.yml"), "unknown source custody artifact entry")
        stem = "hia-retained-writer"
        artifact = "hia-combined-source-custody-${{ github.sha }}-${{ github.run_attempt }}"
    return current + ("\n      - name: Retain complete current-to-original source custody\n"
        "        if: always()\n"
        "        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02\n"
        "        with:\n"
        "          name: " + artifact + "\n"
        "          path: |\n"
        "            ${{ runner.temp }}/" + stem + ".combined-joined.combined-projection.json\n"
        "            ${{ runner.temp }}/" + stem + ".joined-source-chain.json\n"
        "          if-no-files-found: error\n"
        "          retention-days: 14\n").encode()


def admit_bound_source(source, name, expected, mode):
    require(mode in ("100644", "100755"), "invalid current source mode: " + name)
    raw, actual_mode = regular(source, name)
    require(pin(raw) == expected and actual_mode == (0o644 if mode == "100644" else 0o755),
            "current combined source bytes or mode changed: " + name)


def native_inventory(source):
    raw, mode = regular(source, NATIVE_PROFILE)
    require(pin(raw) == NATIVE_PROFILE_PIN and mode == 0o644,
            "complete current native roster changed")
    value = json.loads(raw)
    require(value["schema"] == "hepta.runtime.combined-native-source-roster.v1"
            and value["source_count"] == len(value["sources"]) == 436,
            "complete current native roster extent changed")
    return value["sources"]


def admit_native_sources(source):
    declared = native_inventory(source)
    actual = {path.relative_to(source).as_posix()
              for path in (source / "native").rglob("*.hepta")}
    require(actual == set(declared), "complete current native membership changed")
    for name, expected in declared.items():
        admit_bound_source(source, name, {key: expected[key] for key in ("bytes", "sha256")},
                           expected["mode"])


def admit(source):
    require(source.resolve(strict=True) == source and source.is_dir(),
            "ordinary complete source root required")
    raw, mode = regular(source, BINDING)
    require(pin(raw) == CURRENT_BINDING and mode == 0o644,
            "current combined source binding changed")
    binding = json.loads(raw)
    require(binding.get("schema") == "hepta.runtime.public-source-closure.v2"
            and len(binding.get("sources", {})) == 1742, "current combined source extent changed")
    modes = binding["configured_filebytes_composition"]["source_modes"]
    require(set(modes) == set(binding["sources"]), "complete current source modes domain changed")
    for name, expected in binding["sources"].items():
        admit_bound_source(source, name, expected, modes[name])
    admit_native_sources(source)
    originals = load_reader(source, "scripts/public_filebytes_build.py")
    profiles = originals.profiles(source)
    for profile in profiles["domains"].values():
        originals.inventory(source, profile)
    joined = load_reader(source, JOINED.as_posix())
    authority = joined.authority(source)
    inode = load_reader(source, (PREFIX / "inode_source_projection.py").as_posix())
    for name in WORKFLOWS:
        old, old_mode = regular(source, FIXTURES / name)
        expected = (FOLLOWUP_WORKFLOW_ORIGINALS[name] if name in FOLLOWUP_WORKFLOW_ORIGINALS
                    else authority["files"][name]["joined"])
        require(joined.pin(old) == expected and old_mode == 0o644,
                "complete original workflow preimage changed: " + name)
        require(regular(source, name) == (workflow_bytes(name, old), old_mode),
                "combined qualification workflow changed: " + name)
    return binding, originals, profiles["domains"]["current"], joined, inode


def snapshot(root, inode, joined):
    names = set(inode.file_names(root)) | joined.EXTERNAL_INPUTS
    return {name: identity(root, name) for name in sorted(names)}


def plan(source, binding, profile, joined):
    rows = {}
    for name, item in profile["files"].items():
        raw, mode = regular(source, item["physical"])
        expected = {"bytes": item["bytes"], "sha256": item["sha256"],
                    "mode": 0o755 if item["mode"] == "100755" else 0o644}
        require({**pin(raw), "mode": mode} == expected, "original physical source changed: " + name)
        if identity(source, name) != expected:
            rows[name] = {"after": expected, "physical": item["physical"]}
    for name in WORKFLOWS:
        physical = (FIXTURES / name).as_posix()
        rows[name] = {"after": identity(source, physical), "physical": physical}
    old_native = set(json.loads(regular(source, PREFIX / "INODE_PROJECTION.json")[0])["current_native_sources"])
    permitted = old_native | {name for name in joined.CURRENT_ONLY
                             if name.startswith("native/") and name.endswith(".hepta")}
    actual = {p.relative_to(source).as_posix() for p in (source / "native").rglob("*.hepta")}
    declared = native_inventory(source)
    for name in actual - permitted:
        require(name in declared, "undeclared current native source: " + name)
        rows[name] = {"after": None, "physical": None}
    return rows


def independent(source, output):
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(source)
            and not source.is_relative_to(output), "fresh independent output required")


def write(path, raw, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(mode)


def projected_snapshot(before, rows):
    expected = dict(before)
    for name, row in rows.items():
        require(name in before, "projection omits a complete current input: " + name)
        saved = (PREIMAGES / name).as_posix()
        require(saved not in before, "projection preimage namespace already populated")
        expected[saved] = before[name]
        if row["after"] is None:
            del expected[name]
        else:
            expected[name] = row["after"]
    return expected


def verify(source, output, before, rows, inode, joined):
    require(snapshot(source, inode, joined) == before, "current complete source changed during projection")
    actual = snapshot(output, inode, joined)
    require(actual == projected_snapshot(before, rows), "projected bytes, modes or preimages changed")
    inverse = dict(actual)
    for name, row in rows.items():
        saved = (PREIMAGES / name).as_posix()
        require(regular(output, saved) == regular(source, name), "complete physical inverse changed: " + name)
        inverse[name] = inverse.pop(saved)
    require(inverse == before, "current source physical inverse is incomplete")


def verify_receipt(output, receipt):
    name = output.name + ".combined-projection.json"
    expected = (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode()
    require(regular(output.parent, name) == (expected, 0o600),
            "complete combined source receipt changed")


def project(source, output):
    source, output = Path(source).absolute(), Path(output).absolute()
    independent(source, output)
    binding, originals, profile, joined, inode = admit(source)
    require(not (source / PREIMAGES).exists(), "current source already has combined preimages")
    before = snapshot(source, inode, joined)
    rows = plan(source, binding, profile, joined)
    expected = projected_snapshot(before, rows)
    output.mkdir(mode=0o700)
    for name, item in before.items():
        raw, mode = regular(source, name)
        require({**pin(raw), "mode": mode} == item, "current source changed before copy: " + name)
        if name in rows:
            write(output / PREIMAGES / name, raw, mode)
            if rows[name]["after"] is None:
                continue
            raw, mode = regular(source, rows[name]["physical"])
        write(output / name, raw, mode)
    verify(source, output, before, rows, inode, joined)
    originals.verify_view(output, profile)
    original_joined = load_reader(output, JOINED.as_posix())
    original_joined.admit_joined(output)
    receipt = dict(schema="hepta.runtime.combined-source-physical-inverse.v1",
        status="COMPLETE_COMBINED_SOURCE_INVERSE_VERIFIED", source=str(source), output=str(output),
        current_binding=CURRENT_BINDING, original_binding=profile["binding"],
        complete_native_roster=NATIVE_PROFILE_PIN, complete_native_source_count=436,
        input_files=before, projected_files=expected, rows=rows, preimages=PREIMAGES.as_posix(),
        **{name: False for name in FALSE_FLAGS})
    receipt_path = output.with_name(output.name + ".combined-projection.json")
    write(receipt_path, (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode(), 0o600)
    verify_receipt(output, receipt)
    return receipt, original_joined


def run(source, output, target, check_only=False, project_only=False):
    source, output = Path(source).absolute(), Path(output).absolute()
    require(target in ("current", "writer", "profile", "historical")
            and (not check_only or target == "historical"), "unsupported original qualification target")
    independent(source, output)
    view = output.with_name(output.name + ".combined-joined")
    receipt, original_joined = project(source, view)
    result = None if project_only else original_joined.run(view, output, target, check_only)
    _, _, _, joined, inode = admit(source)
    verify(source, view, receipt["input_files"], receipt["rows"], inode, joined)
    original_joined.admit_joined(view)
    verify_receipt(view, receipt)
    return dict(schema="hepta.runtime.combined-historical-source-chain.v1",
        status="COMPLETE_COMBINED_SOURCE_CHAIN_VERIFIED" if not project_only else receipt["status"],
        source_root=result["source_root"] if result else str(view),
        combined_source=str(source), joined_source=str(view), target=target,
        check_only=check_only, project_only=project_only, original_joined_projection=result,
        input_file_count=len(receipt["input_files"]), projected_file_count=len(receipt["projected_files"]),
        **{name: False for name in FALSE_FLAGS})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--target", choices=("current", "writer", "profile", "historical"), required=True)
    parser.add_argument("--check-only", action="store_true")
    parser.add_argument("--project-only", action="store_true")
    args = parser.parse_args()
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
            "combined source projection requires -I -B and assertions")
    print(json.dumps(run(args.source, args.output, args.target, args.check_only, args.project_only), sort_keys=True))


if __name__ == "__main__":
    main()
