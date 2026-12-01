"""Route the fixed original Session recipe through the retained source readers.

The current inverse restores five inputs before the unchanged reader chain.
The final historical view then receives the same two Session routing deltas.
Every transformation retains physical preimages and checks the complete source
map. Source custody does not qualify native or Rust execution.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import sys
import types


PREFIX = Path("tests/hia_native/historical_public58")
PROFILE = PREFIX / "SESSION_ROUTING_PROFILE.json"
PROFILE_PIN = {'bytes': 10459, 'sha256': '56b95268f3195d866c551030cdf3894b6a7a76302c5ab60d377e95d06986e823', 'git_blob': 'e93757f1dffb9b5591ae7453ef4cac916c6a81ca'}
ASSETS = PREFIX / "session_routing_projection_source"
READER = PREFIX / "session_routing_projection.py"
MATERIALIZER = PREFIX / "materialize.py"
CURRENT_RECEIPT = "SESSION_ROUTING_SOURCE.json"
CURRENT_PREIMAGES = Path("SESSION_ROUTING_PREIMAGES")
RECEIPT = "HISTORICAL_SESSION_ROUTING_SOURCE.json"
PREIMAGES = Path("HISTORICAL_SESSION_ROUTING_PREIMAGES")
FILES = frozenset(("scripts/qualify_hia_runtime_native.py", "scripts/compare_hia_runtime_rust.py"))
WORKFLOWS = frozenset(".github/workflows/" + name for name in (
    "hia-historical-source-custody.yml", "hia-public-current.yml", "hia-runtime-native.yml"))
BASE_COMMIT = "6ecf0cfe11a3de4691353efc952cb4a7d448bbe2"
BASE_TREE = "8c2f20d616ef67e6dc2152dd0ae18291a32442ee"
FALSE_FLAGS = ("native_or_rust_executed", "historical_pass_relabelled", "whole_runtime_replaced", "old_path_removed")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def regular(root, name):
    name = Path(name)
    require(not name.is_absolute() and name.parts and all(part not in (".", "..", "") for part in name.parts),
            "ordinary relative Session source path required")
    path = root / name
    require(path.resolve(strict=True) == path, "Session source refuses symbolic links: " + str(name))
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode), "Session source is not a regular file: " + str(name))
    raw = path.read_bytes()
    after = path.lstat()
    identity = lambda item: (item.st_dev, item.st_ino, item.st_mode, item.st_size,
                             item.st_mtime_ns, item.st_ctime_ns)
    require(identity(before) == identity(after) and len(raw) == after.st_size,
            "Session source changed during read: " + str(name))
    return raw, after.st_mode & 0o777


def inventory(root, relative):
    folder = root / relative
    require(folder.resolve(strict=True) == folder and folder.is_dir(), "ordinary Session inverse directory required")
    result = set()
    for path in folder.rglob("*"):
        require(not path.is_symlink(), "Session inverse refuses symbolic links")
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            continue
        require(stat.S_ISREG(mode), "Session inverse refuses special files")
        result.add(path.relative_to(folder).as_posix())
    return result


def subsequence(original, current):
    remaining = iter(current)
    return all(any(item == candidate for candidate in remaining) for item in original)


def program_delta(before, after, declared):
    functions = lambda raw: {node.name: node for node in ast.parse(raw).body
                            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    original, routed = functions(before), functions(after)
    require(original.keys() == routed.keys(), "Session routing function inventory changed")
    dump = lambda node: ast.dump(node, include_attributes=False)
    changed = []
    for name, node in original.items():
        candidate = routed[name]
        if dump(node) != dump(candidate):
            changed.append(name)
        numbers = lambda item: [value.value for value in ast.walk(item)
                               if isinstance(value, ast.Constant) and type(value.value) in (int, float)]
        require(numbers(node) == numbers(candidate), "original Session control number changed: " + name)
        rejections = lambda item: [dump(value) for value in ast.walk(item) if isinstance(value, ast.Raise)]
        require(subsequence(rejections(node), rejections(candidate)), "original Session rejection changed: " + name)
        predicates = lambda item: [dump(value.test) for value in ast.walk(item)
                                  if isinstance(value, (ast.If, ast.While, ast.Assert))]
        require(subsequence(predicates(node), predicates(candidate)), "original Session predicate changed: " + name)
    require(changed == declared, "undeclared Session routing function change")
    return len(original)


def materializer_extension(reader_sha256, current_pins):
    return ('''\n\n# The Session layer verifies its complete physical inverse before accepting the
# original protected domains. Every earlier function remains unchanged.
verify_materialized_before_session=verify_materialized
SESSION_ROUTING_READER_SHA256="''' + reader_sha256 + '''"

def verify_materialized_with_session(root):
    if not (root/"HISTORICAL_SESSION_ROUTING_SOURCE.json").exists():
        return verify_materialized_before_session(root)
    import types
    path=PREFIX/"session_routing_projection.py"
    raw=read(root,path)
    if SHA(raw)!=SESSION_ROUTING_READER_SHA256:
        raise ValueError("Session routing reader implementation changed")
    module=types.ModuleType("historical_session_routing")
    module.__file__=str(root/path)
    exec(compile(raw,module.__file__,"exec"),module.__dict__)
    return module.verify_historical(root)

verify_materialized=verify_materialized_with_session

materializer_before_session=main
SESSION_CURRENT_SOURCE_PINS=''' + repr(current_pins) + '''

def materializer_with_session_routing():
    import subprocess,tempfile
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source",type=Path,required=True)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--check-only",action="store_true")
    args=parser.parse_args()
    source=args.source.resolve(strict=True)
    if not all((source/name).is_file() and SHA(read(source,name))==digest
               for name,digest in SESSION_CURRENT_SOURCE_PINS.items()):
        return materializer_before_session()
    path=PREFIX/"session_routing_projection.py"
    raw=read(source,path)
    if SHA(raw)!=SESSION_ROUTING_READER_SHA256:
        raise ValueError("Session routing reader implementation changed")
    def run(output):
        command=[sys.executable,"-I","-B",str(source/path),"--source",str(source),
                 "--output",str(output),"--target","historical"]
        if args.check_only:command.append("--check-only")
        completed=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        if completed.returncode:
            raise ValueError("Session source routing failed: "+completed.stderr.decode(errors="replace"))
        print(completed.stdout.decode(),end="")
    if args.check_only:
        with tempfile.TemporaryDirectory(prefix="hia-session-source-") as temporary:
            run(Path(temporary)/"source")
    else:
        if args.output is None:
            raise ValueError("Session materializer output is required")
        run(args.output.absolute())

main=materializer_with_session_routing
''').encode()


def materializer_bytes(original, reader_sha256, current_pins):
    guard = b'if __name__=="__main__":main()\n'
    require(original.endswith(guard), "original materializer terminal entry changed")
    return original[:-len(guard)] + materializer_extension(reader_sha256, current_pins) + b"\n" + guard


def authority(root):
    root = root.resolve(strict=True)
    raw, mode = regular(root, PROFILE)
    require(pin(raw) == PROFILE_PIN and mode == 0o644, "Session routing source authority changed")
    value = json.loads(raw)
    require(value["schema"] == "hepta.historical-public58.session-routing-profile.v1"
            and value["base_commit"] == BASE_COMMIT and value["base_tree"] == BASE_TREE
            and set(value["files"]) == FILES and set(value["workflows"]) == WORKFLOWS
            and value["source_count"] == 22 and value["original_current_functions"] == 217,
            "Session routing source scope changed")
    require(value["historical_original_readers_unchanged"] is True
            and value["original_materializer_functions"] == 21
            and all(value[name] is False for name in ("qualification_executed", "whole_runtime_replaced", "old_path_removed")),
            "Session source custody cannot qualify execution")
    captured = {PROFILE.as_posix(): (raw, mode)}

    def capture(name, identity, expected_mode=0o644):
        data, actual_mode = regular(root, name)
        require(pin(data) == identity and actual_mode == expected_mode, "Session routing authority input changed: " + name)
        captured[name] = (data, actual_mode)
        return data

    fixture_names = set()
    count = 0
    for name, row in value["files"].items():
        require(row["mode"] == 0o644, "Session routing script mode changed")
        capture(row["current_before_fixture"], row["current_before"])
        before = capture(row["historical_before_fixture"], row["historical_before"])
        after = capture(row["historical_after_fixture"], row["historical_after"])
        count += program_delta(before, after, row["changed_functions"])
        fixture_names.update((row["current_before_fixture"], row["historical_after_fixture"]))
    require(count == 217, "complete original Session script function domain changed")
    for name, row in value["workflows"].items():
        require(row["mode"] == 0o644, "Session workflow mode changed")
        capture(row["fixture"], row["retained"])
        fixture_names.add(row["fixture"])
    for name, identity in value["unchanged_files"].items():
        capture(name, identity)
    row = value["materializer_before"]
    original = capture(row["fixture"], row["identity"])
    fixture_names.add(row["fixture"])
    reader_raw, reader_mode = regular(root, READER)
    require(reader_mode == 0o644, "Session reader mode changed")
    captured[READER.as_posix()] = (reader_raw, reader_mode)
    current_pins = {name: row["before"]["sha256"] for name, row in current_rows(value).items()}
    expected = materializer_bytes(original, pin(reader_raw)["sha256"], current_pins)
    materializer_raw, materializer_mode = regular(root, MATERIALIZER)
    require(materializer_raw == expected and materializer_mode == 0o644,
            "original materializer or appended Session verifier changed")
    captured[MATERIALIZER.as_posix()] = (materializer_raw, materializer_mode)
    require(inventory(root, ASSETS) == {str(Path(name).relative_to(ASSETS)) for name in fixture_names},
            "complete Session routing fixture inventory changed")
    for field in ("helper", "recipe_inventory"):
        row = value[field]
        capture(row["path"], {key: row[key] for key in ("bytes", "sha256", "git_blob")})
    for name, identity in value["controls"].items():
        capture(name, identity)
    helper_row = value["helper"]
    helper = types.ModuleType("original_session_recipe_for_routing")
    helper.__file__ = str(root / helper_row["path"])
    exec(compile(captured[helper_row["path"]][0], helper.__file__, "exec"), helper.__dict__)
    recipe = helper.receipt()
    require(recipe["physical_file_count"] == 23 and len(recipe["files"]) == 22
            and recipe["current_runtime_packer_replaced"] is False, "complete original Session recipe changed")
    for name, data in captured.items():
        require(regular(root, name) == data, "Session routing authority changed at terminal readback: " + name)
    require(helper.receipt() == recipe, "Session recipe changed at terminal readback")
    return value, recipe


def legacy(root):
    value, recipe = authority(root)
    raw = regular(root, MATERIALIZER)[0]
    old = types.ModuleType("original_materializer_for_session")
    old.__file__ = str(root / MATERIALIZER)
    exec(compile(raw, old.__file__, "exec"), old.__dict__)
    workflow = old.load_workflow_routing(root)
    routes, writer, stable, workflows = workflow.authority(root)
    return value, recipe, old, workflow, writer, stable


def current_rows(value):
    rows = {}
    for name, row in value["files"].items():
        rows[name] = dict(before=row["current_after"], after=row["current_before"],
                          fixture=row["current_before_fixture"], mode=row["mode"])
    for name, row in value["workflows"].items():
        rows[name] = dict(before=row["current"], after=row["retained"], fixture=row["fixture"], mode=row["mode"])
    return rows


def inverse_map(root, actual, rows, preimages, captured=None):
    captured = {} if captured is None else captured
    require(inventory(root, preimages) == set(rows), "complete Session physical inverse inventory changed")
    inverse = dict(actual)
    for name, row in rows.items():
        require(actual.get(name) == {**row["after"], "mode": row["mode"]},
                "Session projected source identity changed: " + name)
        relative = preimages / name
        data = regular(root, relative)
        require(pin(data[0]) == row["before"] and data[1] == row["mode"],
                "Session physical preimage changed: " + name)
        captured[relative.as_posix()] = data
        inverse[name] = {**row["before"], "mode": row["mode"]}
    return inverse


def flags(receipt):
    require(all(receipt[name] is False for name in FALSE_FLAGS)
            and receipt["current_production_sources_unchanged"] is True,
            "Session source receipt cannot qualify execution")


def write_receipt(root, name, value):
    with (root / name).open("x") as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write("\n")
    (root / name).chmod(0o644)


def restore(root, source, rows, preimages):
    for name, row in rows.items():
        raw, mode = regular(root, name)
        require(pin(raw) == row["before"] and mode == row["mode"], "Session routing preimage changed: " + name)
        retained = root / preimages / name
        retained.parent.mkdir(parents=True, exist_ok=True)
        with retained.open("xb") as stream:
            stream.write(raw)
        retained.chmod(mode)
        replacement, replacement_mode = regular(source, row["fixture"])
        require(pin(replacement) == row["after"] and replacement_mode == mode, "Session replacement fixture changed")
        (root / name).write_bytes(replacement)
        (root / name).chmod(mode)


def project_current(source, output):
    source, output = source.absolute(), output.absolute()
    require(source.resolve(strict=True) == source, "ordinary Session current source root required")
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_relative_to(source), "fresh independent Session source output required")
    value, recipe, old, workflow, writer, stable = legacy(source)
    rows = current_rows(value)
    original = writer.snapshot(source, stable)
    require(original["native/runtime_mcp_sources.json"]["sha256"] == workflow.BINDING_SHA256,
            "current Session product source binding changed")
    for name, row in rows.items():
        require(original.get(name) == {**row["before"], "mode": row["mode"]},
                "current Session source changed or generations are mixed: " + name)
    count = sum(program_delta(regular(source, row["current_before_fixture"])[0],
                              regular(source, name)[0], row["changed_functions"])
                for name, row in value["files"].items())
    require(count == 217, "complete current Session function domain changed")
    output.mkdir(mode=0o700)
    for name, identity in original.items():
        raw, mode = stable.regular(source, name)
        require({**pin(raw), "mode": mode} == identity, "source changed before Session copy: " + name)
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(mode)
    restore(output, source, rows, CURRENT_PREIMAGES)
    expected = dict(original)
    for name, row in rows.items():
        expected[name] = {**row["after"], "mode": row["mode"]}
    require(writer.snapshot(output, stable) == expected, "undeclared current Session projection change")
    require(workflow.needs_projection(output), "complete workflow predecessor was not restored")
    receipt = dict(schema="hepta.historical-public58.session-current-receipt.v1",
        status="SESSION_CURRENT_SOURCE_PROJECTED", authority=PROFILE_PIN,
        input_source=str(source), output_source=str(output), input_files=original, projected_files=expected,
        restored_paths=sorted(rows), recipe=recipe, current_production_sources_unchanged=True,
        **{name: False for name in FALSE_FLAGS})
    write_receipt(output, CURRENT_RECEIPT, receipt)
    return verify_current(source, output)


def verify_current(source, output):
    source, output = source.absolute(), output.absolute()
    require(source.resolve(strict=True) == source and output.resolve(strict=True) == output,
            "ordinary Session source receipt roots required")
    value, recipe, old, workflow, writer, stable = legacy(source)
    authority(output)
    rows = current_rows(value)
    receipt_data = regular(output, CURRENT_RECEIPT)
    receipt = json.loads(receipt_data[0])
    require(receipt["schema"] == "hepta.historical-public58.session-current-receipt.v1"
            and receipt["status"] == "SESSION_CURRENT_SOURCE_PROJECTED" and receipt["authority"] == PROFILE_PIN
            and receipt["input_source"] == str(source) and receipt["output_source"] == str(output)
            and receipt["restored_paths"] == sorted(rows) and receipt["recipe"] == recipe,
            "Session current receipt authority or scope changed")
    flags(receipt)
    actual = writer.snapshot(output, stable)
    captured = {CURRENT_RECEIPT: receipt_data}
    inverse = inverse_map(output, actual, rows, CURRENT_PREIMAGES, captured)
    require(actual == receipt["projected_files"] and inverse == receipt["input_files"] == writer.snapshot(source, stable),
            "complete Session current inverse differs from its source")
    require(workflow.needs_projection(output), "retained workflow predecessor changed")
    require(inventory(output, CURRENT_PREIMAGES) == set(rows), "Session current inverse inventory drifted")
    for name, data in captured.items():
        require(regular(output, name) == data, "Session current evidence changed at terminal readback")
    require(writer.snapshot(source, stable) == inverse and writer.snapshot(output, stable) == actual,
            "Session current source changed at terminal readback")
    return dict(status="SESSION_CURRENT_SOURCE_PROJECTION_VERIFIED", restored_script_paths=2,
                restored_workflows=3, original_script_functions=217, original_session_recipe_paths=22,
                authority=PROFILE_PIN, current_production_sources_unchanged=True,
                **{name: False for name in FALSE_FLAGS})


def historical_rows(value):
    return {name: dict(before=row["historical_before"], after=row["historical_after"],
                       fixture=row["historical_after_fixture"], mode=row["mode"])
            for name, row in value["files"].items()}


def project_historical(root):
    root = root.resolve(strict=True)
    require(not (root / RECEIPT).exists() and not (root / PREIMAGES).exists(), "Session historical output already populated")
    value, recipe, old, workflow, writer, stable = legacy(root)
    batch, reader = old.load_batch_routing_reader(root)
    original_proof = batch.verify(root, reader)
    vendor, _ = old.load_recipe_reader(root)
    original = vendor.snapshot(root, old)
    prior_raw = regular(root, batch.RECEIPT)[0]
    require(original == json.loads(prior_raw)["projected_files"], "complete original Batch source view changed")
    rows = historical_rows(value)
    restore(root, root, rows, PREIMAGES)
    expected = dict(original)
    for name, row in rows.items():
        expected[name] = {**row["after"], "mode": row["mode"]}
    require(vendor.snapshot(root, old) == expected, "undeclared historical Session routing change")
    receipt = dict(schema="hepta.historical-public58.session-routing-receipt.v1",
        status="ORIGINAL_SESSION_RECIPE_ROUTING_PROJECTED", authority=PROFILE_PIN, source_root=str(root),
        previous_receipt=pin(prior_raw), previous_verification=original_proof,
        input_files=original, projected_files=expected, restored_paths=sorted(rows), recipe=recipe,
        current_production_sources_unchanged=True, **{name: False for name in FALSE_FLAGS})
    write_receipt(root, RECEIPT, receipt)
    return verify_historical(root)


def verify_historical(root):
    root = root.resolve(strict=True)
    value, recipe, old, workflow, writer, stable = legacy(root)
    batch, batch_old = old.load_batch_routing_reader(root)
    batch_profile, batch_recipe = batch.authority(root, batch_old)
    vendor, vendor_old = old.load_recipe_reader(root)
    vendor_profile = vendor.authority(root, vendor_old)
    receipt_data = regular(root, RECEIPT)
    prior_data = regular(root, batch.RECEIPT)
    receipt = json.loads(receipt_data[0])
    require(receipt["schema"] == "hepta.historical-public58.session-routing-receipt.v1"
            and receipt["status"] == "ORIGINAL_SESSION_RECIPE_ROUTING_PROJECTED"
            and receipt["authority"] == PROFILE_PIN and receipt["source_root"] == str(root)
            and receipt["previous_receipt"] == pin(prior_data[0])
            and receipt["restored_paths"] == sorted(FILES) and receipt["recipe"] == recipe,
            "Session historical receipt authority or scope changed")
    flags(receipt)
    actual = vendor.snapshot(root, old)
    captured = {RECEIPT: receipt_data, batch.RECEIPT: prior_data}
    batch_map = inverse_map(root, actual, historical_rows(value), PREIMAGES, captured)
    require(actual == receipt["projected_files"] and batch_map == receipt["input_files"],
            "complete historical Session inverse changed")
    previous_proof, older_captured = verify_previous_chain(root, old, batch, vendor,
        batch_profile, batch_recipe, vendor_profile, batch_map)
    require(receipt["previous_verification"] == previous_proof, "Session predecessor verification changed")
    captured.update(older_captured)
    require(authority(root) == (value, recipe), "Session source authority changed at terminal readback")
    require(inventory(root, PREIMAGES) == FILES
            and inventory(root, batch.PREIMAGES) == set(batch_profile["files"])
            and inventory(root, vendor.PREIMAGES) == set(vendor_profile["restore"]),
            "historical physical inverse inventory changed at terminal readback")
    for name, data in captured.items():
        require(regular(root, name) == data, "Session historical evidence changed at terminal readback: " + name)
    require(vendor.snapshot(root, old) == actual, "complete historical Session source changed at terminal readback")
    return dict(status="ORIGINAL_SESSION_RECIPE_ROUTING_VERIFIED", restored_script_paths=2,
        original_script_functions=217, original_session_recipe_paths=22, original_batch_recipe_paths=52,
        original_native_components=195, original_reference_paths=131, original_shell_metadata_paths=71,
        predecessor_verification="COMPLETE_PHYSICAL_INVERSE_AND_ORIGINAL_DOMAINS", authority=PROFILE_PIN,
        current_production_sources_unchanged=True, **{name: False for name in FALSE_FLAGS})


def _prior_require(condition, message):
    if not condition:
        raise ValueError(message)


def _prior_capture(root, old, captured, name):
    relative = Path(name)
    _prior_require(not relative.is_absolute() and relative.parts
                   and ".." not in relative.parts, "invalid prior-chain path")
    path = root / relative
    _prior_require(path.resolve(strict=True) == path,
                   "prior-chain file is redirected: " + relative.as_posix())
    before = path.lstat()
    _prior_require(stat.S_ISREG(before.st_mode), "prior-chain file is not regular")
    raw = old.read(root, relative)
    after = path.lstat()
    identity = lambda item: (item.st_dev, item.st_ino, item.st_mode, item.st_size,
                             item.st_mtime_ns, item.st_ctime_ns)
    _prior_require(identity(before) == identity(after) and len(raw) == after.st_size,
                   "prior-chain file changed during capture")
    value = raw, after.st_mode & 0o777
    key = relative.as_posix()
    _prior_require(key not in captured or captured[key] == value,
                   "prior-chain file changed between captures: " + key)
    captured[key] = value
    return value


def _prior_inventory(root, prefix, names):
    folder = root / prefix
    _prior_require(folder.resolve(strict=True) == folder and folder.is_dir()
                   and not folder.is_symlink(), "ordinary prior preimage directory required")
    observed = set()
    for path in folder.rglob("*"):
        _prior_require(path.resolve(strict=True) == path and not path.is_symlink(),
                       "prior preimage contains a redirected path")
        mode = path.lstat().st_mode
        if stat.S_ISREG(mode):
            observed.add(path.relative_to(folder).as_posix())
        else:
            _prior_require(stat.S_ISDIR(mode), "prior preimage contains a special file")
    _prior_require(observed == set(names), "complete prior preimage inventory changed")


def verify_previous_chain(root, old, batch, vendor, batch_profile, batch_recipe,
                          vendor_profile, batch_map):
    """Return (equivalent original Batch proof, captured raw bytes and modes).

    All reader modules must be loaded by the caller's fixed reader identities.
    The caller must bind batch_map to its real final snapshot, and reread the
    returned captures plus its final selected map at its terminal boundary.
    """
    root = Path(root).absolute()
    _prior_require(root.resolve(strict=True) == root and root.is_dir(),
                   "ordinary prior-chain source root required")
    actual_profile, actual_recipe = batch.authority(root, old)
    _prior_require((batch_profile, batch_recipe) == (actual_profile, actual_recipe)
                   and vendor_profile == vendor.authority(root, old),
                   "fixed prior-chain authority changed")
    captured = {}

    def capture(name):
        return _prior_capture(root, old, captured, name)

    def document(name):
        raw, _ = capture(name)
        return raw, json.loads(raw)

    def flags(receipt):
        _prior_require(receipt["current_production_sources_unchanged"] is True
                       and all(receipt[key] is False for key in (
                           "native_or_rust_executed", "historical_pass_relabelled",
                           "whole_runtime_replaced", "old_path_removed")),
                       "prior source receipt falsely qualifies execution")

    def invert(after, rows, prefix, before_field, after_field):
        _prior_inventory(root, prefix, rows)
        result = dict(after)
        for name, row in rows.items():
            raw, mode = capture(prefix / name)
            _prior_require(mode == row["mode"] == 0o644
                           and old.pin(raw) == row[before_field]
                           and after[name] == {**row[after_field], "mode": mode},
                           "fixed prior-chain preimage or output identity changed: " + name)
            result[name] = {**old.pin(raw), "mode": mode}
        return result

    batch_raw, batch_receipt = document(batch.RECEIPT)
    vendor_raw, vendor_receipt = document(vendor.RECEIPT)
    historic_raw, historic = document("HISTORICAL_PUBLIC_SOURCE.json")
    _prior_require(batch_receipt["schema"] == "hepta.historical-public58.batch-routing-receipt.v1"
                   and batch_receipt["status"] == "ORIGINAL_BATCH_RECIPE_ROUTING_PROJECTED"
                   and batch_receipt["authority"] == batch.PROFILE_PIN
                   and batch_receipt["source_root"] == str(root)
                   and batch_receipt["previous_receipt"] == old.pin(vendor_raw)
                   and batch_receipt["restored_paths"] == sorted(batch.FILES)
                   and batch_receipt["recipe"] == batch_recipe,
                   "prior Batch receipt identity, scope or chain changed")
    flags(batch_receipt)
    _prior_require(batch_receipt["projected_files"] == batch_map,
                   "Session inverse does not reconstruct the complete Batch output")
    vendor_map = invert(batch_map, batch_profile["files"], batch.PREIMAGES,
                        "historical_before", "historical_after")
    _prior_require(vendor_map == batch_receipt["input_files"] == vendor_receipt["projected_files"],
                   "complete Batch-to-Vendor inverse relation changed")

    _prior_require(vendor_receipt["schema"] == "hepta.historical-public58.recipe-source-receipt.v1"
                   and vendor_receipt["status"] == "ORIGINAL_RECIPES_PROJECTED"
                   and vendor_receipt["authority"] == vendor.PROFILE_PIN
                   and vendor_receipt["source_root"] == str(root)
                   and vendor_receipt["original_materialized_receipt"] == old.pin(historic_raw)
                   and vendor_receipt["restored_paths"] == sorted(vendor_profile["restore"])
                   and vendor_receipt["original_shell_commit"] == vendor.SHELL_COMMIT,
                   "prior Vendor receipt identity, scope or chain changed")
    flags(vendor_receipt)
    historical_map = invert(vendor_map, vendor_profile["restore"], vendor.PREIMAGES,
                            "current", "retained")
    _prior_require(historical_map == vendor_receipt["input_files"]
                   and {name: {key: value for key, value in identity.items() if key != "mode"}
                        for name, identity in historical_map.items()} == historic["files"],
                   "complete Vendor-to-Historical inverse relation changed")

    current_raw, current = document(old.PREFIX / "CURRENT_PROJECTION.json")
    _prior_require(hashlib.sha256(current_raw).hexdigest()
                   == "1fc011c2453a78bda610914c69818190f5671124bfc16db0f4c5b5ef387c807f",
                   "fixed original current projection authority changed")
    profile_row = current["profile"]
    _prior_require(profile_row["path"] == (old.PREFIX / "PROFILE.json").as_posix(),
                   "fixed original historical profile path changed")
    profile_raw, profile = document(profile_row["path"])
    _prior_require(old.pin(profile_raw) == {key: profile_row[key] for key in ("bytes", "sha256", "git_blob")},
                   "fixed original historical profile bytes changed")
    reference, required = old.reference_authority(root)
    _prior_require(not set(batch_profile["files"]) & (set(required) | set(profile["restore"]))
                   and not set(vendor_profile["restore"]) & (set(required) | set(profile["restore"])),
                   "prior routing overlaps an immutable reference or graph domain")
    reference_domains = old.verify_reference_domains(root, reference, required)
    native_inventory = old.verify_native_reference_inventory(root, reference)
    _prior_require(historic["schema"] == "hepta.historical-public58.materialized-source.v2"
                   and historic["status"] == "SOURCE_PROFILE_MATERIALIZED"
                   and historic["output_source"] == str(root)
                   and historic["profile_sha256"] == old.SHA(profile_raw)
                   and historic["reference_profile"] == old.REFERENCE_PROFILE_PIN
                   and historic["historical_public_images"] == 58
                   and historic["current_default_images"] == 126
                   and historic["original_reference_domains"] == reference_domains
                   and historic["native_reference_inventory"] == native_inventory,
                   "original Historical receipt identity or physical domain changed")
    _prior_require(historic["all_other_qualification_bytes_preserved"] is True
                   and historic["default_main_source_unchanged"] is True
                   and all(historic[key] is False for key in (
                       "native_or_rust_executed", "historical_pass_relabelled",
                       "full_sdk_qualified", "production_activated", "old_path_removed")),
                   "original Historical source receipt falsely qualifies execution")
    _prior_require(historic["historical_graph_restored_paths"] == sorted(profile["restore"])
                   and historic["original_reference_restored_paths"] == sorted(reference["restore"])
                   and historic["restored_paths"] == sorted(set(profile["restore"]) | set(reference["restore"]))
                   and historic["excluded_current_only_paths"] == profile["remove_current_public_only"]
                   and historic["additional_excluded_current_only_paths"] == sorted(reference["excluded_current_only_files"]),
                   "original Historical restore or exclusion scope changed")
    for name, identity in profile["restore"].items():
        _prior_require(old.pin(old.read(root, name)) == identity,
                       "original historical graph bytes changed: " + name)
    for name in profile["remove_current_public_only"]:
        _prior_require(not (root / name).exists() and not (root / name).is_symlink(),
                       "original excluded source returned: " + name)
    vendor.metadata_domains(root, old, vendor_profile, True)

    historical_proof = dict(status="HISTORICAL58_COMPLETE_SOURCE_PROFILE_VERIFIED",
        files=len(historic["files"]), profile_sha256=old.SHA(profile_raw),
        reference_profile=old.REFERENCE_PROFILE_PIN, original_reference_domains=reference_domains,
        historical_images=58, current_default_images=126,
        native_or_rust_executed=False, historical_pass_relabelled=False)
    vendor_proof = dict(status="ORIGINAL_QUALIFICATION_RECIPES_VERIFIED", restored_recipe_paths=2,
        complete_original_shell_metadata_paths=71, original_native_components=195,
        files=len(vendor_map), authority=vendor.PROFILE_PIN, native_or_rust_executed=False,
        historical_pass_relabelled=False, current_production_sources_unchanged=True)
    _prior_require(vendor_receipt["original_materialized_verification"] == historical_proof
                   and batch_receipt["previous_verification"] == vendor_proof,
                   "prior source verification record changed")
    _prior_inventory(root, batch.PREIMAGES, batch_profile["files"])
    _prior_inventory(root, vendor.PREIMAGES, vendor_profile["restore"])
    for name in tuple(captured):
        capture(name)
    proof = dict(status="ORIGINAL_BATCH_RECIPE_ROUTING_VERIFIED", restored_script_paths=2,
        original_script_functions=217, original_batch_recipe_paths=52, original_native_components=195,
        original_reference_paths=131, original_shell_metadata_paths=71, authority=batch.PROFILE_PIN,
        native_or_rust_executed=False, historical_pass_relabelled=False,
        current_production_sources_unchanged=True)
    return proof, captured


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--target", choices=("current", "writer", "profile", "historical"), required=True)
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
            "Session routing requires -I -B and assertions")
    source, output = args.source.absolute(), args.output.absolute()
    require(not args.check_only or args.target == "historical", "Session check-only requires the historical target")
    staged = output.with_name(output.name + ".session-source")
    proof = project_current(source, staged)
    if args.target == "current":
        print(json.dumps(dict(source_root=str(staged), target=args.target, session_projection=proof), sort_keys=True))
        return
    entry = MATERIALIZER if args.target == "historical" else PREFIX / "workflow_routing.py"
    command = [sys.executable, "-I", "-B", str(staged / entry), "--source", str(staged)]
    command += ["--check-only"] if args.check_only else ["--output", str(output)]
    if args.target != "historical":
        command += ["--target", args.target]
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    (staged / "retained.stdout").write_bytes(result.stdout)
    (staged / "retained.stderr").write_bytes(result.stderr)
    require(result.returncode == 0, "original source projection failed: " + result.stderr.decode(errors="replace"))
    predecessor = json.loads(result.stdout)
    historical = project_historical(output) if args.target == "historical" and not args.check_only else None
    proof = verify_current(source, staged)
    print(json.dumps(dict(source_root=str(staged if args.check_only else output), target=args.target,
                          check_only=args.check_only, session_projection=proof,
                          original_projection=predecessor, historical_session_projection=historical), sort_keys=True))


if __name__ == "__main__":
    main()
