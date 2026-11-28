"""Apply the qualified batch recipe routing after the original public58 reader.

The complete older source view is verified before this owned transformation.
Both displaced script files remain physical preimages. A separate fixed
authority describes the two script deltas and the original 52-file recipe;
the old graph, reference owners, source profiles and budgets are unchanged.
"""
from pathlib import Path
import ast
import json
import types


PREFIX = Path("tests/hia_native/historical_public58")
PROFILE = PREFIX / "BATCH_ROUTING_PROFILE.json"
PROFILE_PIN = {"bytes": 4363, "sha256": "c4b2ea13438dde42c430cf8ee9e5dfe944c2f1ae2e3c5bb9e8fa7bf77e3c4cc0", "git_blob": "805fe14e5cfd2eac79ab226ac6d16fdcbfb3bf08"}
PREIMAGES = Path("HISTORICAL_BATCH_ROUTING_PREIMAGES")
RECEIPT = "HISTORICAL_BATCH_ROUTING_SOURCE.json"
FILES = {"scripts/qualify_hia_runtime_native.py", "scripts/compare_hia_runtime_rust.py"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def subsequence(original, current):
    remaining = iter(current)
    return all(any(item == candidate for candidate in remaining) for item in original)


def program_delta(before, after, declared):
    functions = lambda raw: {node.name: node for node in ast.parse(raw).body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    original, routed = functions(before), functions(after)
    require(original.keys() == routed.keys(), "batch routing function inventory changed")
    dump = lambda node: ast.dump(node, include_attributes=False)
    changed = []
    for name, node in original.items():
        candidate = routed[name]
        if dump(node) != dump(candidate):
            changed.append(name)
        numbers = lambda item: [value.value for value in ast.walk(item)
            if isinstance(value, ast.Constant) and type(value.value) in (int, float)]
        require(numbers(node) == numbers(candidate), "original batch control number changed: " + name)
        rejections = lambda item: [dump(value) for value in ast.walk(item) if isinstance(value, ast.Raise)]
        require(subsequence(rejections(node), rejections(candidate)),
                "original batch rejection changed: " + name)
        predicates = lambda item: [dump(value.test) for value in ast.walk(item)
            if isinstance(value, (ast.If, ast.While, ast.Assert))]
        require(subsequence(predicates(node), predicates(candidate)),
                "original batch predicate changed: " + name)
    require(changed == declared, "undeclared batch routing function change")
    return len(original)


def authority(root, old):
    raw = old.read(root, PROFILE)
    require(old.pin(raw) == PROFILE_PIN, "batch routing source authority changed")
    value = json.loads(raw)
    require(value["schema"] == "hepta.historical-public58.batch-routing-profile.v1"
            and set(value["files"]) == FILES and value["source_count"] == 52
            and value["original_current_functions"] == 217,
            "batch routing source scope changed")
    require(value["historical_original_readers_unchanged"] is True
            and all(value[name] is False for name in ("qualification_executed", "whole_runtime_replaced", "old_path_removed")),
            "batch source projection cannot qualify execution")
    captured = {PROFILE.as_posix(): raw}

    def capture(name, expected):
        data = old.read(root, name)
        require(old.pin(data) == expected, "batch routing source changed: " + name)
        captured[name] = data
        return data

    count = 0
    for name, row in value["files"].items():
        require(row["mode"] == 0o644, "batch routing script mode changed")
        capture(row["current_before_fixture"], row["current_before"])
        before = capture(row["historical_before_fixture"], row["historical_before"])
        after = capture(row["historical_after_fixture"], row["historical_after"])
        count += program_delta(before, after, row["changed_functions"])
    require(count == 217, "complete original script function domain changed")
    for field in ("helper", "control", "recipe_inventory"):
        row = value[field]
        capture(row["path"], {key: row[key] for key in ("bytes", "sha256", "git_blob")})
    helper = types.ModuleType("historical_original_batch_recipe")
    helper.__file__ = str(root / value["helper"]["path"])
    exec(compile(captured[value["helper"]["path"]], helper.__file__, "exec"), helper.__dict__)
    recipe = helper.receipt()
    require(recipe["physical_file_count"] == 53 and len(recipe["files"]) == 52
            and recipe["current_runtime_packer_replaced"] is False,
            "complete original batch recipe changed")
    for name, data in captured.items():
        require(old.read(root, name) == data, "batch routing authority changed at terminal readback")
    require(helper.receipt() == recipe, "original batch recipe changed at terminal readback")
    return value, recipe


def project(root, old):
    root = root.resolve(strict=True)
    require(not (root / RECEIPT).exists() and not (root / PREIMAGES).exists(),
            "batch routing output was already populated")
    original_verification = old.verify_materialized_with_recipes(root)
    vendor, _ = old.load_recipe_reader(root)
    value, recipe = authority(root, old)
    original = vendor.snapshot(root, old)
    prior_raw = old.read(root, "HISTORICAL_RECIPE_SOURCE.json")
    prior = json.loads(prior_raw)
    require(original == prior["projected_files"] and prior["source_root"] == str(root),
            "complete verified vendor source view changed")
    reference, required = old.reference_authority(root)
    profile = json.loads(old.read(root, PREFIX / "PROFILE.json"))
    require(not FILES & (set(required) | set(profile["restore"])),
            "batch routing overlaps an immutable graph or original reference")
    expected = dict(original)
    for name, row in value["files"].items():
        require(original[name] == {**row["historical_before"], "mode": row["mode"]},
                "original historical script preimage changed: " + name)
        raw = old.read(root, name)
        target = root / PREIMAGES / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(row["mode"])
        (root / name).write_bytes(old.read(root, row["historical_after_fixture"]))
        (root / name).chmod(row["mode"])
        expected[name] = {**row["historical_after"], "mode": row["mode"]}
    require(vendor.snapshot(root, old) == expected, "undeclared final batch routing byte or mode change")
    receipt = dict(schema="hepta.historical-public58.batch-routing-receipt.v1",
        status="ORIGINAL_BATCH_RECIPE_ROUTING_PROJECTED", authority=PROFILE_PIN,
        source_root=str(root), previous_receipt=old.pin(prior_raw), previous_verification=original_verification,
        input_files=original, projected_files=expected, restored_paths=sorted(FILES), recipe=recipe,
        native_or_rust_executed=False, historical_pass_relabelled=False,
        current_production_sources_unchanged=True, whole_runtime_replaced=False, old_path_removed=False)
    with (root / RECEIPT).open("x") as stream:
        json.dump(receipt, stream, sort_keys=True, indent=2)
        stream.write("\n")
    return verify(root, old)


def verify(root, old):
    root = root.resolve(strict=True)
    value, recipe = authority(root, old)
    vendor, _ = old.load_recipe_reader(root)
    vendor_profile = vendor.authority(root, old)
    receipt = json.loads(old.read(root, RECEIPT))
    prior_raw = old.read(root, "HISTORICAL_RECIPE_SOURCE.json")
    prior = json.loads(prior_raw)
    require(receipt["schema"] == "hepta.historical-public58.batch-routing-receipt.v1"
            and receipt["status"] == "ORIGINAL_BATCH_RECIPE_ROUTING_PROJECTED"
            and receipt["authority"] == PROFILE_PIN and receipt["source_root"] == prior["source_root"] == str(root),
            "batch routing receipt authority or root changed")
    require(receipt["previous_receipt"] == old.pin(prior_raw) and receipt["restored_paths"] == sorted(FILES)
            and receipt["recipe"] == recipe, "batch routing receipt scope or original recipe changed")
    require(all(receipt[name] is False for name in ("native_or_rust_executed", "historical_pass_relabelled",
            "whole_runtime_replaced", "old_path_removed")) and receipt["current_production_sources_unchanged"] is True,
            "batch routing receipt falsely qualifies execution")
    original = receipt["input_files"]
    require(original == prior["projected_files"], "complete pre-routing source view changed")
    expected = dict(original)
    preimages = root / PREIMAGES
    require({path.relative_to(preimages).as_posix() for path in preimages.rglob("*") if path.is_file()} == FILES,
            "batch routing physical inverse inventory changed")
    for name, row in value["files"].items():
        require(old.pin(old.read(root, PREIMAGES / name)) == row["historical_before"]
                and (root / PREIMAGES / name).stat().st_mode & 0o777 == row["mode"]
                and original[name] == {**row["historical_before"], "mode": row["mode"]},
                "complete historical script preimage changed")
        expected[name] = {**row["historical_after"], "mode": row["mode"]}
    require(vendor.snapshot(root, old) == expected == receipt["projected_files"],
            "complete routed source view differs from its two-file transformation")

    # Reconstruct the complete older selected map and physically recheck every
    # immutable reference/graph/native/metadata domain after the new routing.
    historic_raw = old.read(root, "HISTORICAL_PUBLIC_SOURCE.json")
    historic = json.loads(historic_raw)
    require(prior["original_materialized_receipt"] == old.pin(historic_raw)
            and {name: {k: v for k, v in row.items() if k != "mode"}
                 for name, row in prior["input_files"].items()} == historic["files"],
            "complete original historical source map changed")
    inverse = dict(prior["input_files"])
    for name, row in vendor_profile["restore"].items():
        require(old.pin(old.read(root, vendor.PREIMAGES / name)) == row["current"]
                and old.pin(old.read(root, name)) == row["retained"], "original vendor inverse changed")
        inverse[name] = {**row["retained"], "mode": row["mode"]}
    require(inverse == original, "undeclared earlier vendor transformation")
    reference, required = old.reference_authority(root)
    profile_raw = old.read(root, PREFIX / "PROFILE.json")
    profile = json.loads(profile_raw)
    require(not FILES & (set(required) | set(profile["restore"]))
            and historic["profile_sha256"] == old.SHA(profile_raw)
            and historic["reference_profile"] == old.REFERENCE_PROFILE_PIN,
            "original historical graph authority changed")
    require(historic["original_reference_domains"] == old.verify_reference_domains(root, reference, required)
            and historic["native_reference_inventory"] == old.verify_native_reference_inventory(root, reference),
            "original physical reference or native domain changed")
    for name, identity in profile["restore"].items():
        require(old.pin(old.read(root, name)) == identity, "original historical graph bytes changed: " + name)
    for name in profile["remove_current_public_only"]:
        require(not (root / name).exists(), "original excluded source returned")
    vendor.metadata_domains(root, old, vendor_profile, True)
    require(vendor.snapshot(root, old) == expected, "final batch source changed at terminal readback")
    return dict(status="ORIGINAL_BATCH_RECIPE_ROUTING_VERIFIED", restored_script_paths=2,
        original_script_functions=217, original_batch_recipe_paths=52, original_native_components=195,
        original_reference_paths=131, original_shell_metadata_paths=71, authority=PROFILE_PIN,
        native_or_rust_executed=False, historical_pass_relabelled=False,
        current_production_sources_unchanged=True)
