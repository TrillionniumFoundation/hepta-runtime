from pathlib import Path
import ast
import hashlib
import json

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "source/tests"
ORIGINAL = ROOT / "original/tests"
BOOT = (ROOT / "bootstrap.py.txt").read_text().rstrip()
CHANGES = {}


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def edit(raw, before, after, rows, count=1):
    assert raw.count(before) == count, (before, raw.count(before), count)
    rows.append({"before": before, "after": after, "count": count})
    return raw.replace(before, after)


names = ["hia_current_native_campaign.py", "hia_current_native_acceptance.py",
         "hia_current_native_lifecycle.py", "hia_current_rust_native_campaign.py",
         "hia_current_rust_native_acceptance.py"]
for name in names:
    before = (ORIGINAL / name).read_text()
    current = before
    rows = []
    tree = ast.parse(current)
    loader_name = "load" if name == "hia_current_rust_native_campaign.py" else "load_runtime"
    loader = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == loader_name)
    current = edit(current, ast.get_source_segment(current, loader), BOOT, rows)
    start = "        " + ("rust" if name == "hia_current_rust_native_campaign.py" else "common") + " = " + loader_name + "(runtime, "
    assert current.count(start) == 1
    current = edit(current, start, "        runtime_scope = capture_current_runtime(runtime, args.expected_runtime_source)\n"
                   "        report[\"runtime_source_scope\"] = runtime_scope.binding\n" + start, rows)
    current = edit(current, loader_name + '(runtime, "', 'runtime_scope.load("', rows,
                   count=current.count(loader_name + '(runtime, "'))
    # Only the fixed, named Runtime loaders have this suffix at this point.
    lines = current.splitlines(keepends=True)
    for line in list(lines):
        if " = runtime_scope.load(" in line and ", args.expected_runtime_source)" in line:
            current = edit(current, line, line.replace(", args.expected_runtime_source)", ")"), rows)
    if name != "hia_current_rust_native_campaign.py":
        current = edit(current, '"runtime": common.source_identity(runtime, args.expected_runtime_source)',
                       '"runtime": runtime_scope.identity', rows)
    if name == "hia_current_native_campaign.py":
        current = edit(current,
            'require(common.source_identity(runtime, args.expected_runtime_source) == report["sources"]["runtime"]\n',
            'require(runtime_scope.verify() == report["runtime_source_scope"]\n', rows)
        current = edit(current, '            require(actual["sources"] == report["sources"], label + " source tuple changed")\n',
            '            require(actual["sources"] == report["sources"], label + " source tuple changed")\n'
            '            require(actual.get("runtime_source_scope") == report["runtime_source_scope"],\n'
            '                    label + " selected Runtime execution-source closure changed")\n', rows)
    elif name == "hia_current_native_acceptance.py":
        old = '''        for root, expected in ((runtime, args.expected_runtime_source), (source, args.expected_hepta_source)):
            require(common.source_identity(root, expected) == report["sources"]["runtime" if root == runtime else "hepta"],
                    "selected source identity changed during execution")
        require([common.source_import_inventory(root) for root in (source, runtime)] == report["source_imports"],
                "qualification Python imports changed during execution")'''
        new = '''        require(runtime_scope.verify() == report["runtime_source_scope"]
                and common.source_identity(source, args.expected_hepta_source) == report["sources"]["hepta"],
                "declared source scopes changed during execution")
        require([common.source_import_inventory(source)] == report["hepta_source_imports"],
                "Hepta qualification Python imports changed during execution")'''
        current = edit(current, old, new, rows)
        current = edit(current, 'report["source_imports"] = common.prepare_source_imports(\n            [source, runtime],',
                       'report["hepta_source_imports"] = common.prepare_source_imports(\n            [source],', rows)
    elif name == "hia_current_native_lifecycle.py":
        current = edit(current,
            'require(common.source_identity(runtime, args.expected_runtime_source) == report["sources"]["runtime"]\n',
            'require(runtime_scope.verify() == report["runtime_source_scope"]\n', rows)
        current = edit(current,
            '[common.source_import_inventory(root) for root in (source, runtime)] == report["source_imports"]',
            '[common.source_import_inventory(source)] == report["hepta_source_imports"]', rows)
        current = edit(current, 'report["source_imports"] = common.prepare_source_imports([source, runtime],',
                       'report["hepta_source_imports"] = common.prepare_source_imports([source],', rows)
        current = edit(current, '        require(parent["sources"] == report["sources"], "parent source trees differ")\n',
            '        require(parent["sources"] == report["sources"], "parent source trees differ")\n'
            '        require(parent.get("runtime_source_scope") == report["runtime_source_scope"],\n'
            '                "parent selected Runtime execution-source closure differs")\n', rows)
    elif name == "hia_current_rust_native_acceptance.py":
        old = '''            for name, root, head in (("runtime", runtime, args.expected_runtime_source),
                                    ("hepta", source, args.expected_hepta_source)):
                require(checkout_inventory(root, head, public.ordinary) == source_files[name],
                        "complete source identity changed: " + name)
            require([common.source_import_inventory(root) for root in (source, runtime)]
                    == report["source_imports"], "source import inventory changed")'''
        new = '''            require(runtime_scope.verify() == report["runtime_source_scope"],
                    "selected Runtime execution-source closure changed")
            require(checkout_inventory(source, args.expected_hepta_source, public.ordinary) == source_files["hepta"],
                    "complete Hepta source identity changed")
            require([common.source_import_inventory(source)]
                    == report["hepta_source_imports"], "Hepta source import inventory changed")'''
        current = edit(current, old, new, rows)
        old = '''        source_files = {name: checkout_inventory(root, head, public.ordinary) for name, root, head in (
            ("runtime", runtime, args.expected_runtime_source), ("hepta", source, args.expected_hepta_source))}
        source_raw = encoded(source_files) + b"\\n"
        (output / "complete-source-inventory.json").write_bytes(source_raw)
        report["complete_source_inventory"] = pin(source_raw)
        report["source_imports"] = common.prepare_source_imports([source, runtime], private / "import-cache")'''
        new = '''        source_files = {"runtime": runtime_scope.inventory,
                        "hepta": checkout_inventory(source, args.expected_hepta_source, public.ordinary)}
        source_raw = encoded({"runtime_selected_scope": runtime_scope.binding,
                              "hepta_complete_inventory": source_files["hepta"]}) + b"\\n"
        (output / "declared-source-scopes.json").write_bytes(source_raw)
        report["declared_source_scopes"] = pin(source_raw)
        report["hepta_source_imports"] = common.prepare_source_imports([source], private / "import-cache")'''
        current = edit(current, old, new, rows)
        current = edit(current, "final_complete_sources_and_installation_unchanged",
                       "final_declared_source_scopes_and_installation_unchanged", rows)
        current = edit(current, 'SCHEMA = "hepta.runtime.current-rust-native-installed-consumer.v1"',
                       'SCHEMA = "hepta.runtime.current-rust-native-installed-consumer.v2"', rows)
        current = edit(current,
            '        campaign.acceptance_parent(parent, report["sources"], pin(catalog_raw)["sha256"])\n',
            '        campaign.acceptance_parent(parent, report["sources"], pin(catalog_raw)["sha256"])\n'
            '        require(parent.get("runtime_source_scope") == report["runtime_source_scope"],\n'
            '                "parent selected Runtime execution-source closure differs")\n', rows)
        current = edit(current, '''        sys.path.insert(0, str(runtime / "deploy"))
        from hia_mcp_catalog import freeze, verify_native''', '''        catalog_observer = runtime_scope.load_catalog()
        freeze, verify_native = catalog_observer.freeze, catalog_observer.verify_native''', rows)
    else:
        old = '''        report["sources"] = {name: common.source_identity(root, head) for name, root, head in (
            ("runtime", runtime, args.expected_runtime_source), ("hepta", source, args.expected_hepta_source))}
        snapshots = {name: rust.checkout_inventory(root, head, public.ordinary) for name, root, head in (
            ("runtime", runtime, args.expected_runtime_source), ("hepta", source, args.expected_hepta_source))}
        inventory_raw = rust.encoded(snapshots) + b"\\n"
        (output / "complete-source-inventory.json").write_bytes(inventory_raw)
        report["complete_source_inventory"] = pin(inventory_raw)'''
        new = '''        report["sources"] = {"runtime": runtime_scope.identity,
                             "hepta": common.source_identity(source, args.expected_hepta_source)}
        snapshots = {"runtime": runtime_scope.inventory,
                     "hepta": rust.checkout_inventory(source, args.expected_hepta_source, public.ordinary)}
        inventory_raw = rust.encoded({"runtime_selected_scope": runtime_scope.binding,
                                      "hepta_complete_inventory": snapshots["hepta"]}) + b"\\n"
        (output / "declared-source-scopes.json").write_bytes(inventory_raw)
        report["declared_source_scopes"] = pin(inventory_raw)'''
        current = edit(current, old, new, rows)
        old = '''        for name, root, head in (("runtime", runtime, args.expected_runtime_source),
                                 ("hepta", source, args.expected_hepta_source)):
            require(rust.checkout_inventory(root, head, public.ordinary) == snapshots[name],
                    "complete source bytes, modes or physical custody changed: " + name)'''
        new = '''        require(runtime_scope.verify() == report["runtime_source_scope"],
                "selected Runtime execution-source bytes, modes or physical custody changed")
        require(rust.checkout_inventory(source, args.expected_hepta_source, public.ordinary) == snapshots["hepta"],
                "complete Hepta source bytes, modes or physical custody changed")'''
        current = edit(current, old, new, rows)
        original_result = next(node for node in ast.parse(before).body
                               if isinstance(node, ast.FunctionDef) and node.name == "rust_result")
        old_result = ast.get_source_segment(before, original_result)
        new_result = old_result.replace("def rust_result(", "def current_rust_result(").replace(
            "hepta.runtime.current-rust-native-installed-consumer.v1", "hepta.runtime.current-rust-native-installed-consumer.v2").replace(
            "final_complete_sources_and_installation_unchanged", "final_declared_source_scopes_and_installation_unchanged")
        new_result = new_result.replace(
            'and value.get("status") == "PASS" and value.get("cleanup_errors") == []',
            'and value.get("status") == "PASS" and value.get("cleanup_errors") == []\n'
            '            and type(value.get("runtime_source_scope")) is dict\n'
            '            and value["runtime_source_scope"].get("schema") == "hepta.runtime.current-runtime-source-scope.v1"\n'
            '            and value["runtime_source_scope"].get("profile") == "current-native-observer-execution-closure-v1"\n'
            '            and value["runtime_source_scope"].get("whole_runtime_physical_inventory") is False')
        current = edit(current, old_result, old_result + "\n\n\n" + new_result, rows)
        current = edit(current, '                rust_result(actual, report["sources"], report["parent_acceptance"], pin(manifest_raw))',
                       '                current_rust_result(actual, report["sources"], report["parent_acceptance"], pin(manifest_raw))', rows)
        current = edit(current, '            actual = rust.strict_json(raw)\n',
            '            actual = rust.strict_json(raw)\n'
            '            require(actual.get("runtime_source_scope") == report["runtime_source_scope"],\n'
            '                    "child selected Runtime execution-source closure differs")\n', rows)
        current = edit(current, "terminal_sources_parent_and_release_unchanged",
                       "terminal_declared_source_scopes_parent_and_release_unchanged", rows)
    ast.parse(current)
    restored = current
    for row in reversed(rows):
        assert restored.count(row["after"]) == row["count"], (name, row["after"])
        restored = restored.replace(row["after"], row["before"])
    assert restored == before
    (OUT / name).write_text(current)
    CHANGES[name] = {"before": pin(before.encode()), "after": pin(current.encode()), "edits": rows}

# The standalone current F/D reader already reads a fixed set of Runtime files.
# Its previous `git status` still touched unrelated tracked worktree contents.
name = "hia_current_bootstrap_distribution.py"
before = (ORIGINAL / name).read_text()
rows = []
new_identity = '''def runtime_metadata_identity(root, expected):
    """Runtime metadata only; Capture separately reads the fixed reader inputs."""
    require(type(expected) is str and re.fullmatch("[0-9a-f]{40}", expected),
            "complete Runtime commit required")
    actual = git(root, "rev-parse", "HEAD").decode("ascii").strip()
    tree = git(root, "rev-parse", "HEAD^{tree}").decode("ascii").strip()
    require(actual == expected and re.fullmatch("[0-9a-f]{40}", tree),
            "Runtime Git metadata differs from the exact selected source")
    return {"commit": actual, "tree": tree}


'''
current = edit(before, "def admitted_runtime(runtime, expected, capture):", new_identity + "def admitted_runtime(runtime, expected, capture):", rows)
current = edit(current, "identity = source_identity(runtime, expected)", "identity = runtime_metadata_identity(runtime, expected)", rows)
current = edit(current, "and source_identity(runtime_source, expected_runtime_source) == runtime",
               "and runtime_metadata_identity(runtime_source, expected_runtime_source) == runtime", rows)
current = edit(current, '"selection": selection,\n', '''"selection": selection,
        "runtime_source_scope": {"profile": "current-distribution-runtime-inputs-v1",
            "whole_runtime_physical_inventory": False,
            "git_tree_metadata": True,
            "physical_paths": ["tests/hia_current_bootstrap_distribution.py",
                ".github/hia-common-source-tuple.json", ".github/hia-current-native-candidate.json",
                "src/mcp/hia_tool_catalog.json"]},
''', rows)
ast.parse(current)
restored = current
for row in reversed(rows):
    assert restored.count(row["after"]) == row["count"]
    restored = restored.replace(row["after"], row["before"])
assert restored == before
(OUT / name).write_text(current)
CHANGES[name] = {"before": pin(before.encode()), "after": pin(current.encode()), "edits": rows}

deploy = json.loads((ROOT / "DEPLOY-METADATA.json").read_text())
deploy_names = sorted(row["path"] for row in deploy["files"])
assert len(deploy_names) == 114 and len(set(deploy_names)) == 114
helper = (ROOT / "helper.py.in").read_text().replace("@DEPLOY_FILES@", repr(tuple(deploy_names)))
helper = helper.replace("@BOOTSTRAP_SHA256@", hashlib.sha256(BOOT.encode()).hexdigest())
import_statements = {}
for name in [*names, "hia_current_bootstrap_distribution.py", "hia_mcp_catalog.py", "mcp_tool_contract.py"]:
    path = OUT / name if name not in ("hia_mcp_catalog.py", "mcp_tool_contract.py") else ROOT / "original/deploy" / name
    tree = ast.parse(path.read_bytes())
    import_statements[name] = [ast.dump(node, include_attributes=False) for node in ast.walk(tree)
                               if isinstance(node, (ast.Import, ast.ImportFrom))]
helper = helper.replace("@IMPORT_STATEMENTS@", repr(import_statements))
ast.parse(helper)
(OUT / "hia_current_runtime_source_scope.py").write_text(helper)
for name in ("hia_native_helper_mcp_integration.py", "hia_installed_public_jobs_integration.py"):
    (OUT / name).write_bytes((ORIGINAL / name).read_bytes())
(ROOT / "SOURCE-RELATION.json").write_text(json.dumps({"schema": "runtime.current-source-scope-source-relation.v1",
    "base": "e08893240e3ed4384d101aebfb4e0668dd00aa1e", "files": CHANGES,
    "helper": pin(helper.encode()), "bootstrap_sha256": hashlib.sha256(BOOT.encode()).hexdigest(),
    "runtime_scope": "selected execution and release inputs only; complete Git metadata",
    "native_qualified": False}, indent=2, sort_keys=True) + "\n")
print(json.dumps({"helper": pin(helper.encode()), "changed": {name: row["after"] for name, row in CHANGES.items()}}, indent=2))
