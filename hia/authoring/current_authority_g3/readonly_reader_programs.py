# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Explicit data-only projections of already captured authority readers.

The live collector remains responsible for real CurrentPublicCompiler and
CompilerPair admission. These projections cannot construct either class.
Original absolute names are data indices into an externally sealed capsule.
Every change is recorded with a complete byte inverse; the semantic methods
not named in a change retain their entire original AST.
"""
from __future__ import annotations

import ast
import copy
import fnmatch
import hashlib
import json
from pathlib import Path
import re
import threading
import types


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


class Edits:
    def __init__(self, original, class_name):
        require(type(original) is bytes and original, "complete captured reader source required")
        self.original, self.raw, self.class_name = original, original, class_name
        self.rows = []

    def replace(self, before, after):
        require(type(before) is str and before and type(after) is str and after,
                "explicit nonempty whole reader replacement required")
        first, second = before.encode(), after.encode()
        require(self.raw.count(first) == 1, "unique original reader replacement missing")
        self.raw = self.raw.replace(first, second)
        self.rows.append({"before": before, "after": after})

    def region(self, start, end, replacement):
        text = self.raw.decode()
        require(text.count(start) == text.count(end) == 1, "unique complete reader region required")
        a, b = text.index(start), text.index(end)
        require(a < b, "complete reader region order differs")
        self.replace(text[a:b], replacement)

    def method(self, name, replacement):
        classes = [node for node in ast.parse(self.raw).body
                   if isinstance(node, ast.ClassDef) and node.name == self.class_name]
        require(len(classes) == 1, "one complete original reader class required")
        methods = [node for node in classes[0].body
                   if isinstance(node, ast.FunctionDef) and node.name == name]
        require(len(methods) == 1 and not methods[0].decorator_list,
                "one undecorated complete reader method required")
        self.replace(ast.get_source_segment(self.raw.decode(), methods[0]), replacement)

    def finish(self, changed_methods):
        inverse = self.raw
        for row in reversed(self.rows):
            first, second = row["after"].encode(), row["before"].encode()
            require(inverse.count(first) == 1, "unambiguous whole reader inverse required")
            inverse = inverse.replace(first, second)
        require(inverse == self.original, "complete original reader byte inverse differs")
        def methods(raw):
            group = next(node for node in ast.parse(raw).body
                         if isinstance(node, ast.ClassDef) and node.name == self.class_name)
            return {node.name: ast.dump(node, include_attributes=False) for node in group.body
                    if isinstance(node, ast.FunctionDef)}
        old, new = methods(self.original), methods(self.raw)
        require(set(old) == set(new) and set(changed_methods) <= set(old),
                "complete reader method domain differs")
        unchanged = sorted(set(old) - set(changed_methods))
        require(all(old[name] == new[name] for name in unchanged),
                "an unreviewed original semantic method changed")
        return self.raw, {"schema": "hia.readonly-reader-source-projection.v1",
            "class": self.class_name, "original": pin(self.original), "projected": pin(self.raw),
            "edits": self.rows, "whole_original_byte_inverse_exact": True,
            "complete_unchanged_method_asts": {name: pin(old[name].encode())["sha256"] for name in unchanged},
            "changed_data_boundary_methods": sorted(changed_methods),
            "live_compiler_admission_replaced": False, "offline_execution_authority": False}


READ = '''def read(self, path):
        self.owner.check()
        path = Path(path).absolute()
        raw = self.owner.paths.read(path)
        require(path not in self.files or self.files[path] == raw,
                "captured reader input changed during semantic evaluation")
        self.files[path] = raw
        return raw'''

RECHECK_PACKING = '''def recheck(self):
        self.owner.check()
        self.pair.recheck()
        for path in tuple(self.files):
            self.read(path)
        self.owner.recheck()'''


def derive_packing(raw):
    edits = Edits(raw, "PackingEvidence")
    edits.replace('''        require(type(owner) is current_api.CurrentPublicCompiler and owner._v2 is True,
                "an actual current public compiler is required")
        owner._recheck()
''', '''        require(type(owner) is OfflineOwner, "an explicit offline captured owner is required")
        owner.check()
''')
    edits.replace('''        require(self.folder.resolve(strict=True) == self.folder and self.folder.is_dir(),
                "canonical actual packing output required")
''', '''        owner.directory(self.folder)
''')
    edits.region('        pair_source = self.bound("scripts/public_current_paired_audit.py")\n',
                 '        self.profile_raw = self.read(self.folder / "candidate-profile.json")\n',
                 '''        descriptor = report["compiler_custody"]
        self.pair = owner.products_for(descriptor)
''')
    edits.method("read", READ)
    edits.method("recheck", RECHECK_PACKING)
    return edits.finish({"__init__", "read", "recheck"})


def derive_serial(raw):
    edits = Edits(raw, "SerialEvidence")
    edits.replace('''        require(type(owner) is current_api.CurrentPublicCompiler and owner._v2 is True,
                "an actual current public compiler is required")
        owner._recheck()
''', '''        require(type(owner) is OfflineOwner, "an explicit offline captured owner is required")
        owner.check()
''')
    edits.replace('''        require(self.folder.resolve(strict=True) == self.folder and self.folder.is_dir(),
                "canonical actual serial evidence required")
''', '''        owner.directory(self.folder)
''')
    edits.region('        pair_name = "scripts/public_current_paired_audit.py"\n',
                 '        self.check_original_inputs()\n',
                 '''        self.pair = self.base.pair = owner.products_for(report["compiler_custody"])
''')
    edits.method("inventory", '''def inventory(self, root):
        self.owner.check()
        root = Path(root).absolute()
        rows = self.owner.directory(root)
        names = tuple(sorted(rows))
        require(root not in self.inventories or self.inventories[root] == names,
                "complete captured serial directory membership changed")
        self.inventories[root] = names
        return {name: pin(self.read(root / name)) for name in names}''')
    return edits.finish({"__init__", "inventory"})


def derive_cache(raw):
    edits = Edits(raw, "CacheEvidence")
    edits.replace('''        require(type(owner) is api.CurrentPublicCompiler and owner._v2 is True,
                "an actual current multi-owner compiler is required")
''', '''        require(type(owner) is OfflineOwner, "an explicit offline captured owner is required")
        owner.check()
''')
    edits.replace('''        require(self.folder.resolve(strict=True) == self.folder and self.folder.is_dir(),
                "canonical actual cache output required")
''', '''        owner.directory(self.folder)
''')
    edits.region('        raw = self.bound("scripts/public_current_paired_audit.py")\n',
                 '        self.cold = self.pair.read_record(self.pair.custody["cold_compiler"]["image"])\n',
                 '''        descriptor = report["compiler_custody"]
        self.pair = owner.products_for(descriptor)
''')
    edits.method("read", READ)
    edits.replace('''        rows = {}
        for path in sorted(original_path.parent.rglob("*")):
            require(not path.is_symlink(), "linked original cache producer member")
            if path.is_file(): rows[path.relative_to(original_path.parent).as_posix()] = self.read(path)
            else: require(path.is_dir(), "special original cache producer member")
''', '''        rows = {name: self.read(original_path.parent / name)
                for name in self.owner.directory(original_path.parent)}
''')
    edits.method("inventory", '''def inventory(self, folder, expected):
        self.owner.check()
        folder = Path(folder).absolute()
        files = set(self.owner.directory(folder))
        require(files == set(expected), "whole captured cache evidence inventory differs")
        require(folder not in self.inventories or self.inventories[folder] == files,
                "captured cache evidence inventory changed")
        self.inventories[folder] = files''')
    edits.replace('''        require(support.git(author, "rev-parse", "HEAD").decode().strip() == args.cache_producer_commit
                and support.git(author, "rev-parse", "HEAD^{tree}").decode().strip() == driver["author_tree"]
                and not support.git(author, "status", "--porcelain=v1", "--untracked-files=all"),
                "actual cache qualifier checkout differs")
''', '''        self.owner.check_captured_checkout(author, args.cache_producer_commit, driver["author_tree"])
''')
    edits.replace('support.git_file(author, args.cache_producer_commit, name)',
                  'self.owner.captured_git_file(author, args.cache_producer_commit, name)')
    edits.replace('"mode": "100755" if (self.owner.runtime / name).stat().st_mode & 0o111 else "100644"',
                  '"mode": self.owner.captured_mode(self.owner.runtime / name)')
    edits.replace('paths = sorted((self.folder / "cache/composition").glob("*/manifest.json"))',
                  'paths = self.owner.glob(self.folder / "cache/composition", "*/manifest.json")')
    edits.method("recheck", '''def recheck(self):
        self.owner.check()
        self.pair.recheck()
        self.packing.recheck()
        for path in tuple(self.files): self.read(path)
        for folder, expected in tuple(self.inventories.items()): self.inventory(folder, expected)
        self.owner.recheck()''')
    return edits.finish({"__init__", "read", "member", "inventory", "check_execution",
                         "reconstruct_view", "check_composition", "recheck"})


class OfflineOwner:
    """Source-bound data context, deliberately not a CurrentPublicCompiler."""
    def __init__(self, view, selection, cold_products):
        view.check()
        self.view, self.thread = view, threading.get_ident()
        self.products = cold_products(view, selection)
        self._products = {json.dumps(selection["compiler_custody"], sort_keys=True): self.products}
        self.products_type = cold_products
        self.paths = self.products.paths
        self.runtime = self.products.runtime
        self.runtime_tuple, self.expected_hepta = self.products.runtime_tuple, self.products.expected_hepta
        self.binding, self.binding_raw = self.products.binding, self.products.binding_raw
        self.api = self.products.api
        # This pure source transform is reused by the whole original cache
        # view; it neither loads the emitted loader nor grants image access.
        public_raw = self.products.bound("scripts/public_current_member_compiler.py")
        declarations = {"LEGACY_BUILD", "LEGACY_LOADER", "LEGACY_COMMIT", "LEGACY_PINS"}
        selected, found = [], set()
        for node in ast.parse(public_raw).body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if node.targets[0].id in declarations:
                    selected.append(copy.deepcopy(node)); found.add(node.targets[0].id)
            elif isinstance(node, ast.FunctionDef) and node.name == "rebase_loader":
                selected.append(copy.deepcopy(node)); found.add(node.name)
        require(found == declarations | {"rebase_loader"}, "whole original source-only loader rebase required")
        namespace = {"require": require, "pin": pin, "ast": ast, "re": re}
        exec(compile(ast.Module(body=selected, type_ignores=[]), "<captured-loader-source-projection>",
                     "exec", dont_inherit=True), namespace)
        self.api.rebase_loader = namespace["rebase_loader"]
        self._core = types.SimpleNamespace(profile=self.products.profile, profile_raw=self.products.profile_raw)
        self.identity = {"commit": self.expected_hepta["commit"], "tree": self.expected_hepta["tree"],
            "mode": self.products.custody["mode"], "admission": self.products.descriptor["pin"],
            "compiler_custody_sha256": self.products.descriptor["pin"]["sha256"]}

    def check(self):
        self.view.check()
        require(threading.get_ident() == self.thread, "offline owner cannot cross threads")

    def products_for(self, descriptor):
        self.check()
        selections = [row for row in self.view.source["metadata"]["cold_product_selections"]
                      if row["compiler_custody"] == descriptor]
        require(len(selections) == 1, "one complete independently admitted producer selection required")
        selected = selections[0]
        require(selected["runtime_source"] == self.runtime_tuple
                and selected["hepta_source"] == self.expected_hepta,
                "an offline producer belongs to another actual source tuple")
        key = json.dumps(descriptor, sort_keys=True)
        if key not in self._products:
            self._products[key] = self.products_type(self.view, selected)
        self._products[key].recheck()
        return self._products[key]

    def directory(self, folder):
        self.check()
        folder = Path(folder).absolute()
        declarations = self.view.source["metadata"]["complete_captured_directories"]
        require(str(folder) in declarations, "directory was not fully captured by the live collector")
        actual = self.paths.directory(folder)
        require(set(actual) == set(declarations[str(folder)]), "complete captured directory domain differs")
        return actual

    def glob(self, folder, pattern):
        require(type(pattern) is str and pattern == "*/manifest.json", "only the original composition selector is allowed")
        return [Path(folder) / name for name in sorted(self.directory(folder))
                if len(Path(name).parts) == 2 and fnmatch.fnmatchcase(name, pattern)]

    def captured_mode(self, path):
        self.check()
        origin = self.view.origins[str(path)]
        require(origin["mode"] in (0o644, 0o755), "captured Git file physical mode differs")
        return "100755" if origin["mode"] == 0o755 else "100644"

    def check_captured_checkout(self, root, commit, tree):
        self.check()
        rows = self.view.source["metadata"]["live_git_checkout_observations"]
        row = rows[str(root)]
        require(row["commit"] == commit and row["tree"] == tree
                and row["complete_live_git_source_checked_by_collector"] is True
                and row["status_porcelain"] == "",
                "sealed live Git checkout observation differs")
        # The immutable SOURCE statement describes the live collection only;
        # each file actually used below is independently read and Git-hashed.
        return row

    def captured_git_file(self, root, commit, name):
        self.check()
        checkout = self.view.source["metadata"]["live_git_checkout_observations"][str(root)]
        require(checkout["commit"] == commit, "captured Git file commit differs")
        path = Path(root) / name
        raw = self.paths.read(path)
        row = {**pin(raw), "mode": self.captured_mode(path),
               "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
        require(checkout["files"][name] == row, "actual copied source differs from the captured Git blob")
        return row

    def recheck(self):
        self.check()
        for item in self._products.values(): item.recheck()
        self.paths.recheck()


def captured_module(name, filename, raw, extra=None):
    require(type(raw) is bytes and raw, "complete captured data-reader bytes required")
    module = types.ModuleType(name)
    module.__file__ = str(filename)
    module.__dict__.update(extra or {})
    exec(compile(raw, str(filename), "exec", dont_inherit=True), module.__dict__)
    return module


def reader_modules(owner):
    """Construct explicit no-execution classes from the complete bound source."""
    owner.check()
    author = owner.view.source["metadata"]["semantic_reader_author"]
    root = Path(author["root"])
    owner.check_captured_checkout(root, author["commit"], author["tree"])
    result, proofs = {}, {}
    for short, derive in (("packing", derive_packing), ("serial", derive_serial), ("cache", derive_cache)):
        name = "authoring/current_authority_g3/" + short + "_readback.py"
        actual_git = owner.captured_git_file(root, author["commit"], name)
        require(author["files"].get(name) == actual_git,
                "complete selected semantic reader author source differs")
        raw = owner.paths.read(root / name)
        projected, proof = derive(raw)
        result[short] = captured_module("_readonly_" + short, root / name,
            projected, {"OfflineOwner": OfflineOwner})
        proofs[short] = proof
    return result, proofs
