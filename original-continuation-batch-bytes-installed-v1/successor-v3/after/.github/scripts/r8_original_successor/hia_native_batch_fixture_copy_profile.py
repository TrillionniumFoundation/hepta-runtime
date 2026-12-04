# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit copied batch fixtures with retained, reversible reader sources.

The original native source tree, native/original evidence readers, original
recipe owners and 180-second test limits remain unchanged. The two selected
tests execute from their real private paths with an explicit original-root
argument. Their actual test SHA and command are admitted by exact, retained
consumer successors. This layer does not qualify another source or rerun work.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
from pathlib import Path
import stat
import sys
import threading
import types

import hia_native_prepare as preparation
import hia_native_view_fixture_profile as view

PROFILE = "hepta.runtime.batch-fixture-copy.v1"
TRANSPORT = "current-batch-fixtures-v1"
RECEIPT = "batch-fixture-profile.json"
KINDS = ("batch_edit_params", "batch_diff")
PIPELINE_SOURCE = "scripts/hia_native_rust_pipeline.py"
PIPELINE_PIN = {"bytes": 51789,
    "sha256": "fd8077ee6406caaea16ee5be5b8275c54390500239db388d0b41b3bdb5635dbd"}
IMPLEMENTATIONS = ("hia_native_batch_fixture_copy_profile.py",
                  "hia_native_view_fixture_profile.py",
                  "hia_native_filesystem_hex_profile.py", "hia_native_prepare.py")
SUPPORT = {"scripts/hia_native_view_call_qualification.py": {
    "bytes": 87273,
    "sha256": "6797db0667a828bd38ad27784cf7d17e1414b9bb1a7ed7a5891ed3938f78b85d",
    "git_blob": "5fc22f503edd517d413b7a34b7d04d72a194d28e"}}

ORIGINAL = {'scripts/hia_native_batch_diff_pipeline.py': {'bytes': 13248,
                                               'git_blob': '0f616560bb282cddd2111fb8e4321eadd8109397',
                                               'sha256': '68493b91645b5329151c2a2a659098e23d454de01dba155d969b747747f5363d'},
 'scripts/hia_native_batch_diff_qualification.py': {'bytes': 34130,
                                                    'git_blob': 'd8e5aa016e7f5681c184efe6d2a4f80f4fb2d5cb',
                                                    'sha256': '1bfec74b42e55bec44abfdc0ff41c6877cc875f6696a6ba7676308daa5cdc42c'},
 'scripts/hia_native_batch_edit_params_pipeline.py': {'bytes': 12480,
                                                      'git_blob': '40309186e41ab08109ffa01deae9adde6b6b1134',
                                                      'sha256': '0f2c605223f4c44dfaebdc4a895deba3098f530db14ea0197baf8f39f27f18b8'},
 'scripts/hia_native_batch_edit_params_qualification.py': {'bytes': 35765,
                                                           'git_blob': '25ba74caddf2317947904abaffe5cb5841f2485f',
                                                           'sha256': '6616f4d02ef5982583c63e8283805fe39ebd88d386e9e1e171ace59f4ef521a9'},
 'tests/hia_native/test_batch_diff_original_evidence.py': {'bytes': 11552,
                                                           'git_blob': '2f459711e18d75a4d8fedc73cdf76e5b6feda9a9',
                                                           'sha256': '76e50dce406e841f57793f4a96ac49085069f3bad1e0297d28a5a2c31a5f8cf3'},
 'tests/hia_native/test_batch_edit_params_original_evidence.py': {'bytes': 10488,
                                                                  'git_blob': '89f31c919d094d8ed5a03291a3802819ced62387',
                                                                  'sha256': '2608489ee9533c0ea9062d6904559c3841205c25b1d3a9b30679d97c3ce21307'}}

SELECTED = {'scripts/hia_native_batch_diff_pipeline.py': {'bytes': 13200,
                                               'git_blob': 'ef981ea2355ff73c60dc69ac678f8cb322581dbd',
                                               'sha256': '2a5b4bf88a8c217fd63d1a42d53ddfa29112b4b09b928d5b029a064ddd14fb6e'},
 'scripts/hia_native_batch_diff_qualification.py': {'bytes': 34283,
                                                    'git_blob': '46c50b7fc5712cd3e9454168e8847c5889a56012',
                                                    'sha256': '414455b4469a0eeb88fccdf6cf297d29b59f9c5d756599e5b2fec54581b87e4d'},
 'scripts/hia_native_batch_edit_params_pipeline.py': {'bytes': 12429,
                                                      'git_blob': 'bd2493a97acc2de8f0a7863991a999c3c5ce50e1',
                                                      'sha256': 'b646db164c4df9e1867ee0c9642326e1450a7561b433f39ddf3f1ea4f60d1e10'},
 'scripts/hia_native_batch_edit_params_qualification.py': {'bytes': 35881,
                                                           'git_blob': '784a43eac44b6cd651f3b2e35887ffac914ab2fd',
                                                           'sha256': '16f6e74a300f7c2f4bcd5132d12066ce6bcda59a667832130d985f0ea64701a5'},
 'tests/hia_native/test_batch_diff_original_evidence.py': {'bytes': 11900,
                                                           'git_blob': 'e0cac862b8452ab8ccb85d2904689a4e62d85aa2',
                                                           'sha256': '7f62c2c20ff0ec03bbb29f356719893e14ccef5e48231bf344639e58965c7581'},
 'tests/hia_native/test_batch_edit_params_original_evidence.py': {'bytes': 10832,
                                                                  'git_blob': '72247dbafa74e0beb07048270b641862f2799f9a',
                                                                  'sha256': '2fdadb6c326022128a6294e27ce80663f5026ecdb2db242d5926798f77149095'}}

EDITS = {'scripts/hia_native_batch_diff_pipeline.py': [["[interpreter, '-I', '-B', str(origin_source / "
                                                "'tests/hia_native' / CONTROLS_TEST)]",
                                                "_fixture.command('batch_diff', interpreter, "
                                                'origin_source)',
                                                1],
                                               ["[sys.executable, '-I', '-B', str(root / "
                                                "'tests/hia_native' / CONTROLS_TEST)]",
                                                "_fixture.command('batch_diff', sys.executable, root)",
                                                1]],
 'scripts/hia_native_batch_diff_qualification.py': [["test_pin=e.source(source)['sha256'];reader_pin=e.source(reader)['sha256']",
                                                     "original_test_pin=e.source(source)['sha256']\n"
                                                     "    test_pin=_fixture.test_sha256('batch_diff', "
                                                     'source, original_test_pin)\n'
                                                     "    reader_pin=e.source(reader)['sha256']",
                                                     1],
                                                    ["[execution['python'],'-I','-B',str(origin/source)]",
                                                     "_fixture.command('batch_diff', "
                                                     "execution['python'], origin)",
                                                     1],
                                                    ['require(command[3]==str(old_root/source) and '
                                                     "row.get('cwd')==str(old_root),'source/cwd origin "
                                                     "differs')",
                                                     'require(command[3]==_fixture.process_path(label, '
                                                     'source, old_root, development_name)\n'
                                                     '            and '
                                                     "row.get('cwd')==str(old_root),'source/cwd origin "
                                                     "differs')",
                                                     1]],
 'scripts/hia_native_batch_edit_params_pipeline.py': [["[interpreter, '-I', '-B', str(origin_source / "
                                                       "'tests/hia_native' / CONTROLS_TEST)]",
                                                       "_fixture.command('batch_edit_params', "
                                                       'interpreter, origin_source)',
                                                       1],
                                                      ["[sys.executable, '-I', '-B', str(root / "
                                                       "'tests/hia_native' / CONTROLS_TEST)]",
                                                       "_fixture.command('batch_edit_params', "
                                                       'sys.executable, root)',
                                                       2]],
 'scripts/hia_native_batch_edit_params_qualification.py': [["test_pin=e.source(source)['sha256']",
                                                            "original_test_pin=e.source(source)['sha256']\n"
                                                            '    '
                                                            "test_pin=_fixture.test_sha256('batch_edit_params', "
                                                            'source, original_test_pin)',
                                                            1],
                                                           ["source:test_pin},'control actual source "
                                                            "closure'",
                                                            "source:original_test_pin},'control actual "
                                                            "source closure'",
                                                            1],
                                                           ["[native_process['command'][0],'-I','-B',str(origin_source/source)]",
                                                            "_fixture.command('batch_edit_params', "
                                                            "native_process['command'][0], "
                                                            'origin_source)',
                                                            1]],
 'tests/hia_native/test_batch_diff_original_evidence.py': [['ROOT=Path(__file__).resolve().parents[2]',
                                                            'if len(sys.argv)!=2 or not '
                                                            'Path(sys.argv[1]).is_absolute():\n'
                                                            "    raise ValueError('batch fixture "
                                                            'requires its explicit original source '
                                                            "root')\n"
                                                            'ROOT=Path(sys.argv[1]).absolute()\n'
                                                            'if ROOT.resolve(strict=True)!=ROOT or not '
                                                            'ROOT.is_dir():\n'
                                                            "    raise ValueError('batch fixture "
                                                            "original source root is not canonical')",
                                                            1],
                                                           ['            '
                                                            'new.parent.mkdir(parents=True,exist_ok=True);os.link(old,new)',
                                                            '            '
                                                            'new.parent.mkdir(parents=True,exist_ok=True)\n'
                                                            '            if '
                                                            "namespace=='source':shutil.copyfile(old,new)\n"
                                                            '            else:os.link(old,new)',
                                                            1],
                                                           ['# All snapshots are private hard links. '
                                                            'Never mutate a shared inode.',
                                                            '# Snapshots may contain private hard '
                                                            'links. Never mutate a shared inode.',
                                                            1]],
 'tests/hia_native/test_batch_edit_params_original_evidence.py': [['ROOT=Path(__file__).resolve().parents[2]',
                                                                   'if len(sys.argv)!=2 or not '
                                                                   'Path(sys.argv[1]).is_absolute():\n'
                                                                   "    raise ValueError('batch fixture "
                                                                   'requires its explicit original '
                                                                   "source root')\n"
                                                                   'ROOT=Path(sys.argv[1]).absolute()\n'
                                                                   'if ROOT.resolve(strict=True)!=ROOT '
                                                                   'or not ROOT.is_dir():\n'
                                                                   "    raise ValueError('batch fixture "
                                                                   'original source root is not '
                                                                   "canonical')",
                                                                   1],
                                                                  ['            '
                                                                   'new.parent.mkdir(parents=True,exist_ok=True);os.link(old,new)',
                                                                   '            '
                                                                   'new.parent.mkdir(parents=True,exist_ok=True)\n'
                                                                   '            if '
                                                                   "namespace=='source':shutil.copyfile(old,new)\n"
                                                                   '            else:os.link(old,new)',
                                                                   1]]}

FUNCTIONS = {'scripts/hia_native_batch_diff_pipeline.py': ['execute_original', 'retained_original'],
 'scripts/hia_native_batch_diff_qualification.py': ['qualification_evidence', '_process'],
 'scripts/hia_native_batch_edit_params_pipeline.py': ['execute_original', 'retained_original'],
 'scripts/hia_native_batch_edit_params_qualification.py': ['qualification_evidence']}

MEMBERS = tuple(sorted((*ORIGINAL, RECEIPT)))
GROUPS = {"bytes", "state", "services", "json", "config", "system", "batch", "storage"}


def require(value, message):
    if not value:
        raise ValueError("batch fixture profile: " + message)


def same(left, right, message):
    require(view.encoded(left) == view.encoded(right), message)


def complete_pin(raw):
    return {**view.pin(raw), "git_blob": hashlib.sha1(
        b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def paths(kind):
    require(kind in KINDS, "unknown batch fixture kind")
    return ("tests/hia_native/test_" + kind + "_original_evidence.py",
            "scripts/hia_native_" + kind + "_qualification.py",
            "scripts/hia_native_" + kind + "_pipeline.py")


def directory_names():
    return {""} | {str(parent) for name in MEMBERS
                   for parent in Path(name).parents if str(parent) != "."}


def derive(values):
    require(set(values) == set(ORIGINAL), "all six complete original sources required")
    result = {}
    for name in sorted(ORIGINAL):
        raw = values[name]
        same(complete_pin(raw), ORIGINAL[name], "fixed original source differs: " + name)
        text = raw.decode("utf-8")
        for before, after, count in EDITS[name]:
            require(text.count(before) == count, "source successor boundary differs: " + name)
            text = text.replace(before, after)
        result[name] = text.encode("utf-8")
        same(complete_pin(result[name]), SELECTED[name], "selected complete source differs: " + name)
        for before, after, count in reversed(EDITS[name]):
            require(text.count(after) == count, "inverse source boundary differs: " + name)
            text = text.replace(after, before)
        require(text.encode("utf-8") == raw, "complete source inverse differs: " + name)
    return result


def closure(root):
    root = Path(root).absolute()
    before = view.filesystem._namespace(root)
    require(set(before[0]) == set(MEMBERS) and set(before[1]) == directory_names(),
            "selected fixture namespace is incomplete or contains an extra entry")
    values = {}
    for name in MEMBERS:
        raw, mode = view.read_file(root, name)
        require(mode == 0o400, "selected fixture member mode differs")
        if name != RECEIPT:
            same(complete_pin(raw), SELECTED[name], "selected fixture member bytes differ")
        values[name] = raw
    require(view.filesystem._namespace(root) == before,
            "selected fixture namespace changed during complete read")
    return values


def write_closure(root, values):
    require(set(values) == set(MEMBERS), "complete seven-member closure required")
    root = Path(root).absolute()
    view.filesystem._make_private(root, MEMBERS)
    for name in MEMBERS:
        with view.filesystem._new_file(root, name, 0o400) as descriptor:
            view.filesystem._write(descriptor, values[name])
    require(closure(root) == values, "complete selected write/readback differs")


def same_code(left, right):
    if type(left) is not types.CodeType or type(right) is not types.CodeType or left != right:
        return False
    fields = ("co_filename", "co_firstlineno", "co_linetable", "co_exceptiontable",
              "co_name", "co_qualname")
    if any(getattr(left, name) != getattr(right, name) for name in fields):
        return False
    def constant(a, b):
        if type(a) is not type(b):
            return False
        if type(a) is types.CodeType:
            return same_code(a, b)
        if type(a) is tuple:
            return len(a) == len(b) and all(constant(x, y) for x, y in zip(a, b))
        return a == b
    return len(left.co_consts) == len(right.co_consts) and all(
        constant(a, b) for a, b in zip(left.co_consts, right.co_consts))


def definitions(raw, filename, namespace, names=None):
    """Compile named original definitions at their actual whole-source positions."""
    tree = ast.parse(raw, filename=filename)
    body = [node for node in tree.body if isinstance(node, ast.FunctionDef)
            and (names is None or node.name in names)]
    require(len(body) == len({node.name for node in body}), "duplicate function definition")
    if names is not None:
        require({node.name for node in body} == set(names), "selected function definition omitted")
    futures = [node for node in tree.body
               if isinstance(node, ast.ImportFrom) and node.module == "__future__"]
    selected = ast.Module(body=[*futures, *body], type_ignores=[])
    defaults_code = compile(selected, filename, "exec", dont_inherit=True, optimize=sys.flags.optimize)
    defaults = dict(namespace)
    exec(defaults_code, defaults)
    whole = compile(raw, filename, "exec", dont_inherit=True, optimize=sys.flags.optimize)
    codes = {code.co_name: code for code in whole.co_consts if type(code) is types.CodeType}
    result = dict(namespace)
    for node in body:
        expected = defaults[node.name]
        require(not node.decorator_list and type(expected) is types.FunctionType,
                "unreviewed decorated source definition")
        value = types.FunctionType(codes[node.name], result, node.name, expected.__defaults__)
        value.__kwdefaults__ = expected.__kwdefaults__
        value.__annotations__ = expected.__annotations__
        value.__qualname__ = codes[node.name].co_qualname
        result[node.name] = value
    return result, {node.name: result[node.name] for node in body}


def check_functions(module, raw):
    require(type(module) is types.ModuleType and type(module.__file__) is str,
            "complete original module is required")
    _, wanted = definitions(raw, module.__file__, module.__dict__)
    for name, expected in wanted.items():
        actual = getattr(module, name, None)
        require(type(actual) is types.FunctionType and actual.__globals__ is module.__dict__
                and actual.__closure__ is None and actual.__module__ == module.__name__
                and actual.__name__ == name and same_code(actual.__code__, expected.__code__),
                "original function source/code differs: " + name)
        require(actual.__defaults__ == expected.__defaults__
                and actual.__kwdefaults__ == expected.__kwdefaults__,
                "original function defaults differ: " + name)


class Selection:
    """A deferred private closure; original source reads never follow its aliases."""

    def __init__(self, source, output, inventory):
        self.source, self.output = Path(source).absolute(), Path(output).absolute()
        self.private = self.output / TRANSPORT
        require(self.source.resolve(strict=True) == self.source
                and self.output.resolve(strict=True) == self.output
                and self.output != self.source and self.source not in self.output.parents,
                "distinct canonical original source/output roots required")
        require(type(inventory) is dict and set(ORIGINAL) | set(SUPPORT) | {PIPELINE_SOURCE} <= set(inventory),
                "complete original inventory omits fixture dependencies")
        self.expected = view.filesystem.unique_json(view.encoded(inventory))
        for name, row in self.expected.items():
            view.relative(name)
            require(type(row) is dict and set(row) == {"bytes", "sha256", "git_blob", "mode"}
                    and type(row["bytes"]) is int and row["bytes"] >= 0
                    and type(row["mode"]) is int and 0 <= row["mode"] <= 0o777,
                    "complete source inventory row differs")
        require(preparation.snapshot(self.source) == self.expected,
                "complete original source differs before profile selection")
        self.source_files = view.filesystem._identities(self.source, self.expected)
        self.original = {}
        self.support = {}
        for name in (*ORIGINAL, *SUPPORT):
            raw, mode = view.read_file(self.source, name)
            same(view.filesystem.inventory_pin(raw, mode), self.expected[name],
                 "original source inventory binding differs")
            if name in ORIGINAL:
                self.original[name] = raw
            else:
                same(complete_pin(raw), SUPPORT[name], "complete original supporting reader differs")
                self.support[name] = raw
        self.successors = derive(self.original)
        self.implementations = self.implementation_identity()
        self.description = {
            "schema": PROFILE, "original_source_root": str(self.source),
            "private_fixture_root": str(self.private), "original_output_root": str(self.output),
            "original_inventory_files": len(self.expected),
            "original_inventory_sha256": hashlib.sha256(view.encoded(self.expected)).hexdigest(),
            "original_sources": {name: self.expected[name] for name in sorted(ORIGINAL)},
            "original_supporting_readers": {name: self.expected[name] for name in sorted(SUPPORT)},
            "selected_sources": {name: view.filesystem.inventory_pin(raw, 0o400)
                                 for name, raw in sorted(self.successors.items())},
            "exact_successor_edits": copy.deepcopy(EDITS),
            "selected_definitions": copy.deepcopy(FUNCTIONS),
            "implementations": self.implementations,
            "compilation": "selected definitions from retained complete source at actual private paths",
            "original_native_evidence_functions_reused": True,
            "original_evidence_functions_reused": True,
            "original_source_pin_map_rewritten": False,
            "required_original_root_argument": True,
            "actual_test_sha256_is_selected_source": True,
            "original_source_rewritten": False, "old_consumer_pass": False,
            "native_report_rewritten": False, "whole_pipeline_qualified": False,
            "per_suite_timeout_seconds": 180, "groups_per_suite": 2,
            "refusals_per_suite": 12, "relocations_per_suite": 2,
        }
        self.values = {**self.successors, RECEIPT: view.encoded(self.description)}
        self.identities = None

    def implementation_identity(self):
        root = Path(__file__).absolute().parent
        return {name: complete_pin(view.read_file(root, name)[0]) for name in IMPLEMENTATIONS}

    def verify_source(self):
        require(self.implementation_identity() == self.implementations,
                "batch fixture implementation changed")
        require(preparation.snapshot(self.source) == self.expected,
                "complete original source changed during batch fixture profile")
        require(view.filesystem._identities(self.source, self.expected) == self.source_files,
                "original source identity changed during batch fixture profile")

    def ensure(self, *, create):
        self.verify_source()
        exists = self.private.exists() or self.private.is_symlink()
        if not exists:
            require(create, "the selected batch fixture closure has not been produced")
            write_closure(self.private, self.values)
        require(closure(self.private) == self.values,
                "reopened fixture sources or their complete receipt differ")
        current = view.filesystem._namespace(self.private)
        if self.identities is None:
            self.identities = current
        require(current == self.identities, "selected batch fixture physical identity changed")
        self.verify_source()

    def verify(self):
        self.ensure(create=False)

    def command(self, kind, python, source):
        test, _, _ = paths(kind)
        require(type(python) is str and Path(python).is_absolute(),
                "actual absolute Python executable required")
        require(Path(source).absolute() == self.source and str(Path(source)) == str(self.source),
                "selected fixture original root argument differs")
        self.verify()
        return [python, "-I", "-B", str(self.private / test), str(self.source)]

    def test_sha256(self, kind, source, original_sha):
        test, _, _ = paths(kind)
        require(source == test and original_sha == ORIGINAL[test]["sha256"],
                "original fixture test identity differs")
        self.verify()
        return SELECTED[test]["sha256"]

    def process_path(self, label, source, origin, development_name):
        test, _, _ = paths("batch_diff")
        require(label == Path(test).name and str(source) == test
                and Path(origin) == self.source and development_name == "controls",
                "selected control process boundary differs")
        self.verify()
        return str(self.private / test)

    def evidence(self, kind):
        test, reader, pipeline = paths(kind)
        self.verify()
        return {
            "schema": PROFILE, "kind": kind,
            "original_source_root": str(self.source), "private_fixture_root": str(self.private),
            "original_test": {"path": test, **ORIGINAL[test]},
            "executed_test": {"path": str(self.private / test), **SELECTED[test]},
            "selected_reader": {"path": str(self.private / reader), **SELECTED[reader]},
            "selected_pipeline": {"path": str(self.private / pipeline), **SELECTED[pipeline]},
            "profile_receipt": {"path": TRANSPORT + "/" + RECEIPT,
                                **complete_pin(self.values[RECEIPT])},
            "required_original_root_argument": str(self.source),
            "old_consumer_pass": False, "original_source_pin_map_rewritten": False,
            "all_original_test_methods_and_worker_unchanged": True,
            "original_native_and_original_evidence_functions_unchanged": True,
        }


class Binding:
    """Select only the two batch modules; original export/admission stay owned upstream."""

    def __init__(self, pipeline, source, output, inventory, arguments):
        require(type(pipeline) is types.ModuleType and pipeline.__name__ == "hia_native_rust_pipeline",
                "the actual original pipeline is required")
        require(type(arguments) is list and arguments
                and all(type(item) is str for item in arguments)
                and arguments[0] in ("prepare", "shard", "collect"),
                "one explicit original pipeline phase required")
        self.pipeline, self.arguments = pipeline, arguments[:]
        self.selection = Selection(source, output, inventory)
        self.source, self.output = self.selection.source, self.selection.output
        self.phase, self.group = arguments[0], None
        self.destination, self.expected_shards = None, None
        if self.phase == "shard":
            self.group = self.argument("--group")
            require(self.group in GROUPS, "unknown original shard group")
            self.destination = Path(self.argument("--export")).absolute()
        if self.phase == "collect":
            self.expected_shards = {}
            for at, word in enumerate(arguments):
                if word == "--shard-sha256":
                    require(at + 1 < len(arguments), "missing original shard SHA256")
                    name, sep, sha = arguments[at + 1].partition("=")
                    require(sep == "=" and name in GROUPS and name not in self.expected_shards
                            and len(sha) == 64 and set(sha) <= set("0123456789abcdef"),
                            "original shard SHA256 binding differs")
                    self.expected_shards[name] = sha
            require(set(self.expected_shards) == GROUPS, "all eight original shard SHA256 bindings required")
        self.lock = threading.RLock()
        self.active = False
        self.used = False
        self.originals = {}
        self.original_qualifications = {}
        self.original_namespaces = {}
        self.saved_modules = {}
        self.selected = {}
        self.namespaces = {}
        self.wrapper_codes = {}
        self.wrapper_closures = {}
        self.all_wrappers = []
        self.derived_namespaces = []
        self.derived_functions = []
        self.executed = set()
        self.completed = set()
        self.admitted = {}
        self.initial_pipeline = None
        self.support_modules = {}

    def argument(self, name):
        require(self.arguments.count(name) == 1, "one " + name + " argument required")
        at = self.arguments.index(name)
        require(at + 1 < len(self.arguments), "missing " + name + " value")
        return self.arguments[at + 1]

    def _pipeline(self):
        raw, mode = view.read_file(self.source, PIPELINE_SOURCE)
        same(view.pin(raw), PIPELINE_PIN, "complete original pipeline differs")
        same(view.filesystem.inventory_pin(raw, mode), self.selection.expected[PIPELINE_SOURCE],
             "original pipeline source inventory differs")
        require(sys.modules.get(self.pipeline.__name__) is self.pipeline
                and Path(self.pipeline.__file__).absolute() == self.source / PIPELINE_SOURCE
                and self.pipeline.q.ROOT == self.source,
                "original pipeline module or source-root ownership differs")
        require(set(self.pipeline.groups()) == GROUPS,
                "original eight-group domain differs")
        _, expected_functions = definitions(raw, self.pipeline.__file__, self.pipeline.__dict__,
                                             ("groups", "shard_binding"))
        for name, expected in expected_functions.items():
            actual = getattr(self.pipeline, name)
            require(type(actual) is types.FunctionType
                    and actual.__globals__ is self.pipeline.__dict__
                    and same_code(actual.__code__, expected.__code__)
                    and actual.__defaults__ == expected.__defaults__
                    and actual.__kwdefaults__ == expected.__kwdefaults__,
                    "original group admission function changed")
        stable = (self.pipeline.groups, self.pipeline.shard_binding,
                  self.pipeline.r, self.pipeline.q, self.pipeline.p)
        if self.initial_pipeline is None:
            self.initial_pipeline = stable
        require(all(a is b for a, b in zip(stable, self.initial_pipeline)),
                "original pipeline dependency ownership changed")

    def _module(self, name, path):
        previous = sys.modules.get(name)
        if previous is None:
            # Execute exactly the already held, fully pinned original bytes.
            # Dependencies retain the frozen module's original import behavior.
            directory = str(self.source / "scripts")
            filename = str(self.source / path)
            module = types.ModuleType(name)
            module.__file__ = filename
            module.__package__ = ""
            module.__spec__ = importlib.util.spec_from_loader(name, loader=None, origin=filename)
            sys.modules[name] = module
            sys.path.insert(0, directory)
            try:
                raw = (self.selection.original[path] if path in self.selection.original
                       else self.selection.support[path])
                exec(compile(raw, filename, "exec",
                             dont_inherit=True, optimize=sys.flags.optimize), module.__dict__)
            except BaseException as primary:
                if sys.modules.get(name) is module:
                    del sys.modules[name]
                try:
                    require(sys.path and sys.path[0] == directory,
                            "original module import changed its owned path prefix")
                except BaseException as secondary:
                    BaseException.add_note(primary, "Original import restoration also refused: "
                                           + type(secondary).__name__ + ": " + str(secondary))
                else:
                    sys.path.pop(0)
                raise
            else:
                require(sys.path and sys.path[0] == directory,
                        "original module import changed its owned path prefix")
                sys.path.pop(0)
        else:
            module = previous
        require(type(module) is types.ModuleType and module.__name__ == name
                and Path(module.__file__).absolute() == self.source / path,
                "actual original module path differs: " + name)
        raw = (self.selection.original[path] if path in self.selection.original
               else self.selection.support[path])
        check_functions(module, raw)
        return module

    def _verify_owner(self, *, complete=False):
        require(self.active, "batch fixture binding is not active")
        self._pipeline()
        for path, module in self.support_modules.items():
            require(sys.modules.get(module.__name__) is module,
                    "original supporting module ownership changed")
            check_functions(module, self.selection.support[path])
        for name, original in self.originals.items():
            selected = self.selected[name]
            require(sys.modules.get(name) is selected,
                    "selected batch module ownership changed: " + name)
            require(set(selected.__dict__) == set(self.namespaces[name])
                    and all(selected.__dict__[key] is value
                            for key, value in self.namespaces[name].items()),
                    "selected batch module namespace changed: " + name)
            path = "scripts/" + name + ".py"
            check_functions(original, self.selection.original[path])
            namespace = self.original_namespaces[name]
            require(set(original.__dict__) == set(namespace)
                    and all(original.__dict__[key] is value for key, value in namespace.items()),
                    "original pipeline namespace changed")
            qualification = self.original_qualifications[name]
            qualification_path = "scripts/" + qualification.__name__ + ".py"
            check_functions(qualification, self.selection.original[qualification_path])
            namespace = self.original_namespaces[qualification.__name__]
            require(sys.modules.get(qualification.__name__) is qualification
                    and set(qualification.__dict__) == set(namespace)
                    and all(qualification.__dict__[key] is value for key, value in namespace.items()),
                    "original qualification namespace changed")
            for member in ("execute_original", "retained_original"):
                function = getattr(selected, member)
                require(function.__code__ is self.wrapper_codes[(name, member)]
                        and function.__defaults__ is None and function.__kwdefaults__ is None
                        and tuple(cell.cell_contents for cell in function.__closure__)
                            == self.wrapper_closures[(name, member)],
                        "selected batch wrapper code changed")
        for namespace, expected in self.derived_namespaces:
            require(set(namespace) == set(expected)
                    and all(namespace[key] is value for key, value in expected.items()),
                    "selected definition globals changed")
        for function, code, defaults, kwdefaults in self.derived_functions:
            require(same_code(function.__code__, code) and function.__defaults__ == defaults
                    and function.__kwdefaults__ == kwdefaults and function.__closure__ is None,
                    "selected definition code or defaults changed")
        for function, code, contents in self.all_wrappers:
            require(function.__code__ is code and function.__defaults__ is None
                    and function.__kwdefaults__ is None
                    and function.__closure__ is not None
                    and len(function.__closure__) == len(contents)
                    and all(cell.cell_contents is value
                            for cell, value in zip(function.__closure__, contents)),
                    "selected wrapper closure or code changed")
        if complete:
            self.selection.verify_source()
        if self.selection.identities is not None:
            self.selection.verify()

    def _after_error(self, primary):
        try:
            self._verify_owner(complete=True)
        except BaseException as secondary:
            BaseException.add_note(primary, "Batch fixture ownership also refused: "
                                   + type(secondary).__name__ + ": " + str(secondary))

    def _call(self, kind, operation, function, root, output, *args, **kwargs):
        with self.lock:
            self._verify_owner()
            require(Path(root).absolute() == self.source and Path(output).absolute() == self.output,
                    "selected pipeline source/output differs")
            if operation == "execute_original":
                require(self.phase == "shard" and self.group == "batch" and kind not in self.executed,
                        "unexpected or repeated selected batch execution")
                self.executed.add(kind)
                self.selection.ensure(create=True)
            else:
                require(self.phase == "collect" or (self.phase == "shard" and self.group == "batch"),
                        "selected original batch evidence appeared in a nonbatch phase")
                self.selection.ensure(create=False)
            try:
                value = function(root, output, *args, **kwargs)
            except BaseException as primary:
                self._after_error(primary)
                raise
            self._verify_owner(complete=True)
            if operation == "execute_original":
                self.completed.add(kind)
            return value

    def _qualify(self, kind, function, root, output, *args, **kwargs):
        with self.lock:
            self._verify_owner()
            original = self.originals["hia_native_" + kind + "_pipeline"]
            folder = original.FOLDER
            require(Path(root).absolute() == self.source
                    and Path(output).absolute() == self.output / folder,
                    "selected qualification source/output differs")
            self.selection.ensure(create=False)
            try:
                value = function(root, output, *args, **kwargs)
            except BaseException as primary:
                self._after_error(primary)
                raise
            require(type(value) is dict and "fixture_execution_profile" not in value,
                    "original qualification returned an unexpected profile")
            value = {**value, "fixture_execution_profile": self.selection.evidence(kind)}
            self._verify_owner(complete=True)
            return value

    def _execution_wrapper(self, kind, operation, function):
        def wrapped(root, output, *args, **kwargs):
            return self._call(kind, operation, function, root, output, *args, **kwargs)
        return wrapped

    def _qualification_wrapper(self, kind, function):
        def wrapped(root, output, *args, **kwargs):
            return self._qualify(kind, function, root, output, *args, **kwargs)
        return wrapped

    def __enter__(self):
        with self.lock:
            require(not self.used, "batch fixture binding is single-use")
            self.used = True
            self._pipeline()
            self.selection.verify_source()
            try:
                for path in SUPPORT:
                    self.support_modules[path] = self._module(Path(path).stem, path)
                for kind in KINDS:
                    _, qualification_path, pipeline_path = paths(kind)
                    qualification_name = Path(qualification_path).stem
                    pipeline_name = Path(pipeline_path).stem
                    qualification = self._module(qualification_name, qualification_path)
                    pipeline = self._module(pipeline_name, pipeline_path)
                    require(pipeline.reader is qualification,
                            "original pipeline qualification alias differs")
                    self.saved_modules[pipeline_name] = sys.modules.get(pipeline_name)
                    self.originals[pipeline_name] = pipeline
                    self.original_qualifications[pipeline_name] = qualification
                    self.original_namespaces[pipeline_name] = dict(pipeline.__dict__)
                    self.original_namespaces[qualification_name] = dict(qualification.__dict__)
                    selected_qualification = types.ModuleType(qualification_name)
                    selected_qualification.__dict__.update(qualification.__dict__)
                    selected_qualification.__file__ = str(self.selection.private / qualification_path)
                    namespace = dict(selected_qualification.__dict__, _fixture=self.selection)
                    namespace, changed = definitions(self.selection.successors[qualification_path],
                        selected_qualification.__file__, namespace, FUNCTIONS[qualification_path])
                    qualified = changed["qualification_evidence"]
                    qualify = self._qualification_wrapper(kind, qualified)
                    self.all_wrappers.append((qualify, qualify.__code__, tuple(
                        cell.cell_contents for cell in qualify.__closure__)))
                    selected_qualification.__dict__.update(changed)
                    selected_qualification.qualification_evidence = qualify
                    self.derived_namespaces.append((namespace, dict(namespace)))
                    self.derived_namespaces.append((selected_qualification.__dict__,
                                                    dict(selected_qualification.__dict__)))
                    self.derived_functions.extend((function, function.__code__,
                        copy.deepcopy(function.__defaults__), copy.deepcopy(function.__kwdefaults__))
                        for function in changed.values())
                    selected = types.ModuleType(pipeline_name)
                    selected.__dict__.update(pipeline.__dict__)
                    selected.__file__ = str(self.selection.private / pipeline_path)
                    selected.reader = selected_qualification
                    namespace = dict(selected.__dict__, _fixture=self.selection)
                    namespace, changed = definitions(self.selection.successors[pipeline_path],
                        selected.__file__, namespace, FUNCTIONS[pipeline_path])
                    execute = self._execution_wrapper(kind, "execute_original", changed["execute_original"])
                    retained = self._execution_wrapper(kind, "retained_original", changed["retained_original"])
                    for wrapper in (execute, retained):
                        self.all_wrappers.append((wrapper, wrapper.__code__, tuple(
                            cell.cell_contents for cell in wrapper.__closure__)))
                    # Calls inside the selected execute use the same guarded retained reader.
                    namespace.update(execute_original=execute, retained_original=retained)
                    selected.execute_original, selected.retained_original = execute, retained
                    self.selected[pipeline_name] = selected
                    self.namespaces[pipeline_name] = dict(selected.__dict__)
                    self.wrapper_codes[(pipeline_name, "execute_original")] = execute.__code__
                    self.wrapper_codes[(pipeline_name, "retained_original")] = retained.__code__
                    self.wrapper_closures[(pipeline_name, "execute_original")] = tuple(
                        cell.cell_contents for cell in execute.__closure__)
                    self.wrapper_closures[(pipeline_name, "retained_original")] = tuple(
                        cell.cell_contents for cell in retained.__closure__)
                    self.derived_namespaces.append((namespace, dict(namespace)))
                    self.derived_functions.extend((function, function.__code__,
                        copy.deepcopy(function.__defaults__), copy.deepcopy(function.__kwdefaults__))
                        for function in changed.values())
                for name, module in self.selected.items():
                    sys.modules[name] = module
                self.active = True
                self._verify_owner(complete=True)
                return self
            except BaseException:
                for name, selected in self.selected.items():
                    if sys.modules.get(name) is selected:
                        sys.modules[name] = self.saved_modules[name]
                self.active = False
                raise

    def admit_receipt(self, seal, report, group):
        """Additional profile check after the original complete shard admission."""
        require(group in GROUPS and type(seal) is dict and type(report) is dict,
                "one original group receipt required")
        binding = report.get("original_shard")
        require(type(binding) is dict and binding.get("group") == group
                and seal.get("binding") == binding, "original group binding differs")
        files = seal.get("files")
        require(type(files) is dict, "complete original shard file inventory missing")
        observed = {name: row for name, row in files.items()
                    if name == TRANSPORT or name.startswith(TRANSPORT + "/")}
        expected = {TRANSPORT + "/" + name: {**view.pin(raw), "mode": 0o400}
                    for name, raw in self.selection.values.items()} if group == "batch" else {}
        same(observed, expected, "original shard omitted or mixed selected fixture sources")
        require(type(seal.get("directories")) is list, "original directory inventory missing")
        observed_dirs = [name for name in seal["directories"]
                         if name == TRANSPORT or name.startswith(TRANSPORT + "/")]
        expected_dirs = sorted(TRANSPORT + ("/" + name if name else "")
                               for name in directory_names()) if group == "batch" else []
        same(observed_dirs, expected_dirs, "original shard fixture directory domain differs")
        if group == "batch":
            values = report.get("original_rust_comparisons", {})
            for kind in KINDS:
                value = values.get(kind, {}).get("qualified", {}).get("fixture_execution_profile")
                same(value, self.selection.evidence(kind), "selected fixture execution receipt differs")
        raw = view.encoded({"seal": seal, "report": report})
        if group in self.admitted:
            require(self.admitted[group] == raw, "original receipt changed between complete admissions")
        self.admitted[group] = raw

    def require_output(self):
        with self.lock:
            self._verify_owner(complete=True)
            if self.phase == "prepare" or (self.phase == "shard" and self.group != "batch"):
                require(not self.executed and not self.completed and self.selection.identities is None
                        and not self.selection.private.exists() and not self.selection.private.is_symlink(),
                        "a nonbatch phase created or used selected batch fixtures")
                if self.phase == "shard":
                    seal = self.pipeline.p.read_json(self.destination / self.pipeline.SHARD_SEAL)
                    report = self.pipeline.p.read_json(self.destination / self.pipeline.SHARD_REPORT)
                    self.admit_receipt(seal, report, self.group)
            elif self.phase == "shard":
                require(self.completed == self.executed == set(KINDS),
                        "batch shard omitted an actual selected fixture execution")
                seal = self.pipeline.p.read_json(self.destination / self.pipeline.SHARD_SEAL)
                report = self.pipeline.p.read_json(self.destination / self.pipeline.SHARD_REPORT)
                self.admit_receipt(seal, report, "batch")
                require(closure(self.destination / "data" / TRANSPORT) == self.selection.values,
                        "original export changed the complete selected closure")
                self.selection.verify()
            else:
                require(not self.executed and not self.completed,
                        "original collection executed a selected test")
                self.selection.ensure(create=False)
                report = self.pipeline.p.read_json(self.output / "result.json")
                require(report.get("status") == "PASS" and report.get("phase") == "complete"
                        and report.get("rust_comparison_status") == "PASS",
                        "original collection did not complete")
                same(report.get("original_qualification_pipeline", {}).get("shards"),
                     self.expected_shards, "complete original collection shard identities differ")
                for group in sorted(GROUPS):
                    folder = self.output / "original-qualification-shards" / group
                    seal_path, report_path = folder / self.pipeline.SHARD_SEAL, folder / self.pipeline.SHARD_REPORT
                    require(self.pipeline.p.digest(seal_path) == self.expected_shards[group],
                            "retained original group seal differs")
                    seal = self.pipeline.p.read_json(seal_path)
                    require(self.pipeline.p.digest(report_path) == seal.get("report_sha256"),
                            "retained original group report differs")
                    self.admit_receipt(seal, self.pipeline.p.read_json(report_path), group)
                require(set(self.admitted) == GROUPS, "all eight original group receipts are required")
            self._verify_owner(complete=True)

    def __exit__(self, kind, error, trace):
        with self.lock:
            failure = None
            try:
                self._verify_owner(complete=True)
            except BaseException as secondary:
                failure = secondary
            finally:
                for name, selected in self.selected.items():
                    if sys.modules.get(name) is selected:
                        sys.modules[name] = self.saved_modules[name]
                self.active = False
            if failure is None:
                try:
                    require(all(sys.modules.get(name) is module
                                for name, module in self.saved_modules.items()),
                            "original batch module restoration differs")
                    self.selection.verify_source()
                except BaseException as secondary:
                    failure = secondary
            if failure is not None:
                if error is not None:
                    BaseException.add_note(error, "Batch fixture restoration also refused: "
                                           + type(failure).__name__ + ": " + str(failure))
                    return False
                raise failure
        return False
