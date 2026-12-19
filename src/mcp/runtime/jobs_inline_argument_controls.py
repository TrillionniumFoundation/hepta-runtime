# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Argument transport controls using the runtime's actual compiled sources.

The complete current Worker supervisor is assembled by its original START_CODE
statements. Isolated local children check Python process semantics; the full
Worker child stops at its ordinary argv admission before accessing a job.
"""
import ast
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import unittest


ARGUMENT_BYTES = 128 * 1024
TERMINAL_KEYS = {"capture", "custody", "directory", "native", "protocol", "terminal"}
SOURCE_KEYS = TERMINAL_KEYS | {"start", "worker_entry", "worker_terminal"}
DETAILS = {}


def assigned(node, name):
    return (isinstance(node, ast.Assign) and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == name)


def compiled_helper(source):
    tree = ast.parse(source, filename="<compiled-runtime:start>")
    definitions = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                   and node.name == "inline_runner_argument"]
    if len(definitions) != 1:
        raise AssertionError("the compiled START_CODE must define one argument helper")
    namespace = {}
    exec(compile(ast.Module(body=definitions, type_ignores=[]),
                 "<compiled-runtime:start-helper>", "exec"), namespace)
    return namespace["inline_runner_argument"], tree


def current_worker_runner(sources, helper, tree):
    # Execute the original source-assembly statements only, ending before
    # stage_file, service-manager submission or detached process creation.
    starts = [index for index, node in enumerate(tree.body)
              if assigned(node, "runner") and isinstance(node.value, ast.Constant)
              and isinstance(node.value.value, str)]
    ends = [index for index, node in enumerate(tree.body)
            if assigned(node, "runner_argument")]
    if len(starts) != 1 or len(ends) != 1 or starts[0] >= ends[0]:
        raise AssertionError("the original complete runner assembly is unavailable")
    namespace = {
        "inline_runner_argument": helper,
        "job": Path("."),
        "req": {"hia_worker_release": {}},
        "hia_original_terminal": object(),
        "HIA_TERMINAL_SOURCES": {name: sources[name] for name in TERMINAL_KEYS},
        "HIA_WORKER_ENTRY_SOURCE": sources["worker_entry"],
        "HIA_WORKER_TERMINAL_SOURCE": sources["worker_terminal"],
        "REMOTE_DIRECTORY_SOURCE": sources["directory"],
        "json": json,
    }
    assembly = ast.Module(body=tree.body[starts[0]:ends[0] + 1], type_ignores=[])
    exec(compile(assembly, "<compiled-runtime:runner-assembly>", "exec"), namespace)
    return namespace["runner"], namespace["runner_argument"]


def recovered_source(argument):
    """Observe the bytes the generated argument actually gives Python compile."""
    captured = []
    compiled = []

    def observe_compile(source, filename, mode, *, dont_inherit, optimize):
        captured.append((source, filename, mode, dont_inherit, optimize))
        return compile(source, filename, mode, dont_inherit=dont_inherit, optimize=optimize)

    exec(argument, {"compile": observe_compile, "exec": compiled.append})
    if len(captured) != 1 or len(compiled) != 1:
        raise AssertionError("the compressed argument must compile one complete source")
    source, filename, mode, dont_inherit, optimize = captured[0]
    if (type(source) is not bytes or filename != "<string>" or mode != "exec"
            or dont_inherit is not True or optimize != 0
            or compiled[0].co_filename != "<string>"):
        raise AssertionError("the compressed argument changed the compilation contract")
    return source


def comment_source(size, character="x"):
    width = len(character.encode("utf-8"))
    count, remainder = divmod(size - 2, width)
    source = "#" + character * count + "x" * remainder + "\n"
    if len(source.encode("utf-8")) != size:
        raise AssertionError("invalid exact-byte fixture")
    return source


def isolated_child(argument, args=(), stdin=b""):
    env = os.environ.copy()
    # -I must retain its normal meaning on both sides of the size boundary.
    env.update(PYTHONOPTIMIZE="2", PYTHONINSPECT="1", PYTHONPATH="/not-used-by-isolated-python")
    return subprocess.run([sys.executable, "-I", "-S", "-c", argument, *args],
                          input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=env, timeout=15, check=False)


class InlineArgumentControls(unittest.TestCase):
    def test_ascii_boundary_includes_the_terminating_nul(self):
        for length in (0, ARGUMENT_BYTES - 2, ARGUMENT_BYTES - 1):
            with self.subTest(utf8_bytes=length):
                source = "" if length == 0 else comment_source(length)
                self.assertEqual(self.helper(source), source)
        source = comment_source(ARGUMENT_BYTES)
        argument = self.helper(source)
        self.assertNotEqual(argument, source)
        self.assertLessEqual(len(argument.encode("utf-8")) + 1, ARGUMENT_BYTES)
        self.assertEqual(recovered_source(argument), source.encode("utf-8"))

    def test_multibyte_utf8_boundary_counts_bytes(self):
        for character in ("é", "界", "🧠"):
            with self.subTest(character=character):
                exact = comment_source(ARGUMENT_BYTES - 1, character)
                overflow = comment_source(ARGUMENT_BYTES, character)
                self.assertLess(len(overflow), ARGUMENT_BYTES - 1)
                self.assertEqual(self.helper(exact), exact)
                argument = self.helper(overflow)
                self.assertNotEqual(argument, overflow)
                self.assertNotIn("\x00", argument)
                self.assertLessEqual(len(argument.encode("utf-8")) + 1, ARGUMENT_BYTES)
                self.assertEqual(recovered_source(argument), overflow.encode("utf-8"))

    def test_incompressible_source_refuses_the_original_budget(self):
        generator = random.Random(734_223)
        noise = bytes(generator.getrandbits(8) for _ in range(ARGUMENT_BYTES)).hex()
        source = "raise AssertionError('the source must not execute')\n#" + noise + "\n"
        self.assertGreater(len(source.encode("utf-8")) + 1, ARGUMENT_BYTES)
        with self.assertRaisesRegex(SystemExit,
                                    "^trusted inline runner exceeds the original argument byte limit$"):
            self.helper(source)
        DETAILS["incompressible_source_bytes"] = len(source.encode("utf-8"))

    def test_isolated_child_preserves_argv_stdin_streams_and_exit(self):
        source = '''"""preserved module docstring"""
import json, sys
def location():
    return None
raw = sys.stdin.buffer.read()
result = {"argv": sys.argv, "stdin_hex": raw.hex(), "name": __name__,
          "file_present": "__file__" in globals(), "literal": "源𝛉",
          "isolated": sys.flags.isolated, "no_site": sys.flags.no_site,
          "optimize": sys.flags.optimize, "debug": __debug__, "doc": __doc__,
          "filename": location.__code__.co_filename}
sys.stdout.buffer.write(json.dumps(result, ensure_ascii=False, sort_keys=True).encode("utf-8"))
sys.stdout.buffer.flush()
sys.stderr.buffer.write(bytes.fromhex("00ff7374646572720a"))
sys.stderr.buffer.flush()
raise SystemExit(37)
'''
        padded = source + comment_source(ARGUMENT_BYTES, "界")
        argument = self.helper(padded)
        self.assertLessEqual(len(argument.encode("utf-8")) + 1, ARGUMENT_BYTES)
        args = ["job with spaces/源", '{"binding":"quoted \\" value"}', "systemd"]
        stdin = b"\x00\xff\n" + "完整 stdin".encode("utf-8")
        ordinary = isolated_child(source, args, stdin)
        transported = isolated_child(argument, args, stdin)
        self.assertEqual(ordinary.returncode, 37)
        self.assertEqual(transported.returncode, ordinary.returncode)
        self.assertEqual(transported.stdout, ordinary.stdout)
        self.assertEqual(transported.stderr, ordinary.stderr)
        self.assertEqual(transported.stderr, bytes.fromhex("00ff7374646572720a"))
        observed = json.loads(transported.stdout)
        self.assertEqual(observed["argv"], ["-c", *args])
        self.assertEqual(observed["stdin_hex"], stdin.hex())
        self.assertEqual(observed["name"], "__main__")
        self.assertFalse(observed["file_present"])
        self.assertEqual(observed["filename"], "<string>")
        self.assertEqual((observed["isolated"], observed["no_site"], observed["optimize"]), (1, 1, 0))
        self.assertTrue(observed["debug"])
        self.assertEqual(observed["doc"], "preserved module docstring")

    def test_complete_current_worker_roundtrip_and_real_admission(self):
        source, argument = current_worker_runner(self.sources, self.helper, self.tree)
        raw = source.encode("utf-8")
        self.assertTrue(source.startswith(self.sources["directory"] + "\n"))
        self.assertIn(self.sources["worker_entry"], source)
        self.assertIn(self.sources["worker_terminal"], source)
        self.assertGreater(len(raw) + 1, ARGUMENT_BYTES)
        self.assertNotEqual(source, argument)
        self.assertLessEqual(len(argument.encode("utf-8")) + 1, ARGUMENT_BYTES)
        self.assertEqual(recovered_source(argument), raw)
        # This executes the full prefix and its six-source terminal setup in
        # an actual isolated interpreter. The original argv guard then stops
        # before private-directory access, workload launch or a service call.
        observed = isolated_child(argument, ["unused-job", "{}", "systemd", "extra"])
        self.assertEqual(observed.returncode, 1, observed.stderr.decode(errors="replace"))
        self.assertEqual(observed.stdout, b"")
        self.assertEqual(observed.stderr,
                         b"invalid supervisor launch backend; no workload submitted\n")
        DETAILS.update(current_runner_bytes=len(raw),
                       current_argument_bytes_with_nul=len(argument.encode("utf-8")) + 1,
                       current_runner_sha256=hashlib.sha256(raw).hexdigest(),
                       complete_worker_admission_exit=observed.returncode)


def main():
    payload = json.load(sys.stdin)
    if payload.get("schema") != "hepta.inline-runner-argument-controls.v1":
        raise AssertionError("unexpected inline argument controls schema")
    sources = payload["compiled_sources"]
    if set(sources) != SOURCE_KEYS or not all(type(value) is str for value in sources.values()):
        raise AssertionError("the complete current compiled source bundle is required")
    helper, tree = compiled_helper(sources["start"])
    InlineArgumentControls.helper = staticmethod(helper)
    InlineArgumentControls.tree = tree
    InlineArgumentControls.sources = sources
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(InlineArgumentControls)
    result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(suite)
    report = {"schema": payload["schema"], "all_passed": result.wasSuccessful(),
              "methods": result.testsRun, "failures": len(result.failures),
              "errors": len(result.errors), "skips": len(result.skipped),
              "compiled_source_sha256": {name: hashlib.sha256(source.encode("utf-8")).hexdigest()
                                         for name, source in sorted(sources.items())},
              **DETAILS}
    print(json.dumps(report, sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)


if __name__ == "__main__":
    main()
