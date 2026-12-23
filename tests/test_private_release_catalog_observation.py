#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source/inert protocol controls; never execute Runtime, HIA, SSH or Cargo."""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("private_catalog_observer_tested",
    ROOT / "deploy/observe_private_release_catalog.py")
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


def init_response():
    return {"jsonrpc": "2.0", "id": M.INIT_ID, "result": {
        "protocolVersion": M.PROTOCOL, "capabilities": {"tools": {}},
        "serverInfo": {"name": "inert-test-child", "version": "1"}}}


def tool(name="inert_catalog_only"):
    return {"name": name, "description": "Inert test definition, never invoked.",
        "inputSchema": {"type": "object", "properties": {}}, "annotations": {
            "readOnlyHint": True, "destructiveHint": False,
            "idempotentHint": True, "openWorldHint": False}}


def list_response(tools=None):
    return {"jsonrpc": "2.0", "id": M.LIST_ID,
            "result": {"tools": tools if tools is not None else [tool()]}}


INERT = r'''
import json, os, pathlib, sys, time
base, mode = pathlib.Path(sys.argv[1]), sys.argv[2]
first = json.loads(sys.stdin.buffer.readline())
assert first['method'] == 'initialize'
if mode == 'timeout':
    time.sleep(10)
sys.stdout.buffer.write((base / 'init-wire').read_bytes())
sys.stdout.buffer.flush()
if mode == 'early':
    raise SystemExit(0)
notify = json.loads(sys.stdin.buffer.readline())
assert notify['method'] == 'notifications/initialized' and 'id' not in notify
request = json.loads(sys.stdin.buffer.readline())
assert request['method'] == 'tools/list' and request['params'] == {}
if mode == 'stderr-overflow':
    sys.stderr.buffer.write(b'x' * 8192)
    sys.stderr.buffer.flush()
sys.stdout.buffer.write((base / 'list-wire').read_bytes())
sys.stdout.buffer.flush()
if mode == 'trailing':
    sys.stdout.buffer.write(b'{"jsonrpc":"2.0","method":"unrequested"}\n')
    sys.stdout.buffer.flush()
sys.stderr.buffer.write(b'inert stderr retained\n')
sys.stderr.buffer.flush()
assert sys.stdin.buffer.read() == b''
raise SystemExit(9 if mode == 'nonzero' else 0)
'''


class ProtocolControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.output = M.Output(self.root / "capture")
        self.child = None
        self.report = {}
        self.write_replies(init_response(), list_response())

    def tearDown(self):
        if self.child is not None:
            M.cleanup(self.child)
        self.output.close()
        self.temporary.cleanup()

    def write_replies(self, initial, listing, *, raw=False):
        for name, value in (("init-wire", initial), ("list-wire", listing)):
            encoded = value if raw else json.dumps(value, indent=2).encode() + b"\n"
            # MCP JSON-lines permits whitespace inside a line, but not pretty-print newlines.
            if not raw:
                encoded = json.dumps(value, separators=(", ", ": ")).encode() + b"\n"
            (self.root / name).write_bytes(encoded)

    def launch(self, mode="normal"):
        self.child = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", INERT,
            str(self.root), mode], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, start_new_session=True, bufsize=0)

    def exchange(self, mode="normal", seconds=2.0):
        self.launch(mode)
        return M.exchange_catalog(self.child, self.output, M.Deadline(seconds), self.report)

    def test_exact_original_wire_three_messages_normal_exit(self):
        result, raw = self.exchange()
        self.assertEqual(result, list_response())
        self.assertEqual(raw, (self.root / "list-wire").read_bytes())
        self.assertNotEqual(raw, M.wire(result) + b"\n")
        self.assertEqual((self.output.path / "catalog.response.json").read_bytes(), raw)
        sent = [json.loads(line) for line in (self.output.path / "protocol.stdin").read_bytes().splitlines()]
        self.assertEqual([v["method"] for v in sent],
            ["initialize", "notifications/initialized", "tools/list"])
        self.assertEqual(self.report["protocol"]["requested_methods"], [v["method"] for v in sent])
        self.assertNotIn("tools/call", [v["method"] for v in sent])
        self.assertEqual(self.report["protocol"]["tools_call_count"], 0)
        self.assertTrue(self.report["protocol"]["normal_eof_and_exit"])
        self.assertEqual(self.child.returncode, 0)
        self.assertEqual(self.report["streams"]["stdout"]["sha256"],
            M.digest((self.output.path / "protocol.stdout").read_bytes()))
        self.assertEqual((self.output.path / "protocol.stderr").read_bytes(), b"inert stderr retained\n")
        self.assertEqual(self.report["stream_retention_errors"], [])

    def test_paginated_catalog_refuses_without_requesting_next_page(self):
        value = list_response()
        value["result"]["nextCursor"] = "still-more"
        self.write_replies(init_response(), value)
        with self.assertRaisesRegex(ValueError, "unpaginated"):
            self.exchange()
        self.assertEqual(self.report["protocol"]["requested_methods"].count("tools/list"), 1)
        self.assertEqual((self.output.path / "catalog.response.json").read_bytes(),
                         (self.root / "list-wire").read_bytes())

    def test_error_wrong_id_boolean_id_and_extra_envelope_refuse(self):
        bad = [
            {"jsonrpc": "2.0", "id": M.LIST_ID, "error": {"code": -1, "message": "inert"}},
            {**list_response(), "id": "foreign"},
            {**list_response(), "id": True},
            {**list_response(), "extra": None},
        ]
        for value in bad:
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "exact successful response"):
                M.response(M.wire(value), M.LIST_ID)

    def test_duplicate_json_and_nonfinite_values_refuse(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                M.document(raw)

    def test_wrong_initialization_blocks_notification_and_list(self):
        value = init_response()
        value["result"]["protocolVersion"] = "unreviewed"
        self.write_replies(value, list_response())
        with self.assertRaisesRegex(ValueError, "negotiate"):
            self.exchange()
        self.assertEqual(self.report["protocol"]["requested_methods"], ["initialize"])

    def test_missing_tools_capability_refuses_before_list(self):
        value = init_response()
        value["result"]["capabilities"] = {}
        self.write_replies(value, list_response())
        with self.assertRaisesRegex(ValueError, "negotiate"):
            self.exchange()
        self.assertEqual(self.report["protocol"]["requested_methods"], ["initialize"])

    def test_truncated_catalog_keeps_received_partial_bytes(self):
        initial = M.wire(init_response()) + b"\n"
        partial = M.wire(list_response())[:37]
        self.write_replies(initial, partial, raw=True)
        self.launch()
        # Bound startup by the ordinary inert exchange limit. Start the short
        # missing-newline interval only after the real partial bytes arrived.
        deadline = M.Deadline(2.0)
        append = M.Stream.append
        received = []

        def retain_then_limit_wait(stream, raw):
            append(stream, raw)
            if stream.name == "protocol.stdout" and bytes(stream.raw) == initial + partial:
                received.append(bytes(stream.raw))
                deadline.end = min(deadline.end, time.monotonic() + 0.05)

        with mock.patch.object(M.Stream, "append", retain_then_limit_wait), \
                self.assertRaisesRegex(TimeoutError, "fixed private catalog observation budget exhausted"):
            M.exchange_catalog(self.child, self.output, deadline, self.report)
        self.assertEqual(received, [initial + partial])
        self.assertEqual((self.output.path / "protocol.stdout").read_bytes(), initial + partial)
        self.assertFalse((self.output.path / "catalog.response.json").exists())

    def test_partial_reply_retention_allows_bounded_child_startup_delay(self):
        marker = "first = json.loads(sys.stdin.buffer.readline())"
        self.assertEqual(INERT.count(marker), 1)
        delayed = INERT.replace(marker, "time.sleep(0.1)\n" + marker)
        with mock.patch.dict(globals(), INERT=delayed):
            self.test_truncated_catalog_keeps_received_partial_bytes()

    def test_timeout_before_reply_does_not_invent_received_bytes(self):
        self.launch()
        deadline = M.Deadline(0.0)
        with self.assertRaisesRegex(TimeoutError, "fixed private catalog observation budget exhausted"):
            M.exchange_catalog(self.child, self.output, deadline, self.report)
        self.assertEqual((self.output.path / "protocol.stdout").read_bytes(), b"")
        self.assertFalse((self.output.path / "catalog.response.json").exists())
        self.assertEqual(self.report["streams"]["stdout"]["bytes"], 0)
        self.assertEqual(self.report["streams"]["stdout"]["bytes_seen"], 0)
        self.assertEqual(self.report["protocol"]["requested_methods"], [])

    def test_early_process_exit_is_not_a_complete_observation(self):
        with self.assertRaises((ValueError, BrokenPipeError)):
            self.exchange("early")
        self.assertFalse(self.report["protocol"].get("normal_eof_and_exit", False))

    def test_nonzero_exit_keeps_complete_catalog_but_refuses(self):
        with self.assertRaisesRegex(ValueError, "exit successfully"):
            self.exchange("nonzero")
        self.assertEqual(self.child.returncode, 9)
        self.assertTrue((self.output.path / "catalog.response.json").is_file())

    def test_trailing_message_refuses_without_tool_dispatch(self):
        with self.assertRaisesRegex(ValueError, "unexpected"):
            self.exchange("trailing")
        self.assertNotIn("tools/call", self.report["protocol"]["requested_methods"])

    def test_stderr_overflow_is_retained_as_truncated_and_refused(self):
        with mock.patch.object(M, "MAX_STDERR", 128):
            with self.assertRaisesRegex(ValueError, "fixed bound"):
                self.exchange("stderr-overflow")
        self.assertEqual((self.output.path / "protocol.stderr").stat().st_size, 128)
        self.assertTrue(self.report["streams"]["stderr"]["truncated"])

    def test_line_bound_refuses_without_parsing_unbounded_message(self):
        self.write_replies(M.wire(init_response()) + b"\n", b"x" * 1024, raw=True)
        with mock.patch.object(M, "MAX_LINE", 512), self.assertRaisesRegex(ValueError, "line exceeded"):
            self.exchange()

    def test_deadline_cleanup_reaps_only_original_child(self):
        with self.assertRaises(TimeoutError):
            self.exchange("timeout", seconds=0.05)
        row = M.cleanup(self.child)
        self.assertTrue(row["reaped"])
        self.assertFalse(row["process_group_present"])
        self.assertEqual(row["signals"], ["SIGTERM"])
        self.assertEqual(row["errors"], [])
        self.assertIsInstance(row["returncode"], int)

    def test_reported_stream_hash_is_over_original_bytes(self):
        self.exchange()
        for name in ("stdin", "stdout", "stderr"):
            raw = (self.output.path / ("protocol." + name)).read_bytes()
            self.assertEqual(self.report["streams"][name]["sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(self.report["streams"][name]["bytes"], len(raw))
            self.assertEqual(self.report["streams"][name]["bytes_seen"], len(raw))
            self.assertFalse(self.report["streams"][name]["truncated"])


class FileAndPolicyControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def test_output_is_create_only_and_rejects_link_or_shared_parent(self):
        output = M.Output(self.root / "new")
        output.close()
        with self.assertRaises(FileExistsError):
            M.Output(self.root / "new")
        (self.root / "link").symlink_to(self.root / "new", target_is_directory=True)
        with self.assertRaises(ValueError):
            M.Output(self.root / "link" / "capture")
        shared = self.root / "shared"
        shared.mkdir(mode=0o777)
        shared.chmod(0o777)
        with self.assertRaisesRegex(ValueError, "protected"):
            M.Output(shared / "capture")

    def test_config_has_only_denied_loopback_and_empty_state(self):
        output = M.Output(self.root / "capture")
        try:
            config, row, work, env = M.denied_configuration(output)
            self.assertEqual(set(config["hosts"]), {"catalog-loopback-only"})
            host = config["hosts"]["catalog-loopback-only"]
            self.assertEqual(host["ssh_target"], "127.0.0.1")
            self.assertEqual(host["execution_mode"], "isolated")
            self.assertTrue(all(host[name] is False for name in (
                "allow_execute", "allow_pty", "allow_write", "allow_job_network", "allow_detached_fallback")))
            self.assertEqual(config["controller_workspace_roots"], [])
            self.assertEqual(config["weight_workers"], {})
            self.assertEqual(config["rea_static_profiles"], {})
            self.assertNotIn("hia_worker", config)
            self.assertNotIn("ssh_config_file", host)
            self.assertEqual(list(Path(config["state_dir"]).iterdir()), [])
            self.assertEqual(work, output.path / "work")
            self.assertEqual(set(env), {"PATH", "LANG", "LC_ALL", "HOME", "TMPDIR",
                "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"})
            self.assertNotIn("SSH_AUTH_SOCK", env)
            self.assertNotIn("LD_LIBRARY_PATH", env)
            self.assertFalse(any(k.startswith(("GITHUB", "HEPTA", "GIT_")) for k in env))
            raw = (output.path / "runtime-config.json").read_bytes()
            self.assertEqual(row["sha256"], M.digest(raw))
            self.assertEqual(json.loads(raw), config)
        finally:
            output.close()

    def test_original_artifact_cannot_be_replaced_or_overwritten(self):
        output = M.Output(self.root / "capture")
        try:
            output.retain("original.json", b"first\n")
            with self.assertRaises(FileExistsError):
                output.retain("original.json", b"second\n")
            path = output.path / "original.json"
            path.write_bytes(b"changed\n")
            with self.assertRaisesRegex(ValueError, "retained original differs"):
                output.admit_retained("original.json", b"first\n")
        finally:
            output.close()

    def test_output_and_private_directory_replacement_refuse(self):
        output = M.Output(self.root / "capture")
        try:
            private = output.directory("state")
            private.rename(output.path / "old-state")
            private.mkdir(mode=0o700)
            with self.assertRaisesRegex(ValueError, "identity changed"):
                output.check_directories()
            output.path.rename(self.root / "old-capture")
            output.path.mkdir(mode=0o700)
            with self.assertRaisesRegex(ValueError, "directory changed"):
                output.retain("denied.json", b"x")
            self.assertFalse((output.path / "denied.json").exists())
        finally:
            output.close()

    def test_read_rejects_symlink_special_mode_and_oversize(self):
        target = self.root / "file"
        target.write_bytes(b"12345")
        target.chmod(0o600)
        linked = self.root / "linked"
        linked.symlink_to(target)
        for path, bound in ((linked, 10), (target, 4)):
            with self.subTest(path=path), self.assertRaises(ValueError):
                M.read_file(path, bound)
        target.chmod(0o666)
        with self.assertRaises(ValueError):
            M.read_file(target)
        target.chmod(0o4600)
        with self.assertRaises(ValueError):
            M.read_file(target)

    def test_exact_elf_bound_inode_and_bytes_no_execution(self):
        path = self.root / "inert-elf-bytes"
        path.write_bytes(b"\x7fELFnever executable machine instructions")
        path.chmod(0o700)
        _, expected = M.read_file(path)
        bound = M.Executable(path, expected)
        try:
            self.assertEqual(bound.check(), expected)
            old = self.root / "original-inode"
            path.rename(old)
            path.write_bytes(old.read_bytes())
            path.chmod(0o700)
            with self.assertRaisesRegex(ValueError, "identity changed"):
                bound.check()
        finally:
            bound.close()

    def test_foreign_binary_hash_mode_or_nonelf_rejects_before_execution(self):
        path = self.root / "inert-elf-bytes"
        path.write_bytes(b"\x7fELFnot run")
        path.chmod(0o700)
        _, row = M.read_file(path)
        for changed in ({**row, "sha256": "0" * 64}, {**row, "mode": "0755"}):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "bytes differ"):
                M.Executable(path, changed)
        path.write_bytes(b"#!/bin/false\n")
        _, row = M.read_file(path)
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            M.Executable(path, row)

    def test_loaded_proc_inode_matches_same_protected_inert_elf(self):
        path = self.root / "inert-stdin-reader"
        path.write_bytes(Path(shutil.which("cat")).resolve(strict=True).read_bytes())
        path.chmod(0o500)
        _, row = M.read_file(path, M.MAX_BINARY)
        bound = M.Executable(path, row)
        child = None
        try:
            child = subprocess.Popen([str(path)], executable="/proc/self/fd/" + str(bound.fd),
                pass_fds=(bound.fd,), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, start_new_session=True, bufsize=0)
            observed = bound.observe_process(child)
            self.assertEqual(observed["pid"], child.pid)
            self.assertGreater(observed["start_ticks"], 0)
            self.assertEqual(observed["exe_path"], str(path))
            self.assertEqual(observed["sha256"], row["sha256"])
            self.assertEqual((observed["device"], observed["inode"]),
                             (path.stat().st_dev, path.stat().st_ino))
            child.stdin.close()
            self.assertEqual(child.wait(timeout=2), 0)
        finally:
            M.cleanup(child)
            bound.close()

    def test_loaded_foreign_executable_refuses_before_protocol(self):
        path = self.root / "inert-not-executed-elf"
        path.write_bytes(b"\x7fELF inert bytes")
        path.chmod(0o700)
        _, row = M.read_file(path)
        bound = M.Executable(path, row)
        child = None
        try:
            child = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c",
                "import sys; sys.stdin.buffer.read()"], stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True, bufsize=0)
            with self.assertRaisesRegex(ValueError, "loaded executable path differs"):
                bound.observe_process(child)
        finally:
            M.cleanup(child)
            bound.close()

    def test_deadline_restores_original_handlers_on_timeout_and_sigterm(self):
        original_alarm = signal.getsignal(signal.SIGALRM)
        original_term = signal.getsignal(signal.SIGTERM)
        with self.assertRaises(TimeoutError):
            with M.Deadline(0.01):
                time.sleep(0.05)
        self.assertEqual(signal.getsignal(signal.SIGALRM), original_alarm)
        self.assertEqual(signal.getsignal(signal.SIGTERM), original_term)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        with self.assertRaises(InterruptedError):
            with M.Deadline(1):
                signal.raise_signal(signal.SIGTERM)
        self.assertEqual(signal.getsignal(signal.SIGTERM), original_term)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))


def fixture_git(root):
    """Make a small real Git tree without invoking any production build."""
    subprocess.run(["git", "init", "-q", str(root)], check=True, capture_output=True)
    files = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or ".git" in path.parts:
            continue
        blob = subprocess.check_output(["git", "-C", str(root), "hash-object", "-w", "--stdin"],
            input=path.read_bytes()).decode().strip()
        pieces = path.relative_to(root).parts
        node = files
        for part in pieces[:-1]:
            node = node.setdefault(part, {})
        node[pieces[-1]] = blob

    def tree(node):
        lines = []
        for name, value in sorted(node.items()):
            if isinstance(value, dict):
                lines.append("040000 tree " + tree(value) + "\t" + name + "\n")
            else:
                lines.append("100644 blob " + value + "\t" + name + "\n")
        return subprocess.check_output(["git", "-C", str(root), "mktree"],
            input="".join(lines).encode()).decode().strip()

    tree_sha = tree(files)
    env = {**os.environ, "GIT_AUTHOR_NAME": "inert source control", "GIT_COMMITTER_NAME": "inert source control",
           "GIT_AUTHOR_EMAIL": "inert@example.invalid", "GIT_COMMITTER_EMAIL": "inert@example.invalid"}
    commit = subprocess.check_output(["git", "-C", str(root), "commit-tree", tree_sha],
        input=b"inert source-control input only\n", env=env).decode().strip()
    subprocess.run(["git", "-C", str(root), "update-ref", "HEAD", commit], check=True)
    subprocess.run(["git", "-C", str(root), "read-tree", commit], check=True)
    return commit, tree_sha


class SourceAndBuildControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.root = self.base / "source"
        self.root.mkdir()
        names = {"deploy/observe_private_release_catalog.py",
                 *("deploy/" + name + ".py" for name in M.SUPPORT), *M.CONTRACTS.values()}
        for name in names:
            destination = self.root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((ROOT / name).read_bytes())
            destination.chmod(0o644)
        (self.root / "Cargo.lock").write_bytes(b"# inert input; no Cargo invocation\n")
        self.commit, self.tree = fixture_git(self.root)
        self.build = self.base / "build"
        self.build.mkdir()
        spec = importlib.util.spec_from_file_location("inert_release_support",
            self.root / "deploy/package_private_release.py")
        self.release = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.release)
        self.before = self.release.source_snapshot(self.root, self.commit)
        for name in ("source-before.json", "source-after.json"):
            self.release.write_json(self.build / name, self.before)
        binaries = {}
        for name in self.release.BINARIES:
            path = self.root / "target/release" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"\x7fELF INERT BYTES NEVER EXECUTED " + name.encode())
            path.chmod(0o700)
            binaries[name] = self.release.capture(path)[1]
        self.receipt = {"schema": "hepta.runtime.private-release-build.v1", "status": "PASS",
            "command": self.release.BUILD_ARGV, "returncode": 0, "source_commit": self.commit,
            "source_tree": self.tree, "source_snapshot_sha256":
                self.release.sha256(self.release.canonical(self.before)), "binaries": binaries,
            "fixture_only": "Synthetic build receipt; no Runtime, HIA, SSH or Cargo execution."}
        self.release.write_json(self.build / "build-receipt.json", self.receipt)
        self.responses = self.base / "inert-responses"
        self.responses.mkdir()
        legacy = json.loads((ROOT / M.CONTRACTS["legacy_contract"]).read_bytes())
        extra = json.loads((ROOT / M.CONTRACTS["observation_contract"]).read_bytes())
        self.tools = legacy["tools"] + extra["tools"] + [tool("inert_extra_not_in_old_view")]
        self.set_reply(self.tools)
        self.runtime_launches = []
        self.inert_children = []
        self.real_popen = subprocess.Popen

    def tearDown(self):
        for child in self.inert_children:
            M.cleanup(child)
        self.temporary.cleanup()

    def set_reply(self, tools):
        (self.responses / "init-wire").write_bytes(M.wire(init_response()) + b"\n")
        (self.responses / "list-wire").write_bytes(json.dumps(list_response(tools),
            ensure_ascii=False, separators=(", ", ": ")).encode() + b"\n")

    def run_observer(self, *, expected_commit=None, expected_tree=None, cleanup_row=None, after_exchange=None):
        tested = self

        class InertExecutable:
            def __init__(self, path, expected):
                self.path, self.expected = path, expected
                self.fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
                self.check()

            def check(self):
                row = M.read_file(self.path)[1]
                M.require(M.wire(row) == M.wire(self.expected), "inert bound binary mismatch")
                return row

            def observe_process(self, child):
                return {"pid": child.pid, "fixture_boundary": "Only an inert Python stdio child was run."}

            def close(self):
                os.close(self.fd)

        def popen(argv, **kwargs):
            if argv[0] == str(self.root / "target/release/hepta-runtime"):
                tested.runtime_launches.append({"argv": argv, **kwargs})
                self.assertEqual(argv[1:3], ["mcp", "--path"])
                self.assertEqual(argv[4], "--runtime-config")
                self.assertEqual(len(argv), 6)
                self.assertEqual(kwargs["executable"], "/proc/self/fd/" + str(kwargs["pass_fds"][0]))
                self.assertTrue(kwargs["start_new_session"])
                self.assertTrue(kwargs["close_fds"])
                child = tested.real_popen([sys.executable, "-I", "-S", "-B", "-c", INERT,
                    str(tested.responses), "normal"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, start_new_session=True, bufsize=0)
                tested.inert_children.append(child)
                return child
            return tested.real_popen(argv, **kwargs)

        original_exchange = M.exchange_catalog

        def exchange(*args):
            result = original_exchange(*args)
            if after_exchange is not None:
                after_exchange()
            return result

        with mock.patch.object(M, "__file__", str(self.root / "deploy/observe_private_release_catalog.py")), \
                mock.patch.object(M, "Executable", InertExecutable), \
                mock.patch.object(M, "exchange_catalog", side_effect=exchange), \
                mock.patch.object(M.subprocess, "Popen", side_effect=popen):
            if cleanup_row is None:
                return M.observe(self.root, self.build, self.base / "output",
                    expected_commit or self.commit, expected_tree or self.tree)
            with mock.patch.object(M, "cleanup", return_value=cleanup_row):
                return M.observe(self.root, self.build, self.base / "output",
                    expected_commit or self.commit, expected_tree or self.tree)

    def test_real_git_join_and_inert_protocol_keep_all_originals(self):
        result = self.run_observer()
        self.assertEqual(result["status"], "OBSERVED", result)
        self.assertTrue(result["source_before_after_equal"])
        self.assertTrue(result["catalog_observed"])
        self.assertTrue(result["legacy_views_compatible"])
        self.assertEqual(len(self.runtime_launches), 1)
        self.assertEqual(result["catalog"]["tool_count"], len(self.tools))
        self.assertEqual(result["binary_before"], result["binary_after"])
        self.assertEqual(result["source_commit"], self.commit)
        self.assertEqual(result["source_tree"], self.tree)
        output = self.base / "output"
        self.assertEqual((output / "catalog.response.json").read_bytes(),
            (self.responses / "list-wire").read_bytes())
        for name in ("source-before.json", "source-after.json", "build-receipt.json"):
            self.assertEqual((output / ("original-" + name)).read_bytes(), (self.build / name).read_bytes())
        for name, row in result["originals"].items():
            raw = (output / name).read_bytes()
            self.assertEqual(row["sha256"], M.digest(raw))
            self.assertEqual(row["bytes"], len(raw))
        self.assertFalse(result["scope"]["operator_pair_prepared"])
        self.assertFalse(result["scope"]["live_legacy_owner_selected"])
        self.assertFalse(result["scope"]["installed_service_qualified"])
        self.assertFalse(any("pair" in p.name for p in output.iterdir()))

    def test_wrong_tree_refuses_before_any_catalog_process(self):
        result = self.run_observer(expected_tree="0" * 40)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(self.runtime_launches, [])
        self.assertFalse(result["catalog_observed"])
        self.assertTrue((self.base / "output/observation-report.json").is_file())

    def test_wrong_build_binary_refuses_before_process(self):
        self.receipt["binaries"]["hepta-runtime"]["sha256"] = "0" * 64
        (self.build / "build-receipt.json").write_bytes(M.wire(self.receipt) + b"\n")
        result = self.run_observer()
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("binary mismatch", result["error"]["message"])
        self.assertEqual(self.runtime_launches, [])

    def test_forged_support_snapshot_rejected_against_actual_git_before_exec(self):
        relative = "deploy/package_private_release.py"
        raw = (self.root / relative).read_bytes() + b'\nraise RuntimeError("untrusted support executed")\n'
        (self.root / relative).write_bytes(raw)
        self.before["files"][relative].update(bytes=len(raw), sha256=M.digest(raw),
            blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())
        for name in ("source-before.json", "source-after.json"):
            (self.build / name).write_bytes(M.wire(self.before) + b"\n")
        self.receipt["source_snapshot_sha256"] = self.release.sha256(self.release.canonical(self.before))
        (self.build / "build-receipt.json").write_bytes(M.wire(self.receipt) + b"\n")
        result = self.run_observer()
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("actual selected Git blob", result["error"]["message"])
        self.assertNotIn("untrusted support executed", result["error"]["message"])
        self.assertEqual(self.runtime_launches, [])

    def test_after_source_receipt_drift_refuses_before_process(self):
        altered = copy.deepcopy(self.before)
        altered["tree"] = "f" * 40
        (self.build / "source-after.json").write_bytes(M.wire(altered) + b"\n")
        result = self.run_observer()
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("build source changed", result["error"]["message"])
        self.assertEqual(self.runtime_launches, [])

    def test_config_changed_after_original_response_is_not_observed(self):
        def change():
            path = self.base / "output/runtime-config.json"
            value = json.loads(path.read_bytes())
            value["hosts"]["catalog-loopback-only"]["allow_execute"] = True
            path.write_bytes(M.wire(value) + b"\n")
        result = self.run_observer(after_exchange=change)
        self.assertEqual(result["status"], "HOLD")
        self.assertTrue(result["catalog_observed"])
        self.assertIn("configuration changed", result["error"]["message"])
        original = json.loads((self.base / "output/original-runtime-config.json").read_bytes())
        self.assertIs(original["hosts"]["catalog-loopback-only"]["allow_execute"], False)
        self.assertNotEqual((self.base / "output/original-runtime-config.json").read_bytes(),
                            (self.base / "output/runtime-config.json").read_bytes())

    def test_binary_changed_after_response_is_not_observed(self):
        def change():
            path = self.root / "target/release/hepta-runtime"
            path.write_bytes(path.read_bytes() + b" changed")
        result = self.run_observer(after_exchange=change)
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("binary mismatch", result["error"]["message"])

    def test_source_changed_after_response_retains_hold_without_rebuild(self):
        def change():
            (self.root / "Cargo.lock").write_bytes(b"changed inert source\n")
        result = self.run_observer(after_exchange=change)
        self.assertEqual(result["status"], "HOLD")
        self.assertFalse(result["source_before_after_equal"])
        self.assertIn("dirty", result["error"]["message"])
        self.assertEqual(len(self.runtime_launches), 1)

    def test_build_receipt_changed_after_response_refuses(self):
        def change():
            path = self.build / "build-receipt.json"
            path.write_bytes(path.read_bytes() + b" \n")
        result = self.run_observer(after_exchange=change)
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("original build evidence changed", result["error"]["message"])

    def test_actual_catalog_drift_retains_full_response_and_holds(self):
        changed = copy.deepcopy(self.tools)
        changed[0]["description"] += " changed actual definition"
        self.set_reply(changed)
        result = self.run_observer()
        self.assertEqual(result["status"], "HOLD")
        self.assertTrue(result["catalog_observed"])
        self.assertFalse(result["legacy_views_compatible"])
        self.assertEqual(result["phase"], "retained_contract_admission")
        self.assertEqual((self.base / "output/catalog.response.json").read_bytes(),
                         (self.responses / "list-wire").read_bytes())
        self.assertEqual(json.loads((ROOT / M.CONTRACTS["legacy_contract"]).read_bytes())["tools"][0],
                         self.tools[0])

    def test_duplicate_tool_is_not_admitted_as_catalog(self):
        self.set_reply(self.tools + [copy.deepcopy(self.tools[0])])
        result = self.run_observer()
        self.assertEqual(result["status"], "HOLD")
        self.assertFalse(result["catalog_observed"])
        self.assertIn("duplicate tool", result["error"]["message"])
        self.assertTrue((self.base / "output/catalog.response.json").exists())

    def test_unknown_cleanup_keeps_valid_wire_but_never_observed_status(self):
        row = {"budget_seconds": 3.0, "signals": [], "reaped": False, "returncode": None,
            "process_group_present": None, "errors": [], "elapsed_seconds": 0.0}
        result = self.run_observer(cleanup_row=row)
        self.assertEqual(result["status"], "HOLD")
        self.assertTrue(result["catalog_observed"])
        self.assertIsNone(result["cleanup"]["returncode"])
        self.assertIn("confirmed clean normal exit", result["error"]["message"])

    def test_nonzero_cleanup_cannot_override_valid_catalog(self):
        row = {"budget_seconds": 3.0, "signals": [], "reaped": True, "returncode": 9,
            "process_group_present": False, "errors": [], "elapsed_seconds": 0.0}
        result = self.run_observer(cleanup_row=row)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["cleanup"]["returncode"], 9)
        self.assertTrue(result["catalog_observed"])

    def test_cleanup_budget_overrun_cannot_override_valid_catalog(self):
        row = {"budget_seconds": 3.0, "signals": [], "reaped": True, "returncode": 0,
            "process_group_present": False, "errors": [], "elapsed_seconds": 3.01}
        result = self.run_observer(cleanup_row=row)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["cleanup"]["elapsed_seconds"], 3.01)

    def test_error_context_keeps_original_timeout_under_retention_failure(self):
        try:
            try:
                raise TimeoutError("original fixed deadline")
            except TimeoutError:
                raise ValueError("retention failed after original failure")
        except ValueError as error:
            value = M.error_record(error)
        self.assertEqual(value["type"], "ValueError")
        self.assertEqual(value["original_context"]["type"], "TimeoutError")
        self.assertEqual(value["original_context"]["message"], "original fixed deadline")

    def test_deadline_exit_failure_after_successful_exchange_is_retained_hold(self):
        original_exit = M.Deadline.__exit__

        def failed_exit(owner, *args):
            original_exit(owner, *args)
            raise InterruptedError("inert signal at completed deadline boundary")

        with mock.patch.object(M.Deadline, "__exit__", failed_exit):
            result = self.run_observer()
        self.assertEqual(result["status"], "HOLD", result)
        self.assertTrue(result["catalog_observed"])
        self.assertTrue(result["source_before_after_equal"])
        self.assertTrue(result["protocol"]["normal_eof_and_exit"])
        self.assertEqual(result["protocol"]["requested_methods"],
                         ["initialize", "notifications/initialized", "tools/list"])
        self.assertEqual(result["error"], {"type": "InterruptedError",
            "message": "inert signal at completed deadline boundary"})
        self.assertEqual(result["cleanup"]["returncode"], 0)
        self.assertTrue(result["cleanup"]["reaped"])
        self.assertFalse(result["cleanup"]["process_group_present"])
        self.assertEqual(result["cleanup"]["signals"], [])
        retained = json.loads((self.base / "output/observation-report.json").read_bytes())
        self.assertEqual(retained["status"], "HOLD")
        self.assertEqual(retained["error"], result["error"])
        self.assertEqual((self.base / "output/catalog.response.json").read_bytes(),
                         (self.responses / "list-wire").read_bytes())

    def test_support_loading_restores_module_table_and_never_loads_pyc(self):
        sentinel = object()
        originals = dict(sys.modules)
        with mock.patch.dict(sys.modules, {"mcp_tool_contract": sentinel}), \
                mock.patch.object(M, "__file__", str(self.root / "deploy/observe_private_release_catalog.py")):
            modules, rows = M.load_support(self.root, self.before)
            self.assertIs(sys.modules["mcp_tool_contract"], sentinel)
            self.assertEqual(set(modules), set(M.SUPPORT))
            self.assertEqual(set(rows), {"deploy/" + name + ".py" for name in M.SUPPORT})
            for module in modules.values():
                self.assertTrue(module.__file__.startswith(str(self.root / "deploy")))
                self.assertNotIn("__cached__", module.__dict__)
        self.assertEqual(sys.modules.get("mcp_tool_contract"), originals.get("mcp_tool_contract"))


    def test_original_4a_captured_catalog_still_refuses_historical_default(self):
        raw = (ROOT / 'tests/fixtures/private-release-catalog-4a.json').read_bytes()
        self.assertEqual(M.digest(raw),
            'd0ec6e380bd6666e0bd7128a8903753fcb82d8fbc65e4817ee95055c7c4258ef')
        (self.responses / 'list-wire').write_bytes(raw)
        result = self.run_observer()
        self.assertEqual(result['status'], 'HOLD')
        self.assertEqual(result['contract_profile'], M.HISTORICAL_PROFILE)
        self.assertEqual(result['phase'], 'retained_contract_admission')
        self.assertIn('complete pinned upstream catalog', result['error']['message'])
        self.assertEqual(result['protocol']['tools_call_count'], 0)
        self.assertEqual(result['catalog']['tool_count'], 115)
        self.assertEqual((self.base / 'output/catalog.response.json').read_bytes(), raw)


class CurrentCatalogControls(unittest.TestCase):
    """Captured definitions over an inert Python child; no release execution."""
    set_reply = SourceAndBuildControls.set_reply
    tearDown = SourceAndBuildControls.tearDown

    def setUp(self):
        with mock.patch.object(M, 'CONTRACTS', M.CURRENT_CONTRACTS):
            SourceAndBuildControls.setUp(self)
        self.captured = (ROOT / 'tests/fixtures/private-release-catalog-4a.json').read_bytes()
        self.assertEqual(M.digest(self.captured),
            'd0ec6e380bd6666e0bd7128a8903753fcb82d8fbc65e4817ee95055c7c4258ef')
        self.tools = json.loads(self.captured)['result']['tools']
        (self.responses / 'list-wire').write_bytes(self.captured)

    def run_observer(self, **kwargs):
        observe = M.observe

        def explicit_current(*args, **options):
            return observe(*args, **options, contract_profile=M.CURRENT_PROFILE)

        with mock.patch.object(M, 'observe', side_effect=explicit_current):
            return SourceAndBuildControls.run_observer(self, **kwargs)

    def test_explicit_current_profile_keeps_actual_complete_wire_and_three_message_boundary(self):
        result = self.run_observer()
        self.assertEqual(result['status'], 'OBSERVED', result)
        self.assertEqual(result['contract_profile'], M.CURRENT_PROFILE)
        self.assertEqual(result['catalog']['tool_count'], 115)
        self.assertEqual(result['catalog']['catalog_sha256'],
            '4e5fe38bfb73f5bcc55c419b88a5b5c733525b917b8a6eebf582e1fed6f460cd')
        self.assertTrue(result['source_before_after_equal'])
        self.assertTrue(result['legacy_views_compatible'])
        self.assertEqual(result['protocol']['requested_methods'],
            ['initialize', 'notifications/initialized', 'tools/list'])
        self.assertEqual(result['protocol']['tools_call_count'], 0)
        self.assertEqual(result['observation_budget_seconds'], 60.0)
        self.assertEqual(result['cleanup_budget_seconds'], 3.0)
        self.assertEqual((self.base / 'output/catalog.response.json').read_bytes(), self.captured)
        for name, count in (('route-contract', 50), ('legacy-contract', 69),
                ('retained-contract', 110), ('observation-contract', 1)):
            value = json.loads((self.base / 'output' / (name + '.json')).read_bytes())
            self.assertEqual(value['tool_count'], count)
        self.assertEqual(result['cleanup']['returncode'], 0)
        self.assertFalse(result['scope']['operator_pair_prepared'])
        self.assertFalse(result['scope']['installed_service_qualified'])
        self.assertEqual(len(self.runtime_launches), 1)

    def test_current_unselected_actual_tool_drift_is_not_accepted(self):
        legacy = json.loads((ROOT / M.CURRENT_CONTRACTS['legacy_contract']).read_bytes())
        names = {tool['name'] for tool in legacy['tools']} | {'process_observe_request'}
        changed = copy.deepcopy(self.tools)
        next(tool for tool in changed if tool['name'] not in names)['description'] += ' drift'
        self.set_reply(changed)
        result = self.run_observer()
        self.assertEqual(result['status'], 'HOLD')
        self.assertIn('current complete upstream catalog', result['error']['message'])
        self.assertEqual(result['protocol']['tools_call_count'], 0)
        self.assertFalse(result['legacy_views_compatible'])

    def test_removed_actual_idempotency_requirement_cannot_match_current_profile(self):
        changed = copy.deepcopy(self.tools)
        next(tool for tool in changed if tool['name'] == 'process_start')['inputSchema']['required'].remove('idempotency_key')
        self.set_reply(changed)
        result = self.run_observer()
        self.assertEqual(result['status'], 'HOLD')
        self.assertIn('current complete upstream catalog', result['error']['message'])
        self.assertTrue((self.base / 'output/catalog.response.json').is_file())
        self.assertFalse(result['source_before_after_equal'])

    def test_missing_current_route_source_refuses_before_any_inert_child(self):
        (self.root / M.CURRENT_CONTRACTS['route_contract']).unlink()
        result = self.run_observer()
        self.assertEqual(result['status'], 'HOLD')
        self.assertEqual(self.runtime_launches, [])
        self.assertFalse(result['catalog_observed'])

    def test_current_cleanup_unknown_keeps_hold_even_for_exact_wire(self):
        row = {'budget_seconds': 3.0, 'signals': [], 'reaped': False, 'returncode': None,
            'process_group_present': None, 'errors': [], 'elapsed_seconds': 0.0}
        result = self.run_observer(cleanup_row=row)
        self.assertEqual(result['status'], 'HOLD')
        self.assertIsNone(result['cleanup']['returncode'])
        self.assertTrue(result['legacy_views_compatible'])
        self.assertFalse(result['scope']['operator_pair_prepared'])

    def test_current_deadline_exit_failure_never_publishes_observed(self):
        SourceAndBuildControls.test_deadline_exit_failure_after_successful_exchange_is_retained_hold(self)

    def test_unknown_profile_is_rejected_before_output_or_child(self):
        with self.assertRaisesRegex(ValueError, 'unsupported observation contract profile'):
            M.observe(self.root, self.build, self.base / 'output', self.commit, self.tree,
                contract_profile='auto-current')
        self.assertFalse((self.base / 'output').exists())
        self.assertEqual(self.runtime_launches, [])

    def test_cli_default_is_historical_and_release_selects_current_explicitly(self):
        import contextlib
        import io
        args = ['--source', str(self.root), '--build-output', str(self.build),
            '--output', str(self.base / 'output'), '--expected-source', self.commit,
            '--expected-tree', self.tree]
        report = {'schema': M.SCHEMA, 'status': 'HOLD', 'source_commit': self.commit,
            'source_tree': self.tree, 'elapsed_seconds': 0.0, 'scope': M.SCOPE}
        with mock.patch.object(M, 'observe', return_value=report) as observe, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(M.main(args), 1)
            self.assertEqual(observe.call_args.kwargs['contract_profile'], M.HISTORICAL_PROFILE)
            self.assertEqual(M.main(args + ['--contract-profile', M.CURRENT_PROFILE]), 1)
            self.assertEqual(observe.call_args.kwargs['contract_profile'], M.CURRENT_PROFILE)
        workflow = (ROOT / '.github/workflows/release.yml').read_text()
        command = '--contract-profile ' + M.CURRENT_PROFILE
        self.assertEqual(workflow.count(command), 1)
        self.assertIn('timeout-minutes: 90', workflow)
        self.assertIn('python3 -I -B tests/test_private_release_catalog_observation.py -v', workflow)
        self.assertIn('python3 -I -B tests/test_process_request_observation_pair.py -v', workflow)


if __name__ == "__main__":
    unittest.main(verbosity=2)
