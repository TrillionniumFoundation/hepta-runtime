#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete Profile behavior against original Rust and an actual installed graph."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import select
import stat
import struct
import subprocess
import sys
import time
import traceback
from types import ModuleType

SUPPORT = "834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
FIXTURE_REPORT = "851761cd490468c9a5d7b1b1a5eb3b26c614990a04d92fa228eb19422d05ca3d"
ORIGINAL_REPORT = "90da931ac119c8b4144036f23aadd70cd0276dba45a62e389472d1ea7bbebe5d"
REFERENCE_FIXTURE = dict(bytes=21958, sha256="00029f23c6c757dc8e874387c6397d514d70dc6d9df07b88ae86dc0ad137463b")
U64 = lambda raw, at: struct.unpack_from("<Q", raw, at)[0]
PACK = lambda *values: struct.pack("<" + "Q" * len(values), *values)
ENCODE = lambda value: json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
SHA = lambda raw: hashlib.sha256(raw).hexdigest()


def selected_fixture(runtime, guard, support, output, prior_inputs):
    path = runtime / "tests/hia_native/test_public_multi_read_owners.py"
    raw = guard.capture(path, REFERENCE_FIXTURE)
    reference_paths = [Path(name) for name, row in prior_inputs.items()
        if name.endswith("/tests/hia_native/test_public_multi_read_owners.py")
        and {key: row[key] for key in ("bytes", "sha256")} == REFERENCE_FIXTURE]
    assert reference_paths, "complete original Fixture is absent from fixed construction inputs"
    for reference_path in reference_paths:
        assert guard.capture(reference_path, REFERENCE_FIXTURE) == raw, (path, reference_path)
    text = raw.decode()
    matches = [node for node in ast.parse(text).body if isinstance(node, ast.ClassDef) and node.name == "Fixture"]
    assert len(matches) == 1
    lines = text.splitlines(keepends=True)
    node = matches[0]
    original = "".join(lines[node.lineno - 1:node.end_lineno])
    before = 'env={"PATH": "/usr/bin:/bin", "HOME": str(folder)},'
    after = 'env=dict(PROCESS_ENVIRONMENT),'
    assert original.count(before) == 1
    adapted = original.replace(before, after)
    assert adapted.replace(after, before) == original
    copied = output / "original_fixture_class.py"
    copied.write_text(adapted)
    guard.capture(copied)
    module = support.module("pool_profile_retained_original_fixture", copied, adapted.encode(), dict(
        subprocess=subprocess, os=os, select=select, struct=struct, time=time,
        U64=U64, OBSERVATIONS={"private_calls": 0}, PROCESS_ENVIRONMENT={}))
    return module, dict(source=support.pin(raw), complete_class=support.pin(original.encode()),
        fixed_predecessor_complete_sources=list(map(str, reference_paths)),
        full_original_file_equality_before_ast=True,
        complete_inverse=True, only_change={"before": before, "after": after},
        original_exchange_seconds=60, original_cleanup_seconds=30)


def inventory(root):
    result = {}
    for path in [root, *sorted(root.rglob("*"))]:
        before = path.lstat()
        row = {name: getattr(before, name) for name in
               ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")}
        if stat.S_ISREG(before.st_mode):
            data = path.read_bytes()
            row.update(bytes=len(data), sha256=SHA(data))
        elif stat.S_ISLNK(before.st_mode):
            row["target"] = os.readlink(path)
        else:
            assert stat.S_ISDIR(before.st_mode), path
        after = path.lstat()
        assert all(getattr(before, name) == getattr(after, name) for name in
                   ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")), path
        result[str(path.relative_to(root))] = row
    return result


def admit(path, digest, guard):
    raw = guard.capture(path)
    assert SHA(raw) == digest
    report = json.loads(raw)
    assert report["status"] == "PASS" and report["all_inputs_terminal_reread"] is True
    for filename, row in report["inputs"].items():
        guard.capture(Path(filename), {key: row[key] for key in ("bytes", "sha256")})
        assert guard.files[Path(filename)] == row, filename
    return report


class Original:
    def __init__(self, folder, binary, config, environment, guard, support):
        self.folder, self.guard, self.support = folder, guard, support
        folder.mkdir()
        self.err = (folder / "stderr.bin").open("xb")
        self.argv = [str(binary), str(config)]
        self.environment = dict(environment)
        self.process = subprocess.Popen(self.argv, cwd=folder, env=environment,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.err)
        self.ordinal = 0
        self.pending = bytearray()
        support.write(folder / "COMMAND.json", dict(argv=self.argv, cwd=str(folder),
            environment=self.environment, pid=self.process.pid, exchange_seconds=60, cleanup_seconds=30))
        guard.capture(folder / "COMMAND.json")

    def call(self, command):
        self.ordinal += 1
        raw = ENCODE(command) + b"\n"
        request = self.folder / (str(self.ordinal) + ".request.jsonl")
        request.write_bytes(raw)
        self.guard.capture(request)
        self.process.stdin.write(raw)
        self.process.stdin.flush()
        deadline = time.monotonic() + 60
        while b"\n" not in self.pending:
            left = deadline - time.monotonic()
            assert left > 0 and select.select([self.process.stdout], [], [], left)[0], "original Profile exchange expired"
            part = os.read(self.process.stdout.fileno(), 65536)
            assert part, ("original early exit", self.process.poll())
            self.pending.extend(part)
        line, tail = bytes(self.pending).split(b"\n", 1)
        self.pending[:] = tail
        response = self.folder / (str(self.ordinal) + ".response.jsonl")
        response.write_bytes(line + b"\n")
        self.guard.capture(response)
        result = json.loads(line)
        assert type(result["ok"]) is bool and type(result["current_calls"]) is int
        return result

    def close(self, failed):
        try:
            if failed:
                if self.process.poll() is None:
                    self.process.kill()
                self.process.wait(timeout=30)
            else:
                self.process.stdin.close()
                code = self.process.wait(timeout=30)
                tail = self.process.stdout.read()
                assert code == 0 and not tail and not self.pending, (code, tail, self.pending)
        finally:
            for stream in (self.process.stdin, self.process.stdout, self.err):
                if not stream.closed:
                    stream.close()
            self.support.write(self.folder / "TERMINATION.json", dict(returncode=self.process.returncode, failed_cleanup=failed))
            self.guard.tree(self.folder)


def decode_profile(code, raw, header, operation):
    assert code == 0 and len(raw) >= 256 and raw[:8] == b"HPOPCP01", (code, len(raw), raw[:80].hex())
    status, diagnostic = U64(raw, 8), U64(raw, 16)
    assert status in (0, 1) and not any(raw[200:256])
    calls = U64(header, 80)
    if status:
        assert len(raw) == 256 + diagnostic and not any(raw[24:256])
        return dict(ok=False, error=raw[256:].decode(), current_calls=calls)
    assert diagnostic == 0
    if operation == "verify":
        assert len(raw) == 256 and not any(raw[24:])
        return dict(ok=True, value=None, current_calls=calls)
    lengths = [U64(raw, offset) for offset in (32, 40, 48, 56)]
    cursor = 256
    paths = []
    for length in lengths:
        assert length <= len(raw) - cursor
        paths.append(raw[cursor:cursor + length].decode())
        cursor += length
    assert len(raw) - cursor == U64(raw, 192)
    hosts = {}
    previous = None
    while cursor < len(raw):
        assert len(raw) - cursor >= 16
        left, right = U64(raw, cursor), U64(raw, cursor + 8)
        cursor += 16
        assert left <= len(raw) - cursor and right <= len(raw) - cursor - left
        name = raw[cursor:cursor + left].decode()
        target = raw[cursor + left:cursor + left + right].decode()
        assert name not in hosts and (previous is None or previous < name)
        hosts[name] = target
        previous = name
        cursor += left + right
    assert len(hosts) == U64(raw, 24)
    return dict(ok=True, value=dict(zip(("config", "known_hosts", "agent", "socket_parent"), paths),
        parent_stamp=[U64(raw, 112 + i * 8) for i in range(10)], hosts=hosts,
        policy=list(raw[80:112]), ssh_inode=[U64(raw, 64), U64(raw, 72)]), current_calls=calls)


class Pair:
    def __init__(self, gate, case, config, environment):
        self.gate, self.case = gate, case
        self.original = self.native = None
        self.loaded = False
        self.events = []
        self.original = Original(case / "original", gate.original, config, environment, gate.guard, gate.support)
        gate.fixture.PROCESS_ENVIRONMENT = dict(environment)
        try:
            self.native = gate.fixture.Fixture(case / "native", gate.native, config)
        except BaseException:
            self.original.close(True)
            raise
        gate.support.write(case / "native" / "COMMAND.json", dict(argv=self.native.process.args,
            cwd=str(case / "native"), environment=environment, pid=self.native.process.pid,
            original_exchange_seconds=60, original_cleanup_seconds=30))
        gate.guard.capture(case / "native" / "COMMAND.json")

    def call_native(self, slot, wire):
        code, body, header = self.native.call(slot, wire)
        for suffix in ("request", "response"):
            self.gate.guard.capture(self.native.folder / (str(self.native.ordinal) + "." + suffix + ".bin"))
        if slot in (1000, 1001):
            assert U64(header, 40) == U64(header, 48), "query lease leaked"
        return code, body, header

    def compare(self, command):
        operation = command["operation"]
        original = self.original.call(command)
        path = command.get("path", "").encode()
        number = {"load": 0, "verify": 1, "free": 2, "view": 3}[operation]
        wire = b"HPOPTQ01" + PACK(number, command.get("mode", 0), command.get("deadline_low", 0),
            command.get("deadline_high", 0), int(command.get("cancelled", False)), len(path), 0) + path
        code, raw, header = self.call_native(1000, wire)
        if operation == "free":
            assert code == 0 and not raw
            observed = dict(ok=True, value=None, current_calls=0)
        else:
            observed = decode_profile(code, raw, header, operation)
        record = dict(command=command, original=original, native=observed,
            native_counts=dict(query_enter=U64(header, 40), query_leave=U64(header, 48),
                effects=U64(header, 56), reads=U64(header, 64), bytes_read=U64(header, 72), current_calls=U64(header, 80)))
        self.events.append(record)
        evidence = self.case / ("comparison-" + str(len(self.events)) + ".json")
        self.gate.support.write(evidence, record)
        self.gate.guard.capture(evidence)
        assert observed == original, (str(self.case), command, original, observed)
        if operation == "load":
            self.loaded = original["ok"]
        if operation == "free":
            self.loaded = False
        self.gate.comparisons += 1
        return original

    def queries(self):
        policy = self.original.call(dict(operation="policy"))
        assert policy["ok"] and policy["current_calls"] == 0
        for operation in (3, 16):
            # These two original whole-runtime operations require an empty payload.
            wire = b"HRCFGQ01" + PACK(operation, 0)
            old_code, old, _ = self.call_native(11, wire)
            code, new, _ = self.call_native(1001, wire)
            assert (code, new) == (old_code, old), (operation, old_code, code)
            assert code == len(new) and code >= 32 and new[:8] == b"HRCFGM01" and U64(new, 8) == 0 and U64(new, 16) == 0, (operation, code, new[:128].hex())
            assert U64(new, 24) == len(new) - 32
            if operation == 3:
                assert len(new) == 64 and list(new[32:]) == policy["value"]["policy"], (new.hex(), policy)
                assert list(hashlib.sha256(bytes(policy["value"]["serialized"])).digest()) == policy["value"]["policy"]
            self.gate.query_comparisons += 1
        self.gate.support.write(self.case / "policy-reference.json", policy)
        self.gate.guard.capture(self.case / "policy-reference.json")

    def close(self, failed=False):
        errors = []
        for name, process in (("original", self.original), ("native", self.native)):
            if process is None:
                continue
            try:
                process.close(failed)
            except BaseException as error:
                errors.append((name, repr(error)))
        if self.native is not None:
            self.gate.support.write(self.case / "native" / "TERMINATION.json",
                dict(returncode=self.native.process.returncode, failed_cleanup=failed))
            self.gate.guard.tree(self.case / "native")
        assert not errors, errors

    def __enter__(self):
        return self

    def __exit__(self, kind, *_):
        self.close(kind is not None)


class Gate:
    def __init__(self, a, support, guard, fixture, native, original):
        self.a, self.support, self.guard, self.fixture = a, support, guard, fixture
        self.native, self.original = native, original
        self.cases = []
        self.comparisons = self.query_comparisons = 0
        self.final = []
        self.system_pins = {}
        self.system_links = {}
        for name in ("/usr/bin/ssh", "/bin/sh", "/usr/bin/false"):
            selected = Path(name)
            self.system_pins[name] = SHA(guard.capture(selected.resolve(strict=True)))
            for path in (selected, *selected.parents):
                if path.is_symlink():
                    self.system_links[str(path)] = (os.readlink(path), path.lstat())

    def inputs(self, name):
        case = self.a.output / "cases" / (str(len(self.cases)).zfill(4) + "-" + name)
        case.mkdir()
        root = case / "inputs"
        root.mkdir(mode=0o700)
        parent = root / "socket-parent"
        parent.mkdir(mode=0o700)
        config, known, profile = (root / n for n in ("ssh-config", "known-hosts", "profile.json"))
        agent = root / "agent.sock"
        raw_config = ("Host *\n HostName 127.0.0.1\n User tester\n Port 22\n HostKeyAlias main\n"
            " UserKnownHostsFile " + str(known) + "\n GlobalKnownHostsFile /dev/null\n BatchMode yes\n"
            " ConnectTimeout 8\n ControlMaster no\n ForwardAgent no\n StrictHostKeyChecking yes\n").encode()
        self.file(config, raw_config)
        self.file(known, b"# known hosts are an immutable byte input\n")
        spec = dict(schema="hepta-observation-ssh-pool/v1", allow_bounded_cached_authentication=True,
            ssh_config=str(config), ssh_config_sha256=SHA(config.read_bytes()),
            known_hosts=str(known), known_hosts_sha256=SHA(known.read_bytes()),
            ssh_sha256=self.system_pins["/usr/bin/ssh"], false_sha256=self.system_pins["/usr/bin/false"],
            shell_sha256=self.system_pins["/bin/sh"], agent_socket=str(agent), socket_parent=str(parent))
        runtime = dict(state_dir=str(root / "controller"), controller_workspace_roots=[str(root)],
            hosts={"main": dict(ssh_target="target-main", remote_state_dir=str(root / "remote")),
                   "A-2": dict(ssh_target="alias_2.example", remote_state_dir=str(root / "remote-two"))})
        environment = {"PATH": "/usr/bin:/bin", "HOME": str(root), "SSH_AUTH_SOCK": str(agent)}
        value = dict(name=name, case=case, root=root, config=config, known=known, profile=profile,
            agent=agent, parent=parent, spec=spec, runtime=runtime, environment=environment)
        self.cases.append(dict(name=name, path=str(case), passed=False))
        return value

    @staticmethod
    def file(path, raw, mode=0o600):
        path.write_bytes(raw)
        path.chmod(mode)

    def launch(self, v, raw=None, path=None):
        self.file(v["profile"], ENCODE(v["spec"]) if raw is None else raw)
        config = v["root"] / "runtime.json"
        self.file(config, ENCODE(v["runtime"]))
        before = inventory(v["root"])
        self.support.write(v["case"] / "INPUTS_BEFORE.json", before)
        self.guard.capture(v["case"] / "INPUTS_BEFORE.json")
        return Pair(self, v["case"], config, v["environment"]), path or str(v["profile"])

    def finish(self, v):
        current = inventory(v["root"])
        self.support.write(v["case"] / "INPUTS_AFTER.json", current)
        self.guard.capture(v["case"] / "INPUTS_AFTER.json")
        self.final.append((v["root"], current))
        self.cases[-1]["passed"] = True

    def negative(self, name, change=None, raw=None, expected_ok=False, path=None):
        v = self.inputs(name)
        if change:
            change(v)
        pair, selected = self.launch(v, raw(v) if callable(raw) else raw, path(v) if path else None)
        with pair:
            result = pair.compare(dict(operation="load", path=selected))
            assert result["ok"] is expected_ok, (name, result)
            if result["ok"]:
                pair.compare(dict(operation="view"))
                pair.compare(dict(operation="free"))
        self.finish(v)

    def verify(self, pair, mode, **kwargs):
        command = dict(operation="verify", mode=mode, deadline_low=0, deadline_high=0, cancelled=False)
        if mode != 1:
            command["deadline_low"] = time.monotonic_ns() + 3600 * 1_000_000_000
        command.update(kwargs)
        return pair.compare(command)

    def positive(self, name, change=None, check_queries=True):
        v = self.inputs(name)
        if change:
            change(v)
        pair, selected = self.launch(v)
        with pair:
            if check_queries:
                pair.queries()
            assert pair.compare(dict(operation="load", path=selected))["ok"]
            assert pair.compare(dict(operation="view"))["ok"]
            for mode in (1, 2, 3, 2, 1):
                assert self.verify(pair, mode)["ok"]
            for mode in (2, 3):
                assert not self.verify(pair, mode, cancelled=True)["ok"]
                assert not self.verify(pair, mode, deadline_low=0)["ok"]
                assert self.verify(pair, mode, deadline_low=1, deadline_high=1)["ok"]
            pair.compare(dict(operation="free"))
        self.finish(v)

    def mutation(self, name, field, kind):
        v = self.inputs(name)
        pair, selected = self.launch(v)
        with pair:
            assert pair.compare(dict(operation="load", path=selected))["ok"]
            path = v[field]
            before = inventory(v["root"])
            if kind == "bytes":
                raw = bytearray(path.read_bytes())
                raw[-1] ^= 1
                path.write_bytes(raw)
            elif kind == "truncate":
                path.write_bytes(path.read_bytes()[:-1])
            elif kind == "replace":
                temporary = path.with_name(path.name + ".replacement")
                self.file(temporary, path.read_bytes())
                os.replace(temporary, path)
            elif kind == "mode":
                path.chmod(0o640)
            elif kind == "hardlink":
                os.link(path, path.with_name(path.name + ".link"))
            elif kind == "symlink":
                kept = path.with_name(path.name + ".original")
                path.rename(kept)
                path.symlink_to(kept)
            elif kind == "missing":
                path.unlink()
            elif kind == "parent-mode":
                path.chmod(0o750)
            elif kind == "parent-replace":
                path.rename(path.with_name(path.name + ".original"))
                path.mkdir(mode=0o700)
            elif kind == "parent-membership":
                (path / "owned-child").mkdir()
            else:
                raise AssertionError(kind)
            after = inventory(v["root"])
            assert before != after
            self.support.write(v["case"] / "MUTATION.json", dict(field=field, kind=kind, before=before, after=after))
            self.guard.capture(v["case"] / "MUTATION.json")
            for mode in (1, 2, 3):
                result = self.verify(pair, mode)
                assert result["ok"] is (kind == "parent-membership"), (name, mode, result)
            # The immutable load view remains a retained borrow after rejection.
            assert pair.compare(dict(operation="view"))["ok"]
            pair.compare(dict(operation="free"))
        self.finish(v)

    def run(self):
        self.positive("complete-profile-all-original-methods")
        for size in (0, 1, 16383, 16384, 16385, 262144):
            def change(v, size=size):
                self.file(v["known"], bytes((i % 251 for i in range(size))))
                v["spec"]["known_hosts_sha256"] = SHA(v["known"].read_bytes())
            self.positive("complete-known-hosts-" + str(size), change, check_queries=False)
        def many(v):
            v["runtime"]["hosts"] = {("host-" + str(i).zfill(4)): dict(ssh_target="target_" + str(i),
                remote_state_dir=str(v["root"] / ("remote-" + str(i)))) for i in range(131)}
        self.positive("whole-installed-host-map-131", many)
        def native_declaration(v):
            # Config::load validates these administrator declarations; this case
            # neither opens the declared roles nor claims their execution.
            v["runtime"]["hosts"]["main"]["native_jobs"] = {
                key: dict(executable=str(v["root"] / "declared-native" / name), sha256="1" * 64)
                for key, name in (("entry", "hia-job-entry"), ("submit", "hia-job-submit"),
                    ("observation", "hia-job-observation"), ("cancel", "hia-job-cancel"), ("launcher", "hia-job-launch"))}
        self.positive("typed-native-job-config-declaration-only", native_declaration)
        self.positive("explicit-isolated-policy", lambda v: v["runtime"]["hosts"]["main"].update(
            execution_mode="isolated", allow_execute=True, allow_job_network=True,
            allowed_cwd_prefixes=[str(v["root"])], allowed_read_path_prefixes=[str(v["root"])],
            protected_argument_substrings=["dangerous\"\\\n\t"], denied_executables=["rm"]))
        for field, value in (("schema", "other"), ("allow_bounded_cached_authentication", False)):
            self.negative("explicit-opt-in-" + field, lambda v, f=field, x=value: v["spec"].__setitem__(f, x))
        for field in ("ssh_config", "known_hosts", "agent_socket", "socket_parent"):
            for i, value in enumerate(("relative", "/a/../b", "/a/./b", "/a b", "/a\n", "/a%", "/a~", "/a$", "/a`", "/a'", '/a"', "/a\\", "/" + "x" * 4096)):
                self.negative("absolute-" + field + "-" + str(i), lambda v, f=field, x=value: v["spec"].__setitem__(f, x))
        self.negative("actual-environment-absent", lambda v: v["environment"].pop("SSH_AUTH_SOCK"))
        self.negative("actual-environment-empty", lambda v: v["environment"].__setitem__("SSH_AUTH_SOCK", ""))
        self.negative("actual-environment-other", lambda v: v["environment"].__setitem__("SSH_AUTH_SOCK", str(v["root"] / "different")))
        for field in ("ssh_config_sha256", "known_hosts_sha256", "ssh_sha256", "shell_sha256", "false_sha256"):
            for label, value in (("mismatch", "0" * 64), ("uppercase", "A" * 64), ("short", "0" * 63), ("invalid", "g" * 64)):
                self.negative("pin-" + field + "-" + label, lambda v, f=field, x=value: v["spec"].__setitem__(f, x))
        for field in ("config", "known"):
            self.negative("load-missing-" + field, lambda v, f=field: v[f].unlink())
            self.negative("load-mode-" + field, lambda v, f=field: v[f].chmod(0o640))
            self.negative("load-hardlink-" + field, lambda v, f=field: os.link(v[f], v[f].with_name(f + ".other")))
        # Original fifteen forbidden SSH configuration lines, unchanged.
        rejected = ["Include /private/more", "Match exec /usr/bin/true", "ProxyJump main",
            "ProxyCommand /bin/true", "IdentityFile /private/key", "LocalCommand /bin/true",
            "UserKnownHostsFile /other/known_hosts", "GlobalKnownHostsFile /etc/ssh/ssh_known_hosts",
            "ForwardAgent yes", "StrictHostKeyChecking no", "Host !main", "Host hepta-*", "User ${USER}",
            "Hostname `command`", 'User "quoted"']
        original_tests = self.guard.capture(self.a.runtime / "src/mcp/runtime/ssh_observation_profile_tests.rs").decode()
        for line in rejected:
            assert json.dumps(line, ensure_ascii=False) in original_tests
        for i, line in enumerate(rejected + ["Port 0", "ConnectTimeout 61", "ControlMaster other", "User a b", "BatchMode no", "Hostname", "HostName="]):
            def change(v, line=line):
                self.file(v["config"], v["config"].read_bytes() + line.encode() + b"\n")
                v["spec"]["ssh_config_sha256"] = SHA(v["config"].read_bytes())
            self.negative("config-original-syntax-" + str(i), change)
        def invalid_utf8(v):
            self.file(v["config"], b"Host *\n\xff")
            v["spec"]["ssh_config_sha256"] = SHA(v["config"].read_bytes())
        self.negative("config-invalid-utf8", invalid_utf8)
        # The complete original valid_name explicitly accepts '@'. Keep that
        # accepted case and use ':' for the distinct original rejection.
        self.positive("literal-alias-user-at-host-accepted", lambda v: v["runtime"]["hosts"]["main"].update(ssh_target="user@host"))
        self.negative("literal-alias-required", lambda v: v["runtime"]["hosts"]["main"].update(ssh_target="host:22"))
        self.negative("private-parent-mode", lambda v: v["parent"].chmod(0o750))
        self.negative("private-parent-missing", lambda v: v["parent"].rmdir())
        for field in ("profile", "config", "known"):
            for kind in ("bytes", "truncate", "replace", "mode", "hardlink", "symlink", "missing"):
                self.mutation("verify-" + field + "-" + kind, field, kind)
        for kind in ("parent-mode", "parent-replace", "parent-membership"):
            self.mutation("verify-" + kind, "parent", kind)
        # Actual full Profile parsing, not an independently synthesized Specification result.
        for i, raw in enumerate((b"", b"null", b"[]", b"{}", b'{"schema":false}', b'{"unknown":0}',
                                b'{"schema":"x","schema":"y"}', b"\xff", b"{\n")):
            self.negative("specification-full-profile-" + str(i), raw=raw)
        for key in ("schema", "unknown"):
            prefix = ('{"' + key + '":"').encode()
            raw = prefix + b"\x7f" * (262144 - len(prefix) - 2) + b'"}'
            assert len(raw) == 262144
            self.negative("complete-256KiB-DEL-" + key, raw=raw)
        # Two simultaneously wrong inputs must retain the original first failure.
        self.negative("order-schema-before-absolute-and-env", lambda v: (
            v["spec"].update(schema="wrong", ssh_config="relative"), v["environment"].pop("SSH_AUTH_SOCK")))
        self.negative("order-env-before-config-open", lambda v: (
            v["environment"].pop("SSH_AUTH_SOCK"), v["config"].unlink()))
        self.negative("order-config-pin-before-known-open", lambda v: (
            v["spec"].update(ssh_config_sha256="0" * 64), v["known"].unlink()))
        self.negative("order-hosts-before-private-parent", lambda v: (
            v["runtime"]["hosts"]["main"].update(ssh_target="host:22"), v["parent"].chmod(0o750)))
        assert len(self.cases) > 150
        for root, expected in self.final:
            assert inventory(root) == expected, root
        for name, (target, before) in self.system_links.items():
            path = Path(name)
            after = path.lstat()
            assert os.readlink(path) == target
            assert all(getattr(before, key) == getattr(after, key) for key in
                ("st_dev", "st_ino", "st_mode", "st_nlink", "st_mtime_ns", "st_ctime_ns"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "fixture", "original", "support", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    a = parser.parse_args()
    for name in ("runtime", "fixture", "original", "support"):
        setattr(a, name, getattr(a, name).resolve(strict=True))
    a.output = a.output.absolute()
    a.output.mkdir(mode=0o700)
    (a.output / "cases").mkdir()
    os.umask(0o022)
    raw = a.support.read_bytes()
    assert SHA(raw) == SUPPORT
    support = ModuleType("pool_profile_full_behavior_custody")
    support.__file__ = str(a.support)
    exec(compile(raw, str(a.support), "exec", dont_inherit=True), support.__dict__)
    guard = support.Guard()
    started = time.monotonic()
    result = dict(schema="hepta.runtime.pool-profile-complete-native-behavior.v1", status="FAIL",
        public_pool_qualified=False, actual_all_public_query_consumers_serialized=False,
        agent_lookup_qualified=False, core_queue_lifecycle_qualified=False)
    gate = None
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(a.support)
        guard.capture(Path(__file__))
        guard.capture(Path(sys.executable).resolve(strict=True))
        native_report = admit(a.fixture / "RESULT.json", FIXTURE_REPORT, guard)
        assert native_report["additional_current_config_members"] == 17
        configuration_raw = guard.capture(a.fixture / "CURRENT_CONFIGURATION.json", native_report["current_configuration"])
        configuration = json.loads(configuration_raw)
        assert configuration["complete_config_members"] == len(configuration["members"]) == 17
        assert configuration["source_differences"] == ["json", "validation", "identity"]
        assert configuration["old_configuration_behavior_claimed"] is False
        original_report = admit(a.original / "RESULT.json", ORIGINAL_REPORT, guard)
        native = Path(native_report["executable"])
        original = Path(original_report["binary"]["path"])
        guard.capture(native, native_report["executable_identity"])
        guard.capture(original, {k: original_report["binary"][k] for k in ("bytes", "sha256")})
        fixture, fixture_proof = selected_fixture(a.runtime, guard, support, a.output, native_report["inputs"])
        gate = Gate(a, support, guard, fixture, native, original)
        gate.run()
        support.write(a.output / "CASES.json", gate.cases)
        guard.capture(a.output / "CASES.json")
        guard.recheck()
        assert all(row["passed"] is True for row in gate.cases)
        result.update(status="PASS", complete_original_profile_behavior=True,
            actual_installed_engine_queries=True, complete_current_configuration_members=17,
            current_configuration=support.pin(configuration_raw), old_configuration_behavior_claimed=False,
            current_comparisons=gate.comparisons,
            query_comparisons=gate.query_comparisons, cases=gate.cases, fixture_transport=fixture_proof,
            native_report=dict(path=str(a.fixture / "RESULT.json"), sha256=FIXTURE_REPORT),
            original_report=dict(path=str(a.original / "RESULT.json"), sha256=ORIGINAL_REPORT),
            original_all_methods=["Profile::load", "Profile::verify_files", "Profile::verify_files_checked", "Profile::verify_boundaries"],
            original_current_calls_exact=True, complete_diagnostics_exact=True,
            source_and_evidence=guard.identities(), all_inputs_terminal_reread=True,
            engine_serial_scope="all old/new calls executed synchronously on the sole installed fixture owner thread",
            query_capability_cross_consumer_lease_required=True, ambient_environment_source="actual child process initial envp")
    except BaseException:
        result["traceback"] = traceback.format_exc()
        if gate is not None:
            result.update(cases=gate.cases, current_comparisons=gate.comparisons, query_comparisons=gate.query_comparisons)
        raise
    finally:
        result["elapsed_seconds"] = time.monotonic() - started
        support.write(a.output / "RESULT.json", result)
        print(json.dumps(dict(status=result["status"], cases=len(result.get("cases", [])),
            comparisons=result.get("current_comparisons", 0), queries=result.get("query_comparisons", 0),
            elapsed=result["elapsed_seconds"])), flush=True)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
