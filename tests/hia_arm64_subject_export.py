#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Export the fixed portable ARM subjects from actual ordinary six-owner MCP.

The two producer qualifications each use the existing 180/3 process owner.
Only successful original terminals and the unchanged 22-subject consumer can
publish a bundle. This producer never links, loads or executes target code and
does not select a machine-proof profile. Native host components are prepared
by the existing current-cold builders, with their original separate limits.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from hashlib import sha1, sha256
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import pwd
import re
import shlex
import stat
import subprocess
import sys
import tempfile
from threading import Lock
import time
import traceback


DRIVER = "tests/hia_arm64_subject_export.py"
SUPPORT = "tests/hia_native_helper_mcp_integration.py"
COMMON = "tests/hia_complete_pipeline_mcp_integration.py"
HEPTA_SOURCES = frozenset({
    "2135f4db66a556ada97772935cb3075f4bfb8227",
    "43f93b153cf2342e11b0e041eac1078a9b9d2107",
    "bc2d5b987a10075e98cf156ad229f16d6574cf72",
    "bd9bf30047abc05bb349a21d9fe914924d36a95f",
    "69ba20ce81f3145cccdcd785db3cbc18cae9a64c",
    "616daa53ec42f0e155ece0bd0d0af9f102ffdbbc",
    "b9319740f37d115735655490a5f3a89a5132cd19",
    "0605017aae16820ec4dbb1a948b3d87914a5bd5f",
    "17e0d51314f9ba3a1d683da856b62f93ac77fad4",
    "a84635314c9b3514eb50dab9bb1456e569083fcc",
    "05aea4bc5e81484af7bfc4d7fd2d063151e310ac",
    "648fb23d1fb412ea5c520d1db1604c230961d09f",
    "1419c7764ec2dbcb469ed55aa0055104289b3b2a",
    "67bd311e8a30f0a5979d03a438b740931a8f4c10",
    "e271a4c6190bb50e8fc072303a56ba2090f61fbc",
    "3ddbff7718f24c51c1a7e6d506d8ba01b6b6880f",
    "6062ee0fff7d8d53db0021c006360c89d2f9debc",
    "2d69147fba56a459417a461ac4fb9e2bdcd40bf3",
    "e3ff51605c1bb3cdfce11f734d9b73096b1fa20b",
    "efbeb39027b18b8ac28270306b69e5f94f89b881",
    "f066ca67032d79335116abbe2d049a420a5e37f8",
    "7404591ae8cbc57ea5bbdc1e36bd3aca1ff4a631",
    "33b52a51611db690e2693d859ec829313391d093",
    "8ca044b89c74940a01f1d90cbb596bc2f302e01b",
    "4d0d1523979203aec9e073302ca46d5bcdb7c10b",
    "6d57bde0b8b8346b124e2650b9cf210205c973f1",
    "d7618dafbc7d1b4e132bc8c53f0c44967fd70195",
    "1c85f6154f774ded300f8bdedad584b4d26944ae",
    "7f157455a5de6775fee9a9decb638f284bc83958",
    "a9f94bafdc63e455cbf3b521e4bfc84aaa417e0c",
    "4b1ab3c564d0c381e039f569f9769f1a9d11a879",
    "82624c4070a947982595e49b49d1a428675f6dd0",
    "cd85c33a962808363a094ab2e7e6b353e2db8b6d",
    "03cb33b5ed079fc55fe0238a878557bfc2c5793f",
    "b0a7ad3ff2c01f1f68e4b03461c470bca355343b",
    "c55348220e0195db2ba6c14cf171e3a92dbe392d",
    "d94d3978bdfc7f20b91c9731b7a57807fd0179bd",
    "c38d04c806e0992004935bbf7930d866e59a5a29",
    "bab5c68ac9f0a9028af9514db814b8c990714523",
    "28fbeefbeabd0f382b783385af986b789f27f6eb",
    "a33006713421152ae794f4421c713bb267a38c68",
    "85274f6b439d49bb266f4c334a414f9146f9eaf9",
    "2c709ca06a1bacae6aaf836644401a57364edd10",
    "a6376a4835bfa6d41e945288f666940a3f11bdb7",
    "b190976c89de8ff552c8b501d6d7f032986f2e23",
    "acf6643bf5a0ee1e8c29ef5d41f56341f8983228",
    "050e9f98ee0e1e2bc7b305c6271bbffcd920a1d8",
    "9738df89098e57a3a5833ec0d72509064bab4322",
    "0c6f2f9e990d9eeb09ce63ac1ad6bcbb2e24cdeb",
    "d2501bc2e0ae7948bd628da2cdd15a4f3c147dc6",
    "0dacf6c7e94c02b4bec7085b8bb893ea6aa9870b",
})
PROFILE = "hepta.hia.program.arm64-scalar-hia-lowering-object.v3"
SUBJECTS_SCHEMA = "hepta.hia.arm64-six-owner-platform-subjects.v1"
REQUEST_SCHEMA = "hepta.runtime.arm64-six-owner-producer-request.v1"
CAPTURE_SCHEMA = "hepta.runtime.arm64-six-owner-producer-capture.v1"
SUMMARY_SCHEMA = "hepta.audit.six-owner-platform-producer.v1"
GITHUB_ENVIRONMENT = "github-disposable-ssh-v1"
EXISTING_DEV_ENVIRONMENT = "existing-dev-ssh-v1"
QUALIFICATION_SECONDS = 180
CLEANUP_SECONDS = 3
CONTEXT_WALL_MS = 60000
WORKER_WALL_SECONDS = 120
WORKER_MEMORY_BYTES = 1073741824
LANES = 3
OBSERVATION_POOL = "bounded-job-pool"
MAX_FILE = 8 << 20
PIN_FIELDS = {"worker_sha256", "backend_sha256", "catalog_sha256"}
REQUEST_FIELDS = {"schema", "tool", "arguments", "profile_sha256", "catalog_sha256", "request_sha256"}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def selected_hepta_source(value):
    """Select an explicit reviewed source pair; this grants no old qualification."""
    require(type(value) is str and value in HEPTA_SOURCES,
            "an exact reviewed Hepta source pairing is required")
    return value


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def wire(value):
    return encoded(value) + b"\n"


def digest(raw):
    return sha256(raw).hexdigest()


def document(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key in original evidence")
            result[key] = value
        return result
    def constant(_value):
        raise RuntimeError("nonfinite JSON in original evidence")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def stamp(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_nlink,
            value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def read_original(path, *, limit=MAX_FILE, empty=False, single_link=True):
    """Read one original without following a link or accepting changing custody."""
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "original input must be a canonical nonsymlink path: " + str(path))
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
            and (not single_link or before.st_nlink == 1) and not before.st_mode & 0o022
            and (0 if empty else 1) <= before.st_size <= limit,
            "original input must be an owned bounded ordinary file: " + str(path))
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stamp(os.fstat(descriptor)) == stamp(before), "original changed before read")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read(before.st_size + 1)
        require(len(raw) == before.st_size and stamp(os.fstat(descriptor)) == stamp(before)
                and stamp(path.lstat()) == stamp(before), "original changed during read")
    finally:
        os.close(descriptor)
    return raw


def runtime_binary_digest(path):
    # Build outputs may have ordinary hard-link aliases. They are not portable
    # evidence files: bind the selected executable's complete bytes and stable
    # metadata, including its link count, without manufacturing another copy.
    return digest(read_original(path, limit=512 << 20, single_link=False))


def create_file(path, raw):
    require(type(raw) is bytes, "retained evidence must be original bytes")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


class ProducerProgress:
    """Bounded phase observations survive an original-owner timeout.

    Records contain only closed phase names, fixed fixture identifiers and
    elapsed time. They never carry requests, configuration, results or authority.
    """

    MAX_EVENTS = 128
    MAX_BYTES = 64 << 10
    STAGES = frozenset({
        "target_started", "source_verified", "owners_verified", "lane_started",
        "discovery_complete", "fixture_started", "context_created", "source_uploaded",
        "candidate_imported", "core_admitted", "object_emitted", "readback_complete",
        "business_workers_retained", "fixture_complete", "lane_complete",
        "terminal_inventory_started", "terminal_inventory_complete",
        "complete_source_check_started", "complete_source_check_complete",
        "import_source_check_started", "import_source_check_complete",
        "original_inputs_check_started", "original_inputs_check_complete",
        "source_rechecked", "target_complete",
    })

    def __init__(self, path, target):
        require(target in ("arm64-apple-macos13", "aarch64-linux-android"),
                "closed progress target required")
        self.path, self.target = path, target
        self.started = time.monotonic_ns()
        self.events = self.bytes = 0
        self.lock = Lock()
        create_file(path, b"")

    def record(self, stage, *, lane=None, fixture=None):
        require(type(stage) is str and stage in self.STAGES
                and (lane is None or type(lane) is int and 0 <= lane < LANES)
                and (fixture is None or type(fixture) is str
                     and re.fullmatch("[A-Za-z_][A-Za-z0-9_]{0,63}", fixture)),
                "closed progress phase, lane and fixture identifiers required")
        with self.lock:
            require(self.events < self.MAX_EVENTS, "producer progress event bound exceeded")
            row = {"schema": "hepta.runtime.arm64-producer-progress.v1",
                   "target": self.target, "stage": stage, "sequence": self.events + 1,
                   "elapsed_ns": str(time.monotonic_ns() - self.started)}
            if lane is not None:
                row["lane"] = lane
            if fixture is not None:
                row["fixture"] = fixture
            raw = wire(row)
            require(self.bytes + len(raw) <= self.MAX_BYTES, "producer progress byte bound exceeded")
            descriptor = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
            with os.fdopen(descriptor, "ab", buffering=0) as stream:
                info = os.fstat(stream.fileno())
                require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                        and info.st_nlink == 1 and info.st_size == self.bytes,
                        "producer progress file changed")
                require(stream.write(raw) == len(raw), "producer progress write incomplete")
            self.events += 1
            self.bytes += len(raw)


class ProducerTiming:
    """Best-effort caller observations, never a Worker or qualification clock.

    A missing end remains unknown. Saturation or unsafe output stops only this
    observer; it never retries a call, changes its result, or resets a deadline.
    Only fixed labels are serialized, never arguments, responses or exceptions.
    """

    SCHEMA = "hepta.runtime.arm64-producer-timing.v1"
    MAX_EVENTS = 4096
    MAX_BYTES = 768 << 10
    SCOPES = frozenset({"transport_open", "transport_close", "discovery", "tool", "rpc"})
    TOOLS = frozenset({"none", "other", "initialize", "tools/list", "hia_describe",
        "hia_read", "hia_artifact", "hia_context", "hia_candidate", "hia_verify", "hia_emit",
        "process_status", "process_read", "process_observe_hia"})
    STATUSES = frozenset({"completed", "accepted", "rejected", "unknown", "succeeded",
                         "failed", "running", "queued", "cancelled", "not_applicable"})

    def __init__(self, path, target, started, deadline_ns, *, clock=None):
        self.path, self.target = Path(path), target
        self.started, self.deadline_ns = started, deadline_ns
        self.clock = time.monotonic_ns if clock is None else clock
        self.events = self.bytes = self.calls = 0
        self.lock = Lock()
        self.enabled = False
        try:
            require(target in ("arm64-apple-macos13", "aarch64-linux-android")
                    and type(started) is int and started >= 0
                    and (deadline_ns is None or type(deadline_ns) is int), "timing identity")
            create_file(self.path, b"")
            self.identity = stamp(self.path.lstat())[:5]
            self.enabled = True
        except Exception:
            # The separate diagnostic can be absent; original product guards
            # and original failures remain authoritative.
            pass

    @classmethod
    def tool(cls, value):
        return value if type(value) is str and value in cls.TOOLS else "other"

    @classmethod
    def status(cls, value, scope):
        if scope not in ("tool", "rpc"):
            return "not_applicable"
        if type(value) is dict:
            if value.get("isError") is True:
                return "unknown"
            if type(value.get("structuredContent")) is dict:
                value = value["structuredContent"]
            status = value.get("status", value.get("state"))
            if type(status) is str and status in cls.STATUSES:
                return status
        # Text-only, absent, malformed or future envelopes are not interpreted.
        return "unknown"

    def _row(self, event, now, **fields):
        elapsed = now - self.started
        require(type(now) is int and 0 <= elapsed < 1 << 64, "timing clock")
        return {"schema": self.SCHEMA, "target": self.target, "sequence": self.events + 1,
                "event": event, "elapsed_ns": str(elapsed), **fields}

    def _write(self, row):
        raw = wire(row)
        require(self.events < self.MAX_EVENTS and self.bytes + len(raw) <= self.MAX_BYTES,
                "timing bound")
        before = self.path.lstat()
        require(stamp(before)[:5] == self.identity and stat.S_ISREG(before.st_mode)
                and before.st_uid == os.geteuid() and before.st_nlink == 1
                and not before.st_mode & 0o022 and before.st_size == self.bytes,
                "timing output changed")
        descriptor = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW |
                              os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            require(stamp(os.fstat(descriptor)) == stamp(before), "timing output changed before write")
            require(os.write(descriptor, raw) == len(raw), "timing write incomplete")
        finally:
            os.close(descriptor)
        self.events += 1
        self.bytes += len(raw)

    def _append(self, row):
        # Reserve a complete stop marker so finite saturation is visible even
        # when the original owner later kills the producer.
        if self.events >= self.MAX_EVENTS - 1 or self.bytes + len(wire(row)) + 512 > self.MAX_BYTES:
            reason = "event_bound" if self.events >= self.MAX_EVENTS - 1 else "byte_bound"
            self._write({key: row[key] for key in ("schema", "target", "sequence", "elapsed_ns")} |
                        {"event": "stopped", "reason": reason})
            self.enabled = False
            return False
        self._write(row)
        return True

    def begin(self, scope, tool, lane, parent):
        if not self.enabled:
            return None
        try:
            with self.lock:
                if not self.enabled:
                    return None
                require(scope in self.SCOPES and type(lane) is int and 0 <= lane < LANES
                        and type(parent) is int and 0 <= parent <= self.calls, "timing scope")
                now = self.clock()
                self.calls += 1
                fields = {"call": self.calls, "parent": parent, "scope": scope,
                          "tool": self.tool(tool), "lane": lane}
                if self._append(self._row("start", now, **fields)):
                    return fields, now
        except Exception:
            self.enabled = False
        return None

    def end(self, token, *, value=None, error=None):
        if token is None or not self.enabled:
            return
        try:
            with self.lock:
                if not self.enabled:
                    return
                fields, start = token
                now = self.clock()
                require(type(now) is int and 0 <= now - start < 1 << 64, "timing duration")
                state = ("unknown" if self.deadline_ns is None else
                         "before" if now < self.deadline_ns else "at_or_after")
                self._append(self._row("return" if error is None else "raise", now, **fields,
                    duration_ns=str(now - start), deadline_state=state,
                    status=self.status(value, fields["scope"]) if error is None else "unknown",
                    error="none" if error is None else "timeout" if isinstance(error, TimeoutError) else "exception"))
        except Exception:
            self.enabled = False


def observed_transport(base, timing, lane):
    """Observe exact inherited invocations; preserve parameters and exception identity."""
    class ObservedTransport(base):
        def _observed(self, scope, tool, method, *args, **kwargs):
            parent = getattr(self, "_producer_timing_parent", 0)
            token = timing.begin(scope, tool, lane, parent)
            self._producer_timing_parent = parent if token is None else token[0]["call"]
            try:
                result = method(*args, **kwargs)
            except BaseException as error:
                timing.end(token, error=error)
                raise
            else:
                timing.end(token, value=result)
                return result
            finally:
                self._producer_timing_parent = parent

        def __init__(self, *args, **kwargs):
            self._observed("transport_open", "none", super().__init__, *args, **kwargs)

        def rpc(self, method, params, *, deadline=None):
            tool = (params.get("name") if method == "tools/call" and type(params) is dict else method)
            return self._observed("rpc", tool, super().rpc, method, params, deadline=deadline)

        def call(self, tool, arguments):
            return self._observed("tool", tool, super().call, tool, arguments)

        def list_tools(self):
            return self._observed("discovery", "none", super().list_tools)

        def close(self):
            return self._observed("transport_close", "none", super().close)

    return ObservedTransport


def put_bundle(root, name, raw):
    parts = PurePosixPath(name).parts
    require(parts and name == "/".join(parts) and not name.startswith("/")
            and all(re.fullmatch("[A-Za-z0-9_.-]+", part) and part not in (".", "..")
                    for part in parts) and type(raw) is bytes and 0 < len(raw) <= MAX_FILE,
            "closed bounded portable file required")
    parent = root
    for part in parts[:-1]:
        parent = parent / part
        parent.mkdir(mode=0o700, exist_ok=True)
        item = parent.lstat()
        require(stat.S_ISDIR(item.st_mode) and item.st_uid == os.geteuid()
                and not item.st_mode & 0o022, "portable directory custody changed")
    create_file(root / name, raw)
    return {"path": name, "bytes": len(raw), "sha256": digest(raw)}


def existing_ref(root, name, raw):
    require(read_original(root / name) == raw, "fixed portable input bytes changed")
    return {"path": name, "bytes": len(raw), "sha256": digest(raw)}


def retain_canonical(root, raw):
    """Reuse equal actual readback bytes across targets without copying a subject."""
    name = "canonical/" + digest(raw) + ".core.json"
    if (root / name).exists():
        return existing_ref(root, name, raw)
    return put_bundle(root, name, raw)


def load_reviewed_support(runtime_source, expected):
    """Load only exact tracked helper bytes, without using a bytecode cache."""
    require(re.fullmatch("[0-9a-f]{40}", expected) is not None, "complete Runtime commit required")
    actual = subprocess.check_output(["git", "--no-replace-objects", "-C", str(runtime_source),
        "rev-parse", "HEAD"], text=True, timeout=10).strip()
    require(actual == expected and Path(__file__).resolve() == runtime_source / DRIVER,
            "producer must be the selected exact-head Runtime driver")
    admitted = {}
    for name in (DRIVER, SUPPORT, COMMON):
        raw = read_original(runtime_source / name)
        blob = sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        entry = subprocess.check_output(["git", "--no-replace-objects", "-C", str(runtime_source),
            "ls-tree", "-z", "HEAD", "--", name], timeout=10)
        require(entry in {(mode + " blob " + blob + "\t" + name + "\0").encode()
                          for mode in ("100644", "100755")}, "producer source differs from Git: " + name)
        admitted[name] = raw
    modules = []
    for name, module_name in ((SUPPORT, "hia_arm_subject_support"), (COMMON, "hia_arm_subject_common")):
        path = runtime_source / name
        module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(module_name, path))
        exec(compile(admitted[name], str(path), "exec"), module.__dict__)
        modules.append(module)
    return (*modules, {name: digest(raw) for name, raw in admitted.items()})


def full_source_manifest(root, expected):
    """Hash every tracked file and compare actual bytes and modes to the full tree."""
    actual = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
        "rev-parse", "HEAD"], text=True, timeout=10).strip()
    require(actual == expected and re.fullmatch("[0-9a-f]{40}", expected),
            "complete producer source commit differs")
    entries = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
        "ls-tree", "-r", "-z", "HEAD"], timeout=10)
    records = {}
    for entry in entries.split(b"\0"):
        if not entry:
            continue
        metadata, raw_name = entry.split(b"\t", 1)
        mode, kind, blob = metadata.decode("ascii").split(" ")
        name = raw_name.decode("utf-8")
        parts = PurePosixPath(name).parts
        require(kind == "blob" and mode in ("100644", "100755") and name == "/".join(parts)
                and not name.startswith("/") and all(part not in (".", "..") for part in parts)
                and name not in records, "source tree contains a nonordinary or repeated member")
        raw = read_original(root / name, empty=True)
        actual_mode = "100755" if (root / name).stat().st_mode & 0o111 else "100644"
        actual_blob = sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        require(actual_mode == mode and actual_blob == blob, "actual source differs from Git: " + name)
        records[name] = {"mode": mode, "size": len(raw), "sha256": digest(raw), "git_blob": blob}
    require(1 <= len(records) <= 10000, "full source map denominator exceeds consumer limits")
    tree = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
        "rev-parse", "HEAD^{tree}"], text=True, timeout=10).strip()
    return {"commit": actual, "tree": tree, "files": len(records),
            "bytes": sum(row["size"] for row in records.values())}, records


def inspect_preparation(support, path, expected_sha256):
    raw = read_original(path)
    require(digest(raw) == expected_sha256, "original six-owner preparation changed")
    prepared = document(raw)
    require(prepared.get("schema") == "hepta.runtime.arm64-native-owner-preparation.v3"
            and prepared.get("status") == "PASS" and prepared.get("owner_profile") == PROFILE,
            "original public six-owner preparation required")
    observed = support.inspect_native_json_core_arm64_owner_components(path.parent,
        core_directory=Path(prepared["core_directory"]), base_directory=Path(prepared["base_directory"]),
        compiler_sha256=prepared["compiler_sha256"], cold_report_sha256=prepared["cold_report_sha256"],
        cold_profile=prepared["cold_profile"], source_manifest=prepared["source_manifest"],
        source_inputs=prepared["source_inputs"])
    require(all(prepared[key] == value for key, value in observed.items()),
            "an original six-owner image, manifest, source or build receipt changed")
    return prepared


def runtime_configuration(*, hepta, runtime_source, output, private, inputs, ssh_target, pins,
                          selection, operator_fields, python, ssh_config_file=None):
    config = {"state_dir": str(private / "controller-state"), "controller_workspace_roots": [str(output)],
        "hosts": {"loopback": {"execution_mode": "operator", "ssh_target": ssh_target, "platform": "linux",
            "remote_state_dir": str(private / "owner-state"), "allow_execute": True, "allow_write": True,
            "allow_job_network": True, "allow_detached_fallback": False,
            "allowed_read_path_prefixes": [str(hepta), str(runtime_source), str(output), str(private),
                                            str(Path(python).parent), "/usr/bin"],
            "allowed_write_path_prefixes": [str(private), str(output)]}},
        "hia_worker": {"host": "loopback", "python_executable": str(python),
            "working_directory": str(hepta), "state_root": str(private / "worker-state"),
            "artifact_roots": [str(inputs)], **pins, **operator_fields,
            "hosted_scalar_object_profile": selection["profile"],
            "timeout_seconds": WORKER_WALL_SECONDS, "memory_max_bytes": WORKER_MEMORY_BYTES}}
    if ssh_config_file is not None:
        config["hosts"]["loopback"]["ssh_config_file"] = str(ssh_config_file)
    return config


class ExistingSSHConfig:
    """Capture the existing Runtime private-SSH contract before any SSH probe.

    The operator supplies one existing configuration directory. This selector
    never creates authentication, learns a host key, starts a daemon or changes
    ambient SSH files. Its closed policy is the one already accepted by
    src/mcp/runtime/ssh_private_config.rs.
    """

    LIMIT = 16 << 10
    FIXED = {
        "host": "*", "hostname": "127.0.0.1", "identitiesonly": "yes",
        "identityagent": "none", "batchmode": "yes", "stricthostkeychecking": "yes",
        "globalknownhostsfile": "/dev/null", "updatehostkeys": "no", "checkhostip": "no",
        "controlmaster": "no", "controlpath": "none", "canonicalizehostname": "no",
        "permitlocalcommand": "no", "remotecommand": "none", "forwardagent": "no",
        "forwardx11": "no", "addkeystoagent": "no", "tunnel": "no",
        "passwordauthentication": "no", "kbdinteractiveauthentication": "no",
        "connecttimeout": "8", "requesttty": "no", "clearallforwardings": "yes",
    }

    @staticmethod
    def physical(value):
        return tuple(getattr(value, name) for name in (
            "st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
            "st_size", "st_mtime_ns", "st_ctime_ns"))

    @classmethod
    def file(cls, path):
        before = path.lstat()
        require(stat.S_IMODE(before.st_mode) == 0o600,
                "explicit SSH input must have mode 0600")
        raw = read_original(path, limit=cls.LIMIT)
        require(cls.physical(before) == cls.physical(path.lstat()),
                "explicit SSH input changed during capture")
        return raw, {"path": str(path), "bytes": len(raw), "sha256": digest(raw),
                     "physical": list(cls.physical(before))}

    @staticmethod
    def directory(path):
        require(path.is_absolute() and path.resolve(strict=True) == path,
                "explicit SSH directory must be canonical")
        item = path.lstat()
        require(stat.S_ISDIR(item.st_mode) and item.st_uid == os.geteuid()
                and stat.S_IMODE(item.st_mode) == 0o700,
                "explicit SSH directory must be private and owned")
        return {"path": str(path), "physical": list(ExistingSSHConfig.physical(item))}

    def __init__(self, path, target):
        self.path = Path(path)
        require(self.path.is_absolute() and self.path.resolve(strict=True) == self.path,
                "explicit SSH config must be a canonical absolute path")
        self.parent = self.directory(self.path.parent)
        raw, config = self.file(self.path)
        fields = {}
        for line in raw.decode("utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            require(not any(ord(char) < 32 and char != "\t" or ord(char) in (96, 127)
                            or char in "'\"\\%$=#" for char in line),
                    "unsupported explicit SSH config syntax")
            pair = line.split()
            require(len(pair) == 2, "explicit SSH config requires one fixed value")
            name, value = pair[0].lower(), pair[1]
            require(name not in fields and (fields or (name, value) == ("host", "*")),
                    "explicit SSH config requires one initial Host scope and no duplicates")
            fields[name] = value
        require(set(fields) == set(self.FIXED) | {"user", "port", "identityfile", "userknownhostsfile"}
                and all(fields[name] == value for name, value in self.FIXED.items()),
                "unsupported explicit SSH fixed policy")
        user, port = fields["user"], fields["port"]
        require(user == pwd.getpwuid(os.geteuid()).pw_name and user != "root"
                and re.fullmatch(r"[A-Za-z0-9_-]+", user)
                and re.fullmatch(r"[1-9][0-9]{0,4}", port)
                and 1023 < int(port) <= 65535
                and target == "ssh://" + user + "@127.0.0.1:" + port,
                "explicit SSH config must select the current canonical high-port endpoint")
        identity, known = (Path(fields[name]) for name in ("identityfile", "userknownhostsfile"))
        require(len({identity, known, self.path}) == 3
                and all(path.is_absolute() and path.parent == self.path.parent
                        and path.resolve(strict=True) == path for path in (identity, known)),
                "explicit SSH inputs must be distinct canonical files in one private directory")
        identity_bytes, identity_row = self.file(identity)
        del identity_bytes
        hosts, known_row = self.file(known)
        host_fields = hosts.decode("utf-8").split()
        require(len(host_fields) == 3 and host_fields[0] == "[127.0.0.1]:" + port
                and host_fields[1] == "ssh-ed25519"
                and re.fullmatch(r"[A-Za-z0-9+/=]+", host_fields[2]),
                "explicit SSH known-hosts must bind exactly the selected Ed25519 endpoint")
        self.target = target
        self.files = (config, identity_row, known_row)
        self.check()

    def check(self):
        require(self.directory(self.path.parent) == self.parent,
                "explicit SSH input directory changed")
        for original in self.files:
            raw, current = self.file(Path(original["path"]))
            del raw
            require(current == original, "explicit SSH input changed after selection")
        require(self.directory(self.path.parent) == self.parent,
                "explicit SSH input directory changed")

    def evidence(self):
        self.check()
        return {"schema": "hepta.audit.existing-dev-explicit-ssh-inputs.v1",
                "target": self.target, "config": str(self.path),
                "directory": deepcopy(self.parent), "files": deepcopy(list(self.files)),
                "authentication_created": False, "system_configuration_changed": False}


def existing_dev_ssh(support, private, output, environment, *, target, ssh_config_file=None):
    """Add only the explicitly selected -F input to the original observer."""
    if ssh_config_file is None:
        return support.ExistingDevSSH(private, output, environment, target=target)
    inputs = ExistingSSHConfig(ssh_config_file, target)

    class ConfiguredExistingDevSSH(support.ExistingDevSSH):
        def argv(self, *, describe=False):
            inputs.check()
            original = super().argv(describe=describe)
            require(original[0] == "/usr/bin/ssh",
                    "explicit SSH selection requires the original system client")
            return [original[0], "-F", str(inputs.path), *original[1:]]

        def check_selection(self, *, observe_policy=True):
            inputs.check()
            super().check_selection(observe_policy=observe_policy)
            inputs.check()

    selected = ConfiguredExistingDevSSH(private, output, environment, target=target)
    selected.ssh_config_file, selected.ssh_config_inputs = inputs.path, inputs
    return selected


def selected_existing_ssh_config(args):
    value = args.existing_dev_ssh_config_file
    require(value is None or (args.environment_profile == EXISTING_DEV_ENVIRONMENT
                             and args.observation_transport == "direct"),
            "explicit SSH config requires existing-dev direct transport")
    return value


def observation_file(path):
    raw = read_original(path, limit=65536)
    return {"path": str(path), "bytes": len(raw), "sha256": digest(raw),
            "stamp": list(stamp(Path(path).lstat()))}


def observation_directory(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "observation directory must be canonical")
    item = path.lstat()
    require(stat.S_ISDIR(item.st_mode) and item.st_uid == os.geteuid()
            and stat.S_IMODE(item.st_mode) == 0o700,
            "observation directory must be private and owned")
    return {"path": str(path), "dev": item.st_dev, "ino": item.st_ino,
            "uid": item.st_uid, "mode": item.st_mode}


def observation_agent(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "observation agent must be the original socket")
    item = path.lstat()
    require(stat.S_ISSOCK(item.st_mode) and item.st_uid == os.geteuid()
            and item.st_nlink == 1 and stat.S_IMODE(item.st_mode) == 0o600,
            "observation agent must be private and owned")
    return {"path": str(path), "stamp": list(stamp(item))}


def observation_program(path):
    # The Runtime independently checks the fixed program, each path component,
    # and the two permitted system symlinks on every pooled observation.
    require(path in ("/usr/bin/ssh", "/usr/bin/false", "/bin/sh"), "fixed observation program required")
    with open(path, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and not before.st_mode & 0o022
                and before.st_mode & 0o111, "trusted observation system program required")
        raw = stream.read((32 << 20) + 1)
        require(0 < len(raw) == before.st_size <= 32 << 20
                and stamp(os.fstat(stream.fileno())) == stamp(before)
                and stamp(os.stat(path)) == stamp(before), "observation system program changed")
    return digest(raw)


def observation_config(alias, port, known):
    user = pwd.getpwuid(os.geteuid()).pw_name
    require(type(port) is int and 0 < port < 65536
            and re.fullmatch(r"hia-arm-[0-9a-f]{16}", alias) is not None
            and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", user) is not None,
            "closed same-user loopback observation target required")
    return ("\n".join(["Host " + alias, " HostName 127.0.0.1", " Port " + str(port),
        " User " + user, " BatchMode yes", " ForwardAgent no", " StrictHostKeyChecking yes",
        " UserKnownHostsFile " + str(known), " GlobalKnownHostsFile /dev/null",
        " ConnectTimeout 8", " ControlMaster no"]) + "\n").encode()


def observation_wrapper(config):
    return ("#!/bin/sh\nexec /usr/bin/ssh -F " + shlex.quote(str(config)) + ' "$@"\n').encode()


def observation_known_host(source_key, port):
    raw = read_original(source_key, limit=16384)
    parts = raw.decode("ascii").split()
    require(len(raw.splitlines()) == 1 and len(parts) in (2, 3)
            and parts[0] == "ssh-ed25519" and re.fullmatch(r"[A-Za-z0-9+/=]+", parts[1]),
            "original disposable public host key required")
    return ("[127.0.0.1]:" + str(port) + " " + " ".join(parts[:2]) + "\n").encode()


def prepare_observation_transport(ssh, private, mode, *, socket_root=None):
    require(mode in ("direct", OBSERVATION_POOL), "closed observation transport required")
    if mode == "direct":
        return None
    require(getattr(ssh, "known", None) is not None and hasattr(ssh, "port"),
            "bounded job pool requires this run's owned disposable SSH fixture")
    user = pwd.getpwuid(os.geteuid()).pw_name
    require(ssh.target == "ssh://" + user + "@127.0.0.1:" + str(ssh.port),
            "observation pool must keep the original disposable endpoint")
    root = private / "observation-pool"
    root.mkdir(mode=0o700)
    binary = root / "bin"
    binary.mkdir(mode=0o700)
    for path in (root, binary):
        require(not any(ch.isspace() or ch in "%~$`'\"\\" for ch in str(path)),
                "unsupported private observation path")
    source_key = ssh.private / "host_key.pub"
    known_raw = observation_known_host(source_key, ssh.port)
    require(known_raw in read_original(ssh.known, limit=65536).splitlines(keepends=True),
            "original authenticated disposable host key changed")
    agent = observation_agent(Path(ssh.env["SSH_AUTH_SOCK"]))
    require(Path(agent["path"]).is_relative_to(ssh.private),
            "observation pool cannot select another agent")
    socket_root = Path(socket_root) if socket_root is not None else Path("/run/user") / str(os.geteuid())
    observation_directory(socket_root)
    alias = "hia-arm-" + os.urandom(8).hex()
    config, known, profile, wrapper = (root / "ssh-config", root / "known-hosts", root / "profile.json", binary / "ssh")
    create_file(known, known_raw)
    create_file(config, observation_config(alias, ssh.port, known))
    specification = {"schema": "hepta-observation-ssh-pool/v1", "allow_bounded_cached_authentication": True,
        "ssh_config": str(config), "ssh_config_sha256": digest(read_original(config)),
        "known_hosts": str(known), "known_hosts_sha256": digest(known_raw),
        "ssh_sha256": observation_program("/usr/bin/ssh"),
        "false_sha256": observation_program("/usr/bin/false"), "shell_sha256": observation_program("/bin/sh"),
        "agent_socket": agent["path"]}
    socket_parent = Path(tempfile.mkdtemp(prefix="hia-arm-", dir=socket_root))
    parent = observation_directory(socket_parent)
    try:
        specification["socket_parent"] = str(socket_parent)
        create_file(profile, wire(specification))
        create_file(wrapper, observation_wrapper(config))
        wrapper.chmod(0o700)
        return {"schema": "hepta.runtime.arm64-job-observation-transport.v1", "mode": OBSERVATION_POOL,
            "original_ssh_target": ssh.target, "ssh_target": alias, "port": ssh.port,
            "profile": str(profile), "wrapper_directory": str(binary),
            "files": [observation_file(path) for path in (profile, config, known, wrapper)],
            "source_host_key": observation_file(source_key), "agent": agent, "socket_parent": parent}
    except BaseException:
        if observation_directory(socket_parent) == parent and not list(socket_parent.iterdir()):
            socket_parent.rmdir()
        raise


def check_observation_transport(value, environment, ssh_target):
    require(type(value) is dict and set(value) == {"schema", "mode", "original_ssh_target", "ssh_target", "port",
        "profile", "wrapper_directory", "files", "source_host_key", "agent", "socket_parent"}
        and value["schema"] == "hepta.runtime.arm64-job-observation-transport.v1"
        and value["mode"] == OBSERVATION_POOL and ssh_target == value["ssh_target"],
        "closed original observation transport required")
    profile = Path(value["profile"])
    root, binary = profile.parent, Path(value["wrapper_directory"])
    require(binary == root / "bin" and profile.name == "profile.json", "observation transport layout changed")
    expected_paths = [profile, root / "ssh-config", root / "known-hosts", binary / "ssh"]
    require(type(value["files"]) is list and len(value["files"]) == len(expected_paths),
            "complete original observation inputs required")
    for path, expected in zip(expected_paths, value["files"]):
        require(observation_file(path) == expected, "original observation input changed")
    require(observation_file(Path(value["source_host_key"]["path"])) == value["source_host_key"]
            and observation_agent(Path(value["agent"]["path"])) == value["agent"]
            and environment.get("SSH_AUTH_SOCK") == value["agent"]["path"]
            and observation_directory(Path(value["socket_parent"]["path"])) == value["socket_parent"],
            "original observation agent, host key or socket owner changed")
    user = pwd.getpwuid(os.geteuid()).pw_name
    require(value["original_ssh_target"] == "ssh://" + user + "@127.0.0.1:" + str(value["port"]),
            "original observation endpoint changed")
    require(read_original(root / "ssh-config") == observation_config(ssh_target, value["port"], root / "known-hosts")
            and read_original(binary / "ssh") == observation_wrapper(root / "ssh-config")
            and read_original(root / "known-hosts") == observation_known_host(
                Path(value["source_host_key"]["path"]), value["port"]),
            "observation alias or fixed direct wrapper changed")
    spec = document(read_original(profile))
    expected = {"schema": "hepta-observation-ssh-pool/v1", "allow_bounded_cached_authentication": True,
        "ssh_config": str(root / "ssh-config"), "ssh_config_sha256": digest(read_original(root / "ssh-config")),
        "known_hosts": str(root / "known-hosts"), "known_hosts_sha256": digest(read_original(root / "known-hosts")),
        "ssh_sha256": observation_program("/usr/bin/ssh"), "false_sha256": observation_program("/usr/bin/false"),
        "shell_sha256": observation_program("/bin/sh"), "agent_socket": value["agent"]["path"],
        "socket_parent": value["socket_parent"]["path"]}
    require(spec == expected, "original bounded job-observation profile changed")
    return ["--runtime-observation-pool-profile", str(profile)], {
        **environment, "PATH": str(binary) + os.pathsep + environment["PATH"]}


def close_observation_transport(value, environment):
    check_observation_transport(value, environment, value["ssh_target"])
    parent = Path(value["socket_parent"]["path"])
    require(not list(parent.iterdir()), "original observation socket parent is not empty after Runtime shutdown")
    require(observation_directory(parent) == value["socket_parent"], "observation socket parent replaced before cleanup")
    parent.rmdir()


def runtime_invocation(runtime, output, config_path, config, environment, observation=None, *, phase_timing_path=None):
    arguments = [str(runtime), "mcp", "--path", str(output), "--runtime-config", str(config_path)]
    if observation is not None:
        extra, environment = check_observation_transport(observation, environment,
            config["hosts"]["loopback"]["ssh_target"])
        arguments.extend(extra)
    if phase_timing_path is not None:
        require(observation is not None and type(phase_timing_path) is type(Path())
                and phase_timing_path.is_absolute() and phase_timing_path.resolve(strict=False) == phase_timing_path
                and phase_timing_path.parent.parent == output
                and phase_timing_path.parent.name in {"lane-0", "lane-1", "lane-2"}
                and phase_timing_path.name in {"runtime-phase-initial.jsonl", "runtime-phase-terminal.jsonl"}
                and not phase_timing_path.exists() and not phase_timing_path.is_symlink(),
                "explicit bounded original-lane Runtime phase observation required")
        parent = phase_timing_path.parent.lstat()
        require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid() and not parent.st_mode & 0o022,
                "private original-lane Runtime phase directory required")
        arguments.extend(["--runtime-observation-phase-timing", str(phase_timing_path)])
    return arguments, environment


def controller_lane_configuration(config, index):
    require(type(index) is int and 0 <= index < LANES, "closed original controller lane required")
    lane = deepcopy(config)
    # Runtime owns its controller directory exclusively. Only that local owner
    # namespace differs; the exact installed Worker profile and remote custody
    # remain the original target's. Recovery reopens this same configuration.
    lane["state_dir"] = str(Path(config["state_dir"]) / ("lane-%d" % index))
    return lane


class DiscoveryGate:
    """Initialize the shared store once, without sharing a lane's responses."""

    def __init__(self):
        self.lock = Lock()
        self.ready = False
        self.failed = False

    def session(self, factory, client, *, prefix):
        with self.lock:
            require(not self.failed, "original first discovery session failed; no replacement initialization")
            if not self.ready:
                try:
                    session = factory(client, prefix=prefix)
                except BaseException:
                    self.failed = True
                    raise
                self.ready = True
                return session
        # Every later lane still makes its own describe and manifest-read
        # requests, with all original Worker source and profile checks.
        return factory(client, prefix=prefix)


class FixtureQueue:
    """Claim each original fixture once; complete its chain in one lane."""

    def __init__(self, fixtures):
        self.fixtures = iter(fixtures)
        self.lock = Lock()

    def take(self):
        with self.lock:
            return next(self.fixtures, None)


def validate_worker_binding(original, config, pins, owner, request_raw, process_raw, report_raw):
    """Bind actual stdin/report bytes to the original durable Rust owner and call."""
    request, process, report = map(document, (request_raw, process_raw, report_raw))
    profile = config["hia_worker"]
    require(type(request) is dict and set(request) == REQUEST_FIELDS
            and request_raw == wire(request) and request["schema"] == "hia-agent-worker-request-v1"
            and request["tool"] == original["tool"] and request["arguments"] == original["arguments"]
            and request["profile_sha256"] == digest(encoded(profile))
            and request["catalog_sha256"] == pins["catalog_sha256"],
            "actual worker stdin differs from the original MCP call or selected profile")
    require(request["request_sha256"] == digest(encoded({key: value for key, value in request.items()
                                                        if key != "request_sha256"})),
            "actual worker stdin request digest differs")
    require(type(report) is dict and report_raw == wire(report)
            and report.get("schema") == "hia-agent-worker-report-v1" and report.get("complete") is True
            and all(report.get(key) == request[key] for key in
                    ("tool", "request_sha256", "profile_sha256", "catalog_sha256"))
            and report.get("response") == original["response"] and original["response"]["status"] == "completed"
            and set(pins) == PIN_FIELDS and all(report.get(key) == value for key, value in pins.items())
            and "native_helpers_sha256" not in report,
            "original complete worker stdout lost its request, response or installation binding")
    owner_key = "hia-agent-" + digest(encoded({"tool": original["tool"],
                                              "key": original["arguments"]["request_key"]}))
    require(type(owner) is dict and type(owner.get("id")) is str
            and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", owner["id"])
            and owner.get("host") == "loopback" and owner.get("execution_mode") == "operator"
            and owner.get("idempotency_key") == owner_key,
            "worker has no original ordinary Runtime owner")
    remote = str(Path(config["hosts"]["loopback"]["remote_state_dir"]) / "jobs" / owner["id"])
    require(owner.get("remote_job_dir") == remote and process.get("job_dir") == remote
            and process.get("job_id") == owner["id"] and process.get("unit") == owner.get("unit")
            and process.get("stdin_path") == remote + "/stdin.bin" and "stdin" not in process
            and process.get("execution_mode") == "operator" and process.get("platform") == "linux",
            "original stdin is not bound to the original same-host worker directory")
    args = process.get("args")
    require(type(args) is list and args[:5] == ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker"]
            and args[-1:] == ["--request-json-stdin"] and (len(args) - 6) % 2 == 0,
            "original owner did not launch the ordinary hosted Worker entry")
    actual_flags = dict(zip(args[5:-1:2], args[6:-1:2]))
    expected_flags = {"--state-root": profile["state_root"],
        "--expected-worker-sha256": pins["worker_sha256"],
        "--expected-backend-sha256": pins["backend_sha256"],
        "--expected-catalog-sha256": pins["catalog_sha256"],
        "--artifact-root": profile["artifact_roots"][0]}
    expected_flags.update({"--" + key.replace("_", "-"): value for key, value in profile.items()
                          if key.startswith("hosted_scalar_object_")})
    require(len(actual_flags) == (len(args) - 6) // 2 and actual_flags == expected_flags
            and len(profile["artifact_roots"]) == 1 and "hosted_scalar_object_proof_profile" not in profile,
            "actual owner argv changed the six-owner Core-only selection")
    expected_env = {"LC_ALL": "C.UTF-8",
                    "HIA_TRANSPORT_ARGUMENTS_SHA256": digest(encoded(original["arguments"]))}
    require(process.get("executable") == owner.get("executable") == profile["python_executable"]
            and process.get("cwd") == owner.get("cwd") == profile["working_directory"]
            and args == owner.get("args") and process.get("env") == expected_env
            and owner.get("env_keys") == sorted(expected_env)
            and process.get("timeout_seconds") == WORKER_WALL_SECONDS
            and process.get("memory_max_bytes") == WORKER_MEMORY_BYTES
            and process.get("cpu_quota_percent") == 100 and process.get("nice") == 0,
            "actual worker command, transport arguments or original resource limits changed")
    binding = {key: process[key] for key in ("args", "cpu_quota_percent", "cwd", "env", "executable",
                                           "memory_max_bytes", "nice", "timeout_seconds")}
    binding.update(host="loopback", stdin=request_raw.decode("utf-8"))
    require(process.get("request_digest") == owner.get("request_digest") == digest(encoded(binding)),
            "actual stdin bytes differ from the original Rust process request binding")
    return {"owner_id": owner["id"], "idempotency_key": owner_key,
        "request_sha256": request["request_sha256"], "profile_sha256": request["profile_sha256"],
        "stdin_bytes": len(request_raw), "stdin_sha256": digest(request_raw),
        "process_request_sha256": digest(process_raw), "worker_report_sha256": digest(report_raw)}


def retain_original_worker(support, transport, config, original, pins, output, journal, label):
    captured = support.retain_selected_worker_report(transport, config, original, pins, output, journal,
                                                    directory_name=label)
    owner = captured["owner"]
    directory = output / label
    owner_path = Path(config["state_dir"]) / "jobs" / (owner["id"] + ".json")
    owner_raw = read_original(owner_path)
    require(document(owner_raw) == owner, "durable owner changed during terminal capture")
    remote = Path(config["hosts"]["loopback"]["remote_state_dir"]) / "jobs" / owner["id"]
    require(owner["remote_job_dir"] == str(remote), "unexpected original worker directory")
    request_raw = read_original(remote / "stdin.bin", limit=512 << 10)
    process_raw = read_original(remote / "request.json")
    report_raw = read_original(directory / captured["capture"]["streams"]["stdout"]["path"],
                               limit=512 << 10)
    binding = validate_worker_binding(original, config, pins, owner, request_raw, process_raw, report_raw)
    create_file(directory / "owner-record.json", owner_raw)
    create_file(directory / "request.stdin.bin", request_raw)
    create_file(directory / "process-request.json", process_raw)
    create_file(directory / "binding.json", wire(binding))
    create_file(directory / "terminal-observation.json", wire(captured["status"]))
    require(read_original(owner_path) == owner_raw and read_original(remote / "stdin.bin") == request_raw
            and read_original(remote / "request.json") == process_raw,
            "original owner or request changed during retention")
    return request_raw, report_raw, binding


def accept_owned_result(result, receipt_raw, owner_request_raw, *, command, cwd, environment,
                        stdout_path, stderr_path, receipt_path, implementation_sha256):
    """Accept the real run_owned return only with its unchanged original files."""
    raw_receipt, request = document(receipt_raw), document(owner_request_raw)
    require(type(result) is dict and result.get("status") == "OWNED_PROCESS_COMPLETED"
            and type(result.get("returncode")) is int and result["returncode"] == 0
            and type(result.get("supervisor_returncode")) is int and result["supervisor_returncode"] == 0
            and result.get("timed_out") is False and result.get("exit_observed_before_deadline") is True
            and result.get("qualification_seconds") == QUALIFICATION_SECONDS
            and result.get("cleanup_seconds") == CLEANUP_SECONDS
            and all(result.get("cleanup", {}).get(key) is True
                    for key in ("complete", "leader_reaped", "observed_echild")),
            "original 180/3 producer owner did not complete successfully")
    require(result.get("schema") == "hepta.hia.selfhost-process-owner.v1"
            and result.get("receipt_sha256") == digest(receipt_raw)
            and {key: value for key, value in result.items()
                 if key not in {"supervisor_returncode", "receipt_sha256"}} == raw_receipt
            and result.get("request_sha256") == digest(owner_request_raw)
            and result.get("implementation_sha256") == implementation_sha256,
            "returned owner is not the original supervisor receipt plus observed return code")
    require(request.get("schema") == result["schema"] and request.get("command") == command
            and request.get("cwd") == str(cwd) and request.get("env") == environment
            and request.get("stdout_path") == str(stdout_path)
            and request.get("stderr_path") == str(stderr_path)
            and request.get("receipt_path") == str(receipt_path)
            and request.get("implementation_sha256") == implementation_sha256
            and request.get("qualification_seconds") == QUALIFICATION_SECONDS
            and request.get("cleanup_seconds") == CLEANUP_SECONDS
            and type(request.get("started_ns")) is int
            and request.get("deadline_ns") == request["started_ns"] + QUALIFICATION_SECONDS * 1000000000,
            "original producer command, implementation or fixed deadline changed")


def validate_discovery(session, pins, selection):
    require(session.manifest["installation"] == pins, "MCP discovery changed the actual installation")
    backend = session.read_json(session.manifest["profile_manifests"]["backend"])
    target = session.read_json(session.manifest["profile_manifests"]["target"])
    validation = session.read_json(session.manifest["profile_manifests"]["validation"])
    lowering = session.read_json(session.manifest["profile_manifests"]["lowering"])
    require(backend["profile"] == selection["profile"]
            and backend["target"] == target["triple"] == selection["target"]
            and backend["object_format"] == selection["format"]
            and backend["hosted_scalar_object_owner_profile"] == validation["hosted_scalar_object_owner_profile"] == PROFILE
            and backend["host_native_owners"] is True and backend["native_owner_host"] == "linux-x86_64-lp64"
            and backend["native_core_admission"] is True and backend["native_raw_core_json_intake"] is True
            and backend["native_scalar_packet_from_canonical_core"] is True
            and backend["output_kinds"] == ["object"] and backend["codegen_kinds"] == ["canonical"]
            and backend["runtime_imports"] == [] and backend["producer"]["native_owner_count"] == 6
            and all(backend[key] is False for key in ("machine_plans", "evaluate_supported", "adopt_supported",
                                                     "rollback_supported", "object_emission_external_tool"))
            and target["target_hardware_observed"] is False
            and lowering["owner_selection_implies_execution_or_proof"] is False
            and validation["selected_owner_is_machine_proof"] is False
            and validation["supported_claims"] == ["core_admission"]
            and validation["supported_subjects"] == ["core"]
            and validation.get("independent_native_refinement", {}).get("available") is False
            and "hosted_scalar_object_proof_profile" not in validation
            and "hosted_scalar_object_proof_profile" not in backend["producer"],
            "MCP discovery changed the six-owner Core-only object scope")


def fixture_workload(fixture):
    return {"schema": "hepta.hia.agent.workload.v1", "cases": [
        {"function": fixture["name"], "arguments": row["arguments"],
         "expected": {"status": "returned", "values": [row["expected"]]}}
        for row in fixture["cases"]], "warmup_iterations": 0, "repetitions": 1}


def producer_deadline(request):
    """Read an explicit parent deadline; legacy requests gain no fresh clock."""
    if "qualification_deadline_monotonic_ns" not in request:
        return None
    value = request["qualification_deadline_monotonic_ns"]
    require(type(value) is str and re.fullmatch(r"[1-9][0-9]{0,19}", value),
            "original producer deadline must be canonical decimal nanoseconds")
    deadline = int(value)
    require(0 < deadline - time.monotonic_ns() <= QUALIFICATION_SECONDS * 1000000000,
            "original producer deadline is expired or exceeds its original budget")
    return deadline


class OriginalOperationObserver:
    """Recover one bound response through readonly process tools, without replay."""

    def __init__(self, transport, profile, deadline_ns, journal, *,
                 clock=None, wall_clock=None):
        self.clock = time.monotonic_ns if clock is None else clock
        self.wall_clock = time.time_ns if wall_clock is None else wall_clock
        require(type(deadline_ns) is int
                and 0 < deadline_ns - self.clock() <= QUALIFICATION_SECONDS * 1000000000,
                "original producer observation deadline is invalid")
        self.transport = transport
        self.profile = deepcopy(profile)
        self.deadline_ns = deadline_ns
        self.journal = journal
        self.records = []
        self.context = None
        self.context_deadline_ns = None

    def bind_context(self, budget):
        """Subtract the server's observed context age before choosing a wait."""
        started = self.clock()
        now = self.wall_clock()
        require(type(budget) is dict and budget.get("budget_ms") == CONTEXT_WALL_MS
                and type(budget.get("context")) is dict,
                "original explicit context budget is required")
        created = int(budget["context_created_unix_ns"])
        require(int(budget["context_dispatch_unix_ns"]) <= created
                <= int(budget["context_observed_unix_ns"]) <= now,
                "original context creation clock changed")
        remaining = CONTEXT_WALL_MS * 1000000 - (now - created)
        require(remaining > 0, "original context observation deadline expired")
        deadline = min(self.deadline_ns, started + remaining)
        if self.context == budget["context"]:
            deadline = min(deadline, self.context_deadline_ns)
        self.context = deepcopy(budget["context"])
        self.context_deadline_ns = deadline

    def _deadline(self, arguments):
        deadline = self.deadline_ns
        if "context" in arguments:
            require(self.context is not None and arguments["context"] == self.context,
                    "observation cannot change the original bound context")
            deadline = min(deadline, self.context_deadline_ns)
        require(self.clock() < deadline, "original observation deadline expired")
        return deadline

    def _record(self, event):
        retained = deepcopy(event)
        self.records.append(retained)
        self.journal(deepcopy(retained))

    @staticmethod
    def _json_result(result):
        require(type(result) is dict and result.get("isError") is not True,
                "readonly original-operation tool rejected the observation")
        candidates = []
        if type(result.get("structuredContent")) is dict:
            candidates.append(result["structuredContent"])
        for item in result.get("content", []):
            if type(item) is dict and item.get("type") == "text":
                try:
                    value = document(item["text"].encode("utf-8"))
                except (ValueError, TypeError, KeyError, AttributeError):
                    continue
                if type(value) is dict:
                    candidates.append(value)
        require(bool(candidates) and all(value == candidates[0] for value in candidates),
                "readonly original-operation tool returned no unambiguous JSON result")
        return candidates[0]

    def _rpc(self, tool, arguments, deadline):
        require(self.clock() < deadline, "original observation deadline expired")
        self._record({"phase": "intent", "tool": tool, "arguments": arguments,
                      "deadline_monotonic_ns": str(deadline)})
        try:
            raw = self.transport.rpc("tools/call", {"name": tool, "arguments": deepcopy(arguments)},
                                     deadline=deadline / 1000000000)
        except BaseException as error:
            self._record({"phase": "error", "tool": tool, "error_type": type(error).__name__,
                          "error": str(error)})
            raise
        self._record({"phase": "response", "tool": tool, "response": raw})
        require(self.clock() < deadline, "original observation deadline expired")
        return self._json_result(raw)

    @staticmethod
    def _successful_status(status, operation):
        require(type(status) is dict and status.get("job_id") == operation["job_id"]
                and type(status.get("launch_nonce")) is str
                and re.fullmatch(r"[0-9a-f]{32}", status["launch_nonce"])
                and status.get("state") == "succeeded"
                and type(status.get("exit_code")) is int and status["exit_code"] == 0
                and status.get("cancelled") is False and status.get("timed_out") is False
                and all(status.get(key) is True for key in (
                    "output_complete", "output_durable", "terminal_publication_confirmed"))
                and type(status.get("log_synced")) is dict
                and set(status["log_synced"]) == {"stdout", "stderr"}
                and all(value is True for value in status["log_synced"].values())
                and type(status.get("log_truncated")) is dict
                and set(status["log_truncated"]) == {"stdout", "stderr"}
                and all(value is False for value in status["log_truncated"].values())
                and status.get("log_errors") == {"stdout": None, "stderr": None},
                "original Worker lacks a complete successful authoritative terminal")
        return status["launch_nonce"]

    def __call__(self, tool, arguments):
        request = deepcopy(arguments)
        deadline = self._deadline(request)
        original_timeout = self.transport.timeout
        try:
            self.transport.timeout = min(original_timeout, (deadline - self.clock()) / 1000000000)
            require(self.transport.timeout > 0, "original observation deadline expired")
            response = self.transport.call(tool, deepcopy(request))
        finally:
            self.transport.timeout = original_timeout
        require(self.clock() < deadline, "original observation deadline expired")
        error = response.get("error") if type(response) is dict else None
        if not (type(error) is dict and response.get("status") == "unknown"
                and error.get("code") == "HIA_OBSERVATION_UNAVAILABLE"
                and error.get("phase") == "runtime_observation"
                and error.get("retry_action") == "observe_original"
                and type(request.get("request_key")) is str and request["request_key"]):
            return response
        self._record({"phase": "original_unknown", "tool": tool, "arguments": request,
                      "response": response, "deadline_monotonic_ns": str(deadline)})

        operation = response.get("operation")
        body = {"schema": "hia-agent-worker-request-v1", "tool": tool, "arguments": request,
                "profile_sha256": digest(encoded(self.profile)),
                "catalog_sha256": self.profile["catalog_sha256"]}
        request_sha256 = digest(encoded(body))
        require(response.get("contract_version") == "hepta.hia.agent-native.v1"
                and response.get("request_id") == "hia_" + request_sha256
                and type(operation) is dict and operation.get("host") == "loopback"
                and operation.get("request_sha256") == request_sha256
                and type(operation.get("job_id")) is str
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", operation["job_id"]),
                "unknown response changed the original request or Worker identity")
        require((deadline - self.clock()) // 1000000000 >= 1,
                "original observation has less than one second remaining")
        status = self._rpc("process_status",
                           {"host": operation["host"], "job_id": operation["job_id"]}, deadline)
        nonce = self._successful_status(status, operation)
        remaining_seconds = (deadline - self.clock()) // 1000000000
        require(remaining_seconds >= 1, "original observation has less than one second remaining")
        original = {key: operation[key] for key in ("host", "job_id", "request_sha256")}
        original["launch_nonce"] = nonce
        observed = self._rpc("process_observe_hia",
            {"tool": tool, "arguments": request, "original": original,
             "timeout_seconds": min(30, remaining_seconds)}, deadline)
        require(type(observed) is dict
                and set(observed) == {"schema", "observation_only", "tool", "original", "status", "response"}
                and observed["schema"] == "hepta.hia.original-observation.v1"
                and observed["observation_only"] is True
                and observed["tool"] == tool and observed["original"] == original
                and type(observed["response"]) is dict
                and observed["response"].get("contract_version") == response["contract_version"]
                and observed["status"] == observed["response"].get("status"),
                "readonly observation changed the original bound response")
        detached = deepcopy(observed["response"])
        self._record({"phase": "original_observed", "tool": tool, "arguments": request,
                      "original": original, "response": observed["response"],
                      "deadline_monotonic_ns": str(deadline)})
        require(self.clock() < deadline, "original observation deadline expired")
        return detached



def produce_fixture(support, session, transport, config, pins, selection, fixture, fixture_bytes,
                    bundle, output, journal, *, progress, lane_index, operation_observer=None):
    name = fixture["name"]
    progress.record("fixture_started", lane=lane_index, fixture=name)
    directory = output / name
    directory.mkdir(mode=0o700)
    raw_core = fixture_bytes[name + ".core.json"]
    raw_cases = fixture_bytes[name + ".cases.json"]
    objective = {"schema": "hepta.hia.agent.objective.v1", "metric": "artifact_bytes",
        "required_claims": ["core_admission"], "allow_unchanged": True, "min_improvement_ratio": 0.0}
    frozen, budget = support.freeze_observed_context(session, fixture_workload(fixture),
        state_root=config["hia_worker"]["state_root"], label=name,
        objective=objective, budget={"max_total_wall_ms": CONTEXT_WALL_MS})
    if operation_observer is not None:
        operation_observer.bind_context(budget)
    progress.record("context_created", lane=lane_index, fixture=name)
    source = session.artifact(raw_core.decode("utf-8"))
    require(source["sha256"] == digest(raw_core), "ordinary artifact upload changed exact fixture bytes")
    progress.record("source_uploaded", lane=lane_index, fixture=name)
    imported = session.client.result("hia_candidate", session.arguments(change={
        "kind": "import", "format": "core-json", "source": source}))
    import_call = deepcopy(session.client.records[-1])
    candidate = imported["candidate"]
    progress.record("candidate_imported", lane=lane_index, fixture=name)
    admitted = session.verify(candidate)
    admission_call = deepcopy(session.client.records[-1])
    require(admitted.get("hosted_scalar_object_owner_profile") == PROFILE
            and admitted.get("target_triple") == selection["target"]
            and admitted.get("object_format") == selection["format"]
            and "hosted_scalar_object_proof_profile" not in admitted
            and len(admitted.get("checks", [])) == 1
            and admitted["checks"][0]["claim"] == "core_admission"
            and admitted["checks"][0]["status"] == "proved",
            "actual Core admission failed or selected a machine-proof claim")
    progress.record("core_admitted", lane=lane_index, fixture=name)
    emitted = session.emit(candidate, receipts=[admitted["verification_receipt"]], kind="object")
    emission_call = deepcopy(session.client.records[-1])
    budget["emission_observed_unix_ns"] = str(time.time_ns())
    require(int(budget["emission_observed_unix_ns"]) - int(budget["context_created_unix_ns"])
            <= CONTEXT_WALL_MS * 1000000, "original fixture context budget expired before object publication")
    progress.record("object_emitted", lane=lane_index, fixture=name)
    # Finish the original mutating requests before readback; readback still has
    # to finish inside the original per-target process-owner qualification.
    require(session.read(source) == raw_core, "original raw source readback differs from the exact fixture")
    canonical = session.read(candidate)
    diagnostics = session.read(imported["diagnostics"])
    receipt = session.read(emitted["build_receipt"])
    obj = session.read(emitted["native_artifact"])
    verification = session.read(admitted["verification_receipt"])
    progress.record("readback_complete", lane=lane_index, fixture=name)
    create_file(directory / "verification-receipt.json", verification)
    create_file(directory / "context-budget.json", wire(budget))
    create_file(directory / "original-business-calls.json", wire([import_call, admission_call, emission_call]))
    import_stdin, import_stdout, import_binding = retain_original_worker(
        support, transport, config, import_call, pins, directory, journal, "import-worker")
    _, _, admission_binding = retain_original_worker(
        support, transport, config, admission_call, pins, directory, journal, "admission-worker")
    emit_stdin, emit_stdout, emit_binding = retain_original_worker(
        support, transport, config, emission_call, pins, directory, journal, "emit-worker")
    require(len({row["owner_id"] for row in (import_binding, admission_binding, emit_binding)}) == 3,
            "three distinct original business requests lost their own workers")
    progress.record("business_workers_retained", lane=lane_index, fixture=name)
    prefix = "targets/" + selection["label"] + "/" + name + "/"
    row = {"name": name, "target": selection["target"],
        "raw_core": existing_ref(bundle, "fixtures/" + name + ".core.json", raw_core),
        "cases": existing_ref(bundle, "fixtures/" + name + ".cases.json", raw_cases),
        "canonical_core": retain_canonical(bundle, canonical)}
    for key, filename, raw in (
            ("object", "subject.o", obj),
            ("import_diagnostics", "import-diagnostics.json", diagnostics),
            ("import_request", "import-request.json", import_stdin),
            ("import_report", "import-report.json", import_stdout),
            ("build_receipt", "build-receipt.json", receipt),
            ("worker_request", "emit-request.json", emit_stdin),
            ("worker_report", "emit-report.json", emit_stdout)):
        row[key] = put_bundle(bundle, prefix + filename, raw)
    progress.record("fixture_complete", lane=lane_index, fixture=name)
    return row, {"name": name, "context": frozen["context"], "source": source,
        "candidate": candidate, "import": import_binding, "core_admission": admission_binding,
        "emit": emit_binding, "verification_receipt_sha256": digest(verification),
        "target_native_calls": 0}


def expected_owner_keys(calls, config, pins):
    keys = set()
    for call in calls:
        require(call.get("response", {}).get("status") == "completed",
                "a dispatched original MCP call has no completed response")
        arguments = call["arguments"]
        if "request_key" in arguments:
            identity = {"tool": call["tool"], "key": arguments["request_key"]}
        else:
            # This is an inventory expectation, never a substitute retained stdin.
            body = {"schema": "hia-agent-worker-request-v1", "tool": call["tool"], "arguments": arguments,
                "profile_sha256": digest(encoded(config["hia_worker"])), "catalog_sha256": pins["catalog_sha256"]}
            identity = {"tool": call["tool"], "readonly_request_sha256": digest(encoded(body))}
        keys.add("hia-agent-" + digest(encoded(identity)))
    return keys


def retain_terminal_inventory(support, open_transport, lanes, pins, output):
    """Confirm all original workers, including discovery/readback, actually ended."""
    require([lane["index"] for lane in lanes] == list(range(LANES))
            and len({lane["config"]["state_dir"] for lane in lanes}) == LANES
            and all(lane["config"]["hia_worker"] == lanes[0]["config"]["hia_worker"] for lane in lanes),
            "terminal recovery requires distinct original controllers and one unchanged Worker profile")
    directory = output / "original-owner-inventory"
    directory.mkdir(mode=0o700)

    def observe(lane):
        index, config, calls = lane["index"], lane["config"], lane["calls"]
        expected = expected_owner_keys(calls, config, pins)
        paths = sorted((Path(config["state_dir"]) / "jobs").glob("*.json"))
        originals = [(path, read_original(path)) for path in paths]
        owners = [document(raw) for _, raw in originals]
        require(len(owners) == len(expected) and {row["idempotency_key"] for row in owners} == expected
                and len({row["id"] for row in owners}) == len(owners),
                "original lane worker inventory differs from the exact completed MCP requests")
        results = []
        with (directory / ("terminal-lane-%d.jsonl" % index)).open("xb") as journal:
            with open_transport(index) as transport:
                for owner, (path, raw) in zip(owners, originals):
                    status = support.generic_call(transport, "process_status",
                        {"host": "loopback", "job_id": owner["id"]}, journal)
                    require(status.get("job_id") == owner["id"] and status.get("state") == "succeeded"
                            and type(status.get("exit_code")) is int and status["exit_code"] == 0
                            and status.get("terminal_publication_confirmed") is True,
                            "an original MCP worker has no confirmed successful terminal")
                    require(read_original(path) == raw, "original worker identity changed during final observation")
                    create_file(directory / (owner["id"] + ".json"), raw)
                    results.append({"controller_lane": index, "owner_id": owner["id"],
                                    "owner_sha256": digest(raw), "status": status})
            require(transport.process.returncode == 0, "terminal-observation Runtime exited unsuccessfully")
        return results

    with ThreadPoolExecutor(max_workers=LANES) as executor:
        groups = list(executor.map(observe, lanes))
    result = sorted((row for group in groups for row in group), key=lambda row: row["owner_id"])
    require(len({row["owner_id"] for row in result}) == len(result),
            "original owner identity occurs in more than one controller lane")
    create_file(directory / "terminals.json", wire(result))
    return {"workers": len(result), "original_terminals_sha256": digest(wire(result)),
            "all_original_worker_terminals_confirmed": True}


def recheck_target_inputs(support, request, *, inventory, source_identity, source_map,
                          sources, imports, config_raw, lanes, cold_raw, prepared, progress):
    """Read every original final input after terminal recovery, with three readers.

    The three groups share no transport, request counter, owner or mutable
    result. Each still performs its original reads and comparisons. No previous
    observation replaces a fresh read, including the repeated Runtime import
    inventory inside source_identity and the separate explicit inventory.
    """
    require(inventory.get("all_original_worker_terminals_confirmed") is True,
            "original worker terminals must be confirmed before final source checks")
    runtime, runtime_source, hepta = (Path(request[key]) for key in ("runtime", "runtime_source", "hepta"))

    def complete_source():
        progress.record("complete_source_check_started")
        after_identity, after_map = full_source_manifest(hepta, sources["hepta"]["commit"])
        require(after_identity == source_identity and after_map == source_map,
                "original complete Core source changed during target production")
        progress.record("complete_source_check_complete")

    def import_sources():
        progress.record("import_source_check_started")
        require(support.source_identity(runtime_source, sources["runtime"]["commit"]) == sources["runtime"]
                and [support.source_import_inventory(root) for root in (hepta, runtime_source)] == imports,
                "original Runtime source or import inventory changed during target production")
        progress.record("import_source_check_complete")

    def original_inputs():
        progress.record("original_inputs_check_started")
        require(runtime_binary_digest(runtime) == request["runtime_binary_sha256"]
                and read_original(Path(request["config_path"])) == config_raw
                and all(read_original(lane["config_path"]) == lane["config_raw"] for lane in lanes)
                and read_original(Path(request["cold_report"])) == cold_raw
                and inspect_preparation(support, Path(request["preparation_path"]), request["preparation_sha256"]) == prepared,
                "original binary, configuration or six-owner inputs changed during target production")
        progress.record("original_inputs_check_complete")

    # All readers start after the original terminal inventory. Waiting for all
    # futures retains every fresh fence before any success record is written.
    with ThreadPoolExecutor(max_workers=LANES) as executor:
        futures = [executor.submit(check) for check in (complete_source, import_sources, original_inputs)]
        for future in futures:
            future.result()


def produce_target(argv):
    parser = argparse.ArgumentParser(description="Internal original-owner target producer; does not publish subjects")
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--request-sha256", required=True)
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True, "producer requires Python -I -B")
    request_raw = read_original(args.request)
    require(digest(request_raw) == args.request_sha256, "original target request changed")
    request = document(request_raw)
    request_fields = {"schema", "runtime", "runtime_source", "hepta",
        "sources", "runtime_binary_sha256", "qualification_sources", "output", "private", "bundle",
        "config_path", "config_sha256", "source_manifest_sha256", "preparation_path", "preparation_sha256",
        "selection", "installation", "cold_report", "cold_report_sha256"}
    request_optional = {"observation_transport", "qualification_deadline_monotonic_ns", "runtime_phase_timing"}
    require(type(request) is dict and request_fields <= set(request) <= request_fields | request_optional
        and ("observation_transport" not in request or type(request["observation_transport"]) is dict)
        and ("runtime_phase_timing" not in request or type(request["runtime_phase_timing"]) is bool)
        and request["schema"] == REQUEST_SCHEMA,
        "closed current-source target request required")
    deadline_ns = producer_deadline(request)
    hepta_source = selected_hepta_source(request["sources"]["hepta"]["commit"])
    runtime, runtime_source, hepta = (Path(request[key]) for key in ("runtime", "runtime_source", "hepta"))
    output, private, bundle = (Path(request[key]) for key in ("output", "private", "bundle"))
    progress = ProducerProgress(output / "progress.jsonl", request["selection"]["target"])
    timing = ProducerTiming(output / "timing.jsonl", request["selection"]["target"],
                            progress.started, deadline_ns)
    progress.record("target_started")
    support, common, qualification_sources = load_reviewed_support(runtime_source, request["sources"]["runtime"]["commit"])
    environment = common.preserved_environment(os.environ)
    sources = {"runtime": support.source_identity(runtime_source, request["sources"]["runtime"]["commit"]),
               "hepta": support.source_identity(hepta, hepta_source)}
    require(sources == request["sources"] and qualification_sources == request["qualification_sources"]
            and runtime_binary_digest(runtime) == request["runtime_binary_sha256"],
            "original target source or Runtime executable changed")
    imports = support.prepare_source_imports([hepta, runtime_source], private / "producer-import-cache")
    sys.path.insert(0, str(hepta))
    sys.path.insert(0, str(runtime_source / "deploy"))
    from tools.hia_agent_native_transport import MCPStdio
    from tools.hia_agent_native_qualification import ToolClient, Session
    from tools.qualify_hia_macos_arm64_scalar import fixtures, fixture_files
    from tools.hia_arm64_scalar_subjects import _source_pins, _tree
    from hia_mcp_catalog import verify_native
    source_identity, source_map = full_source_manifest(hepta, hepta_source)
    require(_tree(source_map) == source_identity["tree"]
            and digest(wire(source_map)) == request["source_manifest_sha256"]
            and read_original(bundle / "source-manifest.json") == wire(source_map),
            "complete producer source manifest differs from the original target request")
    progress.record("source_verified")
    config_raw = read_original(Path(request["config_path"]))
    require(digest(config_raw) == request["config_sha256"], "original Runtime configuration changed")
    config = document(config_raw)
    observation = request.get("observation_transport")
    require(not request.get("runtime_phase_timing", False) or observation is not None,
            "Runtime phase diagnostics require the explicitly selected bounded observation transport")
    if observation is not None:
        check_observation_transport(observation, environment, config["hosts"]["loopback"]["ssh_target"])
    pins, selection = request["installation"], request["selection"]
    prepared = inspect_preparation(support, Path(request["preparation_path"]), request["preparation_sha256"])
    compiler, cold_raw, cold_binding = support.admit_cold_compiler(hepta, Path(request["cold_report"]))
    require(digest(cold_raw) == request["cold_report_sha256"] == prepared["cold_report_sha256"]
            and digest(read_original(compiler, limit=64 << 20)) == prepared["compiler_sha256"]
            and selection in support.HOSTED_ARM64_OBJECTS and set(pins) == PIN_FIELDS
            and all(pins[key] == config["hia_worker"][key] for key in PIN_FIELDS)
            and all(pins[key] == _source_pins(source_map)[key] for key in ("worker_sha256", "catalog_sha256"))
            and read_original(hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
                == read_original(runtime_source / "src/mcp/hia_tool_catalog.json"),
            "target lost the original cold compiler, source catalog or installed Worker")
    require(config["hia_worker"]["hosted_scalar_object_profile"] == selection["profile"]
            and all(config["hia_worker"].get(key) == value for key, value in
                    support.native_json_core_arm64_owner_operator_fields(prepared).items())
            and "hosted_scalar_object_proof_profile" not in config["hia_worker"]
            and "native_helpers_manifest" not in config["hia_worker"]
            and "native_helpers_sha256" not in config["hia_worker"],
            "target must select exactly the six original Core-only host owners")
    progress.record("owners_verified")
    require(not list((Path(config["state_dir"]) / "jobs").glob("*.json")),
            "target producer requires a new controller namespace, never a retry of an unknown run")
    workload, fixture_bytes = fixtures(), fixture_files()
    require(len(workload) == 11 and sum(len(row["cases"]) for row in workload) == 868
            and len(fixture_bytes) == 22, "unchanged eleven-program portable fixture required")
    discovery = DiscoveryGate()
    pending_fixtures = FixtureQueue(workload)
    lanes = []
    for index in range(LANES):
        lane_output = output / ("lane-%d" % index)
        lane_output.mkdir(mode=0o700)
        lane_config = controller_lane_configuration(config, index)
        require(not Path(lane_config["state_dir"]).exists(),
                "each producer lane requires a new original controller namespace")
        lane_path, lane_raw = lane_output / "runtime-config.json", wire(lane_config)
        create_file(lane_path, lane_raw)
        lanes.append({"index": index, "output": lane_output, "config": lane_config,
                      "config_path": lane_path, "config_raw": lane_raw})

    phase_opens = [0] * LANES

    def open_transport(index):
        selected = lanes[index]
        require(read_original(selected["config_path"]) == selected["config_raw"],
                "original lane Runtime configuration changed before opening or recovery")
        phase_path = None
        if request.get("runtime_phase_timing", False):
            require(phase_opens[index] < 2, "only original and terminal-inventory Runtime observations")
            phase_path = selected["output"] / ("runtime-phase-" + ("initial", "terminal")[phase_opens[index]] + ".jsonl")
            phase_opens[index] += 1
        arguments, selected_environment = runtime_invocation(runtime, output, selected["config_path"],
            selected["config"], environment, observation, phase_timing_path=phase_path)
        return observed_transport(MCPStdio, timing, index)(
            arguments, cwd=runtime_source, env=selected_environment, timeout=QUALIFICATION_SECONDS)

    def lane(index):
        progress.record("lane_started", lane=index)
        rows, bindings = [], []
        selected = lanes[index]
        lane_output, lane_config = selected["output"], selected["config"]
        client = transport = observer = None
        report = {"status": "STARTED", "lane": index, "target": selection["target"],
            "controller_state_dir": lane_config["state_dir"],
            "runtime_config_path": str(selected["config_path"]),
            "runtime_config_sha256": digest(selected["config_raw"])}
        try:
            with ((lane_output / "calls.jsonl").open("xb") as journal,
                  (lane_output / "original-observations.jsonl").open("xb") as observation_journal):
                transport = open_transport(index)
                listing = transport.list_tools()
                verify_native(listing)
                if deadline_ns is not None:
                    require(any(tool.get("name") == "process_observe_hia" for tool in listing),
                            "current producer requires the explicit original-operation observer")
                    observer = OriginalOperationObserver(transport, lane_config["hia_worker"], deadline_ns,
                        lambda event: support.record(observation_journal, event))
                client = ToolClient(transport.call if observer is None else observer,
                    catalog_path=hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
                    journal=lambda event: support.record(journal, event))
                # First Session construction initializes the shared SQLite and
                # immutable profile store. Subsequent independent discoveries
                # do not need to wait for the first lane's four profile reads.
                session = discovery.session(Session, client,
                    prefix="arm64-subjects/" + selection["label"] + "/lane-%d" % index)
                validate_discovery(session, pins, selection)
                progress.record("discovery_complete", lane=index)
                report["tools_list"] = listing
                while True:
                    fixture = pending_fixtures.take()
                    if fixture is None:
                        break
                    row, binding = produce_fixture(support, session, transport, lane_config, pins, selection,
                        fixture, fixture_bytes, bundle, lane_output, journal,
                        progress=progress, lane_index=index, operation_observer=observer)
                    rows.append(row)
                    bindings.append(binding)
                report["status"] = "CAPTURED"
        except BaseException as exc:
            report.update(status="HOLD", error={"type": type(exc).__name__, "message": str(exc)})
            raise
        finally:
            report.update(subjects=rows, original_business_workers=bindings,
                original_observations=[] if observer is None else observer.records,
                qualification_deadline_monotonic_ns=None if deadline_ns is None else str(deadline_ns))
            if client is not None:
                report["calls"] = client.records
            if transport is not None:
                report["transport"] = {"initialize": transport.initialized,
                    "protocol": transport.protocol_records, "stderr": transport.stderr()}
                transport.close()
                report["transport"]["returncode"] = transport.process.returncode
                if transport.process.returncode != 0:
                    report["status"] = "HOLD"
            create_file(lane_output / "capture.json", wire(report))
        require(report["status"] == "CAPTURED", "producer Runtime did not close successfully")
        progress.record("lane_complete", lane=index)
        return rows, bindings, client.records

    # Separate streams, controller ownership and request-key namespaces, with
    # one frozen Worker profile and one unchanged original 180s target clock.
    with ThreadPoolExecutor(max_workers=LANES) as executor:
        groups = list(executor.map(lane, range(LANES)))
    rows = [row for group in groups for row in group[0]]
    rows.sort(key=lambda row: [fixture["name"] for fixture in workload].index(row["name"]))
    require([row["name"] for row in rows] == [fixture["name"] for fixture in workload],
            "original target did not produce exactly the eleven portable fixtures")
    for selected, group in zip(lanes, groups):
        selected["calls"] = group[2]
    progress.record("terminal_inventory_started")
    inventory = retain_terminal_inventory(support, open_transport, lanes, pins, output)
    progress.record("terminal_inventory_complete")
    recheck_target_inputs(support, request, inventory=inventory, source_identity=source_identity,
        source_map=source_map, sources=sources, imports=imports, config_raw=config_raw,
        lanes=lanes, cold_raw=cold_raw, prepared=prepared, progress=progress)
    if observation is not None:
        check_observation_transport(observation, environment, config["hosts"]["loopback"]["ssh_target"])
    progress.record("source_rechecked")
    report = {"schema": CAPTURE_SCHEMA, "status": "CAPTURED", "target": selection["target"],
        "request_sha256": digest(request_raw), "sources": sources, "qualification_sources": qualification_sources,
        "source_manifest_sha256": request["source_manifest_sha256"], "installation": pins,
        "profile_sha256": digest(encoded(config["hia_worker"])), "subjects": rows,
        "original_business_workers": [binding for group in groups for binding in group[1]],
        "original_owner_inventory": inventory, "cold_source_binding": cold_binding,
        "python_source_imports": imports, "objects": 11, "cases": 868, "lanes": LANES,
        "target_native_calls": 0, "machine_proof_selected": False, "subjects_published": False}
    raw_report = wire(report)
    create_file(output / "capture.json", raw_report)
    progress.record("target_complete")
    sys.stdout.buffer.write(wire({"schema": CAPTURE_SCHEMA, "status": "CAPTURED", "target": selection["target"],
                                 "report_sha256": digest(raw_report)}))
    sys.stdout.buffer.flush()
    return 0


def argument_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "runtime-source", "hepta", "cold-report", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-source", "runtime-binary-sha256", "hepta-source", "cold-report-sha256"):
        parser.add_argument("--expected-" + name, required=True)
    parser.add_argument("--allow-disposable-sshd", action="store_true")
    parser.add_argument("--environment-profile", choices=(GITHUB_ENVIRONMENT, EXISTING_DEV_ENVIRONMENT),
                        default=GITHUB_ENVIRONMENT)
    parser.add_argument("--existing-dev-ssh-target")
    parser.add_argument("--existing-dev-ssh-config-file", type=Path,
                        help="existing private Runtime SSH configuration; only existing-dev direct transport")
    parser.add_argument("--existing-dev-root", type=Path)
    parser.add_argument("--observation-transport", choices=("direct", OBSERVATION_POOL), default="direct")
    parser.add_argument("--runtime-phase-timing", action="store_true",
                        help="retain optional fixed-label Runtime phase observations; never qualification")
    return parser


def run_target(support, request, request_path, *, hepta, environment, source_identity,
               source_manifest_sha256, bundle):
    """Publish one anchor only after its original owned command actually succeeds."""
    from tools.hia_selfhost_process_owner import run_owned
    output = Path(request["output"])
    request = {**request, "qualification_deadline_monotonic_ns": str(
        time.monotonic_ns() + QUALIFICATION_SECONDS * 1000000000)}
    request_raw = wire(request)
    create_file(request_path, request_raw)
    command = [sys.executable, "-I", "-B", str(Path(request["runtime_source"]) / DRIVER),
        "--produce-target", "--request", str(request_path), "--request-sha256", digest(request_raw)]
    stdout_path, stderr_path, receipt_path = (output / name for name in
                                             ("producer.stdout.json", "producer.stderr.log", "owner-receipt.json"))
    implementation = read_original(hepta / "tools/hia_selfhost_process_owner.py")
    result = run_owned(command, cwd=Path(request["runtime_source"]), env=environment,
        stdout_path=stdout_path, stderr_path=stderr_path, receipt_path=receipt_path,
        qualification_seconds=QUALIFICATION_SECONDS, cleanup_seconds=CLEANUP_SECONDS)
    # run_owned appends the actually observed supervisor return code and raw
    # receipt hash to its return object. The untouched raw receipt is retained
    # alongside this return; neither is synthesized from an earlier run.
    owned_raw = wire(result)
    create_file(output / "owned-return.json", owned_raw)
    accept_owned_result(result, read_original(receipt_path),
        read_original(Path(str(receipt_path) + ".request.json")), command=command,
        cwd=Path(request["runtime_source"]), environment=environment, stdout_path=stdout_path,
        stderr_path=stderr_path, receipt_path=receipt_path, implementation_sha256=digest(implementation))
    require(read_original(hepta / "tools/hia_selfhost_process_owner.py") == implementation
            and read_original(stderr_path, empty=True) == b""
            and read_original(Path(str(receipt_path) + ".stderr.log"), empty=True) == b"",
            "actual producer or supervisor reported an error or changed its implementation")
    capture_raw = read_original(output / "capture.json")
    capture = document(capture_raw)
    require(read_original(stdout_path) == wire({"schema": CAPTURE_SCHEMA, "status": "CAPTURED",
                "target": request["selection"]["target"], "report_sha256": digest(capture_raw)})
            and capture.get("schema") == CAPTURE_SCHEMA and capture.get("status") == "CAPTURED"
            and capture.get("request_sha256") == digest(request_raw)
            and capture.get("sources") == request["sources"]
            and capture.get("qualification_sources") == request["qualification_sources"]
            and capture.get("source_manifest_sha256") == source_manifest_sha256
            and capture.get("target") == request["selection"]["target"]
            and capture.get("installation") == request["installation"]
            and capture.get("objects") == 11 and capture.get("cases") == 868
            and capture.get("target_native_calls") == 0 and capture.get("machine_proof_selected") is False
            and capture.get("subjects_published") is False
            and capture.get("original_owner_inventory", {}).get("all_original_worker_terminals_confirmed") is True,
            "original producer terminal does not bind its actual complete capture")
    config_raw = read_original(Path(request["config_path"]))
    require(digest(config_raw) == request["config_sha256"]
            and capture["profile_sha256"] == digest(encoded(document(config_raw)["hia_worker"])),
            "completed producer changed its original Runtime profile")
    rows = capture["subjects"]
    require(type(rows) is list and len(rows) == 11
            and all(row["target"] == request["selection"]["target"] for row in rows),
            "original target capture omitted or mixed portable subjects")
    summary = {"schema": SUMMARY_SCHEMA, "status": "PASS", "target": capture["target"],
        "source_tree": source_identity["tree"], "source_manifest_sha256": source_manifest_sha256,
        "subject_records_sha256": digest(wire(rows)), "owned_result_sha256": digest(owned_raw),
        "objects": 11, "target_native_calls": 0, "installation": request["installation"],
        "profile_sha256": capture["profile_sha256"], "original_request_sha256": digest(request_raw),
        "original_capture_sha256": digest(capture_raw), "original_owner_receipt_sha256": result["receipt_sha256"],
        "original_supervisor_request_sha256": result["request_sha256"],
        "original_worker_inventory": capture["original_owner_inventory"],
        "runtime_binary_sha256": request["runtime_binary_sha256"],
        "runtime_source": request["sources"]["runtime"], "qualification_sources": request["qualification_sources"],
        "scope": "Actual ordinary MCP six-owner objects; no target execution or machine proof."}
    prefix = "producers/" + request["selection"]["label"] + "/"
    anchor = {"target": capture["target"],
        "summary": put_bundle(bundle, prefix + "summary.json", wire(summary)),
        "owner": put_bundle(bundle, prefix + "owned-return.json", owned_raw),
        "installation": request["installation"], "profile_sha256": capture["profile_sha256"]}
    create_file(output / "producer-summary.json", wire(summary))
    return rows, anchor, {"target": capture["target"], "status": "PASS",
        "owner_receipt_sha256": result["receipt_sha256"], "owned_return_sha256": digest(owned_raw),
        "capture_sha256": digest(capture_raw), "original_worker_inventory": capture["original_owner_inventory"]}


def main(argv=None):
    args = argument_parser().parse_args(argv)
    ssh_config_file = selected_existing_ssh_config(args)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True, "exporter requires Python -I -B")
    require(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 producer required")
    hepta_source = selected_hepta_source(args.expected_hepta_source)
    require(all(re.fullmatch("[0-9a-f]{64}", value) for value in
                (args.expected_runtime_binary_sha256, args.expected_cold_report_sha256)),
            "operator must pin the original Runtime binary and cold report SHA256")
    runtime, runtime_source, hepta, cold_report = (getattr(args, key).resolve(strict=True)
                                                for key in ("runtime", "runtime_source", "hepta", "cold_report"))
    support, common, qualification_sources = load_reviewed_support(runtime_source, args.expected_runtime_source)
    workspace = common.environment_workspace(args, os.environ)
    require(not args.runtime_phase_timing or args.observation_transport == OBSERVATION_POOL,
            "Runtime phase diagnostics require explicit bounded job observations")
    require(args.observation_transport == "direct" or args.environment_profile == GITHUB_ENVIRONMENT,
            "bounded job-observation pool requires the explicitly selected disposable SSH environment")
    environment = common.preserved_environment(os.environ)
    os.umask(0o077)
    output = args.output.resolve()
    require(output.is_relative_to(workspace), "export output must be in the explicit qualification workspace")
    output.mkdir(mode=0o700)
    private = output.with_name(output.name + ".private")
    private.mkdir(mode=0o700)
    bundle = output / "subjects.pending"
    bundle.mkdir(mode=0o700)
    inputs = output / "inputs"
    inputs.mkdir(mode=0o700)
    targets = output / "targets"
    targets.mkdir(mode=0o700)
    requests = output / "requests"
    requests.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.arm64-six-owner-subject-export.v1", "status": "STARTED",
        "subjects_published": False, "environment_profile": args.environment_profile,
        "qualification_sources": qualification_sources, "targets": [],
        "limits": {"per_target_qualification_seconds": QUALIFICATION_SECONDS,
            "per_target_cleanup_seconds": CLEANUP_SECONDS, "context_wall_ms": CONTEXT_WALL_MS,
            "worker_wall_seconds": WORKER_WALL_SECONDS, "worker_memory_bytes": WORKER_MEMORY_BYTES,
            "parallel_MCP_lanes_per_target": LANES},
        "scope": {"ordinary_Rust_MCP_and_configured_SSH": True, "six_HIA_host_owners": True,
            "target_native_calls": 0, "machine_proof_selected": False, "target_execution_qualified": False,
            "existing_common_gates_replaced": False, "native_worker_release_qualified": False,
            "production_deployed": False, "retained_bundle_is_execution_authority": False}}
    started = time.monotonic_ns()
    ssh = observation = None

    def save():
        report["elapsed_ns"] = str(time.monotonic_ns() - started)
        support.write_json(output / "report.json", report)

    try:
        save()
        sources = {"runtime": support.source_identity(runtime_source, args.expected_runtime_source),
                   "hepta": support.source_identity(hepta, hepta_source)}
        report["sources"] = sources
        report["runtime_binary_sha256"] = runtime_binary_digest(runtime)
        require(report["runtime_binary_sha256"] == args.expected_runtime_binary_sha256,
                "actual Runtime binary differs from the original operator pin")
        report["python"] = {"executable": sys.executable, "version": sys.version}
        imports = support.prepare_source_imports([hepta, runtime_source], private / "exporter-import-cache")
        report["python_source_imports"] = imports
        sys.path.insert(0, str(hepta))
        from tools.hia_arm64_scalar_subjects import RetainedScalarSubjects, OWNER_SOURCES, TARGETS, _source_pins, _tree
        from tools.qualify_hia_macos_arm64_scalar import fixtures, fixture_files
        source_identity, source_map = full_source_manifest(hepta, hepta_source)
        require(source_identity["tree"] == sources["hepta"]["tree"] == _tree(source_map),
                "complete actual producer source does not reconstruct its exact Git tree")
        source_raw = wire(source_map)
        source_ref = put_bundle(bundle, "source-manifest.json", source_raw)
        source_pins = _source_pins(source_map)
        report["producer_source"] = source_identity
        report["source_manifest_sha256"] = digest(source_raw)
        compiler, cold_raw, cold_binding = support.admit_cold_compiler(hepta, cold_report)
        require(digest(cold_raw) == args.expected_cold_report_sha256, "original cold report pin differs")
        report["cold_source_binding"] = cold_binding
        create_file(output / "original-cold-report.json", cold_raw)
        base_directory, base_preparation = support.prepare_native_arm64_owner_components(
            hepta, output, compiler, cold_report, environment)
        core_directory, core_preparation = support.prepare_native_core_arm64_owner_components(
            hepta, output, compiler, cold_report, environment,
            base_directory=base_directory, base_preparation=base_preparation)
        owner_directory, preparation = support.prepare_native_json_core_arm64_owner_components(
            hepta, output, compiler, cold_report, environment, core_directory=core_directory,
            base_directory=base_directory, core_preparation=core_preparation)
        preparation_path = owner_directory / "preparation.json"
        preparation_sha = digest(read_original(preparation_path))
        require(inspect_preparation(support, preparation_path, preparation_sha) == preparation,
                "original six-owner preparation changed before MCP production")
        report["owner_preparation"] = {"path": str(preparation_path), "sha256": preparation_sha}
        owners = {role: preparation[role] for role in OWNER_SOURCES}
        owners["compiler_sha256"] = preparation["compiler_sha256"]
        owner_manifests = {}
        for role in OWNER_SOURCES:
            raw = read_original(Path(owners[role]["manifest_path"]))
            require(digest(raw) == owners[role]["manifest_sha256"], "original selected owner manifest changed")
            owner_manifests[role] = put_bundle(bundle, "owner-manifests/" + role + ".json", raw)
        for name, raw in fixture_files().items():
            put_bundle(bundle, "fixtures/" + name, raw)
        if args.environment_profile == EXISTING_DEV_ENVIRONMENT:
            ssh = existing_dev_ssh(support, private, output, environment,
                target=args.existing_dev_ssh_target, ssh_config_file=ssh_config_file)
        else:
            ssh = support.DisposableSSH(private, output, environment)
        ssh.start()
        if ssh_config_file is not None:
            report["existing_dev_ssh_configuration"] = ssh.ssh_config_inputs.evidence()
        observation = prepare_observation_transport(ssh, private, args.observation_transport)
        report["selected_job_observation_transport"] = args.observation_transport
        if observation is not None:
            report["observation_transport"] = observation
        save()
        rows, anchors, backend_pins = [], [], set()
        for selection in support.HOSTED_ARM64_OBJECTS:
            target_output = targets / selection["label"]
            target_output.mkdir(mode=0o700)
            target_private = private / selection["label"]
            target_private.mkdir(mode=0o700)
            argv = [sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
                "--installation-manifest", "--hosted-scalar-object-profile", selection["profile"],
                *support.native_json_core_arm64_owner_worker_argv(preparation)]
            installed = support.retained_selfhost_command(argv, directory=target_output,
                label="installation", environment=environment, timeout=30, working_directory=hepta)
            require(installed.returncode == 0 and installed.stderr == b"",
                    "actual selected Worker installation failed")
            pins = document(installed.stdout)
            require(type(pins) is dict and set(pins) == PIN_FIELDS
                    and all(type(value) is str and re.fullmatch("[0-9a-f]{64}", value) for value in pins.values())
                    and all(pins[key] == source_pins[key] for key in ("worker_sha256", "catalog_sha256"))
                    and pins["catalog_sha256"] == digest(read_original(runtime_source / "src/mcp/hia_tool_catalog.json"))
                    and pins["backend_sha256"] not in backend_pins,
                    "actual target installation does not match the complete source and distinct selected backend")
            backend_pins.add(pins["backend_sha256"])
            config = runtime_configuration(hepta=hepta, runtime_source=runtime_source, output=output,
                private=target_private, inputs=inputs,
                ssh_target=ssh.target if observation is None else observation["ssh_target"], pins=pins, selection=selection,
                operator_fields=support.native_json_core_arm64_owner_operator_fields(preparation), python=sys.executable,
                ssh_config_file=ssh_config_file)
            config_path = target_output / "runtime-config.json"
            config_raw = wire(config)
            create_file(config_path, config_raw)
            request = {"schema": REQUEST_SCHEMA, "runtime": str(runtime), "runtime_source": str(runtime_source),
                "hepta": str(hepta), "sources": sources, "runtime_binary_sha256": report["runtime_binary_sha256"],
                "qualification_sources": qualification_sources, "output": str(target_output),
                "private": str(target_private), "bundle": str(bundle), "config_path": str(config_path),
                "config_sha256": digest(config_raw), "source_manifest_sha256": digest(source_raw),
                "preparation_path": str(preparation_path), "preparation_sha256": preparation_sha,
                "selection": selection, "installation": pins, "cold_report": str(cold_report),
                "cold_report_sha256": digest(cold_raw)}
            if observation is not None:
                request["observation_transport"] = observation
            if args.runtime_phase_timing:
                request["runtime_phase_timing"] = True
            selected_rows, anchor, observed = run_target(support, request, requests / (selection["label"] + ".json"),
                hepta=hepta, environment=ssh.env, source_identity=source_identity,
                source_manifest_sha256=digest(source_raw), bundle=bundle)
            rows.extend(selected_rows)
            anchors.append(anchor)
            report["targets"].append(observed)
            save()
        require([anchor["target"] for anchor in anchors] == list(TARGETS) and len(rows) == 22,
                "both original target qualifications are required before publication")
        after_identity, after_map = full_source_manifest(hepta, hepta_source)
        require(after_identity == source_identity and after_map == source_map
                and support.source_identity(runtime_source, args.expected_runtime_source) == sources["runtime"]
                and [support.source_import_inventory(root) for root in (hepta, runtime_source)] == imports
                and runtime_binary_digest(runtime) == report["runtime_binary_sha256"]
                and read_original(cold_report) == cold_raw
                and inspect_preparation(support, preparation_path, preparation_sha) == preparation,
                "original source, Runtime, cold compiler or owner components changed before publication")
        if observation is not None:
            close_observation_transport(observation, ssh.env)
            observation = None
            report["original_observation_socket_parent_removed_after_empty_check"] = True
        cleanup_errors = ssh.close()
        ssh = None
        require(not cleanup_errors, "original SSH selection changed: " + "; ".join(cleanup_errors))
        manifest = {"schema": SUBJECTS_SCHEMA, "owner_profile": PROFILE,
            "producer_source": {**source_identity, "manifest": source_ref,
                                "source_snapshot_sha256": source_pins["source_snapshot_sha256"]},
            "owner_binding": owners, "owner_manifests": owner_manifests,
            "producer_anchors": anchors, "subjects": rows}
        raw_manifest = wire(manifest)
        manifest_path = bundle / "subjects.json"
        create_file(manifest_path, raw_manifest)
        consumer_source = {name: row["sha256"] for name, row in source_map.items()}
        checks = []
        for target in TARGETS:
            retained = RetainedScalarSubjects(manifest_path, digest(raw_manifest), target=target,
                consumer_source=consumer_source, workload=fixtures(), fixtures=fixture_files())
            checks.append(retained.check())
        # No manifest is published under the advertised final path until both
        # real owners and the unmodified consumer have accepted every raw file.
        final_bundle = output / "subjects"
        require(not final_bundle.exists(), "portable destination must be new")
        bundle.rename(final_bundle)
        report.update(status="PASS", subjects_published=True, subjects={
            "manifest": str(final_bundle / "subjects.json"), "sha256": digest(raw_manifest),
            "objects": 22, "cases_per_target": 868}, retained_consumer_checks=checks)
    except BaseException as exc:
        report.update(status="HOLD", subjects_published=False,
                      error={"type": type(exc).__name__, "message": str(exc)})
        traceback.print_exc()
    finally:
        if observation is not None and ssh is not None:
            try:
                close_observation_transport(observation, ssh.env)
                observation = None
                report["original_observation_socket_parent_removed_after_empty_check"] = True
            except BaseException as exc:
                report.update(status="HOLD", subjects_published=False,
                              observation_cleanup_error="original observation owner cleanup: " + str(exc))
        if ssh is not None:
            try:
                errors = ssh.close()
            except BaseException as exc:
                errors = ["original SSH cleanup: " + str(exc)]
            if errors:
                report.update(status="HOLD", subjects_published=False, cleanup_errors=errors)
        save()
    print(json.dumps({"status": report["status"], "subjects_published": report["subjects_published"],
                      "report": str(output / "report.json"), "subjects": report.get("subjects")}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--produce-target"]:
        raise SystemExit(produce_target(sys.argv[2:]))
    raise SystemExit(main())
