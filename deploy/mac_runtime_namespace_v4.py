#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Durable v4 request routing and a closed recovery dispatch contract.

This separate protocol does not alter the v3 upgrade policy. The default
legacy authority denies new requests: an empty journal says nothing about
requests accepted by an older controller. Native server integration and a
qualified legacy authority remain separate admission requirements.
"""
import base64
import hashlib
import os
from pathlib import Path
import re
import stat
import types
import threading

UPGRADE_SHA256 = "c45510c5de3153b8695e7cae44c1fca0edf56076193181dede85e52540fd56e0"
SCHEMA = "hepta.operator.namespace-routes.v4"
MAX_REQUEST = 65536
MAX_COMPACT_RECEIPT = 8192
MAX_NATIVE_OBSERVATION = 65536
MAX_MANAGEMENT_RESPONSE = 1024 * 1024
# JSON string escaping needs at most six bytes per original UTF-8 byte.
# Also reserve the full bounded gateway request for its echoed request ID,
# plus the fixed MCP envelope. Native integer IDs use a subset of this bound.
MAX_MCP_RESPONSE_FRAME = 6 * MAX_MANAGEMENT_RESPONSE + 2 * MAX_REQUEST + 8192
MAX_EVENTS = 4096
NEW_METHODS = frozenset(("process_start",))
RECOVERY_METHODS = frozenset(("process_status", "process_read", "process_wait"))
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
HEX = re.compile(r"[0-9a-f]{64}")


def _upgrade():
    path = Path(__file__).resolve().parent / "mac_runtime_upgrade.py"
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_uid != os.geteuid() or before.st_mode & 0o022):
            raise ValueError("trusted pinned filesystem helper required")
        raw = stream.read(1024 * 1024 + 1)
        after = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_mode", "st_uid", "st_nlink")
    if (tuple(getattr(before, k) for k in fields) != tuple(getattr(after, k) for k in fields)
            or hashlib.sha256(raw).hexdigest() != UPGRADE_SHA256):
        raise ValueError("filesystem helper identity changed")
    module = types.ModuleType("namespace_v4_pinned_upgrade")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


U = _upgrade()
require = U.require
encode = U.encode


def directory_identity(path):
    with U.parent(path):
        pass
    metadata = U.P.private_directory(path)
    return {key: metadata[key] for key in ("device", "inode", "uid", "mode")}


def _name(value):
    require(type(value) is str and NAME.fullmatch(value) and value not in (".", ".."), "bounded identity required")
    return value


def _endpoint(value):
    require(type(value) is dict and set(value) == {
        "generation", "controller_state", "host", "ssh_target", "remote_job_root",
        "binary_sha256", "config_sha256", "remote_namespace"}, "closed endpoint binding required")
    _name(value["generation"])
    _name(value["host"])
    require(type(value["ssh_target"]) is str and 0 < len(value["ssh_target"]) <= 256
            and all(32 < ord(c) < 127 for c in value["ssh_target"]), "explicit configured SSH target required")
    for key in ("binary_sha256", "config_sha256"):
        require(type(value[key]) is str and HEX.fullmatch(value[key]), "fixed image/configuration digest required")
    remote = value["remote_job_root"]
    require(type(remote) is str and remote.startswith("/") and str(Path(remote)) == remote
            and remote != "/" and ".." not in Path(remote).parts, "canonical remote job root spelling required")
    physical = value["remote_namespace"]
    require(type(physical) is dict and set(physical) == {
        "schema", "platform", "boot_session", "path", "device", "inode", "uid", "mode", "ancestors"},
        "complete native remote-namespace identity required")
    require(physical["schema"] == "hepta.operator.remote-namespace.v4"
            and physical["platform"] in ("linux", "darwin") and physical["path"] == remote
            and type(physical["boot_session"]) is str
            and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", physical["boot_session"])
            and all(type(physical[k]) is int and physical[k] >= 0 for k in ("device", "inode", "uid", "mode"))
            and physical["inode"] > 0 and physical["mode"] == 0o700,
            "invalid native remote-namespace identity")
    chain = physical["ancestors"]
    require(type(chain) is list and 1 <= len(chain) <= 129
            and all(type(item) is dict and set(item) == {"device", "inode"}
                    and all(type(item[k]) is int and item[k] >= 0 for k in item) for item in chain)
            and chain[-1] == {k: physical[k] for k in ("device", "inode")},
            "descriptor-observed remote ancestry required")
    state = value["controller_state"]
    require(type(state) is dict and set(state) == {"path", "device", "inode", "uid", "mode"},
            "complete controller-state identity required")
    require(Path(state["path"]).is_absolute() and directory_identity(state["path"]) ==
            {k: state[k] for k in ("device", "inode", "uid", "mode")},
            "controller-state namespace changed")
    return U.P.decode(encode(value))


def _request(operation, key, arguments):
    require(operation in NEW_METHODS, "unimplemented new-effect method refused")
    _name(key)
    require(type(arguments) is dict and arguments.get("idempotency_key") == key,
            "original request key required")
    normalized = {**_native_request_binding(arguments), "idempotency_key":key}
    require(len(encode(normalized)) - 1 <= MAX_REQUEST, "normalized native request exceeds its fixed bounded input capacity")
    raw = encode(arguments)
    require(len(raw) <= MAX_REQUEST, "request exceeds bounded journal input")
    return {"operation": operation, "key": key, "request_sha256": U.sha(raw),
            "request_base64": base64.b64encode(raw).decode()}


def _native_request_binding(arguments):
    """Exact302 RequestBinding: ten alphabetical fields, UTF-8 JSON, no newline.

    Rust's original field-level digest does not include idempotency_key. The
    outer journal binds that key and complete original argument bytes separately.
    Native observations must independently return the same digest before use.
    """
    require(type(arguments) is dict and set(arguments) <= {
        "host", "executable", "args", "cwd", "env", "stdin", "timeout_seconds",
        "idempotency_key", "nice", "cpu_quota_percent", "memory_max_bytes"},
        "closed native process_start arguments required")
    require(type(arguments.get("host")) is str and type(arguments.get("executable")) is str,
            "native host and executable required")
    require(type(arguments.get("args", [])) is list
            and all(type(x) is str for x in arguments.get("args", [])), "native argv must be strings")
    require(type(arguments.get("env", {})) is dict
            and all(type(k) is str and type(v) is str for k,v in arguments.get("env", {}).items()),
            "native environment must be string pairs")
    for key in ("cwd", "stdin"):
        require(arguments.get(key) is None or type(arguments[key]) is str, "native optional string required")
    for key, bits in (("nice", 8), ("cpu_quota_percent", 16), ("memory_max_bytes", 64), ("timeout_seconds", 64)):
        value = arguments.get(key)
        require(value is None or type(value) is int and 0 <= value < 2 ** bits, "native integer width differs")
    values = {"args": arguments.get("args", []), "cpu_quota_percent": arguments.get("cpu_quota_percent"),
              "cwd": arguments.get("cwd"), "env": arguments.get("env", {}),
              "executable": arguments["executable"], "host": arguments["host"],
              "memory_max_bytes": arguments.get("memory_max_bytes"), "nice": arguments.get("nice"),
              "stdin": arguments.get("stdin"), "timeout_seconds": arguments.get("timeout_seconds")}
    return values


def native_request_digest(arguments):
    return U.sha(encode(_native_request_binding(arguments))[:-1])


class UnknownOriginal(RuntimeError):
    """The original route must be observed; no other endpoint may be tried."""


class LegacyAuthorityUnavailable:
    def admit_new_key(self, *, operation, key, request_sha256, endpoint):
        raise ValueError("legacy key ownership is unqualified; no new dispatch")


class RouteJournal:
    """One exclusive authority with fsynced intent-before-dispatch records."""

    @staticmethod
    def create(path, endpoints):
        path = U.P.absolute(path)
        require(type(endpoints) is list and 1 <= len(endpoints) <= 16, "bounded endpoint list required")
        values = [_endpoint(v) for v in endpoints]
        require(len({v["generation"] for v in values}) == len(values), "duplicate endpoint generation")
        for index, left in enumerate(values):
            for right in values[index + 1:]:
                lp, rp = (Path(v["controller_state"]["path"]) for v in (left, right))
                require(not lp.is_relative_to(rp) and not rp.is_relative_to(lp)
                        and (left["controller_state"]["device"], left["controller_state"]["inode"])
                        != (right["controller_state"]["device"], right["controller_state"]["inode"]),
                        "controller namespaces overlap")
                physical_left, physical_right = left["remote_namespace"], right["remote_namespace"]
                if (physical_left["platform"], physical_left["boot_session"]) == (
                        physical_right["platform"], physical_right["boot_session"]):
                    lp, rp = Path(left["remote_job_root"]), Path(right["remote_job_root"])
                    left_id = {k: physical_left[k] for k in ("device", "inode")}
                    right_id = {k: physical_right[k] for k in ("device", "inode")}
                    require(not lp.is_relative_to(rp) and not rp.is_relative_to(lp)
                            and left_id not in physical_right["ancestors"]
                            and right_id not in physical_left["ancestors"],
                            "physical remote job namespaces overlap, including aliases")
        with U.parent(path) as (parent, name):
            os.mkdir(name, 0o700, dir_fd=parent)
            os.fsync(parent)
            directory = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            root_identity = os.fstat(directory)
            owned = {}
            def publish_owned(leaf, raw):
                descriptor = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                                     os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
                metadata = os.fstat(descriptor)
                owned[leaf] = (metadata.st_dev, metadata.st_ino)
                with os.fdopen(descriptor, "wb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    require(stream.write(raw) == len(raw), "incomplete new route manifest publication")
                    stream.flush()
                    os.fsync(stream.fileno())
                os.fsync(directory)
                return U.guard(path / leaf)[1]
            try:
                lock = publish_owned("owner.lock", b"")
                manifest = {"schema": SCHEMA, "directory": directory_identity(path), "lock": lock,
                            "endpoints": values, "legacy_authority_required": True}
                raw_manifest = encode(manifest)
                require(len(raw_manifest) <= MAX_REQUEST,
                        "route manifest exceeds bounded snapshot input (%d bytes)" % len(raw_manifest))
                publish_owned("manifest.json", raw_manifest)
                publish_owned("cursor.json", encode({"count": 0, "tail": "0" * 64}))
                receipt = {"path": str(path), "manifest_sha256": U.sha(raw_manifest)}
                # Creation grants no authority and returns a pin only after the
                # ordinary bounded reader can reopen and close this journal.
                with RouteJournal(path, receipt["manifest_sha256"]):
                    pass
                return receipt
            except BaseException as error:
                try:
                    current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                    require((current.st_dev, current.st_ino) == (root_identity.st_dev, root_identity.st_ino)
                            and stat.S_ISDIR(current.st_mode), "new route directory changed during cleanup")
                    require(set(os.listdir(directory)) == set(owned), "unexpected new route creation member")
                    for leaf, identity in owned.items():
                        current = os.stat(leaf, dir_fd=directory, follow_symlinks=False)
                        require((current.st_dev, current.st_ino) == identity and stat.S_ISREG(current.st_mode)
                                and current.st_uid == os.geteuid() and current.st_nlink == 1,
                                "new route creation member was replaced")
                    for leaf in owned:
                        os.unlink(leaf, dir_fd=directory)
                    os.fsync(directory)
                    os.rmdir(name, dir_fd=parent)
                    os.fsync(parent)
                except BaseException as cleanup_error:
                    raise error from cleanup_error
                raise
            finally:
                os.close(directory)

    def __init__(self, path, manifest_sha256):
        self.path = U.P.absolute(path)
        require(type(manifest_sha256) is str and HEX.fullmatch(manifest_sha256), "pinned route manifest required")
        self.manifest_sha256 = manifest_sha256
        self.lease = None
        self.owner_pid, self.owner_thread = os.getpid(), threading.get_ident()
        raw, _ = U.P.snapshot(self.path / "manifest.json", MAX_REQUEST, private=True)
        require(U.sha(raw) == manifest_sha256, "route manifest changed")
        self.manifest = U.P.decode(raw)
        require(set(self.manifest) == {"schema", "directory", "lock", "endpoints", "legacy_authority_required"}
                and self.manifest["schema"] == SCHEMA
                and self.manifest["legacy_authority_required"] is True, "invalid routing manifest")
        require(directory_identity(self.path) == self.manifest["directory"], "route directory replaced")
        require(U.guard(self.path / "owner.lock")[1] == self.manifest["lock"], "route owner lock missing or replaced")
        try:
            self.lease = U.Lease(self.path / "owner.lock").__enter__()
            self._check()
            self.reload()
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.lease is not None:
            self.lease.__exit__(None, None, None)
            self.lease = None

    def __enter__(self):
        return self

    def __exit__(self, *unused):
        self.close()

    def _check(self):
        require(self.lease is not None, "route owner is closed")
        require((os.getpid(), threading.get_ident()) == (self.owner_pid, self.owner_thread),
                "route authority cannot cross a process or thread boundary")
        self.lease.check()
        require(directory_identity(self.path) == self.manifest["directory"], "route namespace replaced")
        require(U.guard(self.path / "owner.lock")[1] == self.manifest["lock"], "route owner identity changed")
        raw, _ = U.P.snapshot(self.path / "manifest.json", MAX_REQUEST, private=True)
        require(U.sha(raw) == self.manifest_sha256, "route manifest changed")

    def reload(self):
        self._check()
        raw, _ = U.P.snapshot(self.path / "cursor.json", MAX_REQUEST, private=True)
        cursor = U.P.decode(raw)
        require(set(cursor) == {"count", "tail"} and type(cursor["count"]) is int
                and 0 <= cursor["count"] <= MAX_EVENTS and HEX.fullmatch(cursor["tail"]), "invalid route cursor")
        expected = {"manifest.json", "owner.lock", "cursor.json"}
        expected |= {f"event-{index:08d}.json" for index in range(cursor["count"])}
        require(set(os.listdir(self.path)) == expected, "missing, partial or unexpected routing history")
        previous, entries, rows = "0" * 64, {}, []
        for index in range(cursor["count"]):
            raw, _ = U.P.snapshot(self.path / f"event-{index:08d}.json", 2 * MAX_REQUEST, private=True)
            event = U.P.decode(raw)
            require(set(event) == {"index", "previous", "kind", "data"} and event["index"] == index
                    and type(event["index"]) is int and event["previous"] == previous, "route event chain differs")
            data, kind = event["data"], event["kind"]
            require(type(data) is dict and kind in ("intent", "unknown", "accepted"), "invalid route event")
            key = _name(data.get("key"))
            if kind == "intent":
                require(key not in entries and set(data) == {"operation", "key", "request_sha256",
                        "request_base64", "endpoint"}, "duplicate or incomplete original route")
                request = base64.b64decode(data["request_base64"], validate=True)
                require(len(request) <= MAX_REQUEST and U.sha(request) == data["request_sha256"],
                        "original request bytes differ")
                require(_request(data["operation"], key, U.P.decode(request)) ==
                        {k: data[k] for k in ("operation", "key", "request_sha256", "request_base64")},
                        "original request contract differs")
                require(data["endpoint"] in self.manifest["endpoints"], "route generation was substituted")
                entries[key] = {**data, "state": "uncertain", "response": None}
            elif kind == "unknown":
                require(set(data) == {"key"} and key in entries and entries[key]["state"] == "uncertain",
                        "unknown result lacks its original request")
            else:
                require(set(data) == {"key", "response"} and key in entries
                        and entries[key]["state"] == "uncertain", "acceptance lacks its original uncertain route")
                self._response(entries[key], data["response"])
                entries[key].update(state="accepted", response=data["response"])
            previous = U.sha(raw)
            rows.append(event)
        require(previous == cursor["tail"], "missing or replaced route tail")
        self._check()
        self.entries, self.rows, self.cursor = entries, rows, cursor

    def _append(self, kind, data):
        self.reload()
        require(self.cursor["count"] < MAX_EVENTS, "route history capacity exhausted")
        index = self.cursor["count"]
        event = {"index": index, "previous": self.cursor["tail"], "kind": kind, "data": data}
        raw = encode(event)
        U.publish(self.path, f"event-{index:08d}.json", raw)
        next_cursor = encode({"count": index + 1, "tail": U.sha(raw)})
        U.publish(self.path, "cursor.pending", next_cursor)
        self._check()
        with U.parent(self.path / "cursor.json") as (parent, name):
            os.replace("cursor.pending", name, src_dir_fd=parent, dst_dir_fd=parent)
            os.fsync(parent)
        self.reload()

    def original(self, key, request=None, generation=None):
        self.reload()
        entry = self.entries.get(_name(key))
        if entry is None:
            return None
        if request is not None:
            require(all(entry[k] == request[k] for k in request), "same key has different original arguments")
        if generation is not None:
            require(entry["endpoint"]["generation"] == generation, "cross-generation rerouting refused")
        return U.P.decode(encode(entry))

    def reserve(self, request, endpoint, *, authority):
        self.reload()
        require(request["key"] not in self.entries, "original route already reserved")
        require(endpoint in self.manifest["endpoints"], "unqualified endpoint")
        require(U.P.decode(base64.b64decode(request["request_base64"]))["host"] == endpoint["host"],
                "original host differs from selected endpoint")
        _endpoint(endpoint)
        # Only a separately qualified legacy owner may establish new-key eligibility.
        # No manifest, empty directory, new generation or caller boolean substitutes.
        authority.admit_new_key(operation=request["operation"], key=request["key"],
                                request_sha256=request["request_sha256"], endpoint=endpoint)
        self.reload()
        require(request["key"] not in self.entries, "reentrant original-key admission refused")
        self._append("intent", {**request, "endpoint": endpoint})
        return self.original(request["key"])

    @staticmethod
    def _response(entry, response):
        require(type(response) is dict and set(response) == {"job_id", "host", "generation", "request_sha256",
                "response_base64", "response_sha256"},
                "complete accepted job binding required")
        _name(response["job_id"])
        require(type(response["response_base64"]) is str and len(response["response_base64"]) <= 4 * MAX_COMPACT_RECEIPT // 3 + 4,
                "bounded original response required")
        raw = base64.b64decode(response["response_base64"], validate=True)
        require(len(raw) <= MAX_COMPACT_RECEIPT and U.sha(raw) == response["response_sha256"],
                "original response bytes differ")
        payload = U.P.decode(raw)
        require(type(payload) is dict and set(payload) == {"schema", "job", "native_result_sha256",
                "binding_only", "execution_state_included", "observation_only", "reused", "retried_launch", "launch"}
                and payload["schema"] == "hepta.operator.bound-receipt.v4"
                and payload["binding_only"] is True and payload["execution_state_included"] is False
                and type(payload["observation_only"]) is bool and type(payload["reused"]) is bool
                and payload["retried_launch"] is False and payload["launch"] is None
                and type(payload["native_result_sha256"]) is str and HEX.fullmatch(payload["native_result_sha256"])
                and type(payload.get("job")) is dict,
                "original native compact binding receipt required")
        job = payload["job"]
        require(set(job) == {"id", "host", "ssh_target", "remote_job_dir", "idempotency_key", "request_digest"},
                "closed original native job binding required")
        arguments = U.P.decode(base64.b64decode(entry["request_base64"], validate=True))
        require(entry["operation"] == "process_start",
                "native receipt normalization is qualified only for process_start")
        digest = native_request_digest(arguments)
        require(job.get("id") == response["job_id"]
                and job.get("host") == entry["endpoint"]["host"]
                and job.get("ssh_target") == entry["endpoint"]["ssh_target"]
                and job.get("remote_job_dir") == entry["endpoint"]["remote_job_root"] + "/" + response["job_id"]
                and job.get("idempotency_key") == entry["key"]
                and job.get("request_digest") == digest,
                "inner native job, host, key, request digest or namespace differs")
        require(response["host"] == entry["endpoint"]["host"]
                and response["generation"] == entry["endpoint"]["generation"]
                and response["request_sha256"] == entry["request_sha256"], "cross-route acceptance refused")

    def accepted(self, key, response):
        entry = self.original(key)
        require(entry is not None and entry["state"] == "uncertain", "acceptance is not pending")
        self._response(entry, response)
        self._append("accepted", {"key": key, "response": response})
        return self.original(key)

    def unknown(self, key):
        entry = self.original(key)
        require(entry is not None and entry["state"] == "uncertain", "original request is not uncertain")
        if not any(r["kind"] == "unknown" and r["data"]["key"] == key for r in self.rows):
            self._append("unknown", {"key": key})


class DispatchGate:
    """Protocol entry with immutable routing and a deny-by-default recovery mode.

    A transport adapter must preserve original requests and perform a read-only
    original-route reconciliation. This class never substitutes another route.
    Production wiring is not installed by importing or constructing the class.
    """

    def __init__(self, journal, backend, *, authority=None, role="production"):
        require(role in ("production", "recovery"), "unknown route-owner role")
        self.journal, self.backend, self.role = journal, backend, role
        self.authority = authority if authority is not None else LegacyAuthorityUnavailable()
        self.closed = False

    def close(self):
        self.closed = True
        self.journal.close()

    def submit(self, operation, key, arguments, generation):
        require(not self.closed and self.role == "production",
                "recovery owner and closed gateway cannot allocate effects")
        request = _request(operation, key, arguments)
        _name(generation)
        original = self.journal.original(key, request, generation)
        if original is not None:
            _endpoint(original["endpoint"])
            if original["state"] == "accepted":
                return original["response"]
            # Never call dispatch_original again for a durably reserved key.
            response = self.backend.reconcile_original(original)
            if response is None:
                raise UnknownOriginal("original acceptance is unknown; retain the original route")
            return self.journal.accepted(key, response)["response"]
        endpoint = next((v for v in self.journal.manifest["endpoints"]
                         if v["generation"] == generation), None)
        require(endpoint is not None, "unqualified endpoint generation")
        original = self.journal.reserve(request, endpoint, authority=self.authority)
        try:
            response = self.backend.dispatch_original(original)
        except BaseException as error:
            try:
                self.journal.unknown(key)
            except BaseException as recording_error:
                if not isinstance(error, Exception):
                    raise error from recording_error
                raise
            if not isinstance(error, Exception):
                raise
            raise UnknownOriginal("original dispatch has no conclusive response") from None
        return self.journal.accepted(key, response)["response"]

    def manage(self, method, key, host, job_id, arguments=None):
        require(not self.closed and method in RECOVERY_METHODS,
                "closed management allowlist: no starts, PTY, writes, HIA, cancel or retire")
        original = self.journal.original(key)
        require(original is not None and original["state"] == "accepted", "retained original job required")
        _endpoint(original["endpoint"])
        response = original["response"]
        require(host == original["endpoint"]["host"] and job_id == response["job_id"],
                "management request is cross-routed")
        if arguments is None:
            return self.backend.observe_original(method, original)
        require(type(arguments) is dict and arguments.get("host") == host
                and arguments.get("job_id") == job_id, "original management arguments required")
        return self.backend.observe_original(method, original, arguments)

    def recover_original(self, key):
        require(not self.closed, "closed route owner")
        original = self.journal.original(key)
        require(original is not None, "missing original route is not a new request")
        _endpoint(original["endpoint"])
        if original["state"] == "accepted":
            return original["response"]
        response = self.backend.reconcile_original(original)
        if response is None:
            raise UnknownOriginal("original route remains uncertain")
        return self.journal.accepted(key, response)["response"]
