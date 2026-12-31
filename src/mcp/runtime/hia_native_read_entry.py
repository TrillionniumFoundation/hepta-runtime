# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Capture an explicitly selected native Read subject in the original owner.

Embedded after hia_worker_entry.py and hia_native_read_pipe.py. This capture
does not create a job, acquire a lease, or authorize a terminal release.
"""
import resource as _nre_resource

_NRE_PROFILE = "linux-x86_64-native-read-word-operator-snapshot-v2"
_NRE_LIMITS = {
    "native_process_seconds": 3, "wall_seconds": 20, "cleanup_seconds": 3,
    "CPU_seconds": 10, "address_bytes": 2 << 30, "stack_bytes": 8 << 20,
    "core_bytes": 0, "file_bytes": 67112960, "output_bytes": 8 << 20,
    "stderr_bytes": 1 << 16, "request_bytes": 512 << 10,
    "nofile": "inherit-and-check",
}
_NRE_ROLES = (
    "hia-worker-admit", "hia-worker-journal-call", "hia-agent-worker-arguments",
    "hia-agent-mcp-input-schema", "hia-agent-journal-read-workflow",
    "hia-agent-journal", "hia-agent-read-carrier", "hia-agent-store",
    "hia-agent-store-ready", "hia-agent-read-effect", "hia-agent-read-request",
    "hia-agent-read-page", "hia-worker-data", "hia-artifact",
    "hia-agent-store-unique", "hia-worker-response", "hia-agent-mcp-response-schema",
    "hia-agent-journal-cost", "hia-worker-terminal",
)
_NRE_NAMES = tuple(sorted((*_NRE_ROLES, "hia-agent-batch-commit",
    "hia-agent-read-launcher", "hia-agent-store-init", "hia-sqlite-agent-cost-sequence",
    "module-0.bin", "module-1.bin", "module-2.bin", "module-3.bin")))
_NRE_FALSE_SCOPES = (
    "cold_qualified", "final_release_pair_qualified", "installed_worker_qualified",
    "ordinary_mcp_worker_qualified", "release_or_recovery_qualified",
    "subject_publication_authorized", "whole_worker_release_qualified",
)


def _nre_require(value, message):
    if not value:
        _hr_reject("native Read: " + message)


def _nre_digest(raw):
    return {"bytes": len(raw), "sha256": _hr_sha(raw)}


def _nre_pin_row(value, maximum, external=False):
    names = ("path", "bytes", "mode", "sha256") if external else ("bytes", "sha256")
    _hr_keys(value, names)
    _hr_pin(value["sha256"])
    _nre_require(value["sha256"] != "0" * 64 and type(value["bytes"]) is int
                 and 0 < value["bytes"] <= maximum, "input extent or digest differs")
    if external:
        _hr_absolute(value["path"])
        _nre_require(type(value["mode"]) is int and value["mode"] in (0o400, 0o600),
                     "external input mode differs")


def _nre_overlap(left, right):
    return left == right or left.startswith(right + "/") or right.startswith(left + "/")


def _nre_entry(subject, subject_sha256, profile):
    _hr_keys(subject, ("schema", "profile", "selection_kind", "implementation", "target",
        "source", "collection", "installation", "roles", "capsule", "native_identity",
        "identity", "capsule_authority", "launcher_platform", "evidence", "limits"))
    _nre_require(subject["schema"] == "hepta.hia.worker-release-subject.v2"
        and subject["profile"] == _NRE_PROFILE
        and subject["selection_kind"] == "operator-pinned-native-read-v2"
        and subject["implementation"] == "native-hia-read"
        and subject["target"] == "linux-x86_64-lp64", "closed subject identity differs")
    _hr_keys(profile, ("schema", "implementation", "host", "state_root", "artifact_roots",
                       "selection", "identity", "limits"))
    _nre_require(profile["schema"] == "hepta.hia.native-read-operator-profile.v2"
        and profile["implementation"] == "native-hia-read"
        and profile["identity"] == subject["identity"], "original profile identity differs")
    for limits in (subject["limits"], profile["limits"]):
        _nre_require(limits == _NRE_LIMITS and all(type(limits[k]) is int
            for k in _NRE_LIMITS if k != "nofile"), "original resource limits differ")
    selection = profile["selection"]
    _hr_keys(selection, ("profile", "subject", "ledger"))
    _nre_require(selection["profile"] == _NRE_PROFILE, "selection profile differs")
    for row in (selection["subject"], selection["ledger"]):
        _hr_keys(row, ("path", "sha256")); _hr_absolute(row["path"]); _hr_pin(row["sha256"])
    _nre_require(selection["subject"]["sha256"] == subject_sha256,
                 "selected subject digest differs")
    _hr_absolute(profile["state_root"])
    roots = profile["artifact_roots"]
    _nre_require(roots == [], "this native Read capsule has no external artifact-root scope")
    installed = subject["installation"]
    _hr_keys(installed, ("root", "inventory", "inventory_sha256", "launcher"))
    _hr_absolute(installed["root"]); _hr_pin(installed["inventory_sha256"])
    _nre_require(installed["root"].rsplit("/", 1)[-1] == subject["collection"]["sha256"],
                 "installation is not its digest-named directory")
    _nre_pin_row(subject["capsule"], 1 << 20, True)
    _nre_pin_row(subject["native_identity"], 1 << 16, True)
    _hr_keys(subject["evidence"], ("installation", "capsule", "ordinary_read"))
    outside = [subject["capsule"]["path"], subject["native_identity"]["path"],
               selection["subject"]["path"], selection["ledger"]["path"], installed["root"]]
    for row in subject["evidence"].values():
        _hr_keys(row, ("schema", "producer", "report"))
        _nre_pin_row(row["report"], 16 << 20, True); outside.append(row["report"]["path"])
    for index, path in enumerate(outside):
        _nre_require(not _nre_overlap(path, profile["state_root"])
            and not any(_nre_overlap(path, other) for other in outside[index + 1:]),
            "immutable inputs overlap each other or mutable state")
    launcher = installed["launcher"]
    executable = {key: launcher[key] for key in ("bytes", "mode", "sha256")}
    executable["path"] = installed["root"] + "/hia-agent-read-launcher"
    return {
        "schema": "hepta.hia.native-read-entry-contract.v1", "profile": _NRE_PROFILE,
        "subject_sha256": subject_sha256, "collection_sha256": subject["collection"]["sha256"],
        "inventory_sha256": installed["inventory_sha256"], "state_root": profile["state_root"],
        "installed_root": installed["root"], "executable": executable,
        "argv": [executable["path"], profile["state_root"], installed["root"],
                 subject["capsule"]["path"], subject["capsule"]["sha256"]],
        "capsule": subject["capsule"], "native_identity": subject["native_identity"],
        "identity": subject["identity"], "limits": subject["limits"],
        "stdin": "original-bytes-pipe-v1", "stdout": "pipe-v1", "stderr": "pipe-v1",
        "close_unrelated_descriptors": True, "reserved_store_descriptors": [3, 36],
    }


def _nre_materials(subject, members, identity_raw, capsule_raw):
    inventory = subject["installation"]["inventory"]
    _hr_keys(inventory, ("files", "directories"))
    _nre_require(inventory["directories"] == [{"path": "", "mode": 0o500}]
        and type(inventory["files"]) is list and len(inventory["files"]) == 27
        and tuple(row.get("path") for row in inventory["files"]) == _NRE_NAMES
        and _hr_sha(_hr_encode(inventory, True)) == subject["installation"]["inventory_sha256"],
        "complete inventory differs")
    _nre_require(set(members) == set(_NRE_NAMES), "captured member closure differs")
    physical = {}
    for row in inventory["files"]:
        _hr_keys(row, ("path", "bytes", "mode", "sha256", "kind", "component"))
        name = row["path"]; raw = members[name]
        _nre_require(type(row["bytes"]) is int and 64 <= row["bytes"] <= 8 << 20
            and type(row["mode"]) is int
            and row["mode"] == (0o400 if name.startswith("module-") else 0o500)
            and _nre_digest(raw) == {key: row[key] for key in ("bytes", "sha256")},
            "complete installed member differs")
        physical[name] = {key: row[key] for key in ("bytes", "component", "kind", "sha256")}
        physical[name]["mode"] = format(row["mode"], "04o")
    table = {row["path"]: row for row in inventory["files"]}
    _nre_require(subject["installation"]["launcher"] == table["hia-agent-read-launcher"],
                 "launcher is not its complete inventory member")
    roles = [{"ordinal": index + 1, "name": name, "bytes": table[name]["bytes"],
              "sha256": table[name]["sha256"]} for index, name in enumerate(_NRE_ROLES)]
    _nre_require(subject["roles"] == roles and all(type(row["ordinal"]) is int
        and type(row["bytes"]) is int for row in subject["roles"]), "ordered roles differ")
    source = subject["source"]
    _hr_keys(source, ("core", "core_snapshot", "retained_b3", "catalog", "source_profiles"))
    backend = {"schema": "hepta.hia.native-read.backend.v1", "core": source["core"],
        "core_snapshot": source["core_snapshot"], "retained_B3": source["retained_b3"],
        "target": "linux-x86_64-lp64", "integer_decimal_limit": 4300,
        "source_profiles": source["source_profiles"], "fresh_cold_qualification_inherited": False}
    helpers = {"schema": "hepta.hia.native-read.helpers.v1", "physical_files": physical,
        "logical_roles": list(_NRE_ROLES), "outer_argv": ["launcher", "absolute_state_root",
            "absolute_release_root", "absolute_capsule_path", "lowercase_capsule_sha256"],
        "capsule_authority": subject["capsule_authority"], "launcher_platform": subject["launcher_platform"]}
    bindings = {"backend_sha256": _hr_sha(_hr_encode(backend)),
        "native_helpers_sha256": _hr_sha(_hr_encode(helpers)), "catalog_sha256": source["catalog"]["sha256"]}
    collection = subject["collection"]
    _hr_keys(collection, ("format", "bytes", "sha256", "volumes", "members",
                           "manifest_bytes", "manifest_sha256"))
    worker = {"schema": "hepta.hia.native-read.worker.v1",
        "release_set": {key: collection[key] for key in ("bytes", "sha256")},
        **bindings, "capsule_outside_collection": True}
    bindings["worker_sha256"] = _hr_sha(_hr_encode(worker))
    identity = {"schema": "hepta.hia.native-read.installation.v1", "implementation": "native-hia-read",
        "backend": backend, "helpers": helpers, "worker": worker, "bindings": bindings,
        "python_installation_identity_used": False, **{key: False for key in _NRE_FALSE_SCOPES}}
    _nre_require(bindings == subject["identity"] and identity_raw == _hr_encode(identity),
                 "captured native identity domains differ")
    dossier_start = 40 + len(roles) * 48
    catalog_start = dossier_start + 56 + 256
    catalog_end = catalog_start + source["catalog"]["bytes"]
    _nre_require(0 < catalog_start < catalog_end <= len(capsule_raw), "capsule catalog extent differs")
    catalog = capsule_raw[catalog_start:catalog_end]
    _nre_require(_nre_digest(catalog) == source["catalog"], "capsule catalog differs")
    dossier = b"HIARWD01" + _hr_struct.pack("<6Q", 4300, 1, len(catalog),
        len(identity_raw), len(identity_raw), 0)
    dossier += b"".join(bindings[key].encode("ascii") for key in (
        "catalog_sha256", "backend_sha256", "worker_sha256", "native_helpers_sha256"))
    dossier += catalog + identity_raw + identity_raw
    capsule = b"HIARCP01" + _hr_struct.pack("<4Q", 1, 19, len(dossier), 0)
    capsule += b"".join(_hr_struct.pack("<2Q", row["ordinal"], row["bytes"])
        + bytes.fromhex(row["sha256"]) for row in roles) + dossier
    _nre_require(capsule_raw == capsule, "complete role capsule and dossier differ")
    launcher = members["hia-agent-read-launcher"]
    header = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    header += _hr_struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x4000b0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    header += _hr_struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, len(launcher), len(launcher), 4096)
    header += _hr_struct.pack("<IIQQQQQQ", 0x6474e551, 6, 0, 0, 0, 0, 0, 16)
    _nre_require(len(launcher) > 6368 and launcher[:176] == header,
                 "complete fixed RX launcher differs")
    platform = {"bytes": 6192,
        "sha256": "3f0463c32d607c007e3367662f0f813df604bf95ae5dd3aadf1dfa90edf3f8b2"}
    _nre_require(subject["launcher_platform"] == platform
        and _nre_digest(launcher[176:6368]) == platform
        and _nre_digest(launcher[6368:]) == subject["capsule_authority"],
        "complete launcher platform or authority differs")
    volume = bytearray(b"HIAREL01" + _hr_struct.pack("<2Q", 27, 0))
    index = bytearray(); payload = 0
    for row in inventory["files"]:
        name = row["path"].encode("ascii"); data = members[row["path"]]
        offset = len(volume) + 24 + len(name)
        index += _hr_struct.pack("<5Q", len(name), row["mode"], len(data), 0, offset)
        index += bytes.fromhex(row["sha256"]) + name
        volume += _hr_struct.pack("<3Q", len(name), row["mode"], len(data)) + name + data
        payload += len(data)
    manifest_size = 128 + len(index); total = manifest_size + len(volume)
    manifest = b"HIASET01" + _hr_struct.pack("<7Q", 1, 1, 27, manifest_size, total, payload, 0)
    manifest += _hr_struct.pack("<4Q", manifest_size, len(volume), 0, 27)
    manifest += bytes.fromhex(_hr_sha(volume)) + index
    expected = {"format": "HIASET01", "bytes": total, "sha256": _hr_sha(manifest + volume),
        "volumes": 1, "members": 27, "manifest_bytes": manifest_size,
        "manifest_sha256": _hr_sha(manifest)}
    _nre_require(collection == expected and all(type(collection[key]) is int
        for key in ("bytes", "volumes", "members", "manifest_bytes")),
        "captured installation is not the complete original collection")
    return {"files": [{key: row[key] for key in ("path", "bytes", "mode", "sha256")}
                      for row in inventory["files"]], "directories": inventory["directories"]}


def _nre_capture(row, maximum, deadline, retained):
    path = row["path"]
    _hr_absolute(path)
    parent, name = path.rsplit("/", 1)
    with _hr_root(parent) as root:
        fd = _hr_open(root, name)
        primary = None
        try:
            before = _hr_os.fstat(fd)
            _nre_require(before.st_nlink == 1, "captured ordinary input must have one link")
            pin, raw = _hr_capture(fd, maximum, deadline, True)
            _nre_require(pin == {key: row[key] for key in ("bytes", "mode", "sha256")},
                         "captured original file differs: " + name)
            named = _hr_os.stat(name, dir_fd=root, follow_symlinks=False)
            _nre_require(_hr_stamp(named) == _hr_stamp(before), "input name changed during capture")
            retained.append({"fd": fd, "path": path, "stamp": _hr_stamp(before), "pin": pin})
            fd = None
            return raw
        except BaseException as error:
            primary = error
            raise
        finally:
            if fd is not None:
                try:
                    _hr_os.close(fd)
                except BaseException as cleanup:
                    if primary is None:
                        raise
                    primary.add_note("native original capture close: " + repr(cleanup))


def _nre_state_identity(info):
    # Contents are mutable. Bind the directory object and permission owner, not
    # its mtime/size, which legitimate native Store work may change.
    _nre_require(_hr_stat.S_ISDIR(info.st_mode) and info.st_uid == _hr_os.geteuid()
        and _hr_stat.S_IMODE(info.st_mode) == 0o700 and info.st_nlink > 0,
        "native state must remain a private owner directory")
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)


def _nre_recheck_state(fd, path, identity, deadline):
    _hr_remaining(deadline)
    _nre_require(_nre_state_identity(_hr_os.fstat(fd)) == identity,
                 "held native state directory changed")
    with _hr_root(path) as named:
        _nre_require(_nre_state_identity(_hr_os.fstat(named)) == identity,
                     "named native state directory was replaced")
    _hr_remaining(deadline)


def _nre_recheck(retained, root_path, inventory, root_stamp, deadline):
    with _hr_root(root_path) as root:
        _nre_require(_hr_stamp(_hr_os.fstat(root)) == root_stamp
            and _hr_inventory(root, deadline) == inventory, "complete installation changed")
    for row in retained:
        _hr_remaining(deadline)
        fd = row["fd"]
        _nre_require(_hr_stamp(_hr_os.fstat(fd)) == row["stamp"], "captured descriptor changed")
        pin, _ = _hr_capture(fd, row["pin"]["bytes"], deadline)
        _nre_require(pin == row["pin"], "captured bytes changed")
        parent, name = row["path"].rsplit("/", 1)
        with _hr_root(parent) as root:
            named = _hr_open(root, name)
            try:
                _nre_require(_hr_stamp(_hr_os.fstat(named)) == row["stamp"],
                             "captured ordinary name was replaced")
            finally:
                _hr_os.close(named)


class HiaCapturedNativeReadEntry(HiaCapturedWorkerEntry):
    is_native_read = True

    def __init__(self, image, stdin, subject, subject_sha256, stdin_sha256,
                 deadline, retained, inventory, root_stamp, evidence,
                 state_fd, state_path, state_identity):
        super().__init__(image, None, stdin, subject_sha256,
                         subject["installation"]["launcher"]["sha256"], stdin_sha256, deadline)
        self.capture_deadline = deadline
        self.native_started_monotonic = None
        self.input_pipe = None
        self.retained = retained
        self.installed_root = subject["installation"]["root"]
        self.inventory, self.root_stamp = inventory, root_stamp
        self.evidence = evidence
        self.state_fd, self.state_path, self.state_identity = state_fd, state_path, state_identity

    @property
    def inherited(self):
        return ((self.image, self.state_fd) + tuple(row["fd"] for row in self.retained)
                + (() if self._launch_write is None else (self._launch_write,)))

    def begin_native_launch(self):
        _nre_require(self.native_started_monotonic is None, "native launch boundary was already entered")
        _hr_remaining(self.capture_deadline)
        self.native_started_monotonic = _hr_time.monotonic()
        self.deadline = min(self.capture_deadline, self.native_started_monotonic + 3)
        _nre_recheck_state(self.state_fd, self.state_path, self.state_identity, self.deadline)
        self.input_pipe = NativeReadInputPipe(self.stdin,
            expected_bytes=_hr_os.fstat(self.stdin).st_size,
            expected_sha256=self.stdin_sha256, deadline=self.deadline)
        return self.input_pipe

    def capture_child_launch_diagnostic(self):
        _nre_require(self.native_started_monotonic is not None and self.input_pipe is not None,
                     "original native pipe boundary missing")
        _nre_recheck(self.retained, self.installed_root, self.inventory, self.root_stamp, self.deadline)
        _nre_recheck_state(self.state_fd, self.state_path, self.state_identity, self.deadline)
        nofile = _nre_resource.getrlimit(_nre_resource.RLIMIT_NOFILE)
        for name, value in (("CORE", 0), ("CPU", 10), ("AS", 2 << 30),
                            ("STACK", 8 << 20), ("FSIZE", 67112960)):
            resource = getattr(_nre_resource, "RLIMIT_" + name)
            _nre_resource.setrlimit(resource, (value, value))
            _nre_require(_nre_resource.getrlimit(resource) == (value, value),
                         "native child resource limit differs")
        _nre_require(_nre_resource.getrlimit(_nre_resource.RLIMIT_NOFILE) == nofile,
                     "native descriptor limit changed")
        for fd in (self.image, self.state_fd, *(row["fd"] for row in self.retained)):
            _hr_fcntl.fcntl(fd, _hr_fcntl.F_SETFD, _hr_fcntl.FD_CLOEXEC)
        super().capture_child_launch_diagnostic()
        _hr_remaining(self.deadline)

    def _close_launch_diagnostic(self):
        failures = []
        for name in ("_launch_read", "_launch_write"):
            fd = getattr(self, name)
            setattr(self, name, None)
            if fd is not None:
                try:
                    _hr_os.close(fd)
                except BaseException as error:
                    failures.append(error)
        if failures:
            first = failures[0]
            for error in failures[1:]:
                first.add_note("native diagnostic close: " + repr(error))
            raise first

    def close(self):
        # The pump owns its duplicate; the job supervisor separately joins it.
        failures = []
        try:
            self._close_launch_diagnostic()
        except BaseException as error:
            failures.append(error)
        descriptors = []
        for name in ("image", "anchor", "stdin", "state_fd"):
            fd = getattr(self, name)
            setattr(self, name, None)
            if fd is not None:
                descriptors.append(fd)
        descriptors.extend(row["fd"] for row in self.retained)
        self.retained = []
        for fd in descriptors:
            try:
                _hr_os.close(fd)
            except BaseException as error:
                failures.append(error)
        if failures:
            first = failures[0]
            if hasattr(first, "add_note"):
                for error in failures[1:]:
                    first.add_note("native capture cleanup: " + repr(error))
            raise first


def prepare_hia_native_read_entry(request, environment, stdin_handle=None):
    selection = request.get("hia_worker_release")
    if selection is None:
        return None
    _nre_require(request.get("hia_native_read_release") is None,
                 "alternate private selection field is unavailable")
    started = _hr_time.monotonic()
    _nre_require(type(request.get("timeout_seconds")) is int and request["timeout_seconds"] == 20,
                 "original outer capture deadline differs")
    deadline = started + 20
    _nre_require(request.get("platform") == "linux" and request.get("execution_mode") == "operator"
        and _hr_os.uname().machine == "x86_64" and _hr_sys.byteorder == "little"
        and _hr_struct.calcsize("P") == 8, "native Read requires its Linux x86-64 operator lane")
    _hr_keys(selection, ("subject_json", "subject_sha256", "profile_json", "entry_json"))
    raw = selection["subject_json"].encode("utf-8")
    _hr_pin(selection["subject_sha256"])
    _nre_require(0 < len(raw) <= 1 << 20 and _hr_sha(raw) == selection["subject_sha256"],
                 "exact subject bytes differ")
    subject = _hr_json_value(raw)
    _nre_require(_hr_encode(subject, True) == raw, "subject is not canonical with one final newline")
    profile_raw = selection["profile_json"].encode("utf-8")
    entry_raw = selection["entry_json"].encode("utf-8")
    _nre_require(0 < len(profile_raw) <= 65536 and 0 < len(entry_raw) <= 65536,
                 "frozen profile or entry exceeds its bound")
    profile, entry = _hr_json_value(profile_raw), _hr_json_value(entry_raw)
    _nre_require(_hr_encode(profile) == profile_raw and _hr_encode(entry) == entry_raw,
                 "frozen profile or entry is not canonical")
    expected = _nre_entry(subject, selection["subject_sha256"], profile)
    _nre_require(entry == expected and request.get("executable") == entry["argv"][0]
        and request.get("args") == entry["argv"][1:], "original executable or argv differs")
    native_env = {"PATH": "", "LANG": "C", "LC_ALL": "C", "TZ": "UTC"}
    _nre_require(request.get("env") == native_env, "original native environment differs")
    original_stdin = _hr_original_stdin(request, profile, stdin_handle, deadline)
    worker = _hr_json_value(original_stdin)
    _hr_keys(worker, ("schema", "tool", "arguments", "profile_sha256", "catalog_sha256", "request_sha256"))
    _nre_require(worker["schema"] == "hia-agent-worker-request-v1"
        and worker["tool"] in ("hia_read", "hia_resource_read") and type(worker["arguments"]) is dict
        and worker["profile_sha256"] == _hr_sha(profile_raw)
        and worker["catalog_sha256"] == subject["identity"]["catalog_sha256"],
        "original native worker request differs")
    body = {name: worker[name] for name in ("schema", "tool", "arguments", "profile_sha256", "catalog_sha256")}
    _nre_require(worker["request_sha256"] == _hr_sha(_hr_encode(body)), "original worker digest differs")
    return _nre_capture_entry(subject, selection["subject_sha256"], profile,
                              original_stdin, deadline, environment, native_env)


def _nre_capture_entry(subject, subject_sha256, profile, original_stdin,
                       deadline, environment, native_env):
    installed = subject["installation"]
    inventory = installed["inventory"]
    _hr_keys(inventory, ("files", "directories"))
    _nre_require(type(inventory["files"]) is list and len(inventory["files"]) == 27
        and tuple(row.get("path") for row in inventory["files"]) == _NRE_NAMES,
        "bounded complete physical inventory required before capture")
    _nre_require(type(environment) is dict, "original environment mapping required")
    retained = []; image = stdin_image = state_fd = None; primary = None
    try:
        with _hr_root(profile["state_root"]) as state:
            state_identity = _nre_state_identity(_hr_os.fstat(state))
            state_fd = _hr_fcntl.fcntl(state, _hr_fcntl.F_DUPFD_CLOEXEC, 3)
        with _hr_root(installed["root"]) as root:
            root_stamp = _hr_stamp(_hr_os.fstat(root))
            before = _hr_inventory(root, deadline)
        members = {}
        for row in inventory["files"]:
            capture = {key: row[key] for key in ("bytes", "mode", "sha256")}
            capture["path"] = installed["root"] + "/" + row["path"]
            members[row["path"]] = _nre_capture(capture, 8 << 20, deadline, retained)
        identity = _nre_capture(subject["native_identity"], 1 << 16, deadline, retained)
        capsule = _nre_capture(subject["capsule"], 1 << 20, deadline, retained)
        expected_inventory = _nre_materials(subject, members, identity, capsule)
        _nre_require(before == expected_inventory, "actual complete filesystem inventory differs")
        evidence_bytes = {name: _nre_capture(row["report"], 16 << 20, deadline, retained)
                          for name, row in subject["evidence"].items()}
        evidence = check_native_read_component_evidence(subject, evidence_bytes)
        _nre_recheck(retained, installed["root"], expected_inventory, root_stamp, deadline)
        _nre_recheck_state(state_fd, profile["state_root"], state_identity, deadline)
        image = _hr_seal(members["hia-agent-read-launcher"], "hepta-native-read-entry")
        stdin_image = _hr_seal(original_stdin, "hepta-native-read-stdin", 0o400)
        _hr_remaining(deadline)
        environment.clear(); environment.update(native_env)
        result = HiaCapturedNativeReadEntry(image, stdin_image, subject, subject_sha256,
            _hr_sha(original_stdin), deadline, retained, expected_inventory, root_stamp, evidence,
            state_fd, profile["state_root"], state_identity)
        result.arguments = (profile["state_root"], installed["root"],
                            subject["capsule"]["path"], subject["capsule"]["sha256"])
        result.native_environment = dict(native_env)
        image = stdin_image = state_fd = None; retained = []
        return result
    except BaseException as error:
        primary = error
        raise
    finally:
        failures = []
        for fd in [image, stdin_image, state_fd, *(row["fd"] for row in retained)]:
            if fd is not None:
                try:
                    _hr_os.close(fd)
                except BaseException as error:
                    failures.append(error)
        if failures:
            if primary is not None:
                for error in failures:
                    primary.add_note("native capture cleanup: " + repr(error))
            else:
                raise failures[0]


# Explicit declared-domain entry; legacy entry points remain unchanged.
def _nre_entry_in_domain(subject, subject_sha256, profile, domain_raw, expected_domain_sha256):
    _nre_evidence_declared_domain(subject, domain_raw, expected_domain_sha256)
    _hr_keys(subject, ("schema", "profile", "selection_kind", "implementation", "target",
        "source", "collection", "installation", "roles", "capsule", "native_identity",
        "identity", "capsule_authority", "launcher_platform", "evidence", "limits", "evidence_domain"))
    _nre_require(subject["schema"] == "hepta.hia.worker-release-subject.v2"
        and subject["profile"] == _NRE_DECLARED_SUBJECT_PROFILE
        and subject["selection_kind"] == _NRE_DECLARED_SELECTION
        and subject["implementation"] == "native-hia-read"
        and subject["target"] == "linux-x86_64-lp64", "closed subject identity differs")
    _hr_keys(profile, ("schema", "implementation", "host", "state_root", "artifact_roots",
                       "selection", "identity", "limits"))
    _nre_require(profile["schema"] == "hepta.hia.native-read-operator-profile.v2"
        and profile["implementation"] == "native-hia-read"
        and profile["identity"] == subject["identity"], "original profile identity differs")
    for limits in (subject["limits"], profile["limits"]):
        _nre_require(limits == _NRE_LIMITS and all(type(limits[k]) is int
            for k in _NRE_LIMITS if k != "nofile"), "original resource limits differ")
    selection = profile["selection"]
    _hr_keys(selection, ("profile", "subject", "ledger", "evidence_domain"))
    _nre_require(selection["profile"] == _NRE_DECLARED_SUBJECT_PROFILE, "selection profile differs")
    for row in (selection["subject"], selection["ledger"], selection["evidence_domain"]):
        _hr_keys(row, ("path", "sha256")); _hr_absolute(row["path"]); _hr_pin(row["sha256"])
    _nre_require(selection["evidence_domain"]["sha256"] == expected_domain_sha256,
                 "independent profile declaration digest differs")
    _nre_require(selection["subject"]["sha256"] == subject_sha256,
                 "selected subject digest differs")
    _hr_absolute(profile["state_root"])
    roots = profile["artifact_roots"]
    _nre_require(roots == [], "this native Read capsule has no external artifact-root scope")
    installed = subject["installation"]
    _hr_keys(installed, ("root", "inventory", "inventory_sha256", "launcher"))
    _hr_absolute(installed["root"]); _hr_pin(installed["inventory_sha256"])
    _nre_require(installed["root"].rsplit("/", 1)[-1] == subject["collection"]["sha256"],
                 "installation is not its digest-named directory")
    _nre_pin_row(subject["capsule"], 1 << 20, True)
    _nre_pin_row(subject["native_identity"], 1 << 16, True)
    _hr_keys(subject["evidence"], ("installation", "capsule", "ordinary_read"))
    outside = [subject["capsule"]["path"], subject["native_identity"]["path"],
               selection["subject"]["path"], selection["ledger"]["path"], installed["root"],
               selection["evidence_domain"]["path"]]
    for row in subject["evidence"].values():
        _hr_keys(row, ("schema", "producer", "report"))
        _nre_pin_row(row["report"], 16 << 20, True); outside.append(row["report"]["path"])
    for index, path in enumerate(outside):
        _nre_require(not _nre_overlap(path, profile["state_root"])
            and not any(_nre_overlap(path, other) for other in outside[index + 1:]),
            "immutable inputs overlap each other or mutable state")
    launcher = installed["launcher"]
    executable = {key: launcher[key] for key in ("bytes", "mode", "sha256")}
    executable["path"] = installed["root"] + "/hia-agent-read-launcher"
    return {
        "schema": "hepta.hia.native-read-entry-contract.v1", "profile": _NRE_DECLARED_SUBJECT_PROFILE,
        "subject_sha256": subject_sha256, "collection_sha256": subject["collection"]["sha256"],
        "inventory_sha256": installed["inventory_sha256"], "state_root": profile["state_root"],
        "installed_root": installed["root"], "executable": executable,
        "argv": [executable["path"], profile["state_root"], installed["root"],
                 subject["capsule"]["path"], subject["capsule"]["sha256"]],
        "capsule": subject["capsule"], "native_identity": subject["native_identity"],
        "identity": subject["identity"], "limits": subject["limits"],
        "stdin": "original-bytes-pipe-v1", "stdout": "pipe-v1", "stderr": "pipe-v1",
        "close_unrelated_descriptors": True, "reserved_store_descriptors": [3, 36],
    }


def _nre_capture_domain(row, domain_raw, deadline, retained):
    maximum = 65536
    path = row["path"]
    _hr_absolute(path)
    parent, name = path.rsplit("/", 1)
    with _hr_root(parent) as root:
        fd = _hr_open(root, name)
        primary = None
        try:
            before = _hr_os.fstat(fd)
            _nre_require(before.st_nlink == 1, "captured ordinary input must have one link")
            pin, raw = _hr_capture(fd, maximum, deadline, True)
            _nre_require(type(pin["mode"]) is int and pin["mode"] in (0o400, 0o600)
                         and pin["bytes"] == len(domain_raw) and pin["sha256"] == row["sha256"]
                         and raw == domain_raw, "captured independent declaration differs")
            named = _hr_os.stat(name, dir_fd=root, follow_symlinks=False)
            _nre_require(_hr_stamp(named) == _hr_stamp(before), "input name changed during capture")
            retained.append({"fd": fd, "path": path, "stamp": _hr_stamp(before), "pin": pin})
            fd = None
            return raw
        except BaseException as error:
            primary = error
            raise
        finally:
            if fd is not None:
                try:
                    _hr_os.close(fd)
                except BaseException as cleanup:
                    if primary is None:
                        raise
                    primary.add_note("native original capture close: " + repr(cleanup))


def prepare_hia_native_read_entry_in_domain(request, environment, stdin_handle=None):
    selection = request.get("hia_worker_release")
    if selection is None:
        return None
    _nre_require(request.get("hia_native_read_release") is None,
                 "alternate private selection field is unavailable")
    started = _hr_time.monotonic()
    _nre_require(type(request.get("timeout_seconds")) is int and request["timeout_seconds"] == 20,
                 "original outer capture deadline differs")
    deadline = started + 20
    _nre_require(request.get("platform") == "linux" and request.get("execution_mode") == "operator"
        and _hr_os.uname().machine == "x86_64" and _hr_sys.byteorder == "little"
        and _hr_struct.calcsize("P") == 8, "native Read requires its Linux x86-64 operator lane")
    _hr_keys(selection, ("subject_json", "subject_sha256", "profile_json", "entry_json", "domain_json"))
    raw = selection["subject_json"].encode("utf-8")
    _hr_pin(selection["subject_sha256"])
    _nre_require(0 < len(raw) <= 1 << 20 and _hr_sha(raw) == selection["subject_sha256"],
                 "exact subject bytes differ")
    subject = _hr_json_value(raw)
    _nre_require(_hr_encode(subject, True) == raw, "subject is not canonical with one final newline")
    profile_raw = selection["profile_json"].encode("utf-8")
    entry_raw = selection["entry_json"].encode("utf-8")
    _nre_require(0 < len(profile_raw) <= 65536 and 0 < len(entry_raw) <= 65536,
                 "frozen profile or entry exceeds its bound")
    profile, entry = _hr_json_value(profile_raw), _hr_json_value(entry_raw)
    _nre_require(_hr_encode(profile) == profile_raw and _hr_encode(entry) == entry_raw,
                 "frozen profile or entry is not canonical")
    _nre_require(type(selection["domain_json"]) is str, "captured declaration must be text")
    domain_raw = selection["domain_json"].encode("utf-8")
    _nre_require(0 < len(domain_raw) <= 65536, "captured declaration exceeds its bound")
    expected_domain_sha256 = profile["selection"]["evidence_domain"]["sha256"]
    expected = _nre_entry_in_domain(subject, selection["subject_sha256"], profile,
                                     domain_raw, expected_domain_sha256)
    _nre_require(entry == expected and request.get("executable") == entry["argv"][0]
        and request.get("args") == entry["argv"][1:], "original executable or argv differs")
    native_env = {"PATH": "", "LANG": "C", "LC_ALL": "C", "TZ": "UTC"}
    _nre_require(request.get("env") == native_env, "original native environment differs")
    original_stdin = _hr_original_stdin(request, profile, stdin_handle, deadline)
    worker = _hr_json_value(original_stdin)
    _hr_keys(worker, ("schema", "tool", "arguments", "profile_sha256", "catalog_sha256", "request_sha256"))
    _nre_require(worker["schema"] == "hia-agent-worker-request-v1"
        and worker["tool"] in ("hia_read", "hia_resource_read") and type(worker["arguments"]) is dict
        and worker["profile_sha256"] == _hr_sha(profile_raw)
        and worker["catalog_sha256"] == subject["identity"]["catalog_sha256"],
        "original native worker request differs")
    body = {name: worker[name] for name in ("schema", "tool", "arguments", "profile_sha256", "catalog_sha256")}
    _nre_require(worker["request_sha256"] == _hr_sha(_hr_encode(body)), "original worker digest differs")
    return _nre_capture_entry_in_domain(subject, selection["subject_sha256"], profile,
                              original_stdin, deadline, environment, native_env,
                              domain_raw, expected_domain_sha256)


def _nre_capture_entry_in_domain(subject, subject_sha256, profile, original_stdin,
                       deadline, environment, native_env, domain_raw, expected_domain_sha256):
    installed = subject["installation"]
    inventory = installed["inventory"]
    _hr_keys(inventory, ("files", "directories"))
    _nre_require(type(inventory["files"]) is list and len(inventory["files"]) == 27
        and tuple(row.get("path") for row in inventory["files"]) == _NRE_NAMES,
        "bounded complete physical inventory required before capture")
    _nre_require(type(environment) is dict, "original environment mapping required")
    retained = []; image = stdin_image = state_fd = None; primary = None
    try:
        _nre_capture_domain(profile["selection"]["evidence_domain"], domain_raw, deadline, retained)
        with _hr_root(profile["state_root"]) as state:
            state_identity = _nre_state_identity(_hr_os.fstat(state))
            state_fd = _hr_fcntl.fcntl(state, _hr_fcntl.F_DUPFD_CLOEXEC, 3)
        with _hr_root(installed["root"]) as root:
            root_stamp = _hr_stamp(_hr_os.fstat(root))
            before = _hr_inventory(root, deadline)
        members = {}
        for row in inventory["files"]:
            capture = {key: row[key] for key in ("bytes", "mode", "sha256")}
            capture["path"] = installed["root"] + "/" + row["path"]
            members[row["path"]] = _nre_capture(capture, 8 << 20, deadline, retained)
        identity = _nre_capture(subject["native_identity"], 1 << 16, deadline, retained)
        capsule = _nre_capture(subject["capsule"], 1 << 20, deadline, retained)
        expected_inventory = _nre_materials(subject, members, identity, capsule)
        _nre_require(before == expected_inventory, "actual complete filesystem inventory differs")
        evidence_bytes = {name: _nre_capture(row["report"], 16 << 20, deadline, retained)
                          for name, row in subject["evidence"].items()}
        evidence = check_native_read_component_evidence_in_domain(
            subject, evidence_bytes, domain_raw, expected_domain_sha256)
        _nre_recheck(retained, installed["root"], expected_inventory, root_stamp, deadline)
        _nre_recheck_state(state_fd, profile["state_root"], state_identity, deadline)
        image = _hr_seal(members["hia-agent-read-launcher"], "hepta-native-read-entry")
        stdin_image = _hr_seal(original_stdin, "hepta-native-read-stdin", 0o400)
        _hr_remaining(deadline)
        environment.clear(); environment.update(native_env)
        result = HiaCapturedNativeReadEntry(image, stdin_image, subject, subject_sha256,
            _hr_sha(original_stdin), deadline, retained, expected_inventory, root_stamp, evidence,
            state_fd, profile["state_root"], state_identity)
        result.arguments = (profile["state_root"], installed["root"],
                            subject["capsule"]["path"], subject["capsule"]["sha256"])
        result.native_environment = dict(native_env)
        image = stdin_image = state_fd = None; retained = []
        return result
    except BaseException as error:
        primary = error
        raise
    finally:
        failures = []
        for fd in [image, stdin_image, state_fd, *(row["fd"] for row in retained)]:
            if fd is not None:
                try:
                    _hr_os.close(fd)
                except BaseException as error:
                    failures.append(error)
        if failures:
            if primary is not None:
                for error in failures:
                    primary.add_note("native capture cleanup: " + repr(error))
            else:
                raise failures[0]

