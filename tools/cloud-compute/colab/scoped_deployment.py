"""Coordinate a reviewed scoped Colab release around native H binary_write.

This program never writes the active shim, submits science, touches credentials,
or retires UNKNOWN work. Public source pins below contain no account data.
"""
from __future__ import annotations
import argparse, base64, fcntl, hashlib, importlib.util, json, os, pwd, re, sqlite3, stat, sys, time
from contextlib import ExitStack, contextmanager
from pathlib import Path

OLD_DISPATCH_SHA = "17b14ce00e6ce19f11580467662c0ab884849273377e3c9ed84a94cd8e66b264"
NEW_DISPATCH_SHA = "daaea271e589e639b8cd914773429e1733fac7aa3b5d243b93fab7ca21b7606e"
ADAPTER_SHA = "d973794a2e03addc634084d3c1ddc417c19a0307e717f6a6f99d8a929d8e6a1f"
RUNNER_SHA = "ed149888e898e37f16f394f10da346f6a53d4863bd223a3bd54782abedc97169"
LABEL = "cpu600-fixed-connection-d973794a-v1"
DISPATCH_LABEL = "scoped-science-dispatch-daaea271-v1"
HEX = re.compile(r"[a-f0-9]{64}\Z")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
PROFILE = "private-ml-cpu600-as16g-art96m-v1"
TMP_STORAGE = "private-tmp-v1"
HOME_STORAGE = "private-home-v1"
HOME_NAMESPACE = Path(".local/state/hepta-scoped-deployments")

class Refused(ValueError):
    pass

def need(ok, code):
    if not ok:
        raise Refused(code)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def unique(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    def invalid(_):
        raise Refused("NONFINITE_JSON")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)

def identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

def absolute(value):
    need(isinstance(value, str) and value.startswith("/") and len(value) <= 4096
         and "\0" not in value and all(p not in ("", ".", "..") for p in value.split("/")[1:]),
         "ABSOLUTE_CANONICAL_PATH_REQUIRED")
    return Path(value)

def task_location(task_root, *, home=None, request_id=None, storage_profile=None):
    """Only the original immediate /tmp scope or the effective user's private namespace."""
    task_root = absolute(str(task_root))
    home = Path(pwd.getpwuid(os.geteuid()).pw_dir) if home is None else absolute(str(home))
    namespace = home / HOME_NAMESPACE
    if task_root.parent == Path("/tmp"):
        inferred = TMP_STORAGE
    elif task_root.parent == namespace and NAME.fullmatch(task_root.name):
        inferred = HOME_STORAGE
        if request_id is not None:
            need(task_root.name == request_id, "REQUEST_ROOT_BINDING")
    else:
        raise Refused("TASK_ROOT_SCOPE")
    if storage_profile is not None:
        need(storage_profile == inferred, "STORAGE_PROFILE_BINDING")
    return inferred, namespace

def plan_task_root(path):
    """Find the bounded task directory before reading or trusting any plan bytes."""
    path = absolute(str(path))
    namespace = Path(pwd.getpwuid(os.geteuid()).pw_dir) / HOME_NAMESPACE
    if path.is_relative_to("/tmp") and len(path.parts) >= 4:
        task_root = Path("/tmp") / path.parts[2]
    elif path.is_relative_to(namespace) and len(path.relative_to(namespace).parts) >= 2:
        task_root = namespace / path.relative_to(namespace).parts[0]
    else:
        raise Refused("PLAN_TASK_SCOPE")
    task_location(task_root)
    return task_root

@contextmanager
def parent_fd(path, *, private=False, task_root=None):
    """Descriptor walk; a single sticky /tmp exception, or an exact private home namespace."""
    path = absolute(str(path))
    storage_profile, namespace = None, None
    if task_root is not None:
        task_root = absolute(str(task_root))
        storage_profile, namespace = task_location(task_root)
        need(path.is_relative_to(task_root), "TASK_ROOT_SCOPE")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    walked = Path("/")
    try:
        root = os.fstat(fd)
        need(root.st_uid == 0 and not root.st_mode & 0o022, "ROOT_DIRECTORY_UNSAFE")
        for component in path.parts[1:-1]:
            child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            walked /= component
            info = os.fstat(fd)
            shared = (task_root is not None and walked == Path("/tmp")
                      and info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX))
            need(info.st_uid in (0, os.geteuid()) and (not info.st_mode & 0o022 or shared),
                 "PARENT_OWNER_OR_MODE")
            if storage_profile == HOME_STORAGE and walked == namespace:
                need(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                     "HOME_NAMESPACE_NOT_PRIVATE")
            if walked == task_root:
                need(info.st_uid == os.geteuid() and not info.st_mode & 0o077, "TASK_ROOT_NOT_PRIVATE")
                if storage_profile == HOME_STORAGE:
                    need(stat.S_IMODE(info.st_mode) == 0o700, "TASK_ROOT_NOT_PRIVATE")
        if private:
            need(os.fstat(fd).st_uid == os.geteuid(), "PRIVATE_PARENT_OWNER")
        yield fd, path.name
    finally:
        os.close(fd)

def regular(info, *, private=False):
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "REGULAR_SINGLE_LINK_REQUIRED")
    need(info.st_uid in ((os.geteuid(),) if private else (0, os.geteuid())), "FILE_OWNER")
    need(not info.st_mode & (0o077 if private else 0o022)
         and not info.st_mode & 0o6000, "FILE_MODE")

def checked(path, *, private=False, limit=2 << 20, task_root=None):
    with parent_fd(path, private=private, task_root=task_root) as (parent, name):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=parent)
        try:
            before = os.fstat(fd)
            regular(before, private=private)
            need(0 <= before.st_size <= limit, "FILE_SIZE")
            chunks, size = [], 0
            while True:
                part = os.read(fd, min(65536, limit + 1 - size))
                if not part:
                    break
                chunks.append(part)
                size += len(part)
                need(size <= limit, "FILE_SIZE")
            names = os.listxattr(fd)
            need(len(names) <= 64 and "security.capability" not in names, "FILE_XATTRS_UNSAFE")
            attrs, total = {}, 0
            for key in names:
                value = os.getxattr(fd, key)
                total += len(value) + len(key.encode())
                need(total <= 65536, "FILE_XATTRS_TOO_LARGE")
                attrs[key] = sha(value)
            after = os.fstat(fd)
            current = os.stat(name, dir_fd=parent, follow_symlinks=False)
            need(identity(before) == identity(after) == identity(current), "FILE_CHANGED")
            return b"".join(chunks), {"version": ":".join(map(str, identity(after))),
                "uid": after.st_uid, "gid": after.st_gid, "mode": stat.S_IMODE(after.st_mode), "xattrs": attrs}
        finally:
            os.close(fd)

def write_new(path, body, *, mode=0o600, task_root=None):
    with parent_fd(path, private=True, task_root=task_root) as (parent, name):
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=parent)
        with os.fdopen(fd, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(parent)

def make_private_dir(path, *, task_root=None):
    with parent_fd(path, private=True, task_root=task_root) as (parent, name):
        os.mkdir(name, 0o700, dir_fd=parent)
        os.fsync(parent)

@contextmanager
def lock(path, *, create=False, task_root=None):
    with parent_fd(path, private=True, task_root=task_root) as (parent, name):
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | (os.O_CREAT if create else 0)
        fd = os.open(name, flags, 0o600, dir_fd=parent)
        try:
            info = os.fstat(fd)
            regular(info, private=True)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Refused("NORMAL_ACCOUNT_OR_REQUEST_BUSY") from None
            need(identity(info) == identity(os.stat(name, dir_fd=parent, follow_symlinks=False)), "LOCK_CHANGED")
            yield fd
        finally:
            os.close(fd)

def load_module(path, expected, name, *, task_root=None):
    raw, _ = checked(path, task_root=task_root)
    need(sha(raw) == expected, "IMPORT_SOURCE_HASH")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module

PLAN_FIELDS = frozenset({"schema", "host", "host_identity", "home", "task_root", "transaction_id",
    "storage_profile",
    "coordinator_sha256", "account", "request_id", "provision_key", "scientific_source",
    "scientific_protocol", "private_input_manifest", "artifacts", "resource_profile",
    "candidate_source_root", "candidate_manifest", "candidate_dispatcher",
    "old_dispatcher", "old_shim_source", "retained_files", "router_manifest",
    "protected_requests"})

def pin(value):
    need(type(value) is dict and set(value) == {"path", "sha256", "bytes"}, "PIN_FIELDS")
    absolute(value["path"])
    need(isinstance(value["sha256"], str) and HEX.fullmatch(value["sha256"])
         and type(value["bytes"]) is int and 0 < value["bytes"] <= 128 << 20, "PIN_VALUE")
    return value

def job_rows(dispatcher, state, runner):
    """Validate the existing ledger, then count any row for the candidate runner."""
    dispatcher._ledger_runner(state, "idempotency_key", "deployment-ledger-shape-check")
    path = state / "jobs.sqlite3"
    with parent_fd(path, private=True) as (parent, name):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            before = os.fstat(fd)
            regular(before, private=True)
            db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, isolation_level=None, timeout=2)
            try:
                deadline = time.monotonic() + 3
                db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
                db.execute("PRAGMA query_only=ON")
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("BEGIN")
                count = db.execute("SELECT COUNT(*) FROM jobs WHERE runner_sha256=?", (runner,)).fetchone()[0]
                now = os.stat(name, dir_fd=parent, follow_symlinks=False)
                need((before.st_dev, before.st_ino) == (now.st_dev, now.st_ino), "LEDGER_REPLACED")
                return count
            finally:
                db.close()
        finally:
            os.close(fd)

class Deployment:
    def __init__(self, plan, plan_sha256):
        need(type(plan) is dict and set(plan) == PLAN_FIELDS, "PLAN_FIELDS")
        need(plan["schema"] == "hepta.colab.scoped-deployment.v2", "PLAN_SCHEMA")
        self.plan, self.plan_sha256 = plan, plan_sha256
        self.home = absolute(plan["home"])
        need(self.home == Path(pwd.getpwuid(os.geteuid()).pw_dir), "EFFECTIVE_HOME_MISMATCH")
        need(plan["host_identity"] == {"uid": os.geteuid(), "hostname": os.uname().nodename}, "HOST_IDENTITY_MISMATCH")
        self.task_root = absolute(plan["task_root"])
        for key in ("host", "transaction_id", "account", "request_id", "provision_key"):
            need(isinstance(plan[key], str) and NAME.fullmatch(plan[key]), "PLAN_ID")
        need(plan["storage_profile"] in (TMP_STORAGE, HOME_STORAGE), "STORAGE_PROFILE")
        self.storage_profile, _ = task_location(self.task_root, home=self.home,
            request_id=plan["request_id"], storage_profile=plan["storage_profile"])
        with parent_fd(self.task_root / ".validate", private=True, task_root=self.task_root):
            pass
        need(plan["provision_key"] == "hc-" + sha(plan["request_id"].encode())[:40], "REQUEST_PROVISION_BINDING")
        need(plan["resource_profile"] == PROFILE, "RESOURCE_PROFILE_CHANGED")
        need(isinstance(plan["coordinator_sha256"], str) and HEX.fullmatch(plan["coordinator_sha256"]), "COORDINATOR_PIN")
        self.config = self.home / ".config/hepta-colab"
        self.shim = self.home / ".local/bin/hepta-colab-account"
        self.sidecar_path = self.config / "scoped-new-science.json"
        self.release_path = self.home / ".hepta-colab-releases" / LABEL
        self.dispatch_path = self.home / ".hepta-colab-releases" / DISPATCH_LABEL
        self.transaction = self.task_root / ("deployment-" + plan["transaction_id"])
        self.source_root = absolute(plan["candidate_source_root"])
        need(self.source_root.is_relative_to(self.task_root), "CANDIDATE_SOURCE_SCOPE")
        for field in ("candidate_manifest", "candidate_dispatcher", "old_shim_source",
                      "scientific_source", "scientific_protocol", "private_input_manifest"):
            need(absolute(pin(plan[field])["path"]).is_relative_to(self.task_root), "TASK_INPUT_SCOPE")
        for field in ("old_dispatcher", "router_manifest"):
            need(absolute(pin(plan[field])["path"]).is_relative_to(self.home), "RETAINED_SOURCE_SCOPE")
        need(plan["old_dispatcher"]["sha256"] == OLD_DISPATCH_SHA
             and plan["candidate_dispatcher"]["sha256"] == NEW_DISPATCH_SHA, "DISPATCH_SOURCE_PIN")
        guards = plan["retained_files"]
        need(type(guards) is dict and 7 <= len(guards) <= 32, "RETAINED_GUARDS")
        mandatory = {str(self.config / "accounts.json"), str(self.config / "release-map.json"),
            str(self.shim), str(self.home / ".local/bin/hepta-compute"), plan["old_dispatcher"]["path"],
            plan["router_manifest"]["path"], str(Path(plan["router_manifest"]["path"]).parent / "bootstrap_fixed.py")}
        need(mandatory <= set(guards), "RETAINED_GUARDS_INCOMPLETE")
        for path, entry in guards.items():
            need(absolute(path).is_relative_to(self.home)
                 and type(entry) is dict and set(entry) == {"sha256", "bytes", "private"}
                 and type(entry["private"]) is bool, "RETAINED_GUARD_FIELDS")
            pin({"path": path, "sha256": entry["sha256"], "bytes": entry["bytes"]})
        for field in ("old_dispatcher", "router_manifest"):
            p = plan[field]
            need(guards[p["path"]]["sha256"] == p["sha256"] and guards[p["path"]]["bytes"] == p["bytes"], "GUARD_PIN_MISMATCH")
        need(guards[str(self.shim)]["sha256"] == plan["old_shim_source"]["sha256"], "SHIM_PREIMAGE_PIN")
        protected = plan["protected_requests"]
        need(type(protected) is list and 1 <= len(protected) <= 16, "PROTECTED_REQUESTS_REQUIRED")
        for item in protected:
            need(type(item) is dict and set(item) == {"request_id", "account", "provision_key", "job_id",
                "runner_sha256", "release", "source_sha256"}, "PROTECTED_REQUEST_FIELDS")
            need(all(isinstance(item[k], str) for k in item)
                 and all(NAME.fullmatch(item[k]) for k in ("request_id", "account", "provision_key", "release"))
                 and HEX.fullmatch(item["runner_sha256"]) and HEX.fullmatch(item["source_sha256"]), "PROTECTED_REQUEST_VALUE")
            need(item["provision_key"] == "hc-" + sha(item["request_id"].encode())[:40], "PROTECTED_KEY_BINDING")
            need(plan["request_id"] != item["request_id"] and plan["provision_key"] != item["provision_key"]
                 and plan["scientific_source"]["sha256"] != item["source_sha256"], "OLD_REQUEST_REPLAY_FORBIDDEN")
        artifacts = plan["artifacts"]
        need(type(artifacts) is list and 1 <= len(artifacts) <= 16 and len(set(artifacts)) == len(artifacts)
             and all(isinstance(a, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}", a)
                     for a in artifacts), "ARTIFACT_NAMES")

    def read(self, value, *, private=False, limit=2 << 20):
        value = pin(value)
        path = absolute(value["path"])
        scope = self.task_root if path.is_relative_to(self.task_root) else None
        raw, metadata = checked(path, private=private, limit=limit, task_root=scope)
        need(len(raw) == value["bytes"] and sha(raw) == value["sha256"], "PIN_MISMATCH")
        return raw, metadata

    def guards(self, *, omit_shim=False):
        result = {}
        for path, value in self.plan["retained_files"].items():
            if omit_shim and path == str(self.shim):
                continue
            raw, metadata = self.read({"path": path, "sha256": value["sha256"], "bytes": value["bytes"]},
                                      private=value["private"])
            result[path] = {"sha256": sha(raw), **metadata}
        return result

    def modules(self):
        self.old = load_module(self.plan["old_dispatcher"]["path"], OLD_DISPATCH_SHA, "_retained_deploy_dispatcher")
        self.new = load_module(self.plan["candidate_dispatcher"]["path"], NEW_DISPATCH_SHA,
                               "_scoped_deploy_dispatcher", task_root=self.task_root)

    def retained(self):
        self.registry = unique(checked(self.config / "release-map.json", private=True)[0])
        self.accounts = unique(checked(self.config / "accounts.json", private=True)[0])
        releases, current, runners, control, observation = self.old._routing_envelope(self.registry)
        need(len(releases) == 16 and control is not None and observation is not None, "RETAINED_CLOSURE_COUNT_CHANGED")
        self.retained_releases, self.base_label, self.base = releases, current, releases[current]
        self.state = self.old._account(self.accounts, self.plan["account"])
        rows = []
        for label, release in [*releases.items(), (control["label"], control), (observation["label"], observation)]:
            self.old._verify_release(release)
            rows.append({"label": label, "file_count": len(release["files"]), "runner_sha256": release["runner_sha256"]})
        router_raw, _ = self.read(self.plan["router_manifest"])
        router = unique(router_raw)
        need(set(router) == {"schema", "files"} and router["schema"] == "hepta-kaggle-adoption-runtime-files-v1"
             and type(router["files"]) is dict and 1 <= len(router["files"]) <= 128, "ROUTER_MANIFEST")
        root = Path(self.plan["router_manifest"]["path"]).parent
        for name, expected in router["files"].items():
            relative = Path(name)
            need(isinstance(name, str) and not relative.is_absolute() and ".." not in relative.parts
                 and str(relative) == name and isinstance(expected, str) and HEX.fullmatch(expected), "ROUTER_FILE_PIN")
            need(sha(checked(root / name)[0]) == expected, "ROUTER_FILE_CHANGED")
        for item in self.plan["protected_requests"]:
            state = self.old._account(self.accounts, item["account"])
            runner = self.old._ledger_runner(state, "job_id", item["job_id"])
            need(runner == item["runner_sha256"], "PROTECTED_RUNNER_CHANGED")
            args = [item["account"], "--provision-key", item["provision_key"], "run", "status",
                    "--job-id", item["job_id"], "--local"]
            route = self.old.make_plan(args, home=self.home)
            need(route.release == item["release"], "PROTECTED_ROUTE_CHANGED")
            new_route = self.new.make_plan(args, home=self.home)
            need(new_route == route or (new_route.release, new_route.reason, new_route.command) ==
                 (route.release, route.reason, route.command), "PROTECTED_ROUTE_CHANGED")
        return {"legacy_science_closures": 16, "legacy_total_closures": 18,
                "legacy_source_files": sum(r["file_count"] for r in rows), "releases": rows}

    def candidate(self):
        manifest_raw, _ = self.read(self.plan["candidate_manifest"])
        manifest = unique(manifest_raw)
        files = manifest.get("files")
        need(type(files) is dict and len(files) == 34, "CANDIDATE_FILE_COUNT")
        need(manifest.get("adapter_sha256") == ADAPTER_SHA and manifest.get("runner_sha256") == RUNNER_SHA,
             "CANDIDATE_PRIMARY_PIN")
        self.candidate_files = {}
        for name, value in files.items():
            need(isinstance(name, str) and Path(name).name == name and name.endswith(".py")
                 and type(value) is dict and set(value) == {"sha256", "bytes"}, "CANDIDATE_FILE_FIELDS")
            raw, _ = self.read({"path": str(self.source_root / name), **value})
            self.candidate_files[name] = raw
        self.new_dispatch_bytes, _ = self.read(self.plan["candidate_dispatcher"])
        scope = {"schema": "hepta-colab-scoped-new-science-v1", "label": LABEL,
            "base_job_release": self.base_label,
            "base_job_release_sha256": self.new._identity_digest("hepta.colab.job-release.v1", self.base),
            "retained_routing_sha256": self.new._identity_digest("hepta.colab.retained-routing.v1", self.registry),
            "directory": str(self.release_path), "python": self.base["python"],
            "python_sha256": self.base["python_sha256"], "runner_sha256": RUNNER_SHA,
            "files": {name: sha(raw) for name, raw in self.candidate_files.items()},
            "account": self.plan["account"], "allowed_provision_keys": [self.plan["provision_key"]]}
        scope["sha256"] = self.new._identity_digest("hepta.colab.scoped-new-science.v1", scope)
        self.sidecar = {"schema": 4, "retained_routing": self.registry, "new_science": scope}
        releases, _, _, _, _, _ = self.new._routing_with_new_science(self.registry, self.sidecar)
        need(len(releases) == 17, "AGGREGATE_CLOSURE_COUNT")
        self.candidate_release = releases[LABEL]
        self.sidecar_bytes = canonical(self.sidecar) + b"\n"
        self.old_shim_bytes, _ = self.read(self.plan["old_shim_source"], private=True)
        old_path = self.plan["old_dispatcher"]["path"].encode()
        need(self.old_shim_bytes.count(old_path) == 1
             and self.old_shim_bytes.count(OLD_DISPATCH_SHA.encode()) == 1, "SHIM_UNRECOGNIZED")
        self.new_shim_bytes = self.old_shim_bytes.replace(old_path, str(self.dispatch_path / "release_dispatcher.py").encode(), 1)
        self.new_shim_bytes = self.new_shim_bytes.replace(OLD_DISPATCH_SHA.encode(), NEW_DISPATCH_SHA.encode(), 1)

    def science(self):
        source, _ = self.read(self.plan["scientific_source"], private=True)
        self.read(self.plan["scientific_protocol"], private=True, limit=256 << 10)
        manifest, _ = self.read(self.plan["private_input_manifest"], private=True, limit=128 << 10)
        protocol_path = Path(self.base["directory"]) / "colab_private_protocol.py"
        protocol = load_module(protocol_path, self.base["files"]["colab_private_protocol.py"], "_deploy_private_protocol")
        value, inventory = protocol.declaration(manifest, self.plan["request_id"])
        for item in value["files"]:
            need(absolute(item["path"]).is_relative_to(self.task_root), "SCIENCE_INPUT_SCOPE")
            self.read({k: item[k] for k in ("path", "sha256", "bytes")}, private=True, limit=4 << 20)
        _, _, archive = protocol.pack_declared(manifest, self.plan["request_id"])
        return {"source_sha256": sha(source), "source_bytes": len(source), "inputs": len(inventory),
                "input_bytes": value["total_bytes"], "archive_bytes": len(archive),
                "archive_sha256": sha(archive), "resource_profile": PROFILE,
                "science_executed": False}

    def candidate_job_count(self):
        return job_rows(self.old, self.state, RUNNER_SHA)

    def assert_new_identity(self):
        need(self.old._ledger_runner(self.state, "idempotency_key", self.plan["provision_key"]) is None,
             "NEW_KEY_ALREADY_HAS_JOB")
        need(self.candidate_job_count() == 0, "NEW_RUNNER_ALREADY_HAS_JOB")
        path = self.home / ".local/state/hepta-compute/router.sqlite3"
        with parent_fd(path, private=True) as (parent, name):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            try:
                before = os.fstat(fd)
                regular(before, private=True)
                self.old._auxiliaries(parent, name)
                db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, isolation_level=None, timeout=2)
                try:
                    deadline = time.monotonic() + 3
                    db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
                    db.execute("PRAGMA query_only=ON")
                    db.execute("PRAGMA trusted_schema=OFF")
                    db.execute("BEGIN")
                    need(db.execute("PRAGMA quick_check(1)").fetchall() == [("ok",)], "ROUTER_LEDGER_INVALID")
                    need(db.execute("SELECT 1 FROM jobs WHERE request_id=? LIMIT 1",
                                    (self.plan["request_id"],)).fetchone() is None, "REQUEST_ALREADY_PLANNED")
                    now = os.stat(name, dir_fd=parent, follow_symlinks=False)
                    need((before.st_dev, before.st_ino) == (now.st_dev, now.st_ino), "ROUTER_LEDGER_REPLACED")
                finally:
                    db.close()
            finally:
                os.close(fd)

    def stage_directory(self, path, files):
        try:
            make_private_dir(path)
        except FileExistsError:
            # An earlier incomplete/changed stage is never repaired implicitly.
            pass
        else:
            for name, body in files.items():
                write_new(path / name, body, mode=0o400)
            with parent_fd(path / ".validate", private=True) as (fd, _):
                os.fchmod(fd, 0o500)
                os.fsync(fd)
        with parent_fd(path / ".validate", private=True) as (fd, _):
            info = os.fstat(fd)
            need(stat.S_IMODE(info.st_mode) == 0o500, "STAGED_DIRECTORY_MODE")
            need(set(os.listdir(fd)) == set(files), "STAGED_DIRECTORY_CONTENTS")
        for name, body in files.items():
            raw, metadata = checked(path / name, private=True)
            need(raw == body and metadata["mode"] == 0o400, "STAGED_FILE_CHANGED")

    def stage(self):
        self.stage_directory(self.release_path, self.candidate_files)
        self.stage_directory(self.dispatch_path, {"release_dispatcher.py": self.new_dispatch_bytes})
        try:
            write_new(self.sidecar_path, self.sidecar_bytes)
        except FileExistsError:
            pass
        self.verify_stage()

    def verify_stage(self):
        raw, metadata = checked(self.sidecar_path, private=True, limit=262144)
        need(raw == self.sidecar_bytes and metadata["mode"] == 0o600, "SIDECAR_CHANGED")
        self.new._verify_release(self.candidate_release)
        raw, metadata = checked(self.dispatch_path / "release_dispatcher.py", private=True)
        need(raw == self.new_dispatch_bytes and metadata["mode"] == 0o400, "STAGED_DISPATCHER_CHANGED")
        # Exact inventories include non-code entries too, unlike the general runner verifier.
        for path, names in ((self.release_path, set(self.candidate_files)),
                            (self.dispatch_path, {"release_dispatcher.py"})):
            with parent_fd(path / ".validate", private=True) as (fd, _):
                need(os.fstat(fd).st_uid == os.geteuid()
                     and stat.S_IMODE(os.fstat(fd).st_mode) == 0o500
                     and set(os.listdir(fd)) == names, "STAGED_DIRECTORY_CHANGED")
        for name in self.candidate_files:
            _, metadata = checked(self.release_path / name, private=True)
            need(metadata["mode"] == 0o400, "STAGED_FILE_MODE")
        args = [self.plan["account"], "--provision-key", self.plan["provision_key"],
                "run", "inspect-key", "--key", self.plan["provision_key"]]
        route = self.new.make_plan(args, home=self.home)
        need(route.release == LABEL, "SCOPED_ROUTE_NOT_SELECTED")
        return {"release": route.release, "reason": route.reason, "exec_performed": False}

    def emit(self, filename, value):
        value = {"schema": "hepta.colab.scoped-deployment-receipt.v1",
                 "transaction_id": self.plan["transaction_id"], "plan_sha256": self.plan_sha256,
                 "storage_profile": self.storage_profile,
                 "observed_unix_ns": time.time_ns(), "pid": os.getpid(),
                 "science_executed_by_coordinator": False, **value}
        write_new(self.transaction / filename, canonical(value) + b"\n", task_root=self.task_root)
        print(json.dumps(value, sort_keys=True), flush=True)
        return value

    def acquire(self, stack):
        # Same namespace and request-then-account order as ordinary hepta-compute.
        stack.enter_context(lock(self.transaction / "deployment.lock", create=True, task_root=self.task_root))
        locks = self.home / ".local/state/hepta-compute/locks"
        request = locks / ("request-" + sha(self.plan["request_id"].encode()) + ".lock")
        account = locks / ("account-" + sha(("colab:" + self.plan["account"]).encode()) + ".lock")
        stack.enter_context(lock(request, create=True))
        stack.enter_context(lock(account, create=True))

    def verify_bookends(self, baseline):
        need(self.guards(omit_shim=True) == baseline, "RETAINED_BOOKEND_CHANGED")
        source, _ = checked(Path(__file__), private=True, task_root=self.task_root)
        need(sha(source) == self.plan["coordinator_sha256"], "COORDINATOR_CHANGED")
        self.read(self.plan["candidate_manifest"])
        self.read(self.plan["candidate_dispatcher"])
        for name, expected in self.candidate_files.items():
            raw, _ = checked(self.source_root / name, task_root=self.task_root)
            need(raw == expected, "CANDIDATE_SOURCE_CHANGED")
        self.retained()
        self.science()
        self.verify_stage()

    def wait_commit(self, mode, before, after, metadata, baseline, wait_seconds):
        deadline = time.monotonic() + wait_seconds
        ready = {"status": "READY_TO_COMMIT", "operation": mode,
            "commit_scope": "native-single-file-CAS; cooperating lifecycle locks; no cross-file atomicity claim",
            "deadline_monotonic_seconds": deadline,
            "preimage_sha256": sha(before), "postimage_sha256": sha(after),
            "retained_science_closures": 16, "aggregate_science_closures": 17,
            "aggregate_source_closures": 19,
            "native_binary_write": {"host": self.plan["host"], "path": str(self.shim),
                "expected_version": metadata["version"], "data_base64": base64.b64encode(after).decode()}}
        self.emit(mode + "-ready.private.json", ready)
        while time.monotonic() < deadline:
            current, observed = checked(self.shim)
            if current == after:
                preserved = ("uid", "gid", "mode", "xattrs")
                need(all(observed[k] == metadata[k] for k in preserved), "CAS_METADATA_CHANGED")
                self.verify_bookends(baseline)
                if mode == "rollback":
                    need(self.candidate_job_count() == 0, "NEW_JOB_EXISTS_RETAIN_ROUTING")
                return self.emit(mode + "-terminal.private.json", {
                    "status": "ACTIVE_VERIFIED" if mode == "activate" else "PREJOB_ROLLBACK_VERIFIED",
                    "operation": mode, "native_delivery_receipt_required": True,
                    "shim_sha256": sha(current), "shim_metadata": observed,
                    "new_runner_job_rows": self.candidate_job_count(),
                    "new_runner_source_retained": True, "sidecar_retained": True})
            if current != before or observed != metadata:
                return self.emit(mode + "-terminal.private.json", {
                    "status": "POINTER_DIVERGED_RECONCILIATION_REQUIRED", "operation": mode,
                    "shim_sha256": sha(current), "shim_metadata": observed,
                    "automatic_retry_authorized": False})
            time.sleep(0.2)
        # A pending native call can still be delivered later. Preserve all source
        # and require read-only verification; timeout never proves no activation.
        return self.emit(mode + "-terminal.private.json", {
            "status": "COMMIT_NOT_OBSERVED_RECONCILIATION_REQUIRED", "operation": mode,
            "native_delivery_outcome": "UNKNOWN", "automatic_retry_authorized": False,
            "new_runner_source_retained": True, "sidecar_retained": True})

    def run(self, mode, wait_seconds):
        need(mode in ("qualify", "activate", "verify", "rollback"), "OPERATION")
        need(type(wait_seconds) is int and 10 <= wait_seconds <= 300, "WAIT_BOUND")
        if mode in ("qualify", "activate"):
            try:
                make_private_dir(self.transaction, task_root=self.task_root)
            except FileExistsError:
                binding, _ = checked(self.transaction / "plan-binding.private.json", private=True,
                                     task_root=self.task_root)
                need(unique(binding) == {"plan_sha256": self.plan_sha256}, "TRANSACTION_PLAN_CHANGED")
            else:
                write_new(self.transaction / "plan-binding.private.json",
                          canonical({"plan_sha256": self.plan_sha256}) + b"\n", task_root=self.task_root)
        else:
            with parent_fd(self.transaction / ".validate", private=True, task_root=self.task_root):
                pass
            binding, _ = checked(self.transaction / "plan-binding.private.json", private=True,
                                 task_root=self.task_root)
            need(unique(binding) == {"plan_sha256": self.plan_sha256}, "TRANSACTION_PLAN_CHANGED")
        with ExitStack() as stack:
            self.acquire(stack)
            if mode == "activate":
                try:
                    checked(self.transaction / "activate-ready.private.json", private=True, task_root=self.task_root)
                except FileNotFoundError:
                    pass
                else:
                    raise Refused("PRIOR_CAS_REQUEST_EXISTS_USE_VERIFY")
            baseline = self.guards(omit_shim=True)
            source, _ = checked(Path(__file__), private=True, task_root=self.task_root)
            need(sha(source) == self.plan["coordinator_sha256"], "COORDINATOR_CHANGED")
            self.modules()
            retained = self.retained()
            self.candidate()
            science = self.science()
            current, metadata = checked(self.shim)
            if mode in ("qualify", "activate"):
                need(current == self.old_shim_bytes, "ACTIVE_SHIM_PREIMAGE_CHANGED")
                self.assert_new_identity()
                if mode == "qualify":
                    need(self.guards(omit_shim=True) == baseline, "RETAINED_BOOKEND_CHANGED")
                    return self.emit("qualify-terminal.private.json", {
                        "status": "QUALIFIED_NOT_INSTALLED", "retained": retained, "science_inputs": science,
                        "source_staging_performed": False, "active_shim_changed": False,
                        "aggregate_science_closures_if_activated": 17,
                        "aggregate_source_closures_if_activated": 19})
                self.stage()
                self.verify_bookends(baseline)
                self.assert_new_identity()
                fresh, fresh_metadata = checked(self.shim)
                need(fresh == current and fresh_metadata == metadata, "ACTIVE_SHIM_PREIMAGE_CHANGED")
                return self.wait_commit("activate", current, self.new_shim_bytes, metadata, baseline, wait_seconds)
            need(current in (self.old_shim_bytes, self.new_shim_bytes), "ACTIVE_SHIM_DIVERGED")
            self.verify_stage()
            self.verify_bookends(baseline)
            fresh, fresh_metadata = checked(self.shim)
            need(fresh == current and fresh_metadata == metadata, "ACTIVE_SHIM_CHANGED_DURING_VERIFICATION")
            if mode == "verify":
                return self.emit("verify-" + str(time.time_ns()) + ".private.json", {
                    "status": "ACTIVE_VERIFIED" if current == self.new_shim_bytes else "PREIMAGE_CURRENTLY_OBSERVED",
                    "historical_native_delivery_outcome_inferred": False,
                    "shim_sha256": sha(current), "shim_metadata": metadata,
                    "new_runner_job_rows": self.candidate_job_count()})
            need(current == self.new_shim_bytes, "ROLLBACK_REQUIRES_ACTIVE_POSTIMAGE")
            if self.candidate_job_count() != 0:
                return self.emit("rollback-terminal.private.json", {
                    "status": "RETAIN_NEW_RUNNER_ROUTING", "native_binary_write": None,
                    "reason": "At least one new-runner job exists, including terminal jobs.",
                    "new_runner_job_rows": self.candidate_job_count()})
            return self.wait_commit("rollback", current, self.old_shim_bytes, metadata, baseline, wait_seconds)

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--mode", choices=("qualify", "activate", "verify", "rollback"), required=True)
    parser.add_argument("--wait-seconds", type=int, default=180)
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "ISOLATED_STDLIB_INTERPRETER_REQUIRED")
        path = absolute(args.plan)
        task_root = plan_task_root(path)
        raw, _ = checked(path, private=True, limit=262144, task_root=task_root)
        need(isinstance(args.plan_sha256, str) and HEX.fullmatch(args.plan_sha256)
             and sha(raw) == args.plan_sha256, "PLAN_HASH")
        plan = unique(raw)
        need(plan.get("task_root") == str(task_root), "PLAN_TASK_SCOPE")
        deployment = Deployment(plan, args.plan_sha256)
        result = deployment.run(args.mode, args.wait_seconds)
        return 0 if result["status"] in {"ACTIVE_VERIFIED", "QUALIFIED_NOT_INSTALLED", "PREJOB_ROLLBACK_VERIFIED"} else 2
    except Exception as exc:
        code = str(exc) if isinstance(exc, Refused) else type(exc).__name__
        print(json.dumps({"status": "DEPLOYMENT_REFUSED_OR_UNCONFIRMED", "error_code": code,
            "native_delivery_outcome_inferred": False, "science_replay_authorized": False}), flush=True)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())

