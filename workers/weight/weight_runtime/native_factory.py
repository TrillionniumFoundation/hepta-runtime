"""Administrator-pinned native sessions; caller model fields grant no authority.

Only pre-existing HIA services and explicit versioned role sets are admitted.
Legacy/F32 roles and original-E6 P641 words have separate authority schemas.
P641 reuses a checkpoint-bound prior Python result; it adds no native Actor.
The 159 scientific editor and automatic worker restart are separate contracts.
"""
import hashlib
import os
from pathlib import Path
import stat
import sys

from .artifacts import PathPolicy
from .errors import canonical, checksum, digest, loads, need

PROVIDER = "hia_owned_v1"
AUTHORITY_SCHEMA = "hepta.weight.native-authority-manifest.v1"
QUALITY_AUTHORITY_SCHEMA = "hepta.weight.native-quality-authority-manifest.v2"
TRANSACTION_AUTHORITY_SCHEMA = "hepta.weight.native-transaction-authority-manifest.v3"
P641_AUTHORITY_SCHEMA = "hepta.weight.p641-science-authority-manifest.v1"
RECOVERY_OPS = {"cleanup_status", "resume_original_close"}
COMMON_OPEN = {"provider", "expected_profile_sha256", "output_root", "input_roots",
               "timeout_ms", "idle_timeout_s", "cpu_threads", "max_memory_bytes"}


def ordinary_bytes(path, limit, *, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_size <= limit
             and before.st_uid in (0, os.geteuid()) and before.st_nlink == 1
             and not before.st_mode & (0o077 if private else 0o022),
             "NATIVE_AUTHORITY_FILE", "Expected a bounded administrator-owned ordinary file")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    identity = lambda x: (x.st_dev, x.st_ino, x.st_size, x.st_mtime_ns, x.st_ctime_ns)
    need(len(raw) == before.st_size and identity(before) == identity(after),
         "NATIVE_AUTHORITY_FILE", "Administrator file changed during admission")
    return raw


def normal_directory(value, *, private=False):
    need(type(value) is str and Path(value).is_absolute()
         and str(Path(value)) == value and ".." not in Path(value).parts,
         "NATIVE_AUTHORITY_PATH", "Administrator directory must be absolute and normalized")
    path = Path(value)
    need(path.resolve(strict=True) == path and path.is_dir(),
         "NATIVE_AUTHORITY_PATH", "Administrator directory may not traverse symlinks")
    info = path.stat()
    need(info.st_uid in (0, os.geteuid()) and not info.st_mode & (0o077 if private else 0o022),
         "NATIVE_AUTHORITY_PATH", "Administrator directory has unsafe ownership or permissions")
    return path


def hepta_source_identity(root):
    """Pin all package source/resources and refuse unpinned bytecode caches."""
    root = normal_directory(str(root))
    package = root / "hepta"
    need(package.resolve(strict=True) == package and package.is_dir(),
         "NATIVE_SOURCE", "Expected the administrator-selected Hepta package")
    files, total = {}, 0
    for path in sorted(package.rglob("*")):
        relative = path.relative_to(root)
        need("__pycache__" not in relative.parts and path.suffix != ".pyc",
             "NATIVE_SOURCE", "Remove unpinned bytecode from this isolated source installation")
        need(not path.is_symlink(), "NATIVE_SOURCE", "Hepta package may not contain symlinks")
        if path.is_dir():
            continue
        raw = ordinary_bytes(path, 8 * 1024 * 1024)
        total += len(raw)
        need(len(files) < 2048 and total <= 64 * 1024 * 1024,
             "NATIVE_SOURCE", "Hepta source exceeds its admission bound")
        files[relative.as_posix()] = hashlib.sha256(raw).hexdigest()
    need({"hepta/__init__.py", "hepta/hia_agent_service.py", "hepta/hia_owned_leases.py"} <= set(files),
         "NATIVE_SOURCE", "Required official Hepta modules are absent")
    return digest(files)


def authority_from_args(args, identity):
    names = ("native_manifest", "native_manifest_sha256", "hepta_source", "hepta_source_sha256")
    values = [getattr(args, name, None) for name in names]
    roots = getattr(args, "native_service_root", None) or []
    if not any(value is not None for value in values) and not roots:
        return None
    need(all(type(value) is str and value for value in values) and 1 <= len(roots) <= 3,
         "NATIVE_AUTHORITY", "Native admission requires the complete administrator profile")
    return {**dict(zip(names, values)), "native_service_roots": roots,
            "worker_package_sha256": identity["package_sha256"]}


class NativeTransportSession:
    """Typed session with deferred service initialization and retained recovery identity."""
    is_native = True
    requires_request_id = True

    def __init__(self, session_id, authority):
        self.session_id, self.authority = session_id, loads(canonical(authority))
        self.native = None
        self.services = {}
        self.provider = self.store = self.policy = None
        self.closed = False
        self.forward_examples = self.patch_candidates = 0
        self.open_spec_id = self.model_id = self.backend_id = None
        self.request_ledger = None
        self._manifest = None
        self.quality = None
        self.transaction = None
        self.p641 = None

    def attach_ledger(self, ledger):
        self.request_ledger = ledger

    def _admit_manifest(self):
        authority = self.authority
        for field in ("native_manifest_sha256", "hepta_source_sha256", "worker_package_sha256"):
            checksum(authority[field], field)
        path = Path(authority["native_manifest"])
        need(path.is_absolute() and path.resolve(strict=True) == path,
             "NATIVE_AUTHORITY_PATH", "Manifest must be an administrator-selected ordinary path")
        raw = ordinary_bytes(path, 262144)
        need(hashlib.sha256(raw).hexdigest() == authority["native_manifest_sha256"],
             "NATIVE_MANIFEST_IDENTITY", "Native manifest differs from the configured pin")
        manifest = loads(raw)
        need(type(manifest) is dict and manifest.get("provider") == PROVIDER,
             "NATIVE_MANIFEST", "Unsupported administrator native manifest")
        need(type(manifest.get("profile")) is dict, "NATIVE_MANIFEST", "Administrator profile must be an object")
        if manifest.get("schema") == AUTHORITY_SCHEMA:
            need(set(manifest) == {"schema", "provider", "profile"},
                 "NATIVE_MANIFEST", "Legacy authority has unexpected fields")
            from .native_lifecycle import SCHEMA
            need(manifest["profile"].get("schema") == SCHEMA,
                 "NATIVE_MANIFEST", "Legacy authority requires the original three-role profile")
        elif manifest.get("schema") == P641_AUTHORITY_SCHEMA:
            need(set(manifest) == {"schema", "provider", "profile", "p641_contract"},
                 "NATIVE_MANIFEST", "P641 authority has unexpected fields")
            from .native_p641 import validate_authority_profile
            validate_authority_profile(manifest["profile"], manifest["p641_contract"])
        else:
            transaction = manifest.get("schema") == TRANSACTION_AUTHORITY_SCHEMA
            need(manifest.get("schema") in (QUALITY_AUTHORITY_SCHEMA, TRANSACTION_AUTHORITY_SCHEMA)
                 and set(manifest) == ({"schema", "provider", "profile", "quality_contract", "transaction_contract"}
                     if transaction else {"schema", "provider", "profile", "quality_contract"}),
                 "NATIVE_MANIFEST", "Unsupported quality/transaction authority")
            from .native_lifecycle import QUALITY_SCHEMA, TRANSACTION_SCHEMA
            from .native_quality import _descriptor
            _descriptor(manifest["quality_contract"])
            need(manifest["profile"].get("schema") == (TRANSACTION_SCHEMA if transaction else QUALITY_SCHEMA)
                 and manifest["profile"].get("quality_contract_sha256") == manifest["quality_contract"]["sha256"],
                 "NATIVE_MANIFEST", "Authority requires its exact administrator quality contract")
            if transaction:
                _descriptor(manifest["transaction_contract"])
                need(manifest["profile"].get("transaction_contract_sha256") == manifest["transaction_contract"]["sha256"],
                     "NATIVE_MANIFEST", "Authority requires its exact administrator transaction contract")
        profile = manifest["profile"]
        need(type(profile) is dict and profile.get("worker_package_sha256") == authority["worker_package_sha256"],
             "NATIVE_MANIFEST_IDENTITY", "Manifest belongs to another worker package")
        roots = authority["native_service_roots"]
        need(type(roots) is list and 1 <= len(roots) <= 3 and len(set(roots)) == len(roots),
             "NATIVE_AUTHORITY", "Service authority must list distinct fixed roots")
        need(type(profile.get("services")) is dict
             and {binding.get("state_root") for binding in profile["services"].values()} == set(roots),
             "NATIVE_AUTHORITY", "Manifest services exceed exact administrator root grants")
        for value in roots:
            root = normal_directory(value)
            ordinary_bytes(root / "state.sqlite3", 64 * 1024 * 1024, private=True)
            normal_directory(str(root / "artifacts"))
        source = normal_directory(authority["hepta_source"])
        need(hepta_source_identity(source) == authority["hepta_source_sha256"],
             "NATIVE_SOURCE_IDENTITY", "Hepta source differs from its administrator pin")
        need(not any(key.startswith("HEPTA_HIA_") and value for key, value in os.environ.items()),
             "NATIVE_AUTHORITY", "This profile grants no ambient HIA implementation selections")
        for name, module in tuple(sys.modules.items()):
            if name == "hepta" or name.startswith("hepta."):
                filename = getattr(module, "__file__", None)
                need(filename is not None and Path(filename).resolve().is_relative_to(source / "hepta"),
                     "NATIVE_SOURCE_IDENTITY", "Another Hepta package was already imported")
        sys.path.insert(0, str(source))
        sys.dont_write_bytecode = True
        self._manifest = manifest
        return profile

    def open(self, params):
        need(type(params) is dict and set(params) <= COMMON_OPEN and params.get("provider") == PROVIDER,
             "NATIVE_ARGUMENT", "Native parameters cannot choose sources, services or arbitrary tensors")
        need(self.native is None and not self.closed, "SESSION_STATE", "Native session already initialized")
        self.policy = PathPolicy(params["input_roots"], params["output_root"])
        profile = self._admit_manifest()
        if self._manifest["schema"] in (QUALITY_AUTHORITY_SCHEMA, TRANSACTION_AUTHORITY_SCHEMA, P641_AUTHORITY_SCHEMA):
            # Validate the original roots too; PathPolicy's resolved paths do
            # not authorize traversing a caller-selected symlink.
            for value in params["input_roots"]:
                normal_directory(value)
            normal_directory(params["output_root"], private=True)
        expected = params.get("expected_profile_sha256", digest(profile))
        need(expected == digest(profile), "NATIVE_MANIFEST_IDENTITY", "Requested profile differs from administrator manifest")
        from hepta.hia_agent_service import HIAAgentService
        from .native_lifecycle import NativeOwnedSession
        try:
            for alias, binding in sorted(profile["services"].items()):
                service = HIAAgentService(binding["state_root"])
                self.services[alias] = service
                need(service.identities == binding["implementation"],
                     "NATIVE_SERVICE_IDENTITY", "Configured service implementation differs")
            if self._manifest["schema"] == P641_AUTHORITY_SCHEMA:
                from .native_p641 import NativeP641Backend
                self.p641 = NativeP641Backend(self.session_id, self.policy, profile,
                                             self._manifest["p641_contract"], self.services)
                self.native = self.provider = self.p641
                self.open_spec_id = digest(params)
                result = self.p641.open_result()
                self.model_id, self.backend_id = result["model_id"], result["backend_id"]
                return {**result, "open_spec_id": self.open_spec_id,
                        "native_manifest_sha256": self.authority["native_manifest_sha256"],
                        "torch_initialized": "torch" in sys.modules}
            self.native = NativeOwnedSession(self.session_id, self.policy.output / "native",
                profile=profile, services=self.services, create=True)
            result = self.native.open({"expected_profile_sha256": expected})
            self.provider = self.native
            if self._manifest["schema"] == QUALITY_AUTHORITY_SCHEMA:
                from .native_quality import NativeQualityAdapter
                self.quality = NativeQualityAdapter(self.native, self.policy, self._manifest["quality_contract"])
            elif self._manifest["schema"] == TRANSACTION_AUTHORITY_SCHEMA:
                from .native_transaction import NativeEditTransaction
                self.transaction = NativeEditTransaction(self.native, self.policy,
                    self._manifest["transaction_contract"], self._manifest["quality_contract"])
            self.open_spec_id = digest(params)
            original = self.native._read("open.done.json", optional=True)
            if original is not None:
                self.model_id, self.backend_id = original["model_id"], original["backend_id"]
            return {**result, "open_spec_id": self.open_spec_id, "model_id": self.model_id,
                    "backend_id": self.backend_id, "native_manifest_sha256": self.authority["native_manifest_sha256"],
                    "torch_initialized": "torch" in sys.modules}
        except BaseException:
            self.closed = True
            raise

    def restore_open(self, params, saved):
        result = self.open(params)
        need(result.get("recovery_only") is True, "NATIVE_IDENTITY", "Historical open must not reacquire roles")
        for field in ("model_id", "backend_id", "open_spec_id"):
            need(result[field] == saved[field], "IDENTITY_MISMATCH", "Restored native identity differs", field=field)

    def _original_close(self, params):
        need(params.get("expected_manifest_sha256") == self.authority["native_manifest_sha256"],
             "NATIVE_IDENTITY", "Recovery must bind the administrator's original manifest")
        checksum(params.get("original_close_request_sha256"), "original_close_request_sha256")
        need(self.request_ledger is not None and self.native is not None,
             "NATIVE_RECORD_MISSING", "Original native admission and request ledger are required")
        pending = loads(ordinary_bytes(self.request_ledger / (digest("close") + ".pending.json"),
                                      1048576, private=True))
        request = pending.get("request", {})
        need(request.get("id") == "close" and request.get("op") == "close"
             and request.get("session_id") == self.session_id
             and pending.get("request_sha256") == digest(request) == params["original_close_request_sha256"],
             "NATIVE_IDENTITY", "Recovery is not bound to the retained original close request")
        return digest(self.native._read("close.intent.json"))

    def dispatch(self, op, params, *, request_id):
        values = dict(params)
        values.pop("timeout_ms", None)
        if op == "open":
            return self.open(params)
        need(self.native is not None, "SESSION_STATE", "Original native session has not been loaded")
        if self.p641 is not None:
            result = self.p641.dispatch(op, values, request_id=request_id)
            if op == "close":
                self.closed = result.get("closed") is True
                self.provider = None if self.closed else self.native
            return result
        if op in RECOVERY_OPS:
            expected = {"original_close_request_sha256", "expected_manifest_sha256"}
            if op == "resume_original_close":
                expected.add("attempt")
            need(set(values) == expected, "NATIVE_ARGUMENT", "Recovery accepts only original intent bindings")
            close_digest = self._original_close(values)
            native_params = {"close_intent_sha256": close_digest}
            if op == "resume_original_close":
                native_params["attempt"] = values["attempt"]
            result = self.native.dispatch(op, native_params, request_id=request_id)
            if op == "resume_original_close" and result.get("closed") is True:
                # End the resident process after this durable response; retain
                # the original close ACK even when that earlier ACK was false.
                self.closed = True
            return {**result, "original_close_request_sha256": values["original_close_request_sha256"],
                    "native_manifest_sha256": self.authority["native_manifest_sha256"],
                    "first_close_ACK_unchanged": True}
        if op == "analyze" and self.transaction is not None:
            return self.transaction.analyze(values, request_id=request_id)
        if op == "inspect" and self.transaction is not None:
            return {**self.native.dispatch(op, values, request_id=request_id),
                    "transaction": self.transaction.observe()}
        if op == "analyze" and self.quality is not None:
            return self.quality.analyze(values, request_id=request_id)
        result = self.native.dispatch(op, values, request_id=request_id)
        if op == "close":
            self.closed = result.get("closed") is True
            self.provider = None if self.closed else self.native
        return result

    def close(self, params):
        if self.native is None:
            return {"session_id": self.session_id, "closed": False, "cleanup_confirmed": False,
                    "state": "native_admission_unavailable", "recovery_identity_retained": True}
        return self.dispatch("close", params, request_id="close")

    def abort_open(self):
        try:
            return self.close({})
        finally:
            self.closed = True

    def detach(self):
        """Release local handles after transport serving; never assert lease cleanup."""
        failure = None
        if self.native is not None:
            try:
                self.native.detach()
            except BaseException as exc:
                failure = exc
        for alias, service in tuple(self.services.items()):
            try:
                service.close()
            except BaseException as exc:
                if failure is None:
                    failure = exc
                elif hasattr(failure, "add_note"):
                    failure.add_note("service handle cleanup also failed: " + type(exc).__name__)
            else:
                del self.services[alias]
        if failure is not None:
            raise failure


def session_factory(session_id, authority=None):
    if authority is not None:
        return NativeTransportSession(session_id, authority)
    from .session import Session
    return Session(session_id)
