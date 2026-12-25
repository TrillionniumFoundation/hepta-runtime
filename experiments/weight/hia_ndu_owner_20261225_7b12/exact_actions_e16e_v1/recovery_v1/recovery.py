import fcntl
import hashlib
import importlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import uuid

PINS = {
    "wsp_parameter_owner.py": "9e8001d43edfc295c1f8bcec65e4c6bfea86ed0d1c02d6eb552242e6fffa1dcf",
    "word_patch.py": "6e08bb380f9a80b3be473ba3c8069eb3b270394e5c1afef182f5de45cc82d62a",
    "word_patch.hepta": "91605d01e9ecd2cadb718ebb8ad87711b1e9a790155bb531384329c222dc379f",
}
IMAGE_SHA256 = "233cc1dca6cd0a5fe9dd3ad8c92876c53b12d380bb5a8c706b3d90fe89a75811"

def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def digest(body):
    return hashlib.sha256(body).hexdigest()

class RecoveryRejected(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)

def require(condition, code):
    if not condition:
        raise RecoveryRejected(code)

def load_owner(source):
    source = Path(source).resolve()
    for name, expected in PINS.items():
        require(digest((source / name).read_bytes()) == expected, "E_RECOVERY_SOURCE")
    sys.path.insert(0, str(source))
    module = importlib.import_module("wsp_parameter_owner")
    for name in ("wsp_parameter_owner", "word_patch"):
        require(Path(sys.modules[name].__file__).resolve() == source / (name + ".py"), "E_RECOVERY_IMPORT")
    return module

class RecoveryOwner:
    def __init__(self, database, backend, *, source, expected_identity, quality_validator, admission_validator):
        self.original = load_owner(source)
        self.process, self.boot = os.getpid(), uuid.uuid4().hex
        self.expected_identity = json.loads(wire(expected_identity))
        self.admission_validator, self.lease = admission_validator, None
        self.owner, self.lock = None, None
        database = Path(database)
        require(database.is_absolute() and database.is_file() and not database.is_symlink(), "E_RECOVERY_DATABASE")
        try:
            self.lock = os.open(str(database) + ".recovery.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            try:
                fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RecoveryRejected("E_RECOVERY_LOCKED") from None
            with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as probe:
                row = probe.execute("SELECT body FROM owner_identity WHERE id=1").fetchone()
                require(row is not None and wire(json.loads(row[0])) == wire(self.expected_identity), "E_RECOVERY_IDENTITY")
            self.owner = self.original.SnapshotOwner(database, backend, quality_validator=quality_validator)
            self._identity()
            self.owner.db.executescript("""
              CREATE TABLE IF NOT EXISTS recovery_runs(request_key TEXT PRIMARY KEY,
                request_sha256 TEXT UNIQUE NOT NULL, request TEXT NOT NULL, phase TEXT NOT NULL, reply TEXT);
              CREATE TABLE IF NOT EXISTS recovery_attempts(request_key TEXT NOT NULL, attempt INTEGER NOT NULL,
                boot TEXT NOT NULL, phase TEXT NOT NULL, result TEXT, PRIMARY KEY(request_key,attempt));
            """)
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.owner is not None:
            self.owner.close()
            self.owner = None
        if self.lock is not None:
            os.close(self.lock)
            self.lock = None

    def _identity(self):
        require(self.process == os.getpid(), "E_RECOVERY_BOOT")
        require(wire(self.owner.identity()) == wire(self.expected_identity), "E_RECOVERY_IDENTITY")

    def admit(self, lease):
        self._identity()
        candidate = json.loads(wire(lease))
        require(candidate.get("artifact", {}).get("sha256") == IMAGE_SHA256, "E_RECOVERY_IMAGE")
        require(self.admission_validator(candidate) is True, "E_RECOVERY_UNADMITTED")
        self.lease = candidate

    def _admitted(self):
        self._identity()
        require(self.lease is not None and self.admission_validator(self.lease) is True, "E_RECOVERY_UNADMITTED")

    def inspect(self):
        self._identity()
        head = self.owner.inspect()
        admitted = self.lease is not None and self.admission_validator(self.lease) is True
        return dict(head=head, consumable=admitted and head["state"] == "ready" and head["reservation"] is None,
                    quarantined=not admitted or head["state"] != "ready" or head["reservation"] is not None)

    def consume(self):
        self._admitted()
        snapshot = self.inspect()
        require(snapshot["consumable"], "E_RECOVERY_QUARANTINE")
        return self.owner.read(snapshot["head"]["artifact"])

    def stage(self, key, expected, edits, *, candidate_sha256):
        self._admitted()
        return self.owner.stage(key, expected, self.lease, edits, candidate_sha256=candidate_sha256)

    def decide(self, key, expected, decision_artifact):
        self._admitted()
        return self.owner.decide(key, expected, decision_artifact)

    def _operation(self, key):
        row = self.owner.db.execute("SELECT * FROM operations WHERE request_key=?", (key,)).fetchone()
        require(row is not None, "E_RECOVERY_PROVENANCE")
        request = json.loads(row["request"])
        require(digest(wire(request)) == row["request_sha256"], "E_RECOVERY_PROVENANCE")
        return row, request

    def _parent(self, head):
        current = {**head, "reservation": None}
        if head["state"] == "ready" and head["reservation"] is not None and head["pending_stage"] is None:
            operation, request = self._operation(head["reservation"])
            require(operation["phase"] in ("intent", "unknown") and request.get("action") == "stage"
                    and wire(request.get("expected")) == wire(current), "E_RECOVERY_PROVENANCE")
            return current, None
        require(head["state"] == "quality_pending" and head["pending_stage"] is not None, "E_RECOVERY_STATE")
        operation, request = self._operation(head["pending_stage"])
        require(operation["phase"] == "complete" and operation["reply"] is not None, "E_RECOVERY_PROVENANCE")
        stage = json.loads(operation["reply"])
        require(stage.get("status") == "staged" and request.get("action") == "stage"
                and wire(stage.get("head")) == wire(current)
                and wire(stage.get("parent")) == wire(request.get("expected"))
                and wire(stage.get("edits")) == wire(request.get("edits"))
                and wire(stage.get("code_lease")) == wire(request.get("lease"))
                and request.get("candidate_sha256") == head["artifact"]["sha256"], "E_RECOVERY_PROVENANCE")
        require(wire(stage["parent"].get("owner_identity")) == wire(self.expected_identity)
                and stage["code_lease"]["artifact"]["sha256"] == IMAGE_SHA256, "E_RECOVERY_IDENTITY")
        if head["reservation"] is not None:
            decision, request = self._operation(head["reservation"])
            require(decision["phase"] in ("intent", "unknown") and request.get("action") == "decide"
                    and wire(request.get("expected")) == wire(current), "E_RECOVERY_PROVENANCE")
        return stage["parent"], [[index, after, before] for index, before, after in stage["edits"]]

    def recover_parent(self, key, expected):
        self._admitted()
        require(type(key) is str and 1 <= len(key) <= 200, "E_RECOVERY_REQUEST")
        expected = json.loads(wire(expected))
        request = wire(dict(schema="hepta.wsp.parent-recovery.v1", owner=self.expected_identity, expected=expected,
                            sources=PINS, native_image_sha256=IMAGE_SHA256))
        database = self.owner.db
        database.execute("BEGIN IMMEDIATE")
        try:
            prior = database.execute("SELECT * FROM recovery_runs WHERE request_key=?", (key,)).fetchone()
            if prior is not None:
                require(prior["request_sha256"] == digest(request) and prior["request"] == request.decode(), "E_RECOVERY_REQUEST_CONFLICT")
                require(prior["phase"] in ("intent", "complete"), "E_RECOVERY_PROVENANCE")
                if prior["phase"] == "complete":
                    database.execute("COMMIT")
                    return json.loads(prior["reply"])
            require(wire(self.owner.inspect()) == wire(expected), "E_RECOVERY_STALE")
            parent, inverse = self._parent(expected)
            if prior is None:
                require(database.execute("SELECT 1 FROM recovery_runs WHERE request_sha256=?", (digest(request),)).fetchone() is None, "E_RECOVERY_KEY_CONFLICT")
                database.execute("INSERT INTO recovery_runs VALUES(?,?,?,'intent',NULL)", (key, digest(request), request.decode()))
            attempt = database.execute("SELECT count(*) FROM recovery_attempts WHERE request_key=?", (key,)).fetchone()[0] + 1
            require(attempt <= 3, "E_RECOVERY_ATTEMPT_LIMIT")
            database.execute("UPDATE recovery_attempts SET phase='interrupted' WHERE request_key=? AND phase='started'", (key,))
            database.execute("INSERT INTO recovery_attempts VALUES(?,?,?,'started',NULL)", (key, attempt, self.boot))
            database.execute("COMMIT")
        except BaseException:
            if database.in_transaction:
                database.execute("ROLLBACK")
            raise
        database.execute("BEGIN IMMEDIATE")
        try:
            self._admitted()
            require(wire(self.owner.inspect()) == wire(expected), "E_RECOVERY_STALE")
            parent, inverse = self._parent(expected)
            parent_bytes = self.owner.read(parent["artifact"])
            if inverse is None:
                require(self.owner.read(expected["artifact"]) == parent_bytes, "E_RECOVERY_PARENT")
                artifact = parent["artifact"]
            else:
                artifact, restored, invocation = self.owner._invoke(self.lease, self.owner.read(expected["artifact"]), inverse)
                require(restored == parent_bytes, "E_RECOVERY_PARENT")
            head = {**expected, "generation": expected["generation"] + 1, "epoch": expected["epoch"] + 1,
                    "artifact": artifact, "state": "ready", "reservation": None, "pending_stage": None}
            result = dict(status="parent_restored" if inverse is not None else "unpublished_stage_aborted", head=head,
                          complete_parent_restored=True, candidate_admitted=False, original_operations_retained=True,
                          inverse_native_reexecuted=inverse is not None, attempt=attempt, production_applied=False)
            encoded = wire(result).decode()
            database.execute("INSERT INTO versions VALUES(?,?)", (head["generation"], wire(head).decode()))
            database.execute("UPDATE head SET body=? WHERE id=1", (wire(head).decode(),))
            database.execute("UPDATE recovery_runs SET phase='complete',reply=? WHERE request_key=?", (encoded, key))
            database.execute("UPDATE recovery_attempts SET phase='complete',result=? WHERE request_key=? AND attempt=?", (encoded, key, attempt))
            database.execute("COMMIT")
            return result
        except BaseException as error:
            if database.in_transaction:
                database.execute("ROLLBACK")
            database.execute("UPDATE recovery_attempts SET phase='failed',result=? WHERE request_key=? AND attempt=? AND phase='started'",
                             (wire(dict(error_type=type(error).__name__)).decode(), key, attempt))
            raise
