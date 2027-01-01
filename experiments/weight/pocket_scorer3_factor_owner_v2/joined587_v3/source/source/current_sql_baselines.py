"""New finite retained-state scope; no import-time SQL or SDK operations.

The original norm582 baseline was for the pre-582 two-lease store.  It is not
reused.  The new Root metadata must bind the CURRENT three closed databases,
their logical rows and old artifact files.  No database is copied backwards.
"""
from __future__ import annotations
import fcntl
import json
import os
import sqlite3
import stat
from pathlib import Path
from fullnorm_common import need, sha, wire, create, read_exact
from sql_custody import snapshot, TABLES

MAX_SQL_BYTES = 16 * 1024 * 1024
MAX_OLD_ARTIFACT_BYTES = 64 * 1024 * 1024
MAX_OLD_ARTIFACTS = 4096

def key_rows(value):
    keys = value["primary_key"]
    rows = {tuple(row[k] for k in keys): row for row in value["rows"]}
    need(len(rows) == len(value["rows"]), "UNIQUE_SQL_PRIMARY_KEYS")
    return rows

def owner_snapshot(db):
    names = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    need(names == {"head", "versions", "operations"}, "ORIGINAL_OWNER_THREE_TABLES")
    result = {}
    for name in ("head", "versions", "operations"):
        info = list(db.execute("PRAGMA table_info(" + name + ")"))
        columns = [r[1] for r in info]
        keys = [r[1] for r in sorted((r for r in info if r[5]), key=lambda r:r[5])]
        need(keys, "OWNER_SQL_PRIMARY_KEY")
        rows = [dict(zip(columns, tuple(r))) for r in db.execute("SELECT * FROM " + name)]
        need(len(rows) <= 12000, "OWNER_SQL_ROW_CAP")
        rows.sort(key=lambda r:tuple(str(r[k]) for k in keys))
        result[name] = {"columns":columns, "primary_key":keys, "rows":rows}
    need(len(result["head"]["rows"]) == 1 and result["head"]["rows"][0]["id"] == 1,
         "EXISTING_SINGLE_OWNER_HEAD")
    return result

def sequence(db):
    names = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "sqlite_sequence" not in names:
        return {}
    return {r[0]:r[1] for r in db.execute("SELECT name,seq FROM sqlite_sequence")}

class RetainedBaselines:
    """Acquire three cooperative inode locks before any service constructor.

    These advisory locks coordinate the reviewed controller.  They do not
    authenticate an adversarial filesystem or stop an uncooperative writer.
    SQLite transactions and the unchanged owner CAS remain authoritative.
    """
    def __init__(self, boundary, descriptors):
        self.b = boundary
        self.rows = {}
        self.fds = []
        need(type(descriptors) is dict and set(descriptors) == {"parameter", "norm", "owner"},
             "THREE_EXACT_CURRENT_SQL_BINDINGS")
        identities = set()
        try:
            for label in ("parameter", "norm", "owner"):
                d = descriptors[label]
                need(set(d) == {"SQL", "logical_rows", "artifact_inventory", "head_sha256"},
                     "CURRENT_SQL_BINDING_FIELDS")
                p = Path(d["SQL"]["path"])
                expected = (boundary.parameter_root / "state.sqlite3" if label == "parameter" else
                            boundary.service_root / "state.sqlite3" if label == "norm" else boundary.owner_db_path)
                need(p == expected and p.is_absolute() and p.resolve() == p and not p.is_symlink(),
                     "CURRENT_SQL_EXACT_CANONICAL_PATH")
                need(type(d["SQL"]["bytes"]) is int and 0 < d["SQL"]["bytes"] <= MAX_SQL_BYTES,
                     "BOUNDED_CURRENT_SQL")
                need(not Path(str(p)+"-wal").exists() and not Path(str(p)+"-shm").exists(),
                     "CLOSED_CURRENT_SQL_NO_WAL_OR_SHM")
                fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                self.fds.append(fd)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                s = os.fstat(fd); z = os.stat(p, follow_symlinks=False)
                identity = (s.st_dev, s.st_ino)
                need(stat.S_ISREG(s.st_mode) and identity == (z.st_dev,z.st_ino)
                     and identity not in identities, "THREE_DISTINCT_CURRENT_SQL_INODES")
                identities.add(identity)
                raw = read_exact(d["SQL"])
                copy = create(boundary.out / "SQL_BEFORE" / (label+".private.sqlite3"), raw)
                db = sqlite3.connect("file:"+str(p)+"?mode=ro&immutable=1", uri=True)
                try:
                    db.execute("PRAGMA query_only=ON")
                    need(db.execute("PRAGMA integrity_check").fetchone() == ("ok",), "SQL_INTEGRITY")
                    state = owner_snapshot(db) if label == "owner" else snapshot(db)
                    seq = sequence(db)
                finally:
                    db.close()
                need(read_exact(d["SQL"]) == raw, "CURRENT_SQL_UNCHANGED_BY_READONLY_BASELINE")
                logical_raw = boundary.bytes(d["logical_rows"]["path"])
                logical = json.loads(logical_raw)
                need(wire(logical) == wire({"tables":state,"sqlite_sequence":seq}), "EXACT_CURRENT_LOGICAL_ROWS")
                if label == "owner":
                    head = json.loads(state["head"]["rows"][0]["body"])
                    owner_wire=lambda v:json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
                    need(sha(owner_wire(head)) == d["head_sha256"], "FULL_CURRENT_HEAD_IDENTITY")
                    need(head["state"] == "ready" and head["reservation"] is None
                         and head["pending_stage"] is None and head["candidate_artifact"] is None,
                         "CURRENT_OWNER_READY_NO_UNKNOWN_REENTRY")
                    need(type(head["generation"]) is int and 0 <= head["generation"] < 2**63
                         and type(head["epoch"]) is int and 0 <= head["epoch"] <= 2**64-3,
                         "GENERATION_UNCHANGED_TWO_EPOCH_STEPS_RESERVED")
                    need(all(r["phase"] == "complete" and r["reply"] is not None
                             for r in state["operations"]["rows"]), "NO_OLD_UNKNOWN_OWNER_OPERATION")
                    need(d["artifact_inventory"] is None, "OWNER_ARTIFACTS_LIVE_IN_PARAMETER_STORE")
                else:
                    need(d["head_sha256"] is None and all(r["active"] == 0 for r in state["leases"]["rows"]),
                         "EVERY_OLD_SERVICE_LEASE_RELEASED")
                    root = boundary.parameter_root if label == "parameter" else boundary.service_root
                    inventory = json.loads(boundary.bytes(d["artifact_inventory"]["path"]))
                    rows = inventory["files"]
                    need(type(rows) is list and len(rows) <= MAX_OLD_ARTIFACTS
                         and sum(r["bytes"] for r in rows) <= MAX_OLD_ARTIFACT_BYTES,
                         "BOUNDED_OLD_ARTIFACT_INVENTORY")
                    expected_hashes = {r["sha256"] for r in state["artifacts"]["rows"]}
                    need(len(rows) == len({r["path"] for r in rows})
                         and {r["sha256"] for r in rows} == expected_hashes
                         and len(rows) == len(expected_hashes), "ALL_OLD_ARTIFACT_BYTES_BOUND_ONCE")
                    for r in rows:
                        need(Path(r["path"]) == root/"artifacts"/r["sha256"], "EXACT_OLD_ARTIFACT_PATH")
                        boundary.add(r); read_exact(r, retain=False)
                self.rows[label] = {"tables":state,"sqlite_sequence":seq,"copy":copy,
                                    "path":str(p),"identity":identity,"head":head if label=="owner" else None}
        except BaseException:
            self.close()
            raise

    def ensure_same_inode(self, label, db):
        paths = [r[2] for r in db.execute("PRAGMA database_list") if r[1] == "main"]
        row = self.rows[label]
        need(paths == [row["path"]], "ORIGINAL_SQL_HANDLE_PATH")
        s = os.stat(row["path"], follow_symlinks=False)
        need((s.st_dev,s.st_ino) == row["identity"], "SQL_INODE_NOT_REPLACED")

    def compare_parameter(self, service, leases):
        self.ensure_same_inode("parameter", service.store.db)
        before = self.rows["parameter"]["tables"]; after = snapshot(service.store.db)
        additions = {}
        # Constructor may add discovery/profile ARTIFACT rows, never change a
        # stable profile: it receives exactly the original owner artifact root.
        allowed = {"profile","discovery","invocation-buffer", "wsp-f32-paged-candidate",
                   "wsp-native-complete-restoration", "pocket-native-scorer3-complete-adapter",
                   "pocket-native-scorer3-complete-restoration"}
        for name in TABLES:
            a,z = before[name],after[name]
            need(a["columns"] == z["columns"] and a["primary_key"] == z["primary_key"], "PARAMETER_SCHEMA")
            old,new = key_rows(a),key_rows(z)
            need(all(k in new and new[k] == r for k,r in old.items()), "OLD_PARAMETER_ROWS_UNCHANGED_"+name)
            rows = [r for k,r in new.items() if k not in old]; additions[name] = len(rows)
            if name == "leases":
                need(len(rows) == 2 and {r["id"] for r in rows} == {x["id"] for x in leases.values()}
                     and all(r["active"] == 0 for r in rows), "TWO_FRESH_PARAMETER_LEASES_RELEASED")
            elif name == "artifacts":
                need(all(r["kind"] in allowed for r in rows), "ORIGINAL_PARAMETER_ARTIFACT_KINDS_ONLY")
            else:
                need(not rows, "NO_NEW_PARAMETER_"+name)
        need(all(r["active"] == 0 for r in after["leases"]["rows"]), "NO_ACTIVE_PARAMETER_LEASE")
        self.check_sequences("parameter",service.store.db)
        return create(self.b.out/"PARAMETER_SQL_AFTER.private.json",wire(after)), additions

    def compare_owner(self, owner, before_head, after_head, stage_key, decision_key):
        self.ensure_same_inode("owner",owner.db)
        before = self.rows["owner"]["tables"]; after = owner_snapshot(owner.db)
        need(before["versions"] == after["versions"], "NO_NEW_GENERATION_OR_VERSION")
        need(before["head"]["columns"] == after["head"]["columns"]
             and before["head"]["primary_key"] == after["head"]["primary_key"], "OWNER_HEAD_SCHEMA")
        owner_wire=lambda v:json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
        need(owner_wire(json.loads(after["head"]["rows"][0]["body"])) == owner_wire(after_head), "ACTUAL_OWNER_HEAD")
        need(after_head["generation"] == before_head["generation"]
             and after_head["epoch"] == before_head["epoch"]+2
             and after_head["artifact"] == before_head["artifact"]
             and after_head["tensor_binding"] == before_head["tensor_binding"]
             and after_head["byte_length"] == before_head["byte_length"]
             and after_head["state"] == "ready" and after_head["reservation"] is None
             and after_head["pending_stage"] is None and after_head["candidate_artifact"] is None,
             "ORIGINAL_GENERATION_AND_PARENT_FIXED_EPOCH_PLUS_TWO")
        a,z=before["operations"],after["operations"]
        need(a["columns"] == z["columns"] and a["primary_key"] == z["primary_key"], "OWNER_OPERATIONS_SCHEMA")
        old,new=key_rows(a),key_rows(z)
        need(all(k in new and new[k] == r for k,r in old.items()), "ALL_OLD_OWNER_OPERATIONS_UNCHANGED")
        added=[r for k,r in new.items() if k not in old]
        need(len(added)==2 and {r["request_key"] for r in added}=={stage_key,decision_key}
             and all(r["phase"]=="complete" and r["reply"] is not None for r in added), "TWO_ORIGINAL_COMPLETED_OPERATIONS")
        return create(self.b.out/"OWNER_SQL_AFTER.private.json",wire(after))

    def check_sequences(self,label,db):
        before=self.rows[label]["sqlite_sequence"];after=sequence(db)
        need(set(before)==set(after) and all(type(after[k]) is int and after[k]>=v for k,v in before.items()),
             "AUTOINCREMENT_SEQUENCE_ONLY_MONOTONE")

    def close(self):
        while self.fds:
            fd=self.fds.pop()
            try:fcntl.flock(fd,fcntl.LOCK_UN)
            finally:os.close(fd)
