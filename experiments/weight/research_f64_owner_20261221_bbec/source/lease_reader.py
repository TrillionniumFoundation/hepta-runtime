"""Durable leases over entire retained Actor models, without model execution."""
from pathlib import Path
import secrets
from installed_profile import canonical, decode, need, owner_lock, read_regular, sha, write_once


class LeaseReader:
    def __init__(self, owner):
        self.owner = owner

    def acquire_lease(self):
        with owner_lock(self.owner.root):
            state = self.owner.require_stable_locked()
            model = self.owner.store.read_version(state["active_model_version"])
            lease_id = secrets.token_hex(16)
            record = {"schema": "hepta.full-actor-lease.v1", "lease_id": lease_id,
                      "owner_id": state["owner_id"], "epoch": state["epoch"],
                      "model_version": model["version_id"],
                      "full_model_manifest": model["manifest"],
                      "owner_profile_scope": self.owner.profile.scope_id,
                      "new_Actor_execution_claimed": False,
                      "retained_versions_have_no_GC": True}
            raw = canonical(record)
            write_once(self.owner.root / "leases" / lease_id / "LEASE.json", raw)
            return {"lease_id": lease_id, "lease_sha256": sha(raw)}

    def _record(self, token):
        need(type(token) is dict and set(token) == {"lease_id", "lease_sha256"}, "exact lease token")
        identifier = token["lease_id"]
        need(type(identifier) is str and len(identifier) == 32 and
             all(c in "0123456789abcdef" for c in identifier), "lease id")
        folder = self.owner.root / "leases" / identifier
        raw = read_regular(folder / "LEASE.json")
        need(sha(raw) == token["lease_sha256"], "lease token binding")
        record = decode(raw)
        need(record["lease_id"] == identifier and record["owner_id"] == self.owner.owner_id,
             "lease owner and immutable id")
        need(record["owner_profile_scope"] == self.owner.profile.scope_id, "lease installed profile")
        return folder, record

    def read_lease(self, token):
        with owner_lock(self.owner.root):
            return self._read_lease_locked(token)

    def _read_lease_locked(self, token):
        folder, record = self._record(token)
        need(not (folder / "RELEASED.json").exists(), "lease released")
        model = self.owner.store.read_version(record["model_version"])
        need(model["manifest"] == record["full_model_manifest"], "full Actor lease identity")
        return {"lease": record, "gzip": model["gzip"], "head": model["head"],
                "model": model["model"], "Actor_calls": 0,
                "model_source": "complete immutable checkpoint, not head-only cache"}

    def read_model_for_actor(self, token):
        return self.read_lease(token)

    def release_lease(self, token):
        with owner_lock(self.owner.root):
            folder, record = self._record(token)
            write_once(folder / "RELEASED.json", canonical({"lease_sha256": token["lease_sha256"],
                       "owner_id": self.owner.owner_id, "model_version": record["model_version"]}))
            return {"released": True, "retained_model_deleted": False}
