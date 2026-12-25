import json
from bindings import IMAGES
from recovery import PINS, RecoveryOwner, digest, require, wire

class BoundRecovery(RecoveryOwner):
    def admit(self, lease):
        self._identity()
        candidate = json.loads(wire(lease))
        require(candidate.get("artifact", {}).get("sha256") == IMAGES["patch"], "E_RECOVERY_IMAGE")
        require(self.admission_validator(candidate) is True, "E_RECOVERY_UNADMITTED")
        self.lease = candidate

    def _parent(self, head):
        current = {**head, "reservation": None}
        if head["state"] == "ready" and head["reservation"] is not None and head["pending_stage"] is None:
            operation, request = self._operation(head["reservation"])
            require(operation["phase"] in ("intent", "unknown") and request.get("action") == "stage" and wire(request.get("expected")) == wire(current), "E_RECOVERY_PROVENANCE")
            return current, None
        require(head["state"] == "quality_pending" and head["pending_stage"] is not None, "E_RECOVERY_STATE")
        operation, request = self._operation(head["pending_stage"])
        require(operation["phase"] == "complete" and operation["reply"] is not None, "E_RECOVERY_PROVENANCE")
        stage = json.loads(operation["reply"])
        require(stage.get("status") == "staged" and request.get("action") == "stage" and wire(stage.get("head")) == wire(current)
                and wire(stage.get("parent")) == wire(request.get("expected")) and wire(stage.get("edits")) == wire(request.get("edits"))
                and wire(stage.get("code_lease")) == wire(request.get("lease")) and request.get("candidate_sha256") == head["artifact"]["sha256"], "E_RECOVERY_PROVENANCE")
        require(wire(stage["parent"].get("owner_identity")) == wire(self.expected_identity) and stage["code_lease"]["artifact"]["sha256"] == IMAGES["patch"], "E_RECOVERY_IDENTITY")
        if head["reservation"] is not None:
            decision, request = self._operation(head["reservation"])
            require(decision["phase"] in ("intent", "unknown") and request.get("action") == "decide" and wire(request.get("expected")) == wire(current), "E_RECOVERY_PROVENANCE")
        return stage["parent"], [[index, after, before] for index, before, after in stage["edits"]]

    def recover_parent(self, key, expected):
        self._admitted()
        require(type(key) is str and 1 <= len(key) <= 200, "E_RECOVERY_REQUEST")
        expected = json.loads(wire(expected))
        request = wire(dict(schema="hepta.wsp.parent-recovery.confirmed-v3", owner=self.expected_identity, expected=expected, sources=PINS, native_image_sha256=IMAGES["patch"]))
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
            head = {**expected, "generation": expected["generation"] + 1, "epoch": expected["epoch"] + 1, "artifact": artifact, "state": "ready", "reservation": None, "pending_stage": None}
            result = dict(status="parent_restored" if inverse is not None else "unpublished_stage_aborted", head=head, complete_parent_restored=True, candidate_admitted=False,
                          original_operations_retained=True, inverse_native_reexecuted=inverse is not None, attempt=attempt, production_applied=False)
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
            database.execute("UPDATE recovery_attempts SET phase='failed',result=? WHERE request_key=? AND attempt=? AND phase='started'", (wire(dict(error_type=type(error).__name__)).decode(), key, attempt))
            raise
