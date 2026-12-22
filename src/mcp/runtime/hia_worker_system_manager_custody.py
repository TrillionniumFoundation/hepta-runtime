# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
import stat

# This extension is appended only for the explicit owned-parent profile.
# Direct six-source selections never load this additional manager authority.
_original_setup = setup
_original_query = query
_original_data = original
_OriginalKeeper = Keeper
_BASE_SOURCES = frozenset(("protocol", "native", "capture", "terminal", "directory", "custody"))
_MANAGER_OBSERVATIONS = "worker-system-manager-observations.jsonl"
_MANAGER_PROFILE = "same-boot-system-manager-owned-parent-development-v1"
_SUDO_MANAGER_PROFILE = "same-boot-system-manager-owned-parent-sudo-n-development-v1"
_INSTALLED_MANAGER_PROFILE = "same-boot-system-manager-installed-gateway-development-v1"
_selected_manager_profile = None
_manager_request = None
_manager_deadline = None


def setup(sources):
    global manager, COMPILED_SOURCES, _selected_manager_profile
    require(type(sources) is dict and set(sources) == _BASE_SOURCES | {"manager"},
        "fixed owned-parent source closure required")
    _original_setup({key: sources[key] for key in _BASE_SOURCES})
    manager = types.ModuleType("system_manager")
    exec(compile(sources["manager"], "<compiled-runtime:system_manager>", "exec",
        dont_inherit=True, optimize=0), manager.__dict__)
    manager.SOURCE_SHA256 = sha(sources["manager"].encode())
    require(manager.PROFILE == _MANAGER_PROFILE and manager.SUDO_PROFILE == _SUDO_MANAGER_PROFILE
        and manager.INSTALLED_PROFILE == _INSTALLED_MANAGER_PROFILE,
        "fixed manager profiles differ")
    # Same exact HIA source/image and B2 compiler. Only transport selection
    # changes; no new HIA instruction, policy result or kernel fact is invented.
    native.COMPILER_PROFILES[_MANAGER_PROFILE] = native.COMPILER_PROFILES[
        "same-boot-native-terminal-development-v2"]
    native.COMPILER_PROFILES[_SUDO_MANAGER_PROFILE] = native.COMPILER_PROFILES[
        "same-boot-native-terminal-development-v2"]
    native.COMPILER_PROFILES[_INSTALLED_MANAGER_PROFILE] = native.COMPILER_PROFILES[
        "same-boot-native-terminal-development-v2"]
    native.PROFILE = _MANAGER_PROFILE
    _selected_manager_profile = None
    COMPILED_SOURCES = sources
    p.kernel_snapshot.__globals__["show"] = _manager_show


def query(q):
    global _selected_manager_profile
    result = _original_query(q)
    selected = q["terminal"]["selection"]["profile"]
    require(selected in (_MANAGER_PROFILE, _SUDO_MANAGER_PROFILE, _INSTALLED_MANAGER_PROFILE),
        "owned-parent closure cannot replace an old owner profile")
    require(_selected_manager_profile is None or _selected_manager_profile == selected,
        "original manager authority profile cannot change")
    _selected_manager_profile = selected
    native.PROFILE = selected
    return result


def _bind_manager(request, deadline):
    global _manager_request, _manager_deadline
    manager.validate_request(request, deadline)
    manager.remaining(deadline)
    if _manager_request is not None:
        require(_manager_request == request, "original manager request cannot change")
    _manager_request = request
    _manager_deadline = deadline


def _manager_show(unit):
    require(_manager_request is not None and unit == _manager_request["unit"] + ".service",
        "manager observation is outside the original unit")
    return manager.show(unit, p.PROPERTIES, _manager_deadline, request=_manager_request)


def original(job, q, custody_raw):
    data = _original_data(job, q, custody_raw)
    _bind_manager(data["request"], job.deadline)
    return data


class Keeper(_OriginalKeeper):
    def __init__(self, q):
        self.parent = None
        self.manager_cleanup = None
        super().__init__(q)
        try:
            request = p.decode(self.request_raw)
            _bind_manager(request, self.job.deadline)
            self.parent = manager.OwnedParent(request, self.job.deadline, self.record_parent)
        except BaseException as error:
            failure = getattr(error, "manager_creation_failure", None)
            if failure is not None:
                # Independent create-only evidence survives a failed append.
                # Failed storage cannot publish the first ready ACK.
                try:
                    private_publish(self.job, "worker-system-manager-incomplete.json", p.canonical({
                        "bindings": self.b, "request_sha256": sha(self.request_raw),
                        "creation_failure": failure, "whole_stack_closure": False}))
                except BaseException as persistence:
                    error.add_note("incomplete manager record publication failed: " + repr(persistence))
            self.close()
            raise

    def check(self):
        super().check()
        _bind_manager(p.decode(self.request_raw), self.job.deadline)
        if self.parent is not None:
            self.parent.check()

    def record_parent(self, kind, value):
        self.job.check()
        manager.remaining(self.job.deadline)
        old = self.job.read(_MANAGER_OBSERVATIONS, 131072, missing=True) or b""
        raw = p.canonical({"schema": "hepta.hia.worker-system-manager-observation.v1",
            "bindings": self.b, "request_sha256": sha(self.request_raw), "kind": kind, "value": value})
        require(len(old) + len(raw) <= 131072, "original manager observations exceed bound")
        fd = os.open(_MANAGER_OBSERVATIONS,
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600, dir_fd=self.job.fd)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600
                and info.st_size == len(old), "original manager observation file differs")
            cursor = 0
            while cursor < len(raw):
                manager.remaining(self.job.deadline)
                count = os.write(fd, raw[cursor:])
                require(count > 0, "manager observation write made no progress")
                cursor += count
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(self.job.fd)
        require(self.job.read(_MANAGER_OBSERVATIONS, 131072) == old + raw,
            "complete original manager observation changed")

    def attach(self, caller):
        result = super().attach(caller)
        data = original(self.job, self.q, self.custody_raw)
        require(self.parent is not None, "original parent custody is missing")
        observed = self.parent.live(data["origin"], self.job.deadline)
        self.check()
        result.update(manager_scope=data["request"]["manager_scope"], parent_unit=self.parent.name,
            parent_invocation=self.parent.invocation, parent_live_sha256=sha(p.canonical(observed)))
        return result

    def _private_facts(self, data, wire):
        exit_raw = self.job.read("exit.json", 1 << 20)
        witness_raw = self.job.read("exit.witness.json", 4096)
        logs = {name: p.capture(Path(self.b["job_dir"]) / (name + ".log"), 16 << 20)
            for name in ("stdout", "stderr")}
        for index, name in enumerate(("stdout", "stderr")):
            digest = bytes.fromhex(sha(logs[name]))
            at = 2752 + 64 * index
            require(wire[at:at + 32] == wire[at + 32:at + 64] == digest,
                "complete original output changed after cleanup")
        facts = {"request": sha(data["request_raw"]), "started": sha(data["started_raw"]),
            "origin": sha(data["origin_raw"]), "exit": sha(exit_raw), "witness": sha(witness_raw),
            "custody": sha(self.custody_raw), "query": sha(p.canonical(self.q))}
        require(self.job.read("exit.json", 1 << 20) == exit_raw
            and self.job.read("exit.witness.json", 4096) == witness_raw
            and original(self.job, self.q, self.custody_raw) == data,
            "original terminal bytes changed during cleanup replay")
        for name, raw in logs.items():
            require(p.capture(Path(self.b["job_dir"]) / (name + ".log"), 16 << 20) == raw,
                "original output changed during cleanup replay")
        return facts

    def close(self):
        try:
            if self.parent is not None:
                old, self.parent = self.parent, None
                old.close()
        finally:
            super().close()

    def consume(self):
        self.check()
        require(self.pin is not None and self.origin_raw is not None and self.parent is not None,
            "original unit and parent pre-exec custody are missing")
        self.pin.check()
        data = original(self.job, self.q, self.custody_raw)
        require(data["origin_raw"] == self.origin_raw, "original unit origin changed")
        with self.journal() as (config, journal, lp, guard):
            observed = journal.observe()
            require(observed["intent"] is None, "original journal intent is pending; recovery is forbidden")
            row = self.row(lp.snapshot(observed["state"]))
            require(row["state"] in (lp.BOUND, lp.FENCED, lp.RELEASED), "original lease phase is ineligible")
            proof_raw = self.job.read(PROOF_FILE, 32768, missing=True)
            if proof_raw is None:
                require(row["state"] != lp.RELEASED and self.manager_cleanup is None,
                    "original cleanup/proof publication is incomplete; no replacement capture")
                self.parent.zero("terminal_before", self.job.deadline)
                prior = self.job.read(RETAIN_FILE, 256)
                wire, facts = packet(self.job, self.q, self.custody_raw, 2, self.pin, prior)
                receipt = self.policy.once(wire, self.job.deadline)
                decision(receipt, wire, 2)
                self.parent.zero("terminal_after", self.job.deadline)
                self.check()
                self.manager_cleanup = self.parent.cleanup(data["origin"], self.job.deadline)
                # Cleanup must complete before the proof can authorize RELEASE.
                proof = {"schema": PROOF_SCHEMA, "bindings": self.b,
                    "query_sha256": sha(p.canonical(self.q)),
                    "config_sha256": self.q["ledger"]["config_sha256"],
                    "terminal_source_sha256": native.SOURCE_SHA,
                    "terminal_image_sha256": native.IMAGE_SHA,
                    "terminal_request_hex": wire.hex(), "native_result_hex": receipt.hex(),
                    "observations": facts, "manager_scope": data["request"]["manager_scope"],
                    "owned_parent_cleanup": self.manager_cleanup}
                proof_raw = p.canonical(proof)
                require(len(proof_raw) <= 32768, "complete original proof exceeded its fixed bound")
                private_publish(self.job, PROOF_FILE, proof_raw)
            proof = p.decode(proof_raw)
            fields = {"schema", "bindings", "query_sha256", "config_sha256",
                "terminal_source_sha256", "terminal_image_sha256", "terminal_request_hex",
                "native_result_hex", "observations", "manager_scope", "owned_parent_cleanup"}
            require(type(proof) is dict and set(proof) == fields and p.canonical(proof) == proof_raw
                and proof["schema"] == PROOF_SCHEMA and proof["bindings"] == self.b
                and proof["query_sha256"] == sha(p.canonical(self.q))
                and proof["config_sha256"] == self.q["ledger"]["config_sha256"]
                and proof["terminal_source_sha256"] == native.SOURCE_SHA
                and proof["terminal_image_sha256"] == native.IMAGE_SHA
                and proof["manager_scope"] == data["request"]["manager_scope"] and self.manager_cleanup is not None
                and proof["owned_parent_cleanup"] == self.manager_cleanup,
                "complete original unit/parent proof differs")
            wire = bytes.fromhex(proof["terminal_request_hex"])
            receipt = bytes.fromhex(proof["native_result_hex"])
            require(len(wire) == 3008 and wire[256:704] == data["binding"]
                and proof["observations"]["input_sha256"] == sha(wire)
                and proof["observations"]["private_evidence_sha256"] == self._private_facts(data, wire)
                and self.policy.once(wire, self.job.deadline) == receipt,
                "complete original native proof does not replay")
            eligible = decision(receipt, wire, 2)
            # A repeated request uses only this still-live original keeper and
            # its removed original objects. Never acquire a same-named object.
            self.parent.verify_removed(self.job.deadline)
            changed = False
            if row["state"] == lp.RELEASED:
                require(row["receipt"] == sha(proof_raw), "released lease has a different original proof")
            else:
                guard()
                self.check()
                self.pin.check()
                require(0 <= time.monotonic_ns() - int.from_bytes(wire[232:240], "little")
                    <= 15_000_000_000, "original kernel observation expired before RELEASE")
                applied = journal.apply_observed(lp.RELEASE, lease=lp.digest_bytes(self.b["lease_sha256"]),
                    body=lp.digest_bytes(self.b["request_digest"]), job=lp.digest_bytes(self.b["job_sha256"]),
                    receipt=lp.digest_bytes(sha(proof_raw)), flags=7)
                require(not applied.recovered_original_update, "unexpected original journal recovery")
                changed = applied.changed
            guard()
            final = journal.observe()
            require(final["intent"] is None, "original release acknowledgement is incomplete")
            snapshot = lp.snapshot(final["state"])
            row = self.row(snapshot)
            require(row["state"] == lp.RELEASED and row["receipt"] == sha(proof_raw)
                and self.job.read(PROOF_FILE, 32768) == proof_raw,
                "complete original committed cleanup proof differs")
            self.check()
            return {"schema": RESULT_SCHEMA, "status": "RELEASED", "bindings": self.b,
                "changed": changed, "sequence": snapshot["sequence"], "phase": snapshot["phase"],
                "retained_lease": row, "state_sha256": sha(final["state"]),
                "proof_json": proof_raw.decode(), "proof_sha256": sha(proof_raw),
                "terminal_decision": eligible, "query_sha256": sha(p.canonical(self.q)),
                "config_sha256": self.q["ledger"]["config_sha256"],
                "ledger_source_sha256": config["policy_source"]["sha256"],
                "ledger_image_sha256": config["policy_image"]["sha256"],
                "module_sha256": {key: value["sha256"] for key, value in config["modules"].items()},
                "native_terminal_policy": True, "native_ledger_policy": True,
                "captured_sources_rechecked": True, "pending_intent": False, "automatic_recovery": False,
                "process_launch_authorized": False, "unit_cleanup_authorized": False,
                "installed_release_deletion_authorized": False, "business_effect_success_claimed": False,
                "cross_boot_qualified": False, "observer_restart_qualified": False,
                "cold_qualified": False, "whole_stack_closure": False,
                "manager_scope": data["request"]["manager_scope"], "owned_parent_cleanup": self.manager_cleanup}


_original_before_exec = before_exec


def before_exec(q, deadline):
    result = _original_before_exec(q, deadline)
    b, _ = query(q)
    job = core.OriginalJob(b, deadline)
    try:
        request = p.decode(job.read("request.json", 4 << 20))
        owner = manager.validate_request(request, deadline)
        require(result.get("manager_scope") == request["manager_scope"]
            and result.get("parent_unit") == owner["parent_unit"]
            and type(result.get("parent_invocation")) is str
            and re.fullmatch("[0-9a-f]{32}", result["parent_invocation"])
            and type(result.get("parent_live_sha256")) is str
            and re.fullmatch("[0-9a-f]{64}", result["parent_live_sha256"]),
            "original keeper did not acknowledge both original cgroups")
        return result
    finally:
        job.close()
