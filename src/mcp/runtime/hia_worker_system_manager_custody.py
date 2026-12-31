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
_original_start_keeper = start_keeper
_MANAGER_STARTUP = "worker-system-manager-startup.json"
_MANAGER_RECOVERY_INTENT = "worker-system-manager-startup-recovery-intent.json"
_MANAGER_RECOVERY_RESULT = "worker-system-manager-startup-recovery-result.json"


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


def _startup_identity(request, request_raw, bindings, custody_raw, launch_ns, pid, ticks, boot_id):
    q = request["hia_worker_terminal"]
    custody = p.decode(custody_raw)
    owner = request["system_manager_owner"]
    require(p.decode(request_raw) == request and request["hia_worker_terminal_sources"] == COMPILED_SOURCES
        and request["manager_scope"] == manager.INSTALLED_SCOPE,
        "original installed startup request differs")
    require(type(custody) is dict and set(custody) == {"schema", "bindings", "query_sha256", "request_sha256",
        "pid", "start_ticks", "uid", "boot_id", "socket", "expires_monotonic_ns", "profile",
        "cold_qualified", "cross_boot_qualified"} and p.canonical(custody) == custody_raw
        and custody["schema"] == "hepta.hia.worker-terminal-original-keeper.v1"
        and custody["bindings"] == bindings and custody["query_sha256"] == sha(p.canonical(q))
        and custody["request_sha256"] == sha(request_raw) and custody["profile"] == manager.INSTALLED_PROFILE
        and custody["pid"] == pid and type(custody["pid"]) is int
        and custody["start_ticks"] == ticks and type(custody["start_ticks"]) is int
        and custody["uid"] == owner["uid"] == os.geteuid()
        and custody["boot_id"] == boot_id == boot()
        and custody["socket"] == socket_name(bindings, request["launch_nonce"])
        and custody["cold_qualified"] is False and custody["cross_boot_qualified"] is False,
        "original startup custody identity differs")
    require(type(owner["launch_deadline_monotonic_ns"]) is int
        and 0 < owner["launch_deadline_monotonic_ns"] < (1 << 63)
        and type(launch_ns) is int and 0 < launch_ns <= owner["launch_deadline_monotonic_ns"]
        and type(custody["expires_monotonic_ns"]) is int and custody["expires_monotonic_ns"] >= launch_ns,
        "original startup or custody deadline differs")
    return {"pid": pid, "start_ticks": ticks, "boot_id": boot_id,
        "custody_deadline_monotonic_ns": min(custody["expires_monotonic_ns"], launch_ns + 60 * 10**9),
        "request_sha256": sha(request_raw), "custody_sha256": sha(custody_raw)}


class Keeper(_OriginalKeeper):
    def __init__(self, q):
        self.parent = None
        self.manager_cleanup = None
        super().__init__(q)
        try:
            request = p.decode(self.request_raw)
            _bind_manager(request, self.job.deadline)
            if request["manager_scope"] == manager.INSTALLED_SCOPE:
                owner = request["system_manager_owner"]
                launch_ns = manager.startup_deadline_ns(owner,
                    min(self.job.deadline, owner["launch_deadline_monotonic_ns"] / 1e9))
                startup = _startup_identity(request, self.request_raw, self.b, self.custody_raw,
                    launch_ns, self.creator, self.ticks, boot())
                private_publish(self.job, _MANAGER_STARTUP, p.canonical({
                    "schema": "hepta.hia.worker-original-startup.v1", "bindings": self.b,
                    "query_sha256": sha(p.canonical(self.q)), "launch_deadline_monotonic_ns": launch_ns,
                    "keeper": startup}))
                self.parent = manager.OwnedParent(request, self.job.deadline, self.record_parent, startup=startup)
            else:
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


def _recover_unacknowledged_start(request, deadline, child, original_ticks, original_boot):
    """One cleanup attempt; neither the failed ACK nor a Worker launch is replayed."""
    require(child.returncode is not None and original_ticks is not None and original_boot == boot(),
        "original keeper was not reaped under the same boot")
    try:
        p.ticks(child.pid)
    except FileNotFoundError as error:
        require(error.errno == errno.ENOENT, "original keeper disappearance is unconfirmed")
    else:
        raise ValueError("original Worker custody: keeper PID is still present or was reused")
    q = request["hia_worker_terminal"]
    bindings, _ = query(q)
    # This is the original custody tail, not a replacement launch allowance.
    owner = request["system_manager_owner"]
    launch_ns = manager.startup_deadline_ns(owner, min(deadline, owner["launch_deadline_monotonic_ns"] / 1e9))
    cleanup_ns = launch_ns + 60 * 10**9
    job = core.OriginalJob(bindings, manager.bounded_deadline_seconds(cleanup_ns))
    try:
        job.acquire()
        # Bootstrap only the private custody bound under the original lock.
        # It can only tighten the deadline. Its complete original identity is
        # checked below before authority validation or any manager dispatch.
        custody_raw = job.read(CUSTODY_FILE, 16384)
        custody = p.decode(custody_raw)
        require(type(custody) is dict and p.canonical(custody) == custody_raw
            and type(custody.get("expires_monotonic_ns")) is int and custody["expires_monotonic_ns"] > 0,
            "original custody expiry is unavailable")
        cleanup_ns = min(cleanup_ns, custody["expires_monotonic_ns"])
        job.deadline = manager.bounded_deadline_seconds(cleanup_ns)
        job.check()
        request_raw = job.read("request.json", 4 << 20)
        startup_raw = job.read(_MANAGER_STARTUP, 16384)
        saved = p.decode(startup_raw)
        require(type(saved) is dict and set(saved) == {"schema", "bindings", "query_sha256",
            "launch_deadline_monotonic_ns", "keeper"} and p.canonical(saved) == startup_raw
            and saved["schema"] == "hepta.hia.worker-original-startup.v1"
            and saved["bindings"] == bindings and saved["query_sha256"] == sha(p.canonical(q)),
            "original startup publication differs")
        startup = _startup_identity(request, request_raw, bindings, custody_raw,
            saved["launch_deadline_monotonic_ns"], child.pid, original_ticks, original_boot)
        require(saved["keeper"] == startup, "original startup keeper publication changed")
        cleanup_ns = min(cleanup_ns, startup["custody_deadline_monotonic_ns"])
        job.deadline = manager.bounded_deadline_seconds(cleanup_ns)
        job.check()
        owner = manager.validate_request(request, job.deadline)
        require(owner["scope"] == manager.INSTALLED_SCOPE, "startup recovery scope differs")
        job.check()
        for name in ("started.json", "worker-release-cgroup.json", "exit.json", "exit.witness.json",
                PROOF_FILE, RETAIN_FILE, _MANAGER_RECOVERY_INTENT, _MANAGER_RECOVERY_RESULT):
            require(job.read(name, 1 << 20, missing=True) is None,
                "startup recovery cannot replace a supervisor, proof or prior attempt")
        intent = p.canonical({"schema": "hepta.hia.worker-startup-recovery-intent.v1", "bindings": bindings,
            "keeper": startup, "query_sha256": sha(p.canonical(q)), "startup_sha256": sha(startup_raw),
            "original_launch_deadline_monotonic_ns": launch_ns,
            "cleanup_deadline_monotonic_ns": cleanup_ns,
            "workload_launch_acknowledged": False, "lease_release_authorized": False})
        private_publish(job, _MANAGER_RECOVERY_INTENT, intent)
        result = manager.recover_parent_start(request, startup, min(job.deadline, time.monotonic() + 10))
        require(job.read("request.json", 4 << 20) == request_raw
            and job.read(CUSTODY_FILE, 16384) == custody_raw and job.read(_MANAGER_STARTUP, 16384) == startup_raw
            and job.read(_MANAGER_RECOVERY_INTENT, 16384) == intent, "original startup inputs changed during recovery")
        raw = p.canonical({"schema": "hepta.hia.worker-startup-recovery-result.v1",
            "bindings": bindings, "intent_sha256": sha(intent), "result": result,
            "startup_acknowledged": False, "workload_launch_acknowledged": False,
            "lease_release_authorized": False, "whole_stack_closure": False})
        private_publish(job, _MANAGER_RECOVERY_RESULT, raw)
        return p.decode(raw)
    finally:
        job.close()


def start_keeper(sources, request, deadline):
    if request.get("manager_scope") != manager.INSTALLED_SCOPE:
        return _original_start_keeper(sources, request, deadline)
    q = request["hia_worker_terminal"]
    query(q)
    remaining(deadline)
    read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
    child, original_ticks, original_boot = None, None, boot()
    try:
        encoded = base64.b64encode(zlib.compress(p.canonical(sources), 9)).decode()
        code = "import sys,base64,zlib,json\nsys.dont_write_bytecode=True\nSOURCES=json.loads(zlib.decompress(base64.b64decode(" + repr(encoded) + ")))\nQUERY=" + repr(q) + "\n"
        code += "exec(compile(SOURCES['custody'],'<compiled-runtime:custody>','exec',dont_inherit=True,optimize=0),globals())\n"
        code += "keeper_main(SOURCES,QUERY," + str(write_fd) + ")\n"
        child = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", code],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            close_fds=True, pass_fds=(write_fd,), start_new_session=True)
        original_ticks = p.ticks(child.pid)
        os.close(write_fd); write_fd = None
        readable, _, _ = select.select([read_fd], [], [], remaining(deadline))
        require(readable and os.read(read_fd, 2) == b"R", "original keeper did not acknowledge before launch")
        remaining(deadline)
        require(child.poll() is None and p.ticks(child.pid) == original_ticks and boot() == original_boot,
            "original keeper exited or changed before supervisor admission")
    except BaseException as error:
        # Preserve the failed/lost/late ACK. Reap only this original Popen;
        # separate root gateway and systemctl owners are resolved by the lock
        # and durable intent checks, never inferred dead from this child.
        reaped = False
        if child is not None:
            try:
                if child.poll() is None: child.kill()
                child.wait(timeout=2)
                reaped = True
            except BaseException as cleanup:
                error.add_note("original startup keeper reap failed: " + repr(cleanup))
        if reaped and original_ticks is not None:
            try:
                error.manager_startup_recovery = _recover_unacknowledged_start(
                    request, deadline, child, original_ticks, original_boot)
            except BaseException as cleanup:
                error.add_note("original startup recovery remains incomplete: " + repr(cleanup))
        raise
    finally:
        os.close(read_fd)
        if write_fd is not None: os.close(write_fd)
