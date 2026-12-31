# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Native Read inside the existing durable, descriptor-pinned supervisor.

The launcher retains its request, owner lock, start receipts, unit and terminal
publication protocol. This body owns one native child and no retry.
"""


def run_hia_native_read_job():
    selected = cwd_fd = stdin_stream = child = None
    sinks = {}
    raw = {"stdout": b"", "stderr": b""}
    observed = primary = outer_deadline = None
    custody_kind = None
    cleanup_errors = []
    log_errors = {"stdout": None, "stderr": None}
    log_synced = {"stdout": False, "stderr": False}
    log_bytes = {name: {"seen": 0, "stored": 0} for name in raw}

    def failure(error, cleanup=False):
        nonlocal primary
        if primary is None:
            primary = error
        elif hasattr(primary, "add_note"):
            primary.add_note("native job cleanup: " + repr(error))
        if cleanup:
            cleanup_errors.append(type(error).__name__ + ": " + str(error)[:2048])

    def remaining():
        if outer_deadline is not None:
            _hr_remaining(outer_deadline)

    def original_child(spawned):
        nonlocal child
        child = spawned
        identity = process_identity(spawned.pid)
        if identity is None:
            raise RuntimeError("native child start identity is unavailable")
        atomic("child.json", {"pid": spawned.pid, "identity": identity})

    def wrap_owned_fd(fd, mode):
        try:
            return os.fdopen(fd, mode, buffering=0)
        except BaseException as error:
            # A wrapper failure leaves this descriptor owned here. Preserve
            # that first failure even if retiring the descriptor also fails.
            try:
                os.close(fd)
            except BaseException as cleanup:
                cleanup_errors.append(type(cleanup).__name__ + ": " + str(cleanup)[:2048])
                if hasattr(error, "add_note"):
                    error.add_note("unwrapped native job descriptor: " + repr(cleanup))
            raise

    try:
        if launch_backend != "systemd" or req.get("engine_scratch_protocol") is not None:
            raise RuntimeError("native Read requires its original systemd operator supervisor")
        if req.get("hia_worker_release") is None:
            raise RuntimeError("native Read has no explicit captured v2 selection")
        if type(req.get("hia_worker_cgroup_protocol")) is not int or req["hia_worker_cgroup_protocol"] != 1:
            raise RuntimeError("native Read original cgroup protocol is unavailable")
        custody_query = req.get("hia_worker_terminal")
        if custody_query is not None:
            if type(custody_query) is not dict:
                raise RuntimeError("native Read custody request must be an explicit object")
            schema = custody_query.get("schema")
            if schema == "hepta.hia.worker-terminal-custody-request.v1":
                custody_kind = "failure"
            elif schema == "hepta.hia.worker-terminal-success-custody-request.v1":
                custody_kind = "success"
            else:
                raise RuntimeError("native Read custody request has no supported explicit outcome policy")
        for label in raw:
            fd = os.open(label + ".log", os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                         dir_fd=_hepta_directory_pins[-1])
            sinks[label] = wrap_owned_fd(fd, "wb")
        os.fsync(_hepta_directory_pins[-1])
        fd = os.open("stdin.bin", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                     dir_fd=_hepta_directory_pins[-1])
        stdin_stream = wrap_owned_fd(fd, "rb")
        cwd_fd = pin_workload_cwd()
        environment = dict(req.get("env", {}))
        captured_selection = req["hia_worker_release"]
        declared = type(captured_selection) is dict and "domain_json" in captured_selection
        prepare = prepare_hia_native_read_entry_in_domain if declared else prepare_hia_native_read_entry
        selected = prepare(req, environment, stdin_stream)
        if selected is None:
            raise RuntimeError("native Read entry capture was absent")
        outer_deadline = selected.capture_deadline
        cwd_stat, state_stat = os.fstat(cwd_fd), os.fstat(selected.state_fd)
        if (cwd_stat.st_dev, cwd_stat.st_ino, cwd_stat.st_uid, cwd_stat.st_mode) != (
                state_stat.st_dev, state_stat.st_ino, state_stat.st_uid, state_stat.st_mode):
            raise RuntimeError("native cwd is not its captured original state directory")
        remaining()
        atomic("worker-release-cgroup.json", capture_hia_worker_cgroup(
            req, owner_binding, launch_backend, outer_deadline))
        if req.get("hia_worker_terminal") is not None:
            hia_original_terminal.before_exec(req["hia_worker_terminal"], outer_deadline)
        _publish_hia_native_read_entry(selected, outer_deadline)
        remaining()
        result = execute_native_read_process(selected, req["args"], environment, cwd_fd,
                                            original_child, lambda: cancel_requested)
        child, observed = result["child"], result["observation"]
        raw = {name: result[name] for name in raw}
    except NativeReadProcessError as error:
        child, observed = error.child, error.observation
        raw = {"stdout": error.stdout, "stderr": error.stderr}
        failure(error)
    except BaseException as error:
        failure(error)
    finally:
        if selected is not None:
            try:
                selected.close()
            except BaseException as error:
                failure(error, True)
        if cwd_fd is not None:
            try:
                os.close(cwd_fd)
            except BaseException as error:
                failure(error, True)
        if stdin_stream is not None:
            try:
                stdin_stream.close()
            except BaseException as error:
                failure(error, True)

    _store_hia_native_read_logs(raw, observed, sinks, log_errors, log_synced,
        log_bytes, remaining, failure)
    if observed is not None:
        try:
            remaining()
            atomic("native-read-process.json", observed)
            remaining()
        except BaseException as error:
            failure(error)
    return _finish_hia_native_read_job(child, observed, primary, cleanup_errors,
        log_errors, log_synced, log_bytes, custody_kind)


def _publish_hia_native_read_entry(selected, deadline):
    atomic("worker-release-entry.json", {
        "schema": "hepta.hia.worker-release-entry-capture.v2",
        "job_id": req["job_id"], "request_digest": req["request_digest"],
        "subject_sha256": selected.subject_sha256, "entry_sha256": selected.entry_sha256,
        "image_bytes": os.fstat(selected.image).st_size,
        "image_mode": stat.S_IMODE(os.fstat(selected.image).st_mode),
        "image_seals": fcntl.fcntl(selected.image, fcntl.F_GET_SEALS),
        "stdin_sha256": selected.stdin_sha256, "stdin_bytes": os.fstat(selected.stdin).st_size,
        "stdin_mode": stat.S_IMODE(os.fstat(selected.stdin).st_mode),
        "stdin_seals": fcntl.fcntl(selected.stdin, fcntl.F_GET_SEALS),
        "capture_complete_monotonic": time.monotonic(),
        "original_deadline_monotonic": deadline,
        "native_process_seconds": 3, "stdin_transport": "original-bytes-pipe-v1",
    })


def _store_hia_native_read_logs(raw, observed, sinks, errors, synced, counts, remaining, failure):
    # The process component drained both bounded streams before reaping. A log
    # fault keeps the original result unknown, without changing its raw bytes.
    for label, body in raw.items():
        counts[label]["seen"] = (observed or {}).get("output_seen_bytes", {}).get(label, len(body))
        sink = sinks.get(label)
        if sink is None:
            errors[label] = "original log was not created"
            continue
        try:
            remaining()
            pending = memoryview(body)
            while pending:
                count = sink.write(pending[:65536])
                if count is None or not 0 < count <= min(65536, len(pending)):
                    raise OSError("native log write made invalid progress")
                counts[label]["stored"] += count
                pending = pending[count:]
                remaining()
            sink.flush()
            os.fsync(sink.fileno())
            remaining()
            synced[label] = True
        except BaseException as error:
            errors[label] = type(error).__name__ + ": " + str(error)[:2048]
            failure(error)
        finally:
            try:
                sink.close()
            except BaseException as error:
                errors[label] = errors[label] or "close: " + str(error)[:2048]
                failure(error, True)


def _finish_hia_native_read_job(child, observed, primary, cleanup_errors, log_errors, log_synced, log_bytes, custody_kind):
    observed = observed or {}
    cleanup_errors = list(observed.get("cleanup_errors", [])) + cleanup_errors
    truncated = observed.get("output_truncated", {"stdout": False, "stderr": False})
    completed = (primary is None and observed.get("completed") is True
                 and observed.get("child_reaped") is True and child is not None
                 and child.returncode == observed.get("native_returncode")
                 and observed.get("output_complete") is True and not cleanup_errors
                 and not any(log_errors.values()) and not any(truncated.values())
                 and all(log_synced.values())
                 and all(row["seen"] == row["stored"] for row in log_bytes.values()))
    timed_out = observed.get("timed_out") is True or isinstance(primary, TimeoutError)
    rc = (int(child.returncode) if completed else 124 if timed_out else 125)
    terminal = {
        "at_unix_ms": int(time.time() * 1000), "exit_code": rc,
        "cancelled": bool(cancel_requested or observed.get("cancelled")),
        "timed_out": timed_out, "log_truncated": truncated, "log_errors": log_errors,
        "log_bytes": log_bytes, "log_synced": log_synced,
        "output_complete": completed, "output_durable": completed,
        "child_spawned": observed.get("child_spawned") is True,
        "child_pid": child.pid if child is not None else None,
        "child_reaped": observed.get("child_reaped") is True,
        "child_exit_code": child.returncode if child is not None else None,
        "automatic_retry": False,
    }
    if not completed:
        terminal.update(status_authoritative=False, effect_outcome="unknown",
            supervisor_error=(type(primary).__name__ + ": " + str(primary)[:2048])
                if primary is not None else "native original completion remains unconfirmed",
            supervisor_cleanup_errors=cleanup_errors,
            child_group_signal=observed.get("child_group_signal", "not_submitted"))
    # A profile owns one explicit physical outcome class. A success profile
    # cannot fall back to failure custody, and the original failure profile
    # still lets successful children reach the normal post-exit consumer.
    retain_custody = completed and ((custody_kind == "failure" and rc != 0)
                                   or (custody_kind == "success" and rc == 0))
    if custody_kind == "success" and completed and rc != 0:
        terminal["hia_terminal_custody"] = "HOLD"
    if retain_custody:
        try:
            terminal = hia_original_terminal.retain_supervisor(req["hia_worker_terminal"],
                terminal, child, time.monotonic() + req["hia_worker_terminal"]["timeout_seconds"])
        except BaseException:
            terminal["hia_terminal_custody"] = "HOLD"
    publish_terminal(terminal)
    supervisor_rc = rc
    if retain_custody and "hia_terminal" in terminal:
        try:
            if hia_original_terminal.retention_decision(req["hia_worker_terminal"],
                    time.monotonic() + req["hia_worker_terminal"]["timeout_seconds"]):
                supervisor_rc = 0
        except BaseException:
            pass
    return int(supervisor_rc) if 0 <= int(supervisor_rc) <= 255 else 1
