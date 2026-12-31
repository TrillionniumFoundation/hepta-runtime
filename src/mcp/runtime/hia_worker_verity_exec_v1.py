# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Explicit root-installed connected fs-verity Worker, protocol version 1.

The compiled bundle loads the unchanged sealed capture and connected-v2
custody helpers first. This module calls those helpers through their actual
interfaces. It does not replace globals, create an executable image, or select
a mode from an environment variable. Its launch branch is explicit and closed.
"""
import contextlib as _hv_contextlib

_HV_PROTOCOL = "hepta.hia.worker-connected-fsverity.selection.v1"
_HV_RECEIPT = "hepta.hia.worker-connected-fsverity-custody.v1"
_HV_SOURCE_PINS = None
_HV_PROJECTED_START_SHA256 = None
_HV_IMAGES = None
_HV_SOURCE_PATHS = (
    "src/mcp/runtime/hia_worker_entry.py",
    "src/mcp/runtime/hia_worker_connected_exec_v2.py",
    "src/mcp/runtime/hia_worker_verity_image_v1.py",
    "src/mcp/runtime/hia_worker_verity_exec_v1.py",
    "src/mcp/runtime/hia_worker_terminal.py",
    "src/mcp/runtime/hia_worker_terminal_custody.py",
    "src/mcp/runtime/hia_worker_terminal_native.py",
    "src/mcp/runtime/hia_release_terminal.py",
    "src/mcp/runtime/hia_release_ledger_transport.py",
)

def bind_hia_connected_verity(image_contract, source_pins, projected_start_sha256):
    global _HV_IMAGES, _HV_SOURCE_PINS, _HV_PROJECTED_START_SHA256
    _hc_require(type(source_pins) is dict and set(source_pins) == set(_HV_SOURCE_PATHS)
                and _hc_sha(projected_start_sha256), "closed compiled verity source binding required")
    for row in source_pins.values():
        _hc_require(type(row) is dict and set(row) == {"bytes", "sha256"}
                    and type(row["bytes"]) is int and 0 < row["bytes"] <= 1 << 20
                    and _hc_sha(row["sha256"]), "compiled source pin differs")
    _hc_require(_HV_IMAGES is None and _HV_SOURCE_PINS is None
                and _HV_PROJECTED_START_SHA256 is None, "compiled verity bundle was rebound")
    _hc_require(image_contract.MODE == "connected-fsverity-v1"
                and image_contract.MANIFEST_SCHEMA
                    == "hepta.hia.worker-connected-fsverity.installation.v1",
                "compiled image contract differs")
    _HV_IMAGES = image_contract
    _HV_SOURCE_PINS = {name: dict(row) for name, row in source_pins.items()}
    _HV_PROJECTED_START_SHA256 = projected_start_sha256

def _hv_selection(request):
    _hc_require(_HV_IMAGES is not None and _HV_SOURCE_PINS is not None
                and _hc_sha(_HV_PROJECTED_START_SHA256), "compiled verity binding is absent")
    actual = request.get("hia_worker_verity_protocol")
    _hc_require(type(actual) is dict
                and set(actual) == {"schema", "protocol", "source_pins",
                                    "projected_start_sha256", "original_start_sha256",
                                    "installation"}
                and actual["schema"] == _HV_PROTOCOL and type(actual["protocol"]) is int
                and actual["protocol"] == 1 and actual["source_pins"] == _HV_SOURCE_PINS
                and actual["projected_start_sha256"] == _HV_PROJECTED_START_SHA256
                and actual["original_start_sha256"] == _HC_ORIGINAL_START_SHA256,
                "frozen explicit verity selection differs")
    _hc_require("hia_worker_exec_protocol" not in request
                and "hia_native_read_exec_protocol" not in request
                and request.get("platform") == "linux"
                and request.get("execution_mode") == "operator",
                "execution selections or original authority conflict")
    manifest = _HV_IMAGES.validate_capture(actual["installation"])
    _hc_require(manifest["runtime_sources"] == _HV_SOURCE_PINS,
                "administrator installation belongs to another compiled Runtime")
    return actual

class HiaVerityWorkerChild(HiaConnectedWorkerChild):
    def __init__(self, stdout, stderr):
        super().__init__(stdout, stderr)
        self.verity_exec_receipt = None

def _hv_verify_exec(child, image, selected, original, raw, row, birth, deadline, cancelled):
    stopped = _hc_context(child.pid, deadline, cancelled)
    _hc_same_context(birth, stopped)
    _hc_guard(deadline, cancelled)
    mapped = _hc_os.open("/proc/" + str(child.pid) + "/exe",
                         _hc_os.O_RDONLY | _hc_os.O_CLOEXEC | _hc_os.O_NONBLOCK)
    primary = None
    try:
        actual = _hc_os.fstat(mapped)
        held = _hc_os.fstat(image)
        _hc_require(_hc_stamp(actual) == _hc_stamp(held) == _hc_stamp(original),
                    "kernel executed another immutable inode")
        ids = (actual.st_uid, actual.st_gid)
        observed, physical = _HV_IMAGES.capture_image(mapped, row, ids, deadline, cancelled)
        reference, _ = _hc_image(selected.image, selected.entry_sha256,
                                 deadline, cancelled, sealed=True)
        _hc_require(observed == raw == reference
                    and physical == _HV_IMAGES.physical(original),
                    "mapped immutable bytes differ from the complete sealed reference")
        _hc_same_context(birth, _hc_context(child.pid, deadline, cancelled))
        return {"child": stopped, "mapped_image": {**_hc_pin(observed), **_hc_identity(actual)},
                "kernel_fs_verity": _HV_IMAGES.measure(mapped, deadline, cancelled),
                "kernel_exec_stop": _HC_EVENT_EXEC,
                "first_business_instruction_released": False}
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            _hc_os.close(mapped)
        except BaseException as error:
            if primary is None:
                raise
            primary.add_note("mapped immutable image close: " + repr(error))

def prepare_hia_connected_verity_worker(selected, request, environment, cwd_owner,
                                inherit_cwd, job_directory, publish, cancelled, *,
                                entry_capture_schema="hepta.hia.worker-release-entry-capture.v1"):
    """Return an unreaped, still-stopped child after complete EXEC-stop custody.

    The retained supervisor alone drains, signals and reaps a released Worker.
    Every failure before release closes the gate and terminates only this
    original direct child under one absolute three-second cleanup deadline.
    """
    selection = _hv_selection(request)
    installation = selection["installation"]
    _hc_require(type(selected) is HiaCapturedWorkerEntry,
                "an owned complete sealed reference is required")
    if entry_capture_schema == "hepta.hia.reviewed-program-entry-capture.v1":
        program = request.get("hia_reviewed_program")
        _hc_require(type(program) is dict
                    and program.get("schema") == "hepta.hia.reviewed-program-selection.v1"
                    and program.get("subject_sha256") == selected.subject_sha256
                    and "hia_worker_release" not in request
                    and "hia_worker_terminal" not in request
                    and request.get("args") == [],
                    "explicit reviewed-program capture or authority differs")
    else:
        _hc_require(entry_capture_schema == "hepta.hia.worker-release-entry-capture.v1"
                    and "hia_reviewed_program" not in request,
                    "original Worker capture schema differs")
    _hc_require(_hc_sys.platform == "linux" and _hc_platform.machine() == "x86_64"
                and _hc_os.getuid() == _hc_os.geteuid() > 0,
                "unsupported platform or privileged identity")
    with _hc_os.scandir("/proc/self/task") as tasks:
        actual_tasks = [entry.name for entry in tasks]
    _hc_require(actual_tasks == [str(_hc_os.getpid())],
                "kernel reports additional supervisor threads")
    _hc_require(_hc_threading.active_count() == 1
                and _hc_signal.getsignal(_hc_signal.SIGCHLD) == _hc_signal.SIG_DFL,
                "original single-threaded direct-child custody is unavailable")
    _hc_require(type(request.get("args")) is list
                and all(type(arg) is str for arg in request["args"]),
                "original argv differs")
    deadline = selected.deadline
    _hc_guard(deadline, cancelled)
    parent = _hc_context(_hc_os.getpid(), deadline, cancelled)
    _hc_require(parent["status"]["NoNewPrivs"] == "1",
                "the original manager did not establish NoNewPrivileges")
    _hc_require(bool(parent["profile"]), "original LSM context is unavailable")
    _hc_require(parent["status"]["Seccomp"] == "2",
                "original filtered seccomp context is unavailable")
    _hc_require(_hc_os.fstat(cwd_owner).st_ino > 0, "original cwd descriptor is unavailable")
    child = None
    image = pidfd = None
    held = _hv_contextlib.ExitStack()
    pipes = {}
    transferred = False
    primary = None
    receipt = {"schema": _HV_RECEIPT, "selection": selection,
               "job_id": request["job_id"], "request_digest": request["request_digest"],
               "subject_sha256": selected.subject_sha256,
               "reference_entry_sha256": selected.entry_sha256,
               "stdin_sha256": selected.stdin_sha256,
               "original_deadline_monotonic": deadline,
               "protocol": 1, "gate_opened": False, "ptrace_seized": False,
               "first_business_instruction_released": False,
               "parent_security_context": parent}
    try:
        reference, sealed = _hc_image(selected.image, selected.entry_sha256,
                                      deadline, cancelled, sealed=True)
        image, raw, original_info, image_row, manifest = held.enter_context(
            _HV_IMAGES.selected_image(installation, selected.entry_sha256,
                                      len(reference), deadline, cancelled))
        _hc_require(raw == reference, "installed immutable image differs from the sealed reference")
        original = _hc_os.fstat(image)
        _hc_require(_HV_IMAGES.physical(original) == original_info,
                    "held immutable image identity changed")
        receipt["installation_sha256"] = installation["sha256"]
        receipt["fs_verity"] = dict(image_row["verity"])
        receipt["image_path"] = image_row["path"]
        receipt["read_only_nosuid_nodev_mount"] = True
        receipt["same_boot_administrator_profile"] = manifest["profile"]
        receipt["sealed_reference"] = {**_hc_pin(raw), **_hc_identity(sealed), "seals": 15}
        receipt["connected_image"] = {**_hc_pin(raw), **_hc_identity(original)}
        receipt["entry_capture_schema"] = entry_capture_schema
        for label in ("ready", "gate", "error", "stdout", "stderr"):
            read, write = _hc_os.pipe2(_hc_os.O_CLOEXEC)
            pipes[label + "_read"], pipes[label + "_write"] = read, write
            _hc_require(read >= 3 and write >= 3, "original standard descriptors are absent")
        _hc_os.set_blocking(pipes["error_read"], False)
        stdout = _hc_os.fdopen(pipes["stdout_read"], "rb")
        pipes.pop("stdout_read")
        try:
            stderr = _hc_os.fdopen(pipes["stderr_read"], "rb")
            pipes.pop("stderr_read")
        except BaseException as error:
            try:
                stdout.close()
            except BaseException as second:
                error.add_note("stdout ownership cleanup: " + repr(second))
            raise
        child = HiaVerityWorkerChild(stdout, stderr)
        _hc_guard(deadline, cancelled)
        pid = _hc_os.fork()
        if pid == 0:
            _hc_child_setup(image, selected,
                {"arguments": request["args"], "variables": environment},
                inherit_cwd, pipes, deadline)
            _hc_os._exit(127)
        child.pid = pid
        for key in ("ready_write", "gate_read", "error_write", "stdout_write", "stderr_write"):
            _hc_os.close(pipes.pop(key))
        pidfd = _hc_os.pidfd_open(child.pid, 0)
        _hc_wait_ready(pipes["ready_read"], deadline, cancelled)
        birth = _hc_context(child.pid, deadline, cancelled)
        _hc_require(birth["parent_pid"] == _hc_os.getpid()
                    and birth["process_group"] == child.pid and birth["session"] == child.pid,
                    "child is not the original direct session leader")
        for key in ("status", "profile", "namespaces", "cgroup"):
            _hc_require(birth[key] == parent[key], "child security context changed before exec")
        receipt["child_birth"] = birth
        receipt["pidfd_opened"] = True
        _hc_guard(deadline, cancelled)
        _hc_ptrace(_HC_SEIZE, child.pid, _HC_OPTIONS)
        receipt["ptrace_seized"] = True
        receipt["ptrace_options"] = _HC_OPTIONS
        _hc_guard(deadline, cancelled)
        _hc_require(_hc_os.write(pipes["gate_write"], b"G") == 1,
                    "owned child exec gate write failed")
        receipt["gate_opened"] = True
        _hc_os.close(pipes.pop("gate_write"))
        status = _hc_event(child, deadline, cancelled)
        receipt["initial_wait_status"] = status
        if not (_hc_os.WIFSTOPPED(status)
                and _hc_os.WSTOPSIG(status) == _hc_signal.SIGTRAP
                and status >> 16 == _HC_EVENT_EXEC):
            try:
                error_raw = _hc_os.read(pipes["error_read"], 4097)
            except BlockingIOError:
                error_raw = b""
            _hc_require(len(error_raw) <= 4096, "child error exceeds its exact bound")
            receipt["trusted_child_error"] = error_raw.decode("utf-8", errors="replace")
            raise RuntimeError("connected fs-verity Worker: kernel EXEC stop was not obtained")
        receipt.update(_hv_verify_exec(child, image, selected, original, raw, image_row,
                                        birth, deadline, cancelled))
        receipt["capture_complete_monotonic"] = _hc_time.monotonic()
        # This durable receipt records verified STOP custody, never execution.
        # Persistence and close costs stay inside the same original deadline.
        publish("worker-connected-verity.json", receipt)
        for key in tuple(pipes):
            _hc_os.close(pipes.pop(key))
        image = None  # The installation context owns this borrowed descriptor.
        held.close()
        _hc_os.close(pidfd)
        pidfd = None
        _hc_guard(deadline, cancelled)
        # Return verified STOP custody before attempting DETACH. The retained
        # caller owns child/PGID before the first business instruction can run.
        child.verity_exec_receipt = receipt
        child._exec_stop_owned = True
        transferred = True
        return child
    except BaseException as error:
        primary = error
        receipt["error"] = {"type": type(error).__name__, "message": str(error),
                            "errno": getattr(error, "errno", None)}
        raise
    finally:
        if not transferred:
            cleanup_end = _hc_time.monotonic() + 3.0
            if "gate_write" in pipes:
                try:
                    _hc_os.close(pipes.pop("gate_write"))
                except BaseException as error:
                    if primary is not None:
                        primary.add_note("closed gate cleanup: " + repr(error))
            try:
                receipt["cleanup"] = _hc_cleanup(child, pidfd, cleanup_end)
            except BaseException as error:
                receipt["cleanup_error"] = repr(error)
                if primary is None:
                    primary = error
                else:
                    primary.add_note("owned child cleanup: " + repr(error))
            image = None
            try:
                held.close()
            except BaseException as error:
                if primary is None:
                    primary = error
                else:
                    primary.add_note("immutable installation close: " + repr(error))
            for fd in list(pipes.values()) + [pidfd]:
                if fd is not None:
                    try:
                        _hc_os.close(fd)
                    except BaseException as error:
                        if primary is None:
                            primary = error
                        else:
                            primary.add_note("launch descriptor close: " + repr(error))
            if child is not None:
                for stream in (child.stdout, child.stderr):
                    try:
                        stream.close()
                    except BaseException as error:
                        if primary is None:
                            primary = error
                        else:
                            primary.add_note("launch stream close: " + repr(error))
            try:
                publish("worker-connected-verity-refusal.json", receipt)
            except BaseException as error:
                if primary is None:
                    primary = error
                else:
                    primary.add_note("refusal publication: " + repr(error))


def release_hia_connected_verity_worker(child, deadline, cancelled):
    _hc_require(type(child) is HiaVerityWorkerChild and child._exec_stop_owned
                and not child._reaped and type(child.pid) is int and child.pid > 0,
                "verified immutable EXEC-stop ownership is absent or already consumed")
    _hc_guard(deadline, cancelled)
    receipt = child.verity_exec_receipt
    _hc_require(type(receipt) is dict and receipt["schema"] == _HV_RECEIPT
                and receipt["original_deadline_monotonic"] == deadline
                and receipt["first_business_instruction_released"] is False
                and receipt["kernel_exec_stop"] == _HC_EVENT_EXEC
                and receipt["kernel_fs_verity"] == receipt["fs_verity"]
                and receipt["read_only_nosuid_nodev_mount"] is True,
                "verified immutable release receipt differs")
    receipt["release_submitted_monotonic"] = _hc_time.monotonic()
    child._exec_stop_owned = False
    _hc_ptrace(_HC_DETACH, child.pid)
    receipt["ptrace_detach_returned"] = True
    receipt["first_business_instruction_released"] = True
    finished = _hc_time.monotonic()
    receipt["release_returned_monotonic"] = finished
    receipt["released_after_deadline"] = finished >= deadline

_HV_START_NEW = r'''
    if req.get("hia_worker_verity_protocol") is not None:
        child = prepare_hia_connected_verity_worker(
            selected_worker, req, env, cwd_owner, inherit_workload_cwd,
            _hepta_directory_pins[-1], atomic, lambda: cancel_requested)
        release_hia_connected_verity_worker(child, selected_worker_deadline, lambda: cancel_requested)
        atomic("worker-connected-verity-release.json", child.verity_exec_receipt)
        if child.verity_exec_receipt["released_after_deadline"]:
            raise TimeoutError("connected fs-verity release exceeded its original deadline")
    else:
        child = subprocess.Popen(
            [selected_worker.executable if selected_worker is not None else req["executable"], *req.get("args", [])],
            cwd=None,
            preexec_fn=inherit_workload_cwd,
            pass_fds=(cwd_owner,) + (selected_worker.inherited if selected_worker is not None else ()),
            env=env,
            stdin=selected_worker.stdin if selected_worker is not None else stdin_handle,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
'''

def project_hia_connected_verity_start(original):
    _hc_require(type(original) is str
                and _hc_hashlib.sha256(original.encode()).hexdigest() == _HC_ORIGINAL_START_SHA256,
                "complete retained launch source differs")
    old, new = _HC_START_OLD[1:-1], _HV_START_NEW[1:-1]
    _hc_require(original.count(old) == 1 and new not in original,
                "unique original launch boundary differs")
    projected = original.replace(old, new, 1)
    _hc_require(projected.count(new) == 1 and projected.replace(new, old, 1) == original,
                "immutable-image launch projection inverse differs")
    return projected
