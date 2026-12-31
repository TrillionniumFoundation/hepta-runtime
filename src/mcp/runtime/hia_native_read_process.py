# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One original native Read child, three pipes and one absolute native deadline.

The existing Runtime owner calls this after capture and cgroup admission. This
component returns observations; only the original owner may publish a terminal
record or consume its native lease. No path here creates a replacement child.
"""
import errno as _nrx_errno
import selectors as _nrx_selectors
import signal as _nrx_signal
import threading as _nrx_threading


class NativeReadProcessError(RuntimeError):
    def __init__(self, message, observation, stdout, stderr, child=None):
        super().__init__(message)
        self.observation = observation
        self.stdout, self.stderr = stdout, stderr
        # Retain the actual Popen object and its original wait result. The
        # existing supervisor must still independently reconcile ECHILD.
        self.child = child


def execute_native_read_process(captured, args, environment, cwd_fd, on_spawn, cancelled):
    """Borrow capture/cwd; retain original child custody through every signal.

    ``on_spawn`` publishes the existing owner's exact child receipt. Its failure
    is after spawn and therefore uses the same bounded child cleanup path.
    ``cancelled`` only observes the original owner's cancellation flag.
    """
    _nre_require(isinstance(captured, HiaCapturedNativeReadEntry), "native entry capture required")
    _nre_require(_nrx_threading.active_count() == 1, "native pre-exec capture requires one owner thread")
    _nre_require(tuple(args) == captured.arguments and environment == captured.native_environment,
                 "captured original native invocation differs")
    child = pump = selector = None
    custody, reaped, exit_seen = False, False, False
    streams = {}
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    bounds = {"stdout": 8 << 20, "stderr": 1 << 16}
    seen = {"stdout": 0, "stderr": 0}
    eof = {"stdout": False, "stderr": False}
    eof_time = {"stdout": None, "stderr": None}
    primary, cleanup_errors = None, []
    observation = {"schema": "hepta.hia.native-read-original-process.v1",
        "native_process_seconds": 3, "cleanup_seconds": 3, "spawn_attempted": False,
        "child_spawned": False, "child_reaped": False, "native_returncode": None,
        "completed": False, "timed_out": False, "cancelled": False,
        "child_group_signal": "not_submitted", "cleanup_errors": cleanup_errors,
        "output_complete": False, "business_success_proved": False,
        "lease_release_authorized": False, "automatic_retry": False}

    def collect(timeout, enforce_bound=True):
        for key, _ in selector.select(timeout):
            label = key.data
            try:
                raw = _hr_os.read(key.fd, 65536)
            except (BlockingIOError, InterruptedError):
                continue
            if not raw:
                eof[label] = True
                eof_time[label] = _hr_time.monotonic()
                selector.unregister(key.fd)
                continue
            seen[label] += len(raw)
            room = bounds[label] - len(buffers[label])
            buffers[label].extend(raw[:room])
            if len(raw) > room and enforce_bound:
                raise RuntimeError("native " + label + " exceeded its original byte bound")

    def observe_exit():
        nonlocal custody, exit_seen
        try:
            found = _hr_os.waitid(_hr_os.P_PID, child.pid,
                _hr_os.WEXITED | _hr_os.WNOHANG | _hr_os.WNOWAIT)
        except ChildProcessError:
            custody = False
            raise
        except OSError as error:
            if error.errno == _nrx_errno.ECHILD:
                custody = False
            raise
        if found is not None:
            if found.si_pid != child.pid:
                raise RuntimeError("native exit observation returned a different child")
            if not exit_seen:
                observation["child_exit_observed_monotonic"] = _hr_time.monotonic()
            exit_seen = True
        return exit_seen

    def reap():
        nonlocal custody, reaped
        try:
            pid, status = _hr_os.waitpid(child.pid, _hr_os.WNOHANG)
        except ChildProcessError:
            custody = False
            raise
        except OSError as error:
            if error.errno == _nrx_errno.ECHILD:
                custody = False
            raise
        if pid != child.pid:
            raise RuntimeError("native original wait did not consume its observed child")
        custody = False; reaped = True
        child.returncode = _hr_os.waitstatus_to_exitcode(status)
        observation.update(child_reaped=True, native_returncode=child.returncode,
                           child_reaped_monotonic=_hr_time.monotonic(), wait_status=status)

    def preexec():
        _hr_os.fchdir(cwd_fd)
        _hr_os.close(cwd_fd)
        captured.capture_child_launch_diagnostic()
        _hr_remaining(captured.deadline)

    try:
        if cancelled():
            observation["cancelled"] = True
            raise RuntimeError("original native request cancelled before launch")
        pump = captured.begin_native_launch()
        observation.update(started_monotonic=captured.native_started_monotonic,
                           deadline_monotonic=captured.deadline)
        captured.prepare_launch_diagnostic()
        selector = _nrx_selectors.DefaultSelector()
        _hr_remaining(captured.deadline)
        observation["spawn_attempted"] = True
        child = _hr_subprocess.Popen([captured.executable, *args], cwd=None,
            preexec_fn=preexec, pass_fds=(cwd_fd, *captured.inherited), close_fds=True,
            env=environment, stdin=pump.read_fd,
            stdout=_hr_subprocess.PIPE, stderr=_hr_subprocess.PIPE, start_new_session=True)
        custody = True
        observation.update(child_spawned=True, child_pid=child.pid,
                           fork_returned_monotonic=_hr_time.monotonic())
        streams = {"stdout": child.stdout, "stderr": child.stderr}
        pump.start()
        on_spawn(child)
        for name, stream in streams.items():
            _hr_os.set_blocking(stream.fileno(), False)
            selector.register(stream.fileno(), _nrx_selectors.EVENT_READ, name)
        while True:
            now = _hr_time.monotonic()
            if now >= captured.deadline:
                observation["timed_out"] = True
                raise TimeoutError("original native process and pipes exceeded three seconds")
            if cancelled():
                observation["cancelled"] = True
                raise RuntimeError("original native request cancelled")
            sent = pump.observation()
            if sent["state"] in ("failed", "cancelled"):
                raise RuntimeError("original native input did not complete: " + repr(sent["failure"]))
            exited = observe_exit()
            if exited and all(eof.values()) and sent["input_complete"] and not sent["writer_alive"]:
                pump.finish(cleanup_deadline=captured.deadline)
                _hr_remaining(captured.deadline)
                reap()
                completed = _hr_time.monotonic()
                if completed >= captured.deadline:
                    observation["timed_out"] = True
                    raise TimeoutError("original native wait completed after its deadline")
                observation.update(completed=True, output_complete=True,
                                   completed_monotonic=completed)
                break
            collect(min(0.01, max(0, captured.deadline - _hr_time.monotonic())))
    except BaseException as error:
        primary = error
        observation["failure"] = {"type": type(error).__name__, "message": str(error)[:2048]}
        if isinstance(error, TimeoutError):
            observation["timed_out"] = True
        cleanup_deadline = _hr_time.monotonic() + 3
        observation["cleanup_deadline_monotonic"] = cleanup_deadline
        if pump is not None:
            try:
                pump.cancel()
            except BaseException as cleanup:
                cleanup_errors.append("input cancellation: " + repr(cleanup))
        if child is not None and custody:
            # Do not signal a numeric PID after a callback has consumed it.
            # WNOWAIT retains the original child while its group is selected.
            try:
                observe_exit()
            except BaseException as cleanup:
                cleanup_errors.append("original signal custody: " + repr(cleanup))
        if child is not None and custody:
            observation["child_group_signal"] = "submitted"
            try:
                _hr_os.killpg(child.pid, _nrx_signal.SIGKILL)
            except ProcessLookupError:
                observation["child_group_signal"] = "already_absent"
            except BaseException as cleanup:
                observation["child_group_signal"] = "failed"
                cleanup_errors.append("signal: " + repr(cleanup))
        if child is not None and selector is not None:
            for name, stream in streams.items():
                try:
                    _hr_os.set_blocking(stream.fileno(), False)
                    if stream.fileno() not in selector.get_map() and not eof[name]:
                        selector.register(stream.fileno(), _nrx_selectors.EVENT_READ, name)
                except BaseException as cleanup:
                    cleanup_errors.append(name + " capture: " + repr(cleanup))
        drain_available = selector is not None
        input_observable = pump is not None
        while child is not None and _hr_time.monotonic() < cleanup_deadline:
            if custody:
                try:
                    if observe_exit():
                        reap()
                except BaseException as cleanup:
                    cleanup_errors.append("original wait: " + repr(cleanup))
                    if custody:
                        _hr_time.sleep(min(0.01, max(0, cleanup_deadline - _hr_time.monotonic())))
            if drain_available:
                try:
                    collect(min(0.01, max(0, cleanup_deadline - _hr_time.monotonic())), False)
                except BaseException as cleanup:
                    cleanup_errors.append("output drain: " + repr(cleanup))
                    drain_available = False
            else:
                _hr_time.sleep(min(0.01, max(0, cleanup_deadline - _hr_time.monotonic())))
            writer_done = pump is None
            if input_observable:
                try:
                    writer_done = not pump.observation()["writer_alive"]
                except BaseException as cleanup:
                    cleanup_errors.append("input observation: " + repr(cleanup))
                    input_observable = False
            # A broken stream observer never skips the original wait. Failed
            # input observation is followed by the actual bounded join below.
            if not custody and (all(eof.values()) or not drain_available) and (writer_done or not input_observable):
                break
        if pump is not None:
            try:
                pump.close(cleanup_deadline=cleanup_deadline)
            except BaseException as cleanup:
                cleanup_errors.append("input cleanup: " + repr(cleanup))
        if child is not None and not reaped:
            cleanup_errors.append("original child reap remains unconfirmed")
        if child is not None and not all(eof.values()):
            cleanup_errors.append("original output EOF remains unconfirmed")
        if child is None and observation["spawn_attempted"]:
            try:
                observation["failed_constructor_diagnostic"] = captured.launch_diagnostic(error)
            except BaseException as cleanup:
                cleanup_errors.append("failed constructor diagnostic: " + repr(cleanup))
        observation["cleanup_finished_monotonic"] = _hr_time.monotonic()
    finally:
        if selector is not None:
            try:
                selector.close()
            except BaseException as cleanup:
                cleanup_errors.append("selector close: " + repr(cleanup))
        for name, stream in streams.items():
            try:
                stream.close()
            except BaseException as cleanup:
                cleanup_errors.append(name + " close: " + repr(cleanup))
        try:
            observation["input_pipe"] = pump.observation() if pump is not None else None
        except BaseException as cleanup:
            cleanup_errors.append("final input observation: " + repr(cleanup))
            observation["input_pipe"] = {"observation_unavailable": True, "input_complete": False}
        observation["output_eof"] = eof
        observation["output_eof_monotonic"] = eof_time
        observation["output_seen_bytes"] = seen
        observation["output_truncated"] = {name: seen[name] != len(buffers[name]) for name in buffers}
        observation["stdout"] = _nre_digest(buffers["stdout"])
        observation["stderr"] = _nre_digest(buffers["stderr"])
        observation["observer_finished_monotonic"] = _hr_time.monotonic()
        if cleanup_errors:
            observation["completed"] = False
            observation["output_complete"] = False
            if primary is None:
                primary = RuntimeError("original native observation cleanup failed")
        if primary is not None:
            for detail in cleanup_errors:
                if hasattr(primary, "add_note"):
                    primary.add_note(detail)
    stdout, stderr = bytes(buffers["stdout"]), bytes(buffers["stderr"])
    if primary is not None:
        raise NativeReadProcessError(str(primary), observation, stdout, stderr, child) from primary
    return {"observation": observation, "stdout": stdout, "stderr": stderr, "child": child}
