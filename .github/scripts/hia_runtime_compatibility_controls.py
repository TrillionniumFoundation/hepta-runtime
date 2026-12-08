"""Run the additive controls alongside the unchanged original prefix.

The formal workflow retains its original 600 second total deadline and every
original step. Original compatibility9 precedes preparer70; both arms must pass
before the unchanged writer/read/profile chain begins.
"""
from pathlib import Path
import ctypes, os, signal, subprocess, sys, time

class WorkflowInterrupted(BaseException):
    pass

class WorkflowProcessOwner:
    """Ordinary Linux descendants; no privileged/PID-namespace isolation claim.

    Uses the repository owner's single-threaded subreaper, retained waitid
    identity and final ECHILD mechanism. This is an audit wrapper owner; the
    product's separate 180+3 second owner and its interface remain unchanged.
    """

    def __init__(self):
        self.enabled = False
        self.cleaning = False
        self.hold = False
        self.signals = []
        assert sys.platform == 'linux' and hasattr(os, 'WNOWAIT')
        assert signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
        assert not self.children(), 'fresh workflow owner already has children'
        try:
            os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            pass
        else:
            raise RuntimeError('fresh workflow owner lacks kernel ECHILD')
        parent = os.getppid()
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl.restype = ctypes.c_int
        assert libc.prctl(36, 1, 0, 0, 0) == 0, 'subreaper unavailable'
        observed = ctypes.c_int()
        assert libc.prctl(37, ctypes.byref(observed), 0, 0, 0) == 0 and observed.value == 1
        self.enabled = True
        for number in (signal.SIGTERM, signal.SIGINT):
            signal.signal(number, self.interrupt)
        assert libc.prctl(1, signal.SIGTERM, 0, 0, 0) == 0, 'parent-death notification unavailable'
        assert os.getppid() == parent, 'workflow owner parent changed'

    def interrupt(self, number, _frame):
        self.signals.append(number)
        if not self.cleaning:
            raise WorkflowInterrupted('received signal %d' % number)

    @staticmethod
    def identity(pid):
        raw = Path('/proc/%d/stat' % pid).read_bytes()
        assert len(raw) <= 65536 and raw.startswith((str(pid) + ' (').encode())
        end = raw.rfind(b')')
        fields = raw[end + 2:].split()
        assert end >= 0 and len(fields) >= 20
        return {'pid': pid, 'ppid': int(fields[1]), 'pgid': int(fields[2]),
                'sid': int(fields[3]), 'start_ticks': int(fields[19])}

    @classmethod
    def children(cls):
        tasks = list(Path('/proc/self/task').iterdir())
        assert len(tasks) == 1 and tasks[0].name == str(os.getpid()), 'owner must remain single-threaded'
        entries = [p for p in Path('/proc').iterdir() if p.name.isdigit()]
        assert len(entries) <= 16384, 'process metadata enumeration bound exceeded'
        result = []
        for entry in entries:
            try:
                item = cls.identity(int(entry.name))
            except (FileNotFoundError, ProcessLookupError):
                continue
            if item['ppid'] == os.getpid():
                result.append(item)
        assert len(result) <= 4096, 'owned child bound exceeded'
        return result

    def finish(self, child=None):
        if self.hold:
            return {'complete': False, 'observed_echild': False,
                    'external_operator_unit_cleanup_required': True,
                    'error': 'earlier cleanup could not confirm the owned tree is empty'}
        began = time.monotonic()
        end = began + 3.0
        result = {'mechanism': 'Linux subreaper + waitid(WNOWAIT) + terminal ECHILD',
                  'cleanup_budget_seconds': 3, 'complete': False, 'observed_echild': False,
                  'live_children_killed': [], 'reaped': [], 'errors': []}
        signalled = set()
        self.cleaning = True
        try:
            assert self.enabled, 'subreaper was not enabled'
            while time.monotonic() < end:
                for item in self.children():
                    assert time.monotonic() < end, 'cleanup deadline expired'
                    pid, key = item['pid'], (item['pid'], item['start_ticks'])
                    # No handler/thread reaps here. The unreaped direct-child
                    # identity prevents PID reuse between observation and kill.
                    info = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    if info is None and key not in signalled:
                        try:
                            os.kill(pid, signal.SIGKILL)
                        except ProcessLookupError:
                            assert os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
                        signalled.add(key)
                        result['live_children_killed'].append(item)
                while time.monotonic() < end:
                    try:
                        info = os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    except ChildProcessError:
                        result['observed_echild'] = True
                        break
                    if info is None:
                        break
                    item = self.identity(info.si_pid)
                    assert item['ppid'] == os.getpid()
                    pid, status = os.waitpid(info.si_pid, os.WNOHANG)
                    assert pid == info.si_pid
                    code = os.waitstatus_to_exitcode(status)
                    result['reaped'].append(dict(item, returncode=code))
                    assert len(result['reaped']) <= 16384, 'cleanup event bound exceeded'
                    if child is not None and pid == child.pid:
                        child.returncode = code
                if result['observed_echild']:
                    break
                time.sleep(min(0.01, max(0.0, end - time.monotonic())))
            result['remaining_direct_children'] = self.children()
            result['complete'] = bool(result['observed_echild'] and not result['remaining_direct_children']
                                      and time.monotonic() <= end)
        except BaseException as error:
            result['errors'].append(type(error).__name__ + ': ' + str(error))
        finally:
            result['elapsed_seconds'] = time.monotonic() - began
            result['complete'] = bool(result['complete'] and not result['errors']
                                      and result['elapsed_seconds'] <= 3.0)
            result['interrupted_signals'] = list(self.signals)
            result['external_operator_unit_cleanup_required'] = not result['complete']
            self.hold = not result['complete']
            self.cleaning = False
        return result

def run_owned_workflow_step(owner, command, *, cwd, env, stdout, stderr, deadline, row):
    child = None
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(command, 0)
        child = subprocess.Popen(command, cwd=cwd, env=env, stdout=stdout, stderr=stderr,
                                 start_new_session=True)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(command, 0)
        child.wait(timeout=remaining)
        assert time.monotonic() <= deadline, 'phase completed after the original deadline'
    except BaseException as error:
        row['timed_out'] = isinstance(error, subprocess.TimeoutExpired)
        row['process_error'] = type(error).__name__ + ': ' + str(error)
        raise
    finally:
        cleanup = owner.finish(child)
        row['process_ownership'] = cleanup
        row['exit_code'] = None if child is None else child.returncode
        if not cleanup['complete']:
            raise RuntimeError('owned descendant cleanup unconfirmed; operator unit cleanup required')
    assert not cleanup['live_children_killed'], 'phase leader exited with live descendants'
    assert child.returncode == 0, 'phase failed with exit %s' % child.returncode


# The owner above is the reviewed, unchanged single-threaded process owner.
# Each concurrent arm is a separate subreaper process. The join owner never
# invokes per-step cleanup while either arm is expected to remain alive.
import argparse
import hashlib
import json
import math
import re
import stat
import traceback

SELF = ".github/scripts/hia_runtime_compatibility_controls.py"
EXECUTED_SOURCE = Path(__file__).read_bytes()
ORIGINAL_STEPS = (
    ("compatibility9", ".github/scripts/test_hia_runtime_compatibility_reference.py", 9),
    ("preparer70", ".github/scripts/test_hia_native_prepare.py", 70),
)
ADDED_STEPS = (
    ("parallel_owner_controls", ".github/scripts/test_hia_runtime_compatibility_controls.py", 10),
    ("main_convergence16", ".github/scripts/test_hia_runtime_main_convergence.py", 16),
)


def require(value, reason):
    if not value:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def write_report(path, report):
    path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")


def source_capture(root):
    """Read every materialized source file; Git administration is excluded."""
    root = root.absolute()
    require(root.resolve(strict=True) == root, "source root is redirected")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    result = {"files": {}, "directories": {}}

    def stamp(value):
        return [value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
                value.st_size, value.st_mtime_ns, value.st_ctime_ns]

    def walk(descriptor, prefix):
        before = os.fstat(descriptor)
        require(stat.S_ISDIR(before.st_mode), "source directory is not ordinary")
        with os.scandir(descriptor) as entries:
            names = sorted(entry.name for entry in entries)
        for name in names:
            if not prefix and name == ".git":
                continue
            relative = (prefix + "/" if prefix else "") + name
            initial = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            if stat.S_ISDIR(initial.st_mode):
                child = os.open(name, flags | os.O_DIRECTORY, dir_fd=descriptor)
                try:
                    require(stamp(os.fstat(child)) == stamp(initial), "source directory replaced")
                    walk(child, relative)
                    require(stamp(os.fstat(child)) == stamp(initial)
                            and stamp(os.stat(name, dir_fd=descriptor, follow_symlinks=False)) == stamp(initial),
                            "source directory changed at readback")
                finally:
                    os.close(child)
                continue
            child = os.open(name, flags | os.O_NONBLOCK, dir_fd=descriptor)
            with os.fdopen(child, "rb") as stream:
                first = os.fstat(stream.fileno())
                require(stat.S_ISREG(first.st_mode) and first.st_nlink == 1
                        and stamp(first) == stamp(initial), "source file is not an independent regular file")
                digest, blob, size = hashlib.sha256(), hashlib.sha1(
                    b"blob " + str(first.st_size).encode() + b"\0"), 0
                while data := stream.read(1 << 20):
                    digest.update(data)
                    blob.update(data)
                    size += len(data)
                require(size == first.st_size and stamp(os.fstat(stream.fileno())) == stamp(first)
                        and stamp(os.stat(name, dir_fd=descriptor, follow_symlinks=False)) == stamp(first),
                        "source file changed while reading")
            result["files"][relative] = {
                "bytes": size, "sha256": digest.hexdigest(), "git_blob": blob.hexdigest(),
                "mode": stat.S_IMODE(first.st_mode), "physical": stamp(first)}
        require(stamp(os.fstat(descriptor)) == stamp(before), "source directory changed during scan")
        result["directories"][prefix or "."] = stamp(before)

    descriptor = os.open(root, flags | os.O_DIRECTORY)
    try:
        first = os.fstat(descriptor)
        require(stamp(root.lstat()) == stamp(first), "source root changed while opening")
        walk(descriptor, "")
        require(stamp(os.fstat(descriptor)) == stamp(first)
                and stamp(root.lstat()) == stamp(first), "source root changed at readback")
    finally:
        os.close(descriptor)
    return result


def run_sequence(steps, output, deadline, *, cwd, env):
    """One arm owns and seals each of its children before the next step."""
    output.mkdir(mode=0o700)
    report = {"schema": "hia.runtime.compatibility-prefix.arm.v1", "passed": False,
              "deadline_monotonic": deadline, "steps": [], "started_ns": time.monotonic_ns()}
    owner = WorkflowProcessOwner()
    try:
        for label, command, methods in steps:
            row = {"label": label, "command": list(command), "expected_methods": methods,
                   "started_ns": time.monotonic_ns()}
            report["steps"].append(row)
            log = output / (label + ".log")
            try:
                with log.open("xb") as stream:
                    run_owned_workflow_step(owner, command, cwd=cwd, env=env,
                        stdout=stream, stderr=subprocess.STDOUT, deadline=deadline, row=row)
                raw = log.read_bytes()
                if methods is not None:
                    counts = re.findall(rb"^Ran ([0-9]+) tests? in ", raw, re.M)
                    require(counts == [str(methods).encode()]
                            and raw.rstrip().endswith(b"\nOK"),
                            "complete original unittest result is missing or unsuccessful")
                    row["actual_methods"] = int(counts[0])
                row["passed"] = True
            finally:
                row["finished_ns"] = time.monotonic_ns()
                row["log"] = pin(log.read_bytes()) if log.exists() else None
        require(time.monotonic() <= deadline, "prefix arm completed after shared deadline")
        report["passed"] = True
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
    finally:
        report["cleanup"] = owner.finish()
        report["finished_ns"] = time.monotonic_ns()
        report["passed"] = bool(report["passed"] and report["cleanup"]["complete"]
                                and not report["cleanup"]["live_children_killed"]
                                and not owner.signals and time.monotonic() <= deadline)
        write_report(output / "ARM_RESULT.json", report)
    return report


def run_join(commands, output, deadline, *, cwd, env, owner=None):
    """Join independent arm owners; no global per-step cleanup is called."""
    require(set(commands) == {"added", "original"}, "exact two prefix arms required")
    output.mkdir(mode=0o700)
    report = {"schema": "hia.runtime.compatibility-prefix.join.v1", "passed": False,
              "deadline_monotonic": deadline, "started_ns": time.monotonic_ns(), "arms": {}}
    owner, children, streams = owner or WorkflowProcessOwner(), {}, []
    try:
        for label, command in commands.items():
            require(time.monotonic() < deadline, "shared prefix deadline exhausted before launch")
            stream = (output / (label + ".log")).open("xb")
            streams.append(stream)
            child = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                stdout=stream, stderr=subprocess.STDOUT, start_new_session=True)
            children[label] = child
            report["arms"][label] = {"command": list(command), "pid": child.pid,
                                    "started_ns": time.monotonic_ns()}
        while True:
            for label, child in children.items():
                code = child.poll()
                if code is not None and "exit_code" not in report["arms"][label]:
                    report["arms"][label].update(exit_code=code, finished_ns=time.monotonic_ns())
                require(code in (None, 0), "prefix arm failed: " + label)
            if all(child.returncode == 0 for child in children.values()):
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired("complete concurrent prefix", 0)
            time.sleep(min(0.02, remaining))
        require(time.monotonic() <= deadline, "prefix join completed after shared deadline")
        report["passed"] = True
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
    finally:
        # Once both arms ended, or any failure/timeout/cancellation occurred,
        # the parent owns cleanup of the whole remaining tree.
        report["cleanup"] = owner.finish()
        reaped = {row["pid"]: row["returncode"] for row in report["cleanup"].get("reaped", [])}
        for label, child in children.items():
            if child.returncode is None:
                child.returncode = reaped.get(child.pid)
            report["arms"][label]["exit_code"] = child.returncode
        for stream in streams:
            stream.close()
        report["finished_ns"] = time.monotonic_ns()
        report["passed"] = bool(report["passed"] and report["cleanup"]["complete"]
                                and not report["cleanup"]["live_children_killed"]
                                and not owner.signals and time.monotonic() <= deadline)
        write_report(output / "JOIN_RESULT.json", report)
    return report


def main():
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "compatibility controls require -I -B and enabled assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--arm", choices=("added", "original"))
    parser.add_argument("--deadline-monotonic", type=float)
    args = parser.parse_args()
    source, output = args.source.absolute(), args.output.absolute()
    require(source.resolve(strict=True) == source and (source / SELF) == Path(__file__).absolute(),
            "executing prefix must belong to the current source")
    require((source / SELF).read_bytes() == EXECUTED_SOURCE, "executing prefix source changed")
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(source)
            and not source.is_relative_to(output), "fresh independent prefix output required")
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", GIT_OPTIONAL_LOCKS="0")
    steps = {
        "added": [(name, [sys.executable, "-I", "-B", str(source / path), "-v"], count)
                  for name, path, count in ADDED_STEPS],
        "original": [(name, [sys.executable, "-I", "-B", str(source / path), "-v"], count)
                     for name, path, count in ORIGINAL_STEPS],
    }
    began = time.monotonic()
    if args.arm:
        deadline = args.deadline_monotonic
        require(deadline is not None and math.isfinite(deadline) and deadline <= began + 600,
                "arm requires the unchanged shared deadline")
        return 0 if run_sequence(steps[args.arm], output, deadline, cwd=source, env=env)["passed"] else 1
    require(args.deadline_monotonic is None, "only owned arms receive a shared deadline")
    deadline = began + 600
    output.mkdir(mode=0o700)
    (output / "arms").mkdir(mode=0o700)
    report = {"schema": "hia.runtime.compatibility-prefix.v1", "passed": False,
              "budget_seconds": 600, "started_monotonic": began,
              "original_prefix_order": ["compatibility9", "preparer70"],
              "added_controls_run_concurrently": True, "writer_start_allowed": False,
              "current_product_qualified": False, "historical_pass_relabelled": False,
              "native_or_rust_executed": False, "source_scope": "all materialized files except .git"}
    before, owner = None, None
    try:
        owner = WorkflowProcessOwner()
        before = source_capture(source)
        raw = (json.dumps(before, sort_keys=True, separators=(",", ":")) + "\n").encode()
        (output / "SOURCE_INPUTS.json").write_bytes(raw)
        report["source_inputs"] = pin(raw)
        commands = {arm: [sys.executable, "-I", "-B", str(source / SELF),
                        "--source", str(source), "--output", str(output / "arms" / arm),
                        "--arm", arm, "--deadline-monotonic", str(deadline)]
                    for arm in ("added", "original")}
        report["join"] = run_join(commands, output / "join", deadline, cwd=source, env=env, owner=owner)
        require(report["join"]["passed"], "concurrent prefix did not pass")
        report["arm_receipts"] = {}
        for arm in ("added", "original"):
            raw = (output / "arms" / arm / "ARM_RESULT.json").read_bytes()
            result = json.loads(raw)
            require(result["passed"] and result["deadline_monotonic"] == deadline
                    and [(row["label"], row["command"], row["expected_methods"], row["actual_methods"])
                         for row in result["steps"]]
                    == [(name, command, count, count) for name, command, count in steps[arm]],
                    "complete bound arm receipt differs")
            report["arm_receipts"][arm] = pin(raw)
        report["passed"] = True
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
    finally:
        report["terminal_process_ownership"] = owner.finish() if owner else {"complete": False}
        try:
            after = source_capture(source)
            report["source_unchanged"] = before is not None and before == after
            report["source_files"] = len(after["files"])
            report["source_bytes"] = sum(row["bytes"] for row in after["files"].values())
            require(report["source_unchanged"] and (source / SELF).read_bytes() == EXECUTED_SOURCE,
                    "full current source changed at terminal readback")
        except BaseException as error:
            report["source_after_error"] = {"type": type(error).__name__, "message": str(error)}
            report["passed"] = False
        report["elapsed_seconds"] = time.monotonic() - began
        report["passed"] = bool(report["passed"] and report.get("source_unchanged", False)
                                and report["terminal_process_ownership"]["complete"]
                                and not (owner and owner.signals)
                                and report["elapsed_seconds"] <= 600)
        report["writer_start_allowed"] = report["passed"]
        write_report(output / "RESULT.json", report)
    print(json.dumps({"passed": report["passed"], "writer_start_allowed": report["writer_start_allowed"],
                      "result": pin((output / "RESULT.json").read_bytes())}, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
