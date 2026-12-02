#!/usr/bin/env python3
"""One source-bound, read-only seven-call conditional-compiler stdio qualification.
No oracle, checkpoint, model, Cargo, remote host or external network is invoked.
"""
import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import resource
import selectors
import signal
import stat
import subprocess
import sys
import time

HEAD = "c05b5d4871dfbdd93750786a50330f0c0643318b"
TREE = "e4dbd7027da602ced304230dd692a2317b540be6"
RUN_KEY = "ndu-conditional-mcp-c05b5d4-seven-stdio-v4-once-20261129-cd3d"
TOOL = "weight_conditional_compile"
PROTOCOL = "2025-11-25"
ADAPTER = {"path": "weight_conditional_compile_mcp.rs", "bytes": 7457,
           "sha256": "d4c122ecea6d4686a4a930e99f99081ce3b500d1919798d399764fd07d2b99ff"}
CORE = [
    {"path": "weight_conditional_compile.rs", "bytes": 8568, "sha256": "df009e02426f71a27c3cff88919258def3be1d7cf9c958deb54cec95f3489440"},
    {"path": "weight_conditional_compile_exact.rs", "bytes": 3604, "sha256": "efd0d39b51b33f6ce80cd3ea645cd271b10baaf58f4a509eb0bc4b74904461ea"},
    {"path": "weight_conditional_compile_input.rs", "bytes": 5976, "sha256": "6de7034563455da1d24e3cd7d53a2fd37adf9eb9500f5f87f3b7addc6f4d5797"},
    {"path": "weight_conditional_compile_algebra.rs", "bytes": 6000, "sha256": "35edb021fc941c666ad22e8a886ce77f498cbcdaa03f4be92afb7b2e05731121"},
]
LIMITS = {
    "whole_wall_seconds": 60, "operation_window_seconds": 55, "rpc_seconds": 8,
    "native_processes": 1, "rpc_requests": 9, "notifications": 1, "tool_calls": 7,
    "native_cpu_seconds": 20, "native_address_space_bytes": 2147483648,
    "native_rss_bytes": 536870912, "parent_cpu_seconds": 10,
    "parent_soft_address_space_bytes": 536870912, "parent_rss_bytes": 268435456,
    "stdin_total_bytes": 1048576, "stdout_total_bytes": 16777216,
    "stderr_total_bytes": 2097152, "wire_frame_bytes": 8388608,
    "owned_artifact_bytes": 67108864, "native_file_bytes": 8388608,
    "open_files": 128, "graceful_eof_seconds": 2, "term_seconds": 1,
    "kill_reap_seconds": 2, "poll_seconds": .02,
}
AUTH_FALSE = ["source_law_and_observer_verified", "shared_parameter_head_solved",
              "checkpoint_edit_authorized", "stochastic_fbsde_global_qualified",
              "external_efficacy_claimed"]
ZERO = ["model_forward_count", "training_steps", "checkpoint_mutation_count"]
RAW_VALID = ' \n{"schema":"hepta.ndu.conditional_compile_input.v1","probabilities":["1/2","1/2"],"increments":[[-0],[1]],"next_utilities":[[1180591620717411303424],[1180591620717411303425]],"next_observation_cells":[-0,1]}\n'
RAW_NONADAPTED = '{"schema":"hepta.ndu.conditional_compile_input.v1","probabilities":["1/2","1/2"],"increments":[[0],[1]],"next_utilities":[[0],[1]],"next_observation_cells":[0,0]}'
RAW_SINGULAR = '{"schema":"hepta.ndu.conditional_compile_input.v1","probabilities":["1/2","1/2"],"increments":[[0],[0]],"next_utilities":[[0],[1]],"next_observation_cells":[0,1]}'
BEGAN = (time.monotonic(), time.clock_gettime(time.CLOCK_BOOTTIME), time.time())

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def encode(value):
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")

def unique_object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "duplicate outer/evidence JSON key")
        value[key] = item
    return value

def parse(raw):
    return json.loads(raw, object_pairs_hook=unique_object,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))

def typed_equal(left, right):
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(typed_equal(left[k], right[k]) for k in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(typed_equal(x, y) for x, y in zip(left, right))
    return left == right

def elapsed():
    return {"monotonic": time.monotonic() - BEGAN[0],
            "boottime": time.clock_gettime(time.CLOCK_BOOTTIME) - BEGAN[1],
            "realtime": time.time() - BEGAN[2]}

def remaining(limit=55):
    values = elapsed()
    require(all(0 <= value < limit for value in values.values()), "original wall window exhausted")
    return min(limit - value for value in values.values())

def stable_info(info):
    return [info.st_dev, info.st_ino, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns]

def read_pinned(item, cap, collect=True):
    path = Path(item["path"])
    require(path.is_absolute() and path.resolve(strict=True) == path, "canonical absolute file required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= cap,
                "regular single-link bounded source required")
        digest, parts, size = hashlib.sha256(), [], 0
        while data := os.read(fd, 262144):
            size += len(data)
            require(size <= cap, "source size changed beyond bound")
            digest.update(data)
            if collect:
                parts.append(data)
        after = os.fstat(fd)
        require(stable_info(before) == stable_info(after) and size == before.st_size,
                "source changed while hashing")
        require(size == item["bytes"] and digest.hexdigest() == item["sha256"], "full source pin mismatch")
        result = {"path": str(path), "bytes": size, "sha256": digest.hexdigest(),
                  "identity": stable_info(after), "mode": after.st_mode}
        return (b"".join(parts) if collect else None), result
    finally:
        os.close(fd)

def ordinary_executable(item, cap):
    _, result = read_pinned(item, cap, False)
    require(result["mode"] & 0o111 and not result["mode"] & (stat.S_ISUID | stat.S_ISGID),
            "executable is not ordinary non-set-ID")
    try:
        os.getxattr(item["path"], "security.capability", follow_symlinks=False)
    except OSError as error:
        require(error.errno == errno.ENODATA, "capability absence not established")
    else:
        raise RuntimeError("file capability disallowed")
    result["security_capability_absent"] = True
    result["set_id_absent"] = True
    return result

def write_new(path, raw):
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            require(count > 0, "short artifact write")
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    return {"path": str(path), "bytes": len(raw), "sha256": sha(raw)}

def record(root, name, value):
    return write_new(root / name, json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True,
                                            allow_nan=False).encode("utf-8") + b"\n")

def pin_file(path):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
                before.st_size <= LIMITS["owned_artifact_bytes"], "bounded owned regular file")
        digest, size = hashlib.sha256(), 0
        while data := os.read(fd, 262144):
            size += len(data)
            require(size <= LIMITS["owned_artifact_bytes"], "owned file grew beyond bound")
            digest.update(data)
        after = os.fstat(fd)
        require(stable_info(before) == stable_info(after) and size == before.st_size,
                "owned file changed while hashing")
        return {"path": str(path), "bytes": size, "sha256": digest.hexdigest()}
    finally:
        os.close(fd)

def owned_census(root):
    pending, rows, nodes, total = [(root, 0)], [], 0, 0
    while pending:
        directory, depth = pending.pop()
        require(depth <= 12, "owned evidence depth bound")
        for path in sorted(directory.iterdir()):
            nodes += 1
            require(nodes <= 2048, "owned evidence node bound")
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode):
                pending.append((path, depth + 1))
            else:
                pin = pin_file(path)
                total += pin["bytes"]
                require(total <= LIMITS["owned_artifact_bytes"], "owned evidence total byte bound")
                rows.append(pin)
    return sorted(rows, key=lambda value: value["path"])

def write_stream(stream, raw):
    view = memoryview(raw)
    while view:
        count = stream.write(view)
        require(count is not None and count > 0, "short stream artifact write")
        view = view[count:]

def parent_signal(_signum, _frame):
    raise TimeoutError("outer qualification signal; original job is not replayable")

def child_limits(parent_pid):
    require(os.getppid() == parent_pid, "parent exited before prctl")
    libc = ctypes.CDLL(None, use_errno=True)
    require(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0, "PDEATHSIG failed")
    require(os.getppid() == parent_pid, "parent exited during prctl")
    for kind, limit in [
        (resource.RLIMIT_AS, LIMITS["native_address_space_bytes"]),
        (resource.RLIMIT_CPU, LIMITS["native_cpu_seconds"]),
        (resource.RLIMIT_FSIZE, LIMITS["native_file_bytes"]),
        (resource.RLIMIT_NOFILE, LIMITS["open_files"]), (resource.RLIMIT_CORE, 0),
    ]:
        resource.setrlimit(kind, (limit, limit))
    os.umask(0o077)

def cases():
    oversized = "\u00e9" * 32769
    data = [
        ("raw_80bit_negative_zero", RAW_VALID, "COMPILED_FORMAL_CONDITIONAL_COEFFICIENTS"),
        ("nonadapted_driver", RAW_NONADAPTED, "DENY_NONADAPTED_DRIVER"),
        ("singular_driver", RAW_SINGULAR, "DENY_SINGULAR_CURRENT_PROFILE"),
        ("duplicate_inner_keys", '{"schema":"a","schema":"b"}', "DENY"),
        ("wrong_inner_sha", RAW_VALID, "INGRESS_SHA_DENY"),
        ("unknown_outer_field", RAW_VALID, "OUTER_SCHEMA_DENY"),
        ("utf8_bytes_over_limit", oversized, "INGRESS_BYTE_DENY"),
    ]
    output = []
    for name, raw, expected in data:
        args = {"request_json": raw, "expected_request_sha256": sha(raw.encode("utf-8"))}
        if name == "wrong_inner_sha":
            args["expected_request_sha256"] = "0" * 64
        if name == "unknown_outer_field":
            args["checkpoint"] = "not admitted"
        output.append({"name": name, "arguments": args, "expected": expected,
                       "raw_utf8_bytes": len(raw.encode("utf-8")),
                       "raw_sha256": sha(raw.encode("utf-8"))})
    require(output[0]["raw_utf8_bytes"] == 209 and output[0]["raw_sha256"] ==
            "6e83b381251825035ad87cda4563baa8cd1487b8a9d34f65aa07ff4b01a6511a",
            "frozen large-integer raw fixture changed")
    require(output[-1]["raw_utf8_bytes"] == 65538 and len(oversized) == 32769,
            "UTF8 fixture changed")
    return output

def admit(plan, own_sha, wall_limit=55):
    require(plan["schema"] == "hepta.ndu.conditional-mcp.actual-plan.v1" and
            plan["state"] == "FROZEN_FINAL_APPROVED", "unfrozen plan")
    require(plan["run_key"] == RUN_KEY and plan["source_commit"] == HEAD and
            plan["source_tree"] == TREE, "source/key plan mismatch")
    require(typed_equal(plan["limits"], LIMITS), "budget changed")
    require(plan["driver"]["sha256"] == own_sha and plan["automatic_retry"] is False, "driver/retry binding")
    observed = []
    own, binding = read_pinned(plan["driver"], 131072)
    require(sha(own) == own_sha, "running driver differs"); observed.append(binding)
    protocol, binding = read_pinned(plan["protocol"], 131072); observed.append(binding)
    py = ordinary_executable(plan["python"], 33554432); observed.append(py)
    require(Path(sys.executable).resolve() == Path(plan["python"]["path"]), "actual Python differs")
    native = ordinary_executable(plan["native"], 536870912); observed.append(native)
    package_raw, binding = read_pinned(plan["package_manifest"], 1048576); observed.append(binding)
    package = parse(package_raw)
    require(package["schema"] == "hepta.weight.research-executable-package.v1" and
            package["source_commit"] == HEAD and package["source_tree"] == TREE, "package source mismatch")
    require(package["rustc"].startswith("rustc 1.95.0 ") and
            package["cargo"].startswith("cargo 1.95.0 ") and
            package["build_command"] == "cargo build --locked --all-features --release --bins --examples",
            "package build identity mismatch")
    require(package["cargo_lock_sha256"] == plan["cargo_lock_sha256"] and
            str(package["run_id"]) == str(plan["package_ci_run_id"]) and
            str(package["run_attempt"]) == "1", "package CI/lock identity mismatch")
    require(all(package[k] is False for k in
                ["model_execution_performed", "deployment_performed", "production_eligible"]),
            "unsupported package claim")
    entries = [v for v in package["files"] if v["path"] == "bin/hepta-runtime"]
    require(len(entries) == 1 and entries[0]["bytes"] == native["bytes"] and
            entries[0]["sha256"] == native["sha256"] and entries[0]["mode"] == "0755", "runtime package entry")
    profile_raw, binding = read_pinned(plan["source_profile"], 65536); observed.append(binding)
    profile = parse(profile_raw)
    require(profile["tool"] == TOOL and profile["original_compiler_source_commit"] ==
            "cdd5f18c9f9e9f5d0d4f54aa7380bf0e2cd4f1c7", "source profile")
    require(typed_equal([{**x, "path": x["path"].split("/")[-1]} for x in profile["frozen_core_sources"]], CORE),
            "unchanged four core sources required")
    sources = plan["compiled_sources"]
    require(len(sources) == 5, "compiled source count")
    for fixed in CORE + [ADAPTER]:
        matches = [x for x in sources if x["name"] == fixed["path"]]
        require(len(matches) == 1 and matches[0]["bytes"] == fixed["bytes"] and
                matches[0]["sha256"] == fixed["sha256"], "compiled source pin")
        _, binding = read_pinned(matches[0], 65536); observed.append(binding)
    ci_raw, binding = read_pinned(plan["ci_binding"], 262144); observed.append(binding)
    ci = parse(ci_raw)
    require(ci["schema"] == "hepta.ndu.conditional-mcp.final-ci-binding.v1" and
            ci["source_commit"] == HEAD and ci["source_tree"] == TREE and
            ci["all_required_gates_passed"] is True and ci["actual_scientific_execution"] == 0,
            "external final CI qualification binding")
    require(str(ci["package_ci_run_id"]) == str(package["run_id"]) and
            str(ci["package_ci_run_attempt"]) == "1" and
            ci["package_manifest_sha256"] == plan["package_manifest"]["sha256"], "CI package linkage")
    require(ci["original_required_run_ids"] and len(set(ci["original_required_run_ids"])) ==
            len(ci["original_required_run_ids"]), "original CI runs required")
    require(plan["ci_binding_scope"] == "Owner and root independently inspected original GitHub runs, source and API artifact/ELF pins; the single qualification worker verifies the complete original archive and mounted ELF before final-plan admission. This offline driver verifies frozen receipt bytes, not fresh GitHub authenticity.",
            "CI scope must be explicit")
    remaining(wall_limit)
    return observed

class Stdio:
    def __init__(self, root, plan, plan_sha):
        self.root, self.plan, self.plan_sha = root, plan, plan_sha
        self.process = None
        self.usage = None
        self.wait_status = None
        self.eof = set()
        self.buffer = bytearray()
        self.messages = []
        self.signal_history = []
        self.counts = {"native_processes": 0, "rpc_requests": 0, "notifications": 0, "tool_calls": 0}
        self.bytes = {"stdin": 0, "stdout": 0, "stderr": 0}
        self.peak_rss = 0
        self.started = None
        self.selector = selectors.DefaultSelector()
        self.outfiles = {}
        self.operation_intents = []
        for name in ("stdout", "stderr", "stdin"):
            self.outfiles[name] = (root / ("MCP_" + name + ".bin")).open("xb", buffering=0)
        self.env = {"PATH": "/usr/bin:/bin", "HOME": str(root / "home"), "LANG": "C.UTF-8",
                    "LC_ALL": "C.UTF-8", "RUST_LOG": "error", "TOKIO_WORKER_THREADS": "2"}
        self.argv = [plan["native"]["path"], "mcp", "--runtime-config", str(root / "runtime.json")]

    def launch(self):
        executable = ordinary_executable(self.plan["native"], 536870912)
        remaining()
        record(self.root, "NATIVE_START_INTENT.json", {"run_key": RUN_KEY, "argv": self.argv,
               "environment": self.env, "plan_sha256": self.plan_sha, "ordinary_executable": executable,
               "maximum_starts": 1, "automatic_retry": False, "private_process_group": True,
               "parent_death_signal": "SIGKILL", "parent_pid_checked_before_and_after_prctl": os.getpid()})
        self.counts["native_processes"] = 1
        self.started = time.monotonic()
        parent = os.getpid()
        self.process = subprocess.Popen(self.argv, cwd=self.root, env=self.env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            bufsize=0, start_new_session=True, preexec_fn=lambda: child_limits(parent))
        for name in ("stdout", "stderr"):
            pipe = getattr(self.process, name)
            os.set_blocking(pipe.fileno(), False)
            self.selector.register(pipe, selectors.EVENT_READ, name)
        os.set_blocking(self.process.stdin.fileno(), False)
        record(self.root, "NATIVE_STARTED.json", {"pid": self.process.pid, "argv": self.argv,
               "started_monotonic": self.started, "plan_sha256": self.plan_sha})

    def wait_nonblocking(self):
        if self.process is not None and self.wait_status is None:
            pid, status, usage = os.wait4(self.process.pid, os.WNOHANG)
            if pid:
                self.wait_status, self.usage = status, usage
                self.process.returncode = os.waitstatus_to_exitcode(status)

    def inspect(self, operation=True):
        if operation:
            remaining()
        self.wait_nonblocking()
        if self.process is not None and self.wait_status is None:
            try:
                pages = int(Path(f"/proc/{self.process.pid}/statm").read_text().split()[1])
                rss = pages * os.sysconf("SC_PAGE_SIZE")
                self.peak_rss = max(self.peak_rss, rss)
                require(rss <= LIMITS["native_rss_bytes"], "sampled native RSS budget")
            except FileNotFoundError:
                pass
        if operation:
            require(self.wait_status is None, "native exited before completion")

    def pump(self, timeout=.02, operation=True):
        self.inspect(operation)
        for key, _mask in self.selector.select(timeout):
            name = key.data
            try:
                data = os.read(key.fd, 65536)
            except BlockingIOError:
                continue
            if not data:
                self.selector.unregister(key.fileobj); self.eof.add(name); continue
            # Preserve every delivered byte before reporting a stream-bound failure.
            write_stream(self.outfiles[name], data)
            self.bytes[name] += len(data)
            require(self.bytes[name] <= LIMITS[name + "_total_bytes"], name + " total byte limit")
            if name == "stdout":
                self.buffer.extend(data)
                while b"\n" in self.buffer:
                    line, _, tail = self.buffer.partition(b"\n")
                    self.buffer = bytearray(tail)
                    require(0 < len(line) <= LIMITS["wire_frame_bytes"], "stdio frame length")
                    value = parse(line)
                    require(isinstance(value, dict) and value.get("jsonrpc") == "2.0", "stdio JSON-RPC framing")
                    self.messages.append((bytes(line) + b"\n", value))
                require(len(self.buffer) <= LIMITS["wire_frame_bytes"], "unfinished stdout frame too large")
        self.wait_nonblocking()

    def send(self, value, notify=False):
        require(self.process is not None and self.wait_status is None, "no owned Runtime")
        key = "notifications" if notify else "rpc_requests"
        require(self.counts[key] < LIMITS[key], "wire count exhausted")
        if value["method"] == "tools/call":
            require(self.counts["tool_calls"] < 7, "tool count exhausted")
            self.counts["tool_calls"] += 1
        self.counts[key] += 1
        label = f'{self.counts["rpc_requests"]:02d}-' + ("notify" if notify else value["method"].replace("/", "-"))
        raw = encode(value)
        require(self.bytes["stdin"] + len(raw) <= LIMITS["stdin_total_bytes"], "outgoing stream limit")
        intent = record(self.root, label + "-INTENT.json", {"run_key": RUN_KEY, "request": value,
                        "request_wire_sha256": sha(raw), "request_wire_bytes": len(raw),
                        "plan_sha256": self.plan_sha, "automatic_retry": False})
        self.operation_intents.append(intent)
        write_stream(self.outfiles["stdin"], raw); self.bytes["stdin"] += len(raw)
        rpc_began = time.monotonic()
        end = rpc_began + min(LIMITS["rpc_seconds"], remaining())
        view = memoryview(raw)
        while view:
            self.inspect()
            require(time.monotonic() < end, "request write deadline")
            try:
                written = os.write(self.process.stdin.fileno(), view)
                require(written > 0, "short native stdin")
                view = view[written:]
            except BlockingIOError:
                self.pump(min(.02, max(0, end - time.monotonic())))
        if notify:
            record(self.root, label + "-SENT.json", {"bytes_written": len(raw), "notification": True,
                                                   "plan_sha256": self.plan_sha})
            return None
        while True:
            while self.messages:
                line, message = self.messages.pop(0)
                require(type(message.get("id")) is int and message["id"] == value["id"], "unexpected RPC response identity")
                pin = write_new(self.root / (label + "-RESPONSE.bin"), line)
                record(self.root, label + "-OBSERVATION.json", {"response": pin,
                        "response_id": value["id"], "plan_sha256": self.plan_sha,
                        "whole_rpc_seconds": time.monotonic() - rpc_began})
                require(("result" in message) != ("error" in message), "response must contain exactly result or error")
                remaining()
                require(time.monotonic() <= end, "late RPC response")
                return message
            require(time.monotonic() < end, "RPC response deadline")
            self.pump(min(.02, max(0, end - time.monotonic())))

    def finish(self):
        if self.process is None:
            for output in self.outfiles.values():
                output.flush(); os.fsync(output.fileno()); output.close()
            self.selector.close()
            receipt = {"started": False, "launch_attempted": self.counts["native_processes"] == 1,
                       "reaped": False, "unknown_termination": self.counts["native_processes"] == 1,
                       "automatic_retry": False, "counts": self.counts,
                       "scope": "No owned Popen object returned; retain original launch exception, never assume reap."}
            record(self.root, "NATIVE_PROCESS.json", receipt)
            return receipt
        try:
            self.process.stdin.close()
        except (BrokenPipeError, OSError):
            pass
        cleanup_errors = []
        for action, seconds in [(None, 2), (signal.SIGTERM, 1), (signal.SIGKILL, 2)]:
            self.wait_nonblocking()
            if self.wait_status is not None and {"stdout", "stderr"}.issubset(self.eof):
                break
            if action is not None and self.wait_status is None:
                try:
                    os.killpg(self.process.pid, action)
                    self.signal_history.append(signal.Signals(action).name)
                except ProcessLookupError:
                    pass
            end = time.monotonic() + min(seconds, max(0, 60 - max(elapsed().values())))
            while time.monotonic() < end:
                try:
                    self.pump(.02, operation=False)
                except BaseException as error:
                    cleanup_errors.append(type(error).__name__ + ": " + str(error))
                    self.wait_nonblocking()
                if self.wait_status is not None and {"stdout", "stderr"}.issubset(self.eof):
                    break
        self.wait_nonblocking()
        for output in self.outfiles.values():
            output.flush(); os.fsync(output.fileno()); output.close()
        self.selector.close()
        for name in ("stdout", "stderr"):
            getattr(self.process, name).close()
        usage = self.usage
        receipt = {"schema": "hepta.ndu.conditional-mcp.native-terminal.v1", "run_key": RUN_KEY,
                   "plan_sha256": self.plan_sha, "pid": self.process.pid, "argv": self.argv,
                   "returncode": self.process.returncode, "reaped": self.wait_status is not None,
                   "unknown_termination": self.wait_status is None, "signals_sent": self.signal_history,
                   "streams_eof": sorted(self.eof), "stream_bytes": self.bytes,
                   "remaining_stdout_fragment_bytes": len(self.buffer), "pending_messages": len(self.messages),
                   "complete_native_wall_seconds": time.monotonic() - self.started,
                   "sampled_peak_rss_bytes": self.peak_rss,
                   "waited_cpu_seconds": usage.ru_utime + usage.ru_stime if usage else None,
                   "waited_peak_rss_bytes": usage.ru_maxrss * 1024 if usage else None,
                   "counts": self.counts, "cleanup_errors": cleanup_errors,
                   "automatic_retry": False, "parent_death_is_not_a_reap_receipt": True,
                   "usage_scope": "wait4 of the owned Runtime, including any waited descendants; not added again to nested metrics"}
        receipt["streams"] = {name: pin_file(self.root / ("MCP_" + name + ".bin"))
                              for name in ("stdin", "stdout", "stderr")}
        record(self.root, "NATIVE_PROCESS.json", receipt)
        return receipt

def discover(message):
    require("error" not in message, "tools/list protocol failure")
    result = message["result"]
    require(result.get("nextCursor") in (None, ""), "unexpected tools pagination")
    matches = [x for x in result["tools"] if x["name"] == TOOL]
    require(len(matches) == 1, "native tool discovery")
    tool = matches[0]
    hints = tool["annotations"]
    require(hints["readOnlyHint"] is True and hints["destructiveHint"] is False and
            hints["idempotentHint"] is True and hints["openWorldHint"] is False, "native tool annotations")
    schema = tool["inputSchema"]; props = schema["properties"]
    require(schema["additionalProperties"] is False and set(props) ==
            {"request_json", "expected_request_sha256"} and set(schema["required"]) == set(props), "tool outer schema")
    require(props["request_json"]["type"] == "string" and props["request_json"]["minLength"] == 1 and
            props["request_json"]["maxLength"] == 65536 and
            props["expected_request_sha256"]["type"] == "string" and
            props["expected_request_sha256"]["minLength"] == props["expected_request_sha256"]["maxLength"] == 64,
            "tool string schema")
    return {"name": tool["name"], "annotations": hints, "input_schema": schema}

def validate_case(case, message):
    expected = case["expected"]
    if "error" in message:
        error = message["error"]
        require(expected == "OUTER_SCHEMA_DENY" and type(error.get("code")) is int and
                error["code"] == -32602,
                "unexpected JSON-RPC error")
        return {"case": case["name"], "passed": True, "observed_container": "JSON_RPC_INVALID_PARAMS",
                "error": error, "analysis_returned": False}
    result = message["result"]
    if expected in {"INGRESS_SHA_DENY", "OUTER_SCHEMA_DENY", "INGRESS_BYTE_DENY"}:
        require(result.get("isError") is True, "expected ingress tool refusal")
        text = "\n".join(x.get("text", "") for x in result.get("content", []) if x.get("type") == "text")
        needle = {"INGRESS_SHA_DENY": "SHA256 mismatch", "OUTER_SCHEMA_DENY": "unknown field",
                  "INGRESS_BYTE_DENY": "UTF-8 bytes"}[expected]
        require(needle in text, "wrong ingress refusal class")
        require("structuredContent" not in result or result["structuredContent"] is None,
                "unexpected authority-bearing ingress envelope")
        return {"case": case["name"], "passed": True, "observed_container": "TOOL_ERROR",
                "reason_text": text, "analysis_returned": False}
    content = result["content"]
    require(len(content) == 1 and content[0]["type"] == "text", "single text analysis envelope")
    envelope = parse(content[0]["text"])
    require(typed_equal(envelope, result["structuredContent"]), "text and structured content differ")
    require(envelope["schema"] == "hepta.weight-conditional-compile.mcp.v1" and
            envelope["request_bytes"] == case["raw_utf8_bytes"] and
            envelope["request_sha256"] == case["raw_sha256"], "exact raw bytes commitment")
    require(typed_equal(envelope["core_source_files"], CORE) and
            envelope["adapter_source_sha256"] == ADAPTER["sha256"], "compiled five-source identity")
    require(envelope["compiled_source_hashes_are_executable_authentication"] is False and
            envelope["maximum_concurrent_workers"] == 1 and envelope["cooperative_deadline_seconds"] == 5 and
            envelope["inner_input_byte_budget"] == 65536 and envelope["inner_output_byte_budget"] == 1048576,
            "declared implementation bounds")
    analysis = envelope["analysis"]
    require(analysis["status"] == expected and result.get("isError") is (expected == "DENY"),
            "analysis status and isError semantics")
    require(all(envelope[k] is False for k in AUTH_FALSE) and
            all(type(envelope[k]) is int and envelope[k] == 0 for k in ZERO) and
            envelope["actual_checkpoint_tensor_binding"] == "UNAVAILABLE", "envelope authority boundary")
    if expected == "DENY":
        # Original malformed-input core result intentionally has only eight fields.
        # Never invent absent law/head/input-identity fields; the envelope binds raw bytes.
        require(typed_equal(analysis, {"schema": "hepta.ndu.conditional_compile_result.v1",
            "status": "DENY", "reason": "EXACT_SCHEMA_REQUIRED",
            "checkpoint_edit_authorized": False, "stochastic_fbsde_global_qualified": False,
            "model_forward_count": 0, "training_steps": 0, "checkpoint_mutation_count": 0}),
            "original invalid-input result and field absence")
    else:
        require(all(analysis[k] is False for k in AUTH_FALSE) and
                all(type(analysis[k]) is int and analysis[k] == 0 for k in ZERO) and
                analysis["actual_checkpoint_tensor_binding"] == "UNAVAILABLE", "analysis authority boundary")
        require(analysis["input_sha256"] == case["raw_sha256"] and
                analysis["input_bytes"] == case["raw_utf8_bytes"], "core preserves original input")
    if expected == "COMPILED_FORMAL_CONDITIONAL_COEFFICIENTS":
        require(analysis["coefficient_driver_by_utility"] == [["1"]] and
                analysis["conditional_utility_mean"] == ["2361183241434822606849/2"] and
                analysis["atom_by_utility_residual"] == [["0"], ["0"]] and analysis["target_complete"] is True,
                "large integer coefficient/mean residual anchor")
    elif expected == "DENY":
        require(analysis["reason"] == "EXACT_SCHEMA_REQUIRED", "duplicate inner key reason")
    return {"case": case["name"], "passed": True, "analysis_returned": True,
            "status": expected, "isError": result["isError"], "request_bytes": envelope["request_bytes"],
            "request_sha256": envelope["request_sha256"], "analysis": analysis}

def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--plan-sha256", required=True)
    args = parser.parse_args()
    require(sys.platform == "linux", "Linux required")
    require(args.plan.is_absolute() and args.plan.resolve(strict=True) == args.plan,
            "canonical absolute plan path")
    plan_size = args.plan.stat().st_size
    raw, _plan_pin = read_pinned({"path": str(args.plan), "bytes": plan_size,
                                  "sha256": args.plan_sha256}, 131072)
    require(sha(raw) == args.plan_sha256, "external plan digest")
    plan = parse(raw)
    root = Path(plan["run_directory"])
    require(root.is_absolute() and root.parent.resolve(strict=True) == root.parent, "canonical new output parent")
    root.mkdir(mode=0o700)
    own = Path(__file__).read_bytes()
    claim = record(root, "CLAIM.json", {"run_key": RUN_KEY, "driver_sha256": sha(own),
        "plan_sha256": args.plan_sha256, "maximum_native_starts": 1, "automatic_retry": False,
        "maximum_new_model_forwards": 0, "original_wall_origins": BEGAN})
    record(root, "FROZEN_PLAN.json", plan)
    signal.signal(signal.SIGALRM, parent_signal)
    signal.signal(signal.SIGTERM, parent_signal)
    signal.alarm(60)
    resource.setrlimit(resource.RLIMIT_AS, (LIMITS["parent_soft_address_space_bytes"], LIMITS["native_address_space_bytes"]))
    resource.setrlimit(resource.RLIMIT_CPU, (LIMITS["parent_cpu_seconds"], LIMITS["native_cpu_seconds"]))
    report = {"schema": "hepta.ndu.conditional-mcp.actual-result.v1", "run_key": RUN_KEY,
              "plan_sha256": args.plan_sha256, "status": "STARTED", "passed": False,
              "source_commit": HEAD, "source_tree": TREE, "claim": claim,
              "model_forwards": 0, "gradient_steps": 0, "checkpoint_mutations": 0,
              "python_oracle_invocations": 0, "old_32_cases_repeated": False, "automatic_retry": False}
    client = None
    failure = None
    try:
        report["admitted_files"] = admit(plan, sha(own))
        for name in ("home", "state", "workspace"):
            (root / name).mkdir(mode=0o700)
        config = {"state_dir": str(root / "state"), "controller_workspace_roots": [str(root / "workspace")],
                  "hosts": {"disabled": {"ssh_target": "never-connect.invalid",
                    "remote_state_dir": "/never-launch", "allow_execute": False,
                    "allow_pty": False, "allow_write": False, "allow_job_network": False}}}
        report["runtime_config"] = record(root, "runtime.json", config)
        frozen_cases = cases()
        report["cases"] = record(root, "FROZEN_CALLS.json", frozen_cases)
        client = Stdio(root, plan, args.plan_sha256)
        client.launch()
        initialized = client.send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": PROTOCOL, "capabilities": {},
                       "clientInfo": {"name": "hepta-conditional-stdio-qualification", "version": "1"}}})
        require("error" not in initialized and initialized["result"]["protocolVersion"] == PROTOCOL,
                "stdio protocol negotiation")
        report["initialize"] = initialized["result"]
        client.send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}, notify=True)
        report["discovered_tool"] = discover(client.send({"jsonrpc": "2.0", "id": 2,
                                                        "method": "tools/list", "params": {}}))
        report["case_results"] = []
        for index, case in enumerate(frozen_cases, 3):
            response = client.send({"jsonrpc": "2.0", "id": index, "method": "tools/call",
                                    "params": {"name": TOOL, "arguments": case["arguments"]}})
            observation = validate_case(case, response)
            report["case_results"].append(observation)
            record(root, f'CASE_{index-2:02d}_RESULT.json', observation)
        require(client.counts == {"native_processes": 1, "rpc_requests": 9, "notifications": 1, "tool_calls": 7},
                "frozen actual operation counts")
    except BaseException as error:
        failure = type(error).__name__ + ": " + str(error)
    finally:
        signal.alarm(0)
        if client is not None:
            try:
                report["native_process"] = client.finish()
            except BaseException as error:
                report["cleanup_exception"] = type(error).__name__ + ": " + str(error)
                failure = failure or report["cleanup_exception"]
    try:
        if client is not None:
            terminal = report["native_process"]
            require(terminal["reaped"] is True and terminal["returncode"] == 0 and
                    terminal["signals_sent"] == [] and terminal["cleanup_errors"] == [] and
                    terminal["streams_eof"] == ["stderr", "stdout"] and
                    terminal["remaining_stdout_fragment_bytes"] == 0 and terminal["pending_messages"] == 0,
                    "native terminal must be complete graceful EOF without forced shutdown")
            require(terminal["waited_cpu_seconds"] <= 20 and terminal["waited_peak_rss_bytes"] <= 536870912,
                    "terminal native resource budget")
        require(failure is None, failure or "failed original operation")
        report["original_sources_unchanged"] = admit(plan, sha(own), wall_limit=60)
        report["file_census_before_result"] = owned_census(root)
        require(sum(x["bytes"] for x in report["file_census_before_result"]) <= LIMITS["owned_artifact_bytes"],
                "owned total byte budget")
        usage = resource.getrusage(resource.RUSAGE_SELF)
        require(usage.ru_utime + usage.ru_stime <= 10 and usage.ru_maxrss * 1024 <= 268435456,
                "terminal parent resource budget")
        remaining(60)
        report["passed"] = True
        report["status"] = "PASS_DEDICATED_READ_ONLY_STDIO_MCP_SEVEN_CALLS"
    except BaseException as error:
        failure = failure or type(error).__name__ + ": " + str(error)
        report["status"] = "FAILED_PARTIAL_PRESERVED_NO_RETRY"
    report["error"] = failure
    report["elapsed_before_result_publication"] = elapsed()
    usage = resource.getrusage(resource.RUSAGE_SELF)
    report["parent_self_cpu_seconds"] = usage.ru_utime + usage.ru_stime
    report["parent_self_peak_rss_bytes"] = usage.ru_maxrss * 1024
    report["timing_scope"] = "Parent values end before RESULT publication; native wall includes startup, graceful EOF, exit and wait4. Cooperative limits are not hard realtime guarantees."
    report["not_claimed"] = ["real law authentication", "shared head solution", "checkpoint tensor binding",
        "checkpoint edit authority", "global stochastic NDU optimum", "model-quality improvement",
        "new blinded evaluation", "cancellation/busy behavior measured by these sequential seven calls"]
    result = record(root, "RESULT.json", report)
    print(json.dumps({"status": report["status"], "result": result, "new_model_forwards": 0}), flush=True)
    return 0 if report["passed"] else 2

if __name__ == "__main__":
    raise SystemExit(main())
