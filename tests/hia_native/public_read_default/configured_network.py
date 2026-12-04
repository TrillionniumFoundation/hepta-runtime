#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise the default public HIA graph against a configured Linux SSH host.

Run with python3 -I -B. The SSH host and files must already exist; the driver
does not create a server, install a remote helper, or enable a worker.
The application gate allows only the SSH proxy executables independently
observed in the comparison. Use --require-direct-ssh to reject those too.
"""
import argparse
import base64
from collections import Counter
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import select
import shlex
import signal
import stat
import subprocess
import sys
import time
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[3]
SSH = "/usr/bin/ssh"
READ_FLAGS = ["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
              "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no"]
WEIGHT_TOOLS = {"weight_profiles", "weight_open", "weight_call", "weight_status",
                "weight_read", "weight_close"}
CATALOG_WIRES = {
    False: (663626, "9197795d3455bce7e5ba223dd00a046f5efb13e4cefee3f8efe149944b5e4891"),
    True: (663658, "299f2f01b8f6846c7076e0e6841d90873df50537cd9fc921d6a75d0bef1b039a"),
}
EXCHANGE_SECONDS = 60
APPLICATION_SECONDS = 180
TRACE_CALLS = "execve,execveat,wait4,connect,clone,clone3,fork,vfork,sendmsg,recvmsg,openat"


class NativeProxy(NamedTuple):
    launcher: Path
    argv: tuple
    input_path: Path
    raw_inventory: bool
    option: str
    command: str
    artifacts: dict


class ProxyCustody(NamedTuple):
    manifest_sha256: str
    capsule: dict
    input_sha256: str


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def sha256_pin(value):
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise argparse.ArgumentTypeError("expected a full lowercase SHA-256 digest")
    return value


def head():
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(ROOT), "rev-parse", "HEAD", "HEAD^{tree}"],
        text=True, timeout=30,
    ).splitlines()


def admit_build(path, expected_commit, expected_manifest_sha=None):
    sys.path.insert(0, str(ROOT / "scripts"))
    from public_nine_build import source_check

    commit, tree = head()
    require(commit == expected_commit, "Runtime commit differs from the requested pin")
    for source in ("native/runtime_mcp_sources.json", "src/mcp/runtime/file_metadata.py",
                   "src/mcp/runtime/binary_file.py"):
        tracked = subprocess.check_output(
            ["git", "--no-replace-objects", "-C", str(ROOT), "show", f"HEAD:{source}"],
            timeout=30,
        )
        require((ROOT / source).read_bytes() == tracked, f"tracked source bytes differ: {source}")
    manifest = path.read_bytes()
    manifest_identity = pin(manifest)
    if expected_manifest_sha is not None:
        require(manifest_identity["sha256"] == expected_manifest_sha,
                "public build manifest SHA-256 differs from the trusted pin")
    build = json.loads(manifest)
    require(build["schema"] == "hepta.runtime.public-task-batch-extract-build.v1"
            and build["status"] == "PASS", "a complete default public build is required")
    require(Path(build["source_root"]).resolve(strict=True) == ROOT
            and build["source_binding"] == source_check(ROOT), "public build source differs")
    require(all(build[key] is False for key in (
        "private_instance_fixture", "private_task_pump_fixture", "private_task_pump_trace",
        "private_publication_trace", "actual_fixture_private_selectors",
    )), "private carrier cannot stand in for the public executable")
    require(build["advertised_catalog_tools_by_presence"]["9"] == 119
            and {"file_info", "binary_read", "read_multiple_files", "weight_profiles"}
            <= set(build["source_registered_tools"]), "public119 source routes differ")
    require(build["elf"] == "runtime-mcp.elf", "unexpected default public executable name")
    elf = path.parent / build["elf"]
    elf_identity = {"bytes": build["elf_bytes"], "sha256": build["elf_sha256"]}
    require(elf.is_file() and not elf.is_symlink() and pin(elf.read_bytes()) == elf_identity,
            "physical default public executable differs")
    return elf, {"commit": commit, "tree": tree, "manifest": manifest_identity,
                 "elf": elf_identity, "binding": build["source_binding"]["manifest_sha256"],
                 "compiler": build["compiler_commit"], "graph": build["runtime_hia_images"]}


def clean_environment():
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    if "SSH_AUTH_SOCK" in os.environ:
        env["SSH_AUTH_SOCK"] = os.environ["SSH_AUTH_SOCK"]
    return env


def traced(folder, name, command, observe_images=False):
    trace = ["/usr/bin/strace", "-ff", "-s", "4096", "-e", f"trace={TRACE_CALLS}",
             "-o", str(folder / f"{name}.trace")]
    if observe_images:
        # Let the parent read the kernel-selected image after exec, before a
        # short-lived proxy can hand off its descriptor and leave /proc.
        trace.extend(["-e", "inject=execve:delay_exit=200ms"])
    return [*trace, *command]


def executable_identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_mode)


class LoadedImages:
    """Read kernel-selected executable inodes for this campaign's tracees."""

    def __init__(self, folder, pins):
        self.folder = folder
        self.expected = {path: (pin, executable_identity(Path(path).stat())) for path, pin in pins.items()}
        self.observed = {}
        self.required = set()
        self.confirmed = False

    def sample(self, tracer_pid):
        for trace in self.folder.glob("runtime.trace.*"):
            pid = int(trace.suffix[1:])
            proc = Path("/proc") / str(pid)
            try:
                image = os.readlink(proc / "exe")
                key = (pid, image)
                if image not in self.expected or key in self.observed:
                    continue
                status = (proc / "status").read_text().splitlines()
                tracer = next((line.split()[1] for line in status if line.startswith("TracerPid:")), None)
                if tracer != str(tracer_pid):
                    continue
                # A traced fork or thread can inherit /proc/PID/exe without
                # executing it. Require the matching exec entry in this PID.
                entry = f'execve("{image}",'
                with trace.open() as calls:
                    if not any(line.startswith(entry) for line in calls):
                        continue
                with (proc / "exe").open("rb") as handle:
                    before = os.fstat(handle.fileno())
                    digest = hashlib.file_digest(handle, "sha256").hexdigest()
                    after = os.fstat(handle.fileno())
                if os.readlink(proc / "exe") != image:
                    continue
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                continue
            expected, expected_identity = self.expected[image]
            actual = {"bytes": before.st_size, "sha256": digest}
            require(stat.S_ISREG(before.st_mode)
                    and executable_identity(before) == executable_identity(after) == expected_identity
                    and actual == expected, f"kernel-selected image differs: PID {pid}: {image}")
            self.observed[key] = {**actual, "pid": pid, "path": image, "tracer_pid": tracer_pid,
                                  "device": before.st_dev, "inode": before.st_ino}

    def confirm(self, required):
        self.required = required
        require(required == self.observed.keys(), "missing or extra loaded executable image receipt")
        self.confirmed = True

    def receipt(self):
        return {"status": "PASS" if self.confirmed else "HOLD",
                "scope": "kernel executable backing file of observed execs, not live memory",
                "required": [{"pid": pid, "path": path} for pid, path in sorted(self.required)],
                "observations": [self.observed[key] for key in sorted(self.observed)]}


def read_oracle(folder, name, target, root, paths):
    # Execute the unchanged original binary reader on the same host as a
    # comparison only. The public candidate never receives these source bytes.
    names = ("file_metadata.py", "binary_file.py")
    source = b"\n".join((ROOT / "src/mcp/runtime" / part).read_bytes() for part in names)
    script = source + b"\n" + b"""
root, *paths = sys.argv[1:]
assert sys.platform == 'linux' and os.uname().machine == 'x86_64'
info = [main({'op':'info', 'root':root, 'path':path}) for path in paths]
chunks = [main({'op':'read', 'root':root, 'path':path, 'offset':0, 'limit':4096,
                'expected_version':row['version']}) for path, row in zip(paths, info)]
assert all(row['metadata']['link_count'] == 1 for row in info)
assert all(row['eof'] for row in chunks)
print(json.dumps({'info':info, 'chunks':chunks}))
"""
    # The original __main__ is its stdio entry; load it under a separate name.
    loader = b"exec(compile(" + repr(script).encode() + b", '<original-read-oracle>', 'exec'), {'__name__':'original_read_oracle'})\n"
    command = traced(folder, name, [
        SSH, *READ_FLAGS, "--", target,
        shlex.join(["/usr/bin/python3", "-I", "-S", "-B", "-", root, *paths]),
    ])
    (folder / f"{name}.command.json").write_bytes(encode(command) + b"\n")
    (folder / f"{name}.stdin").write_bytes(loader)
    with (folder / f"{name}.stdout").open("xb") as stdout, (folder / f"{name}.stderr").open("xb") as stderr:
        try:
            run = subprocess.run(command, input=loader, stdout=stdout, stderr=stderr,
                                 env=clean_environment(), timeout=EXCHANGE_SECONDS)
        except subprocess.TimeoutExpired:
            (folder / f"{name}.exit").write_text("TIMEOUT\n")
            raise
    (folder / f"{name}.exit").write_text(f"{run.returncode}\n")
    require(run.returncode == 0, f"original remote comparator {name} exited {run.returncode}")
    return json.loads((folder / f"{name}.stdout").read_bytes())


def make_config(folder, target, root):
    return {
        "state_dir": str(folder / "state"), "controller_workspace_roots": [str(folder)],
        "hosts": {
            "read-host": {"ssh_target": target, "remote_state_dir": "/var/empty/hepta-public119",
                          "execution_mode": "operator", "allow_execute": False,
                          "allow_write": False, "allowed_read_path_prefixes": [root]},
            # Configure bit 8 only to exercise catalog exposure. No worker
            # body is called and the profile has no live target or credentials.
            "catalog-only": {"ssh_target": "hepta-public119.invalid",
                             "remote_state_dir": "/var/empty/hepta-public119",
                             "allow_execute": True, "allow_write": True,
                             "allowed_read_path_prefixes": ["/var/empty/hepta-public119"],
                             "allowed_write_path_prefixes": ["/var/empty/hepta-public119"]},
        },
        "weight_workers": {"catalog-only": {
            "host": "catalog-only", "python_executable": "/nonexistent/python3",
            "worker_path": "/var/empty/hepta-public119/worker",
            "worker_sha256": "0" * 64, "session_root": "/var/empty/hepta-public119/session",
            "input_roots": ["/var/empty/hepta-public119"], "allowed_providers": ["catalog-only"],
        }},
    }


def admit_proxy_custody(expected_commit, bundle, manifest_sha, input_sha):
    # Use the same receipt and ordinary-file checks as offline staging.
    from hia_native_ssh_proxy_stage import capsule_snapshot

    _, raw = capsule_snapshot(Path(bundle), expected_commit, manifest_sha)
    return ProxyCustody(manifest_sha, pin(raw), input_sha)


def prepare_native_proxy(folder, target, paths, custody=None):
    capsule, source = (Path(arg).resolve(strict=True) for arg in paths[:2])
    require(capsule.is_file() and source.is_file(), "native proxy executable and input must be ordinary files")
    artifacts = {str(path): pin(path.read_bytes()) for path in (capsule, source)}
    if custody is not None:
        require(artifacts[str(capsule)] == custody.capsule and stat.S_IMODE(capsule.stat().st_mode) == 0o500,
                "staged native capsule differs from the verified bundle")
        require(artifacts[str(source)]["sha256"] == custody.input_sha256,
                "native proxy input SHA-256 differs from the trusted pin")
    raw_inventory = len(paths) == 3
    if raw_inventory:
        peer = paths[2]
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", peer), "invalid native inventory peer")
        argv = (str(capsule), "--inventory", str(source), "--peer", peer)
    else:
        argv = (str(capsule), f"--native-typed-plan={source}")
    proxy_command = shlex.join(argv)
    require(proxy_command.isascii() and "%" not in proxy_command and "\n" not in proxy_command,
            "native proxy paths contain an unsupported OpenSSH expansion")
    option = "ProxyCommand=" + proxy_command
    header = folder / "ssh-proxy-launcher.h"
    header.write_text(f"#define QUALIFICATION_ALIAS {json.dumps(target)}\n"
                      f"#define QUALIFICATION_PROXY {json.dumps(option)}\n")
    launcher = folder / "ssh"
    compiler = ["/usr/bin/cc", "-static", "-std=c17", "-O2", "-Wall", "-Wextra", "-Werror",
                "-include", str(header), "-o", str(launcher),
                str(Path(__file__).with_name("ssh_proxy_launcher.c"))]
    commands = {
        "launcher": compiler,
        "effective-original": [SSH, *READ_FLAGS, "-G", "--", target],
        "effective-native": [SSH, "-o", option, *READ_FLAGS, "-G", "--", target],
    }
    outputs = {}
    for label, command in commands.items():
        (folder / f"{label}.command.json").write_bytes(encode(command) + b"\n")
        env = clean_environment()
        if label == "launcher":
            env["TMPDIR"] = str(folder)
        result = subprocess.run(command, capture_output=True, timeout=30, env=env)
        (folder / f"{label}.stdout").write_bytes(result.stdout)
        (folder / f"{label}.stderr").write_bytes(result.stderr)
        (folder / f"{label}.exit").write_text(f"{result.returncode}\n")
        require(result.returncode == 0, f"native proxy qualification preflight failed: {label}")
        outputs[label] = result.stdout.splitlines()
    baseline, selected = outputs["effective-original"], outputs["effective-native"]
    differences = [(before, after) for before, after in zip(baseline, selected, strict=True) if before != after]
    require(len(differences) == 1 and differences[0][0].startswith(b"proxycommand ")
            and differences[0][1] == b"proxycommand " + proxy_command.encode()
            and b"proxyusefdpass yes" in selected, "effective settings changed beyond ProxyCommand")
    artifacts[str(launcher)] = pin(launcher.read_bytes())
    return NativeProxy(launcher, argv, source, raw_inventory, option, proxy_command, artifacts)


@contextmanager
def session(command, folder, report, launcher=None, loaded=None):
    deadline = time.monotonic() + APPLICATION_SECONDS
    buffer = b""
    with (folder / "runtime.stderr").open("xb") as stderr, \
         (folder / "runtime.stdin").open("xb") as stdin_log, \
         (folder / "runtime.stdout").open("xb") as stdout_log:
        env = clean_environment()
        if launcher:
            env["PATH"] = str(launcher.parent) + ":" + env["PATH"]
        process = subprocess.Popen(command, cwd=folder, env=env,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=stderr, start_new_session=True)
        report["tracer_pid"] = process.pid

        def exchange(method, identity=None, params=None):
            nonlocal buffer
            request = {"jsonrpc": "2.0", "method": method}
            if identity is not None:
                request["id"] = identity
            if params is not None:
                request["params"] = params
            wire = encode(request) + b"\n"
            stdin_log.write(wire)
            stdin_log.flush()
            process.stdin.write(wire)
            process.stdin.flush()
            if identity is None:
                return None
            expires = min(time.monotonic() + EXCHANGE_SECONDS, deadline)
            while b"\n" not in buffer:
                if loaded:
                    loaded.sample(process.pid)
                remaining = expires - time.monotonic()
                require(remaining > 0, f"{method} exceeded its public exchange deadline")
                wait = min(remaining, 0.01) if loaded else remaining
                if not select.select([process.stdout], [], [], wait)[0]:
                    continue
                part = os.read(process.stdout.fileno(), 65536)
                require(part, f"unexpected public EOF while awaiting {method}")
                stdout_log.write(part)
                stdout_log.flush()
                buffer += part
            raw, buffer = buffer.split(b"\n", 1)
            response = json.loads(raw)
            require(response.get("id") == identity, f"response identity differs for {method}")
            return raw, response

        try:
            yield exchange
            process.stdin.close()
            code = process.wait(timeout=max(0, min(30, deadline - time.monotonic())))
            tail = process.stdout.read()
            stdout_log.write(tail)
            require(code == 0 and not buffer + tail, "unexpected public EOF result or trailing reply")
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=3)
            report["runtime_returncode"] = process.returncode
            process.stdin.close()
            process.stdout.close()


def catalog(exchange, modern):
    identity = 3 if modern else 2
    metadata = {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                          "io.modelcontextprotocol/clientCapabilities": {}}} if modern else None
    raw, reply = exchange("tools/list", identity, metadata)
    prefix = b'{"jsonrpc":"2.0","id":' + str(identity).encode()
    require(raw.startswith(prefix), "unexpected complete public JSON-RPC prefix")
    suffix = pin(raw[len(prefix):])
    expected_size, expected_sha = CATALOG_WIRES[modern]
    require(suffix == {"bytes": expected_size, "sha256": expected_sha},
            f"complete {'modern' if modern else 'legacy'} public119 catalog differs: {suffix}")
    names = {tool["name"] for tool in reply["result"]["tools"]}
    require(len(names) == 119 and WEIGHT_TOOLS <= names, "weight presence did not expose 119 unique names")
    return suffix


def call(exchange, identity, name, arguments):
    _, reply = exchange("tools/call", identity, {"name": name, "arguments": arguments})
    result = reply.get("result", {})
    require(result.get("isError") is False and len(result.get("content", [])) == 1
            and result["content"][0].get("type") == "text", f"public {name} failed: {reply}")
    return json.loads(result["content"][0]["text"])


def observe_ssh(folder, label, target, expected_count, elf=None, native_proxy=None, loaded=None):
    # Account for every executable. The only additional executables allowed in
    # the candidate are descendants of the actual OpenSSH children and must
    # match the independently observed configured SSH transport.
    traces = {int(path.suffix[1:]): path.read_text() for path in folder.glob(f"{label}.trace.*")}
    successful = {}
    children = {}
    for pid, trace in traces.items():
        successful[pid] = []
        children[pid] = set()
        for line in trace.splitlines():
            if loaded and line.startswith("execve("):
                line = line.rstrip().removesuffix(" (DELAYED)")
            if line.startswith(("execve(", "execveat(")) and line.rstrip().endswith("= 0"):
                match = re.fullmatch(r'(execve\(".*?", \[.*\]), 0x[0-9a-f]+.*\)\s+= 0', line)
                require(match is not None, f"unclassified successful execution in {label}: PID {pid}")
                successful[pid].append(match[1])
            child = re.fullmatch(r"(?:clone3?|fork|vfork)\(.*\)\s+= (\d+)", line)
            if child:
                children[pid].add(int(child[1]))

    def descendants(pid):
        seen = {pid}
        pending = [pid]
        while pending:
            new = children[pending.pop()] - seen
            require(new <= traces.keys(), "a traced child has no raw process record")
            seen.update(new)
            pending.extend(new)
        return seen

    flags = (["-o", native_proxy.option] if native_proxy else []) + READ_FLAGS + ([] if elf else ["--"])
    prefixes = tuple(f'execve("{SSH}", {json.dumps([program, *flags, target])[:-1]}, '
                     for program in ("ssh", SSH))
    ssh_pids = {pid for pid, commands in successful.items()
                if any(command.startswith(prefixes) for command in commands)}
    require(len(ssh_pids) == expected_count, f"{label}: configured OpenSSH execution count differs")
    admitted = set()
    required_images = set()
    if elf:
        runtime = [pid for pid, commands in successful.items()
                   if any(command.startswith(f'execve("{elf}",') for command in commands)]
        require(len(runtime) == 1 and len(successful[runtime[0]]) == 1,
                "expected one default runtime execution")
        require(ssh_pids <= descendants(runtime[0]), "OpenSSH did not descend from the actual runtime")
        admitted.update(runtime)
        required_images.add((runtime[0], str(elf)))

    topology = []
    for ssh in sorted(ssh_pids):
        subtree = descendants(ssh)
        require(not admitted & subtree and len(successful[ssh]) == (2 if native_proxy else 1),
                "configured OpenSSH process ownership overlaps")
        if native_proxy:
            launcher_args = json.dumps(["ssh", *READ_FLAGS, target])[:-1]
            require(successful[ssh][0].startswith(f'execve("{native_proxy.launcher}", {launcher_args}, ')
                    and successful[ssh][1].startswith(prefixes),
                    "private SSH launcher did not exec the real OpenSSH with the pinned proxy")
        admitted.update(subtree)
        require(any(re.search(r"connect\(.*sa_family=AF_INET6?\b", traces[pid]) for pid in subtree)
                and all(traces[pid].rstrip().endswith("+++ exited with 0 +++")
                        for pid in subtree if successful[pid]),
                "configured SSH connection or executable closure not observed")
        proxies = subtree - {ssh}
        if native_proxy:
            native_argv = f'execve("{native_proxy.argv[0]}", {json.dumps(list(native_proxy.argv))}'
            capsules = [pid for pid in proxies if native_argv in successful[pid]]
            require(len(capsules) == 1, "expected one configured native capsule execution per OpenSSH")
            capsule = capsules[0]
            required_images.update(((ssh, str(native_proxy.launcher)), (capsule, native_proxy.argv[0])))
            opening = f'openat(AT_FDCWD, {json.dumps(str(native_proxy.input_path))}, '
            opens = [line for line in traces[capsule].splitlines()
                     if line.startswith(opening) and "O_NOFOLLOW" in line and re.search(r" = \d+$", line)]
            require(len(opens) == 1, "native capsule did not securely open the selected proxy input")
        topology.append({
            "proxy_execs": Counter(command for pid in proxies for command in successful[pid]),
            "proxy_fd_sends": sum(fdpass_count(traces[pid], "sendmsg") for pid in proxies),
            "openssh_fd_receives": fdpass_count(traces[ssh], "recvmsg"),
        })
    require({pid for pid, commands in successful.items() if commands} <= admitted,
            f"{label}: successful execution outside reviewed runtime and OpenSSH custody")
    if loaded:
        loaded.confirm(required_images)
    return topology


def fdpass_count(trace, syscall):
    return sum(line.startswith(syscall + "(") and "SCM_RIGHTS" in line
               and line.rstrip().endswith("= 1") for line in trace.splitlines())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--manifest-sha256", type=sha256_pin,
                        help="bind the public build manifest to a digest from the trusted build receipt")
    parser.add_argument("--runtime-commit", required=True)
    parser.add_argument("--target", required=True, help="existing SSH config alias")
    parser.add_argument("--root", required=True, help="allowed remote Linux read root")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--require-direct-ssh", action="store_true",
                        help="fail if OpenSSH uses any additional configured executable")
    proxies = parser.add_mutually_exclusive_group()
    proxies.add_argument("--native-proxy", nargs=2, type=Path, metavar=("CAPSULE", "TYPED_PLAN"),
                        help="prove a separate Python-free proxy scope using a private SSH argv adapter")
    proxies.add_argument("--native-inventory-proxy", nargs=3, metavar=("CAPSULE", "JSON_INVENTORY", "PEER"),
                         help="give the native proxy unconverted JSON inventory through the private argv adapter")
    parser.add_argument("--native-custody", nargs=3, metavar=("BUNDLE", "MANIFEST_SHA256", "INPUT_SHA256"),
                        help="bind the selected capsule and proxy input to independent build and input pins")
    parser.add_argument("paths", nargs=2, help="two distinct small regular UTF-8 files")
    args = parser.parse_args()
    require(sys.flags.isolated and not sys.flags.optimize and sys.dont_write_bytecode,
            "run in isolated Python with assertions and without cache writes")
    require(re.fullmatch(r"[0-9a-f]{40}", args.runtime_commit), "complete Runtime commit required")
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", args.target), "use an existing SSH config alias")
    proxy_options = args.native_proxy or args.native_inventory_proxy
    require(not (args.require_direct_ssh and proxy_options),
            "configured proxy qualification is not the direct-SSH gate")
    if args.native_custody:
        if not (proxy_options and args.manifest_sha256):
            parser.error("--native-custody requires a native proxy arm and --manifest-sha256")
        bundle, manifest_sha, input_sha = args.native_custody
        try:
            native_custody = (bundle, sha256_pin(manifest_sha), sha256_pin(input_sha))
        except argparse.ArgumentTypeError as error:
            parser.error(str(error))
    else:
        native_custody = None
    root = PurePosixPath(args.root)
    paths = [PurePosixPath(path) for path in args.paths]
    require(root.is_absolute() and root != PurePosixPath("/") and str(root) == args.root
            and len(set(paths)) == 2 and all(root in path.parents and ".." not in path.parts
                and str(path) == raw for path, raw in zip(paths, args.paths, strict=True)),
            "files must be distinct canonical descendants of a non-root configured directory")

    output = args.output.absolute()
    output.mkdir(mode=0o700)
    elapsed_from = time.monotonic()
    report = {"schema": "hepta.runtime.configured-public119-ssh.v1", "status": "FAIL",
              "scope": "public catalog, profile metadata, native remote file reads; no provider call"}
    loaded = None
    try:
        manifest = args.manifest.resolve(strict=True)
        elf, identity = admit_build(manifest, args.runtime_commit, args.manifest_sha256)
        report.update(identity)
        report["public_manifest_custody"] = "PINNED" if args.manifest_sha256 else "LOCAL_ONLY"
        custody = admit_proxy_custody(args.runtime_commit, *native_custody) if native_custody else None
        staged = prepare_native_proxy(output, args.target, proxy_options, custody) if proxy_options else None
        oracle = read_oracle(output, "original-before", args.target, args.root, args.paths)
        reference, = observe_ssh(output, "original-before", args.target, 1)
        config = output / "runtime.json"
        config.write_bytes(encode(make_config(output, args.target, args.root)) + b"\n")
        if staged:
            loaded = LoadedImages(output, {str(elf): identity["elf"],
                                           str(staged.launcher): staged.artifacts[str(staged.launcher)],
                                           staged.argv[0]: staged.artifacts[staged.argv[0]]})
        command = traced(output, "runtime", [str(elf), "--runtime-config", str(config)], bool(loaded))
        (output / "runtime.command.json").write_bytes(encode(command) + b"\n")
        with session(command, output, report, staged.launcher if staged else None, loaded) as exchange:
            _, hello = exchange("initialize", 1, {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "configured-public119-qualifier", "version": "1"},
            })
            require(hello.get("result", {}).get("protocolVersion") == "2025-06-18",
                    "public SDK negotiation differs")
            exchange("notifications/initialized")
            report["legacy_catalog"] = catalog(exchange, False)
            report["modern_catalog"] = catalog(exchange, True)
            profile = call(exchange, 4, "weight_profiles", {})
            require(profile["authority"] == "isolated_experiment_only"
                    and [row["profile"] for row in profile["profiles"]] == ["catalog-only"],
                    "public weight profile metadata differs")
            first = {"host": "read-host", "path": args.paths[0]}
            actual_info = call(exchange, 5, "file_info", first)
            require(actual_info == oracle["info"][0], "native file_info differs from original remote helper")
            actual_chunk = call(exchange, 6, "binary_read", {
                **first, "offset": 0, "limit": 4096, "expected_version": actual_info["version"],
            })
            require(actual_chunk == oracle["chunks"][0], "native binary_read differs from original remote helper")
            multi = call(exchange, 7, "read_multiple_files", {"host": "read-host", "paths": args.paths})
            expected = [(path, chunk["version"], chunk["chunk_sha256"],
                         base64.b64decode(chunk["data_base64"], validate=True).decode())
                        for path, chunk in zip(args.paths, oracle["chunks"], strict=True)]
            actual = [(row["path"], row["version"], row["sha256"], row["text"]) for row in multi["files"]]
            require(actual == expected, "native multi-read bytes, versions or order differ")
        actual = observe_ssh(output, "runtime", args.target, 3, elf, staged, loaded)
        if staged:
            permitted = {f'execve("{shell}", {json.dumps([shell, "-c", "exec " + staged.command])}'
                         for shell in ("/bin/sh", "/usr/bin/sh")}
            native_exec = f'execve("{staged.argv[0]}", {json.dumps(list(staged.argv))}'
            for topology in actual:
                images = topology["proxy_execs"]
                require(sum(images.values()) == 2 and images[native_exec] == 1
                        and sum(images[shell] for shell in permitted) == 1
                        and topology["proxy_fd_sends"] == topology["openssh_fd_receives"] == 1,
                        "unexpected configured-native proxy process or descriptor custody")
            require(all(pin(Path(path).read_bytes()) == expected for path, expected in staged.artifacts.items()),
                    "private launcher, capsule or typed plan changed during qualification")
            report["staged_native_proxy"] = {"status": "PASS", "artifacts": staged.artifacts,
                                             "changed_effective_settings": ["proxycommand"],
                                             "input": "raw_inventory" if staged.raw_inventory else "typed_plan",
                                             "proxy_python_execs": 0, "actual": actual}
            report["native_proxy_custody"] = custody._asdict() if custody else "LOCAL_ONLY"
        else:
            require(all(topology == reference for topology in actual),
                    "native calls used different executables from the independent SSH control")
        require(read_oracle(output, "original-after", args.target, args.root, args.paths) == oracle,
                "remote comparison files changed during qualification")
        require(observe_ssh(output, "original-after", args.target, 1) == [reference],
                "configured SSH executable dependencies changed during qualification")
        require(admit_build(manifest, args.runtime_commit, args.manifest_sha256) == (elf, identity),
                "source or executable changed during qualification")
        proxy = bool(reference["proxy_execs"])
        report.update(native_remote_tool_calls=3, actual_provider_calls=0,
                      observed_runtime_ssh_execs=len(actual),
                      configured_ssh_topology=reference,
                      direct_ssh="HOLD_CONFIGURED_PROXY" if proxy else "PASS")
        require(not (args.require_direct_ssh and proxy),
                "direct-SSH gate: configured transport still launches additional executables")
        report["status"] = "PASS"
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        if loaded:
            report["kernel_loaded_images"] = loaded.receipt()
        report["elapsed_seconds"] = time.monotonic() - elapsed_from
        (output / "RESULT.json").write_bytes(encode(report) + b"\n")


if __name__ == "__main__":
    main()
