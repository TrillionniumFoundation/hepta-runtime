#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare a Linux HIA fd-pass capsule with the frozen installed Python proxy."""
import argparse
import array
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import socket
import subprocess
import sys
import threading
import time

# Isolated Python omits the script directory from sys.path.
fixture = runpy.run_path(str(Path(__file__).with_name("test_ssh_proxy_policy.py")))
SSH = "/usr/bin/ssh"
TRACE = "/usr/bin/strace"
SSH_FLAGS = ("-T", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oUpdateHostKeys=no",
             "-oForwardAgent=no", "-oControlMaster=no", "-oControlPath=none", "-oConnectTimeout=8")
BANNER = b"SSH-2.0-Hia_qualification\r\n"


def demand(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def convert_plan(original, inventory, peer, path):
    wire, _, _ = fixture["plan_frame"](original, inventory, peer)
    path.write_bytes(wire)
    return path


def native_command(args, original, inventory, peer, plan):
    if args.raw_native:
        return [str(args.capsule), "--inventory", str(inventory), "--peer", peer]
    return [str(args.capsule), f"--native-typed-plan={convert_plan(original, inventory, peer, plan)}"]


def run(argv, output, env=None):
    output.with_suffix(".argv.json").write_text(json.dumps(argv, indent=2) + "\n")
    with output.with_suffix(".stdout").open("xb") as stdout, output.with_suffix(".stderr").open("xb") as stderr:
        try:
            result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                    timeout=20, env=env)
        except subprocess.TimeoutExpired:
            output.with_suffix(".exit").write_text("TIMEOUT\n")
            raise
    output.with_suffix(".exit").write_text(f"{result.returncode}\n")
    return result.returncode, output.with_suffix(".stdout").read_bytes()


@contextmanager
def server(actions, family=socket.AF_INET):
    """Loopback witness with observable accept and controlled TCP bytes."""
    with socket.socket(family, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1" if family == socket.AF_INET else "::1", 0))
        listener.listen()
        listener.settimeout(0.05)
        accepted = []
        errors = []
        silent = []
        stop = threading.Event()

        def serve():
            while not stop.is_set():
                try:
                    stream, remote = listener.accept()
                except TimeoutError:
                    continue
                accepted.append(remote[0])
                if not actions:
                    silent.append(stream)
                    continue
                with stream:
                    try:
                        for delay, segment in actions:
                            if stop.wait(delay):
                                return
                            stream.sendall(segment)
                    except OSError as exc:
                        errors.append(str(exc))
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            yield listener.getsockname()[1], accepted, errors
        finally:
            stop.set()
            thread.join(timeout=6)
            for stream in silent:
                stream.close()
            demand(not thread.is_alive(), "fixture TCP listener did not terminate")


def peer_row(port, **options):
    return {"address": "127.0.0.1", "port": port, "transport": "ethernet",
            "timeout": 0.8, **options}


def unix_call(argv, stem, received, *, drop=False):
    stem.with_suffix(".argv.json").write_text(json.dumps(argv) + "\n")
    start = time.monotonic()
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with parent, child:
        parent.settimeout(6)
        if drop:
            parent.close()
        with stem.with_suffix(".stderr").open("xb") as stderr:
            process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=child, stderr=stderr)
            child.close()
            stem.with_suffix(".pid").write_text(f"{process.pid}\n")
            try:
                if not drop:
                    byte, ancillary, flags, _ = parent.recvmsg(
                        1, socket.CMSG_SPACE(8 * array.array("i").itemsize), socket.MSG_CMSG_CLOEXEC)
                    descriptors = []
                    for level, kind, data in ancillary:
                        demand((level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS),
                               "unexpected Unix ancillary record")
                        passed = array.array("i")
                        passed.frombytes(data)
                        descriptors.extend(passed)
                    try:
                        demand(not (flags & socket.MSG_CTRUNC), "fd-pass control data truncated")
                        demand((byte, len(descriptors)) == ((b"\0", 1) if received else (b"", 0)),
                               "fd-pass witness differed")
                        if received:
                            demand(not (fcntl.fcntl(descriptors[0], fcntl.F_GETFL) & os.O_NONBLOCK),
                                   "OpenSSH was not given a blocking TCP socket")
                            with socket.socket(fileno=os.dup(descriptors[0])) as tcp:
                                tcp.settimeout(3)
                                data = bytearray()
                                while len(data) < len(received):
                                    chunk = tcp.recv(len(received) - len(data))
                                    if not chunk:
                                        break
                                    data.extend(chunk)
                                stem.with_suffix(".tcp").write_bytes(data)
                                demand(data == received, "peek consumed or changed delivered TCP bytes")
                            demand(parent.recv(1) == b"", "fd-pass channel did not close after one transfer")
                    finally:
                        for fd in descriptors:
                            os.close(fd)
                code = process.wait(timeout=6)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=3)
    elapsed = time.monotonic() - start
    stem.with_suffix(".exit").write_text(f"{code}\n")
    return code, elapsed


def controls(args, original, work):
    def pair(case, endpoints, expected, *, total=2, flags=None, received=b"", drop=False, port=None):
        steps = {}
        for arm in ("original", "native"):
            stem = work / f"{case}-{arm}"
            inventory = stem.with_suffix(".json")
            plan = stem.with_suffix(".plan")
            inventory.write_text(json.dumps({"version": 1, "total_timeout": total,
                                             "peers": {"peer": {"endpoints": endpoints}}}))
            if arm == "original":
                argv = [sys.executable, "-I", "-S", "-B", str(args.original), "--inventory",
                        str(inventory), "--peer", "peer", "--verbose"]
            else:
                argv = native_command(args, original, inventory, "peer", plan)
            if port is not None:
                argv.extend(["--port", str(port)])
            if flags is not None:
                inventory.chmod(flags)
                if plan.exists():
                    plan.chmod(flags)
            code, elapsed = unix_call(argv, stem, received, drop=drop)
            demand(code == expected, f"{case}/{arm} exited {code}, expected {expected}")
            steps[arm] = {"exit": code, "elapsed_seconds": elapsed}
        return steps

    results = {}
    payload = b"prelude\r\n" + BANNER
    with server([(0, b"invalid\nSSH-1.5-wrong\n")]) as (bad, bad_accepts, _), \
         server([(0, b"prelude\r\nSSH-"), (0.04, BANNER[4:])]) as (good, good_accepts, _), \
         server([(0, BANNER)]) as (unused, unused_accepts, _):
        results["ordered_fallback"] = pair(
            "ordered-fallback",
            [peer_row(good, source="127.0.0.2"), peer_row(unused, transport="wifi"),
             peer_row(bad, transport="usb4")], 0, received=payload)
        demand(bad_accepts == ["127.0.0.1"] * 2 and good_accepts == ["127.0.0.2"] * 2
               and unused_accepts == [], "tier order, source address or no-extra-connect witness differs")

    with server([]) as (silent, silent_accepts, _), server([(0, BANNER)]) as (unused, unused_accepts, _):
        results["total_deadline"] = pair("total-deadline",
            [peer_row(silent, timeout=0.6), peer_row(unused, transport="wifi")], 1, total=0.18)
        demand(silent_accepts == ["127.0.0.1"] * 2 and unused_accepts == [],
               "shared total deadline permitted another endpoint")
        for row in results["total_deadline"].values():
            demand(0.16 <= row["elapsed_seconds"] < 1.2, "unexpected wall-clock deadline witness")

    with server([]) as (silent, silent_accepts, _), server([(0, BANNER)]) as (good, good_accepts, _):
        results["attempt_deadline"] = pair("attempt-deadline",
            [peer_row(silent, timeout=0.12), peer_row(good, transport="wifi")], 0, received=BANNER)
        demand(silent_accepts == ["127.0.0.1"] * 2 and good_accepts == ["127.0.0.1"] * 2,
               "per-endpoint deadline prevented eligible fallback")

    with server([(0, BANNER)]) as (port, accepts, _), server([(0, BANNER)]) as (extra, extra_accepts, _):
        results["handoff_failure"] = pair("handoff-failure",
            [peer_row(port), peer_row(extra, transport="wifi")], 2, drop=True)
        demand(accepts == ["127.0.0.1"] * 2 and extra_accepts == [],
               "a failed custody transfer retried an endpoint")
        results["writable_inventory"] = pair("writable-inventory", [peer_row(port)], 2, flags=0o622)
        demand(accepts == ["127.0.0.1"] * 2, "untrusted inventory caused a connection")

    with server([(0, BANNER)], socket.AF_INET6) as (port, accepts, _):
        results["ipv6_best_effort"] = pair("ipv6-best-effort",
            [peer_row(port, address="::1", source="::1", interface="hepta-fixture-no-device",
                      interface_policy="best_effort")], 0, received=BANNER)
        demand(accepts == ["::1"] * 2, "IPv6/source/best-effort fallback differed")
        results["required_interface"] = pair("required-interface",
            [peer_row(port, address="::1", interface="hepta-fixture-no-device")], 1)
        demand(accepts == ["::1"] * 2, "mandatory interface failure caused a connection")

    with server([(0, BANNER)]) as (port, accepts, _):
        inventory = work / "non-unix.json"
        inventory.write_text(json.dumps({"version": 1, "peers": {"peer": {"endpoints": [peer_row(port)]}}}))
        pairs = ([sys.executable, "-I", "-S", "-B", str(args.original), "--inventory",
                  str(inventory), "--peer", "peer"],
                 native_command(args, original, inventory, "peer", work / "non-unix.plan"))
        results["non_unix"] = {}
        for label, argv in zip(("original", "native"), pairs):
            code, out = run(argv, work / f"non-unix-{label}")
            demand((code, out) == (2, b""), f"{label} did not refuse a non-Unix stdout")
            results["non_unix"][label] = {"exit": code}
        demand(not accepts, "non-Unix stdout led to outgoing TCP")
        if args.raw_native:
            symlink = work / "symlink.json"
            symlink.symlink_to(inventory)
            fifo = work / "inventory-fifo"
            os.mkfifo(fifo, 0o600)
            invalid = work / "duplicate-inactive.json"
            raw = inventory.read_bytes()
            invalid.write_bytes(raw.replace(b'"peer"', b'"other":{"a":1,"a":2},"peer"', 1))
            for label, path in (("symlink", symlink), ("fifo", fifo), ("duplicate-inactive", invalid)):
                argv = [str(args.capsule), "--inventory", str(path), "--peer", "peer"]
                code, elapsed = unix_call(argv, work / f"{label}-native", b"")
                demand(code == 2 and not accepts, f"{label}: untrusted inventory reached TCP")
                results[label] = {"native": {"exit": code, "elapsed_seconds": elapsed}}
    if args.raw_native:
        with server([(0, BANNER)]) as (dialed, dialed_accepts, _), \
             server([(0, BANNER)]) as (ignored, ignored_accepts, _):
            results["port_override"] = pair("port-override", [peer_row(ignored)], 0,
                                             received=BANNER, port=dialed)
            demand(dialed_accepts == ["127.0.0.1"] * 2 and not ignored_accepts,
                   "explicit port did not replace the configured port")
    return results


def trace_summary(stem, necessary, forbidden, inventory=None):
    logs = sorted(stem.parent.glob(stem.name + ".trace.*"))
    demand(logs, f"{stem.name}: no physical syscall traces")
    by_pid = {int(log.suffix[1:]): log.read_text().splitlines() for log in logs}
    images = {pid: [match[1] for line in calls if line.endswith(" = 0")
                    and (match := re.match(r'^execve\("([^"]+)"', line))]
              for pid, calls in by_pid.items()}
    ssh_pids = [pid for pid, rows in images.items() if rows == [SSH]]
    proxy_pids = [pid for pid, rows in images.items()
                  if len(rows) == 2 and rows[0] in ("/bin/sh", "/usr/bin/sh") and rows[1] == necessary]
    demand(len(ssh_pids) == len(proxy_pids) == 1 and len(images) == 2
           and all(forbidden not in rows and by_pid[pid][-1] == "+++ exited with 0 +++"
                   for pid, rows in images.items()), f"{stem.name}: unexpected proxy process graph")
    ssh_pid, proxy_pid = ssh_pids[0], proxy_pids[0]
    sends = [row for row in by_pid[proxy_pid] if row.startswith("sendmsg(") and "SCM_RIGHTS" in row]
    receives = [row for row in by_pid[ssh_pid] if row.startswith("recvmsg(") and "SCM_RIGHTS" in row]
    demand(len(sends) == len(receives) == 1 and all(row.endswith(" = 1") for row in sends + receives),
           f"{stem.name}: expected one successful kernel descriptor send and receive")
    destinations = [match[1] for row in by_pid[proxy_pid]
                    if (match := re.match(r"^connect\(\d+, (\{sa_family=AF_INET6?, .*?\}),", row))]
    demand(destinations, f"{stem.name}: TCP destination not observed")
    inventory_opens = []
    if inventory:
        prefix = f"openat(AT_FDCWD, {json.dumps(str(inventory))}, "
        inventory_opens = [row for row in by_pid[proxy_pid] if row.startswith(prefix)
                           and "O_NOFOLLOW" in row and re.search(r" = \d+$", row)]
        demand(len(inventory_opens) == 1, f"{stem.name}: capsule did not open the raw trusted inventory")
    return {"images_by_pid": images, "tcp_destinations": destinations,
            "rights_send": sends, "rights_receive": receives,
            "raw_inventory_opens": inventory_opens,
            "trace_pids": [int(log.suffix[1:]) for log in logs]}


def configured(args, original, work):
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    if "SSH_AUTH_SOCK" in os.environ:
        env["SSH_AUTH_SOCK"] = os.environ["SSH_AUTH_SOCK"]
    native_argv = native_command(args, original, args.inventory, args.peer, work / "configured.plan")
    base = [SSH, *SSH_FLAGS]
    # OpenSSH prefixes the command with its own "exec" in fd-pass mode.
    override = "ProxyCommand=" + shlex.join(native_argv)
    demand("%" not in override, "private artifact path contains an OpenSSH expansion")
    other = [*base, "-o", override]

    def effective(label, command):
        code, output = run([*command, "-G", "--", args.target], work / f"{label}-config", env)
        demand(code == 0, f"{label} ssh -G failed")
        settings, proxy = [], []
        for row in output.decode().splitlines():
            key, _, value = row.partition(" ")
            (proxy if key == "proxycommand" else settings).append(value if key == "proxycommand" else row)
        demand(len(proxy) == 1 and "proxyusefdpass yes" in settings, f"{label}: fd-pass config differs")
        return settings, shlex.split(proxy[0])

    before, installed = effective("original", base)
    after, replacement = effective("native", other)
    demand(before == after and replacement == native_argv,
           "effective OpenSSH settings differ beyond the authorized ProxyCommand")
    demand(len(installed) == 6 and installed[0] == "/usr/bin/python3"
           and installed[2] == "--inventory" and installed[4:] == ["--peer", args.peer],
           "active ProxyCommand is not the admitted frozen profile")
    demand(sha(Path(installed[1])) == sha(args.original) and sha(Path(installed[3])) == sha(args.inventory),
           "active original source/inventory differs from frozen bytes")
    witness = "/usr/bin/uname -sm && /usr/bin/sha256sum -- /etc/os-release"
    reports = {}
    outputs = set()
    for label, command in (("original-before", base), ("native", other), ("original-after", base)):
        stem = work / label
        code, output = run([TRACE, "-ff", "-s", "4096", "-e", "trace=execve,connect,sendmsg,recvmsg,openat",
                            "-o", str(stem) + ".trace", *command, "--", args.target, witness], stem, env)
        demand(code == 0 and re.fullmatch(rb"Linux x86_64\n[0-9a-f]{64}  /etc/os-release\n", output),
               f"{label}: authenticated remote read witness failed ({code})")
        outputs.add(output)
        native = label == "native"
        require_image, forbid_image = (str(args.capsule), installed[0]) if native else (installed[0], str(args.capsule))
        reports[label] = trace_summary(stem, require_image, forbid_image,
                                      args.inventory if native and args.raw_native else None)
        reports[label]["stdout_sha256"] = sha(stem.with_suffix(".stdout"))
    demand(len(outputs) == 1, "authenticated configured SSH output differed")
    demand(reports["original-before"]["tcp_destinations"] == reports["native"]["tcp_destinations"]
           == reports["original-after"]["tcp_destinations"], "configured TCP attempt sequence differed")
    return {"target": args.target, "changed_effective_settings": ["proxycommand"], "arms": reports}


def main():
    args = argparse.ArgumentParser(description=__doc__)
    for name in ("capsule", "original", "inventory", "evidence"):
        args.add_argument(f"--{name}", required=True, type=Path)
    args.add_argument("--peer", required=True)
    args.add_argument("--target", help="run authenticated original/native/original SSH against a configured alias")
    args.add_argument("--raw-native", action="store_true", help="supply original JSON bytes, never a converted plan")
    config = args.parse_args()
    for name in ("capsule", "original", "inventory"):
        setattr(config, name, getattr(config, name).resolve(strict=True))
    demand(sha(config.original) == fixture["ORIGINAL"], "independent original proxy source hash differs")
    work = config.evidence.resolve()
    work.mkdir(mode=0o700)
    report = {"status": "FAIL", "capsule_sha256": sha(config.capsule),
              "original_sha256": sha(config.original), "inventory_sha256": sha(config.inventory),
              "native_input": "raw_inventory" if config.raw_native else "pre_admitted_typed_plan"}
    try:
        original = runpy.run_path(str(config.original))
        report["loopback"] = controls(config, original, work)
        if config.target:
            report["configured"] = configured(config, original, work)
        report["status"] = "PASS"
    except Exception as exc:
        report["failure"] = str(exc)
        raise
    finally:
        (work / "RESULT.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    sys.exit(main())
