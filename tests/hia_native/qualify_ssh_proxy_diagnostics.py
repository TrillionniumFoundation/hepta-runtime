#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Differential diagnostic and descriptor-custody tests on the same inventory."""
import argparse
import errno
import hashlib
import json
from pathlib import Path
import runpy
import socket
import sys

support = runpy.run_path(str(Path(__file__).with_name("qualify_ssh_proxy_fdpass.py")))
demand = support["demand"]
server = support["server"]
unix_call = support["unix_call"]
run = support["run"]
sha = support["sha"]


def stable_report(report):
    # Readings are taken on separate real sockets. Only their measured timing
    # and locally allocated ephemeral ports may differ.
    def stable_row(row):
        result = dict(row)
        elapsed = result.pop("elapsed_ms")
        demand(type(elapsed) is float and elapsed >= 0, "invalid attempt elapsed measurement")
        if "local_address" in result:
            local = list(result["local_address"])
            demand(type(local[1]) is int and local[1] > 0, "local ephemeral port was not observed")
            local[1] = None
            result["local_address"] = local
        return result

    stable = dict(report)
    elapsed = stable.pop("elapsed_ms")
    demand(type(elapsed) is float and elapsed >= 0, "invalid total elapsed measurement")
    stable["attempts"] = [stable_row(row) for row in stable["attempts"]]
    if stable["selected"]:
        demand(stable["selected"] == report["attempts"][-1], "selected record differed from the winning attempt")
        stable["selected"] = stable_row(stable["selected"])
    return stable


def fixtures(args, work, records):
    def command(label, arm, inventory, peer, flags, socket_fault, completion_delay):
        prefix = ([sys.executable, "-I", "-S", "-B", str(args.original)] if arm == "original"
                  else [str(args.capsule)])
        stem = work / f"{label}-{arm}"
        argv = [support["TRACE"], "--kill-on-exit", "-ff", "-e",
                "trace=connect,getsockopt,sendmsg,recvfrom,recvmsg,execve",
                "-o", str(stem) + ".trace"]
        if socket_fault:
            argv.extend(("-e", f"inject=getsockopt:error={socket_fault}:when=1"))
        if completion_delay:
            argv.extend(("-e", f"inject=getsockopt:delay_exit={completion_delay}:when=1"))
        argv.extend((*prefix, "--inventory", str(inventory), "--peer", peer, *flags))
        return stem, argv

    def pair(label, inventory, peer, flags, statuses=(0, 0), *, tcp=0, rights=0, received=None,
             socket_fault=None, completion_delay=None):
        outputs = {}
        for arm, expected in zip(("original", "native"), statuses, strict=True):
            stem, argv = command(label, arm, inventory, peer, flags, socket_fault, completion_delay)
            if received is None:
                code, stdout = run(argv, stem)
            else:
                code, _ = unix_call(argv, stem, received)
                stdout = b""
            traces = sorted(work.glob(f"{stem.name}.trace.*"))
            demand(traces, f"{stem.name}: no actual syscall traces")
            rows = [line for trace in traces for line in trace.read_text().splitlines()]
            dials = sum(line.startswith("connect(") and "sa_family=AF_INET" in line for line in rows)
            sends = sum(line.startswith("sendmsg(") and "SCM_RIGHTS" in line and line.endswith(" = 1")
                        for line in rows)
            demand((code, dials, sends) == (expected, tcp, rights),
                   f"{stem.name}: exit/TCP/fd-pass {(code, dials, sends)} != {(expected, tcp, rights)}")
            stderr = stem.with_suffix(".stderr").read_bytes()
            records[stem.name] = {"exit": code, "tcp_attempts": dials, "fd_transfers": sends,
                                  "trace_pids": [int(path.suffix[1:]) for path in traces],
                                  "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
                                  "stderr_sha256": hashlib.sha256(stderr).hexdigest()}
            if socket_fault or completion_delay:
                reads = [row for row in rows if row.startswith("getsockopt(") and ", SOL_SOCKET, SO_ERROR, " in row]
                records[stem.name]["so_error_reads"] = reads
            if socket_fault:
                want = 2 if socket_fault == "EINTR" else 1
                demand(len(reads) == want and f"= -1 {socket_fault} " in reads[0] and "(INJECTED)" in reads[0],
                       f"{stem.name}: the intended socket observation was not exercised: {reads}")
                if socket_fault == "EINTR":
                    demand(", SO_ERROR, [0], " in reads[1] and reads[1].endswith(" = 0")
                           and reads[1].split(",", 1)[0] == reads[0].split(",", 1)[0],
                           f"{stem.name}: retry did not observe the same successful TCP socket: {reads}")
            if completion_delay:
                demand(len(reads) == 1 and "SO_ERROR, [0]" in reads[0] and "= 0 (DELAYED)" in reads[0],
                       f"{stem.name}: delayed observation was not a successful connect")
                demand(not any("MSG_PEEK" in row for row in rows),
                       f"{stem.name}: tried peeking after the attempt deadline")
            outputs[arm] = stdout, stderr
        return outputs["original"], outputs["native"]

    def inventory(label, rows):
        path = work / f"{label}.json"
        path.write_text(json.dumps({"version": 1, "total_timeout": 1.0,
                                    "peers": {"fixture": {"endpoints": rows}}}))
        return path

    old, new = pair("installed-show", args.inventory, args.peer, ["--show"])
    demand(old == new and not new[1], "installed --show bytes changed")
    special = inventory("special-ips", [
        {"transport": "wifi", "address": ip, "interface": "lo"} for ip in (
            "::ffff:192.0.2.9", "::192.0.2.1", "2001:db8:0:0:1:0:0:1", "fe80:123::9",
            "::1", "2001:db8:1::", "192.0.2.9")])
    old, new = pair("canonical-show", special, "fixture", ["--show", "--port", "42001"])
    demand(old == new and not new[1], "canonical addresses, ordering or port override bytes changed")
    invalid = work / "duplicate.json"
    invalid.write_bytes(rb'{"version":1,"ignored":{"\ud83d\ude00":true,"' + "😀".encode() + b'":false}}')
    old, new = pair("duplicate-key", invalid, "fixture", ["--show"], (2, 2))
    demand(old == new and not new[0], "duplicate key diagnostic or UTF-8 escaping changed")
    nested = work / "nested-duplicate.json"
    nested.write_bytes(b'{"outer":1,"outer":{"inner":2,"inner":3}}')
    old, new = pair("nested-duplicate-key", nested, "fixture", ["--show"], (2, 2))
    demand(old == new and b"duplicate JSON key: inner" in old[1],
           "outer duplicate was diagnosed before the closed inner object")
    old, new = pair("conflicting-mode", special, "fixture", ["--probe", "--show"], (2, 2))
    demand(not old[0] and not new[0], "conflicting modes produced stdout")
    old, new = pair("non-unix-stdout", special, "fixture", [], (2, 2))
    demand(old == new and not new[0], "fd channel refusal changed")

    good_payload = b"notice\r\nSSH-2.0-Diagnostic_\xff\t\\\"\r\n"
    with server([(0, b"SSH-1.5-rejected\r\n")]) as (bad, _, _), \
         server([(0, good_payload)]) as (good, _, _):
        selected = inventory("ordered-diagnostics", [
            {"transport": "wifi", "address": "127.0.0.1", "port": good},
            {"transport": "ethernet", "address": "127.0.0.1", "port": bad}])
        old, new = pair("probe", selected, "fixture", ["--probe"], tcp=2)
        demand(not old[1] and not new[1], "probe wrote diagnostics to stderr")
        old_report, new_report = stable_report(json.loads(old[0])), stable_report(json.loads(new[0]))
        demand(old_report == new_report, "probe selection diagnostics changed")
        demand(new_report["attempts"][0]["errno"] == 71 and new_report["selected"]["port"] == good
               and new_report["selected"]["ssh_banner"] == 'SSH-2.0-Diagnostic_\\xff\t\\"',
               "probe did not exercise the expected banner/error branches")

        connect = inventory("connect-observation", [{"transport": "wifi", "address": "127.0.0.1", "port": good}])
        for fault, status in (("EINTR", 0), ("EIO", 1)):
            old, new = pair(f"so-error-{fault.lower()}", connect, "fixture", ["--probe"],
                            (status, status), tcp=1, socket_fault=fault)
            report = stable_report(json.loads(new[0]))
            demand(not old[1] and not new[1] and report == stable_report(json.loads(old[0])),
                   f"{fault}: socket observation changed the probe report")
            if fault == "EINTR":
                demand(report["selected"] is not None and report["selected"]["port"] == good,
                       "the interrupted observation did not retain the connected peer")
            else:
                demand(report["selected"] is None and report["attempts"][0]["errno"] == errno.EIO,
                       "a hard I/O error did not terminate the attempt")

        late = inventory("connect-observed-past-deadline", [{"transport": "wifi", "address": "127.0.0.1",
                                                            "port": good, "timeout": 0.12}])
        old, new = pair("expired-before-banner-read", late, "fixture", ["--probe"],
                        (1, 1), tcp=1, completion_delay="240ms")
        report = stable_report(json.loads(new[0]))
        demand(not old[1] and not new[1] and report == stable_report(json.loads(old[0]))
               and report["selected"] is None
               and report["attempts"][0]["error"] == "SSH banner deadline exceeded",
               "an attempt already expired at banner entry must not report a read timeout")

        old, new = pair("verbose", selected, "fixture", ["--verbose"], tcp=2, rights=1, received=good_payload)
        demand(stable_report(json.loads(old[1])) == stable_report(json.loads(new[1])),
               "verbose fd-pass report changed")
        old, new = pair("quiet", selected, "fixture", [], tcp=2, rights=1, received=good_payload)
        demand(old == new == (b"", b""), "successful fallback must be quiet by default")

        refusal = inventory("refused", [{"transport": "ethernet", "address": "127.0.0.1", "port": bad}])
        old, new = pair("probe-no-winner", refusal, "fixture", ["--probe"], (1, 1), tcp=1)
        demand(not old[1] and not new[1] and stable_report(json.loads(old[0])) == stable_report(json.loads(new[0])),
               "failed probe did not preserve the original report or stdout/stderr split")

        warning = inventory("warning", [{"transport": "ethernet", "address": "127.0.0.1",
                                        "port": good, "interface": "hia_missing0", "interface_policy": "best_effort"}])
        old, new = pair("interface-warning", warning, "fixture", [], tcp=1, rights=1, received=good_payload)
        old_report = stable_report(json.loads(old[1]))
        demand(old_report == stable_report(json.loads(new[1]))
               and "interface_warning" in old_report["selected"], "automatic interface-warning report changed")

        required = inventory("required", [{"transport": "ethernet", "address": "127.0.0.1",
                                          "port": good, "interface": "hia_missing0"}])
        old, new = pair("required-interface-refusal", required, "fixture", ["--probe"], (1, 1))
        demand(stable_report(json.loads(old[0])) == stable_report(json.loads(new[0])),
               "required interface refusal report changed")

    for label, payload in (("silent", []), ("partial", [(0, b"SSH-2.0-partial")])):
        with server(payload) as (port, _, _):
            timed = inventory(f"{label}-deadline", [{"transport": "wifi", "address": "127.0.0.1",
                                                     "port": port, "timeout": 0.14}])
            old, new = pair(f"{label}-probe-deadline", timed, "fixture", ["--probe"], (1, 1), tcp=1)
            demand(stable_report(json.loads(old[0])) == stable_report(json.loads(new[0])),
                   f"{label} banner deadline report changed")

    with server([(0, good_payload)], socket.AF_INET6) as (port, _, _):
        ipv6 = inventory("ipv6-loopback", [{"transport": "wifi", "address": "::1", "source": "::1", "port": port}])
        old, new = pair("probe-ipv6", ipv6, "fixture", ["--probe"], tcp=1)
        report = stable_report(json.loads(new[0]))
        demand(report == stable_report(json.loads(old[0])) and len(report["selected"]["remote_address"]) == 4,
               "IPv6 kernel address tuple changed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("capsule", "original", "inventory", "evidence"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--peer", required=True)
    args = parser.parse_args()
    for name in ("capsule", "original", "inventory"):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    demand(sha(args.original) == support["fixture"]["ORIGINAL"], "the frozen original proxy is required")
    work = args.evidence.resolve()
    work.mkdir(mode=0o700)
    result = {"status": "FAIL", "capsule_sha256": sha(args.capsule),
              "original_sha256": sha(args.original), "inventory_sha256": sha(args.inventory), "runs": {}}
    try:
        fixtures(args, work, result["runs"])
        result["status"] = "PASS"
    except Exception as exc:
        result["failure"] = str(exc)
        raise
    finally:
        (work / "RESULT.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"PASS: {len(result['runs'])} actual original/native subprocess records")


if __name__ == "__main__":
    main()
