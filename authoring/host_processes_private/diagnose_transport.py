#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Reveal an owned loopback SSH failure behind the original capture error.

This is a bounded diagnostic fixture. It does not alter product source, installed
SSH configuration, or the capture error policy. The second invocation executes
the exact decoded native command and stdin against this fixture's own sshd.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import signal
import stat
import subprocess
import time


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("transport-build", "loader", "original-runtime", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--raw-controls-first", action="store_true")
    args = parser.parse_args()
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    build_raw, loader_raw = args.transport_build.read_bytes(), args.loader.read_bytes()
    build = json.loads(build_raw)
    spec = importlib.util.spec_from_file_location("private_process_capture_diagnostic", args.loader)
    module = importlib.util.module_from_spec(spec)
    exec(compile(loader_raw, str(args.loader), "exec"), module.__dict__)
    transport = module.Transport(build)
    preceding = None
    if args.raw_controls_first:
        folder = output / "preceding-raw-controls"
        folder.mkdir()
        preceding = module.raw_capture_controls(transport, folder)
        (output / "preceding-raw-controls.json").write_text(json.dumps(preceding,sort_keys=True,indent=2)+"\n")
    loopback_type, fixture_identity = module.loopback_class(args.original_runtime)
    remote = loopback_type(output)
    hub = None
    try:
        delay = remote.root / "delay-enabled"
        marker = remote.root / "delay-pid"
        force = remote.root / "force-command"
        force.write_text("#!/bin/sh\nset -eu\nif [ -f " + shlex.quote(str(delay)) + " ]; then\n"
            + "  printf '%s\\n' \"$$\" > " + shlex.quote(str(marker)) + "\n"
            + "  /bin/sleep 120 & child=$!\n"
            + "  trap 'kill -TERM \"$child\" 2>/dev/null || :; wait \"$child\" 2>/dev/null || :' EXIT\n"
            + "  trap 'exit 143' HUP INT TERM\n  wait \"$child\"\nelse\n"
            + "  exec /bin/sh -c \"$SSH_ORIGINAL_COMMAND\"\nfi\n")
        force.chmod(0o700)
        with (remote.root / "sshd_config").open("a") as stream:
            stream.write("ForceCommand " + str(force) + "\n")
        subprocess.run([remote.sshd, "-t", "-f", str(remote.root / "sshd_config")],
                       check=True, capture_output=True, timeout=10)
        os.kill(remote.process.pid, signal.SIGHUP)
        time.sleep(.15)
        client = remote.root / "ssh_config"
        client.write_text("Host hia-process-fixture\n  HostName 127.0.0.1\n  Port " + str(remote.port)
            + "\n  User " + remote.user + "\n  IdentityFile " + str(remote.root / "client")
            + "\n  IdentitiesOnly yes\n  UserKnownHostsFile " + str(remote.known_hosts)
            + "\n  GlobalKnownHostsFile /dev/null\n")
        environment = module.script_environment(output / "loopback-client", "exec " + shlex.quote(remote.ssh)
            + " -F " + shlex.quote(str(client)) + " \"$@\"")
        hub = transport.hub(environment)
        capture = hub.request(module.request(after=0, limit=1)).finish()
        context = ctypes.addressof(capture.context)
        command = ctypes.string_at(module.word(context, 88) + 64, module.word(context, 144))
        payload = ctypes.string_at(module.word(context, 120), module.word(context, 136))
        argv, records = module.decode_command(command)
        assert payload == transport.helper_bytes[64:] + capture.raw[-32:]
        env = {}
        for record in records:
            key, value = record.split(b"=", 1)
            assert key not in env
            env[key] = value
        direct = subprocess.run(argv, input=payload, env=env, capture_output=True, timeout=30)
        (output / "direct.stdout").write_bytes(direct.stdout)
        (output / "direct.stderr").write_bytes(direct.stderr)
        (output / "sshd.log").write_bytes((remote.root / "sshd.log").read_bytes())
        mode_rows = []
        for path in (remote.root, *remote.root.parents):
            info = path.stat()
            mode_rows.append(dict(path=str(path),mode=oct(stat.S_IMODE(info.st_mode)),uid=info.st_uid,gid=info.st_gid))
        report = dict(schema="hepta.runtime.host-processes-private.transport-diagnostic.v1",
            native_fields=capture.fields,native_stdout_bytes=len(capture.stdout),native_stderr_bytes=len(capture.stderr),
            direct_exit=direct.returncode,direct_stdout_sha256=sha(direct.stdout),direct_stderr_sha256=sha(direct.stderr),
            direct_stderr=direct.stderr[:8192].decode("utf-8", "replace"),
            sshd_log=(remote.root / "sshd.log").read_bytes()[-8192:].decode("utf-8", "replace"),
            payload_sha256=sha(payload),payload_bytes=len(payload),native_command_sha256=sha(command),
            argv=[value.decode("utf-8", "backslashreplace") for value in argv],
            environment_keys=[key.decode("utf-8", "backslashreplace") for key in env],
            fixture=fixture_identity,directory_modes=mode_rows,owner=hub.settle(),
            preceding_raw_controls=preceding,
            build_sha256=sha(build_raw),loader_sha256=sha(loader_raw),diagnostic_sha256=sha(Path(__file__).read_bytes()),
            product_sources_changed=False,installed_ssh_config_changed=False,key_material_published=False)
        assert args.transport_build.read_bytes()==build_raw and args.loader.read_bytes()==loader_raw
        (output / "RESULT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
        print(json.dumps({key:report[key] for key in ("native_fields","direct_exit","direct_stderr","sshd_log","owner","build_sha256")},sort_keys=True),flush=True)
    finally:
        if (remote.root / "sshd.log").is_file():
            (output / "sshd.log").write_bytes((remote.root / "sshd.log").read_bytes())
        if hub is not None:
            hub.close()
        remote.close()


if __name__ == "__main__":
    main()
