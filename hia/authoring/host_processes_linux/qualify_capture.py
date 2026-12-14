#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run the real native capture actor through an isolated actual SSH listener."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import struct
import subprocess
import time
from unittest.mock import patch

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)


def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, out = args.runtime.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, mode=0o700, exist_ok=False)
    retained = root / "authoring/public_service_status_v1/retained_public_fixture"
    assert PIN(retained / "public_fixture.py") == json.loads((retained / "SOURCE.json").read_bytes())["source"]
    spec = importlib.util.spec_from_file_location("host_processes_private_ssh", retained / "public_fixture.py")
    f = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(f)

    class ProcessPrivateSSH(f.PrivateSSH):
        def start(self):
            self.hold = self.folder / "hold-request"
            self.hold_pid = self.folder / "held-command-pids"
            self.force = self.folder / "ssh-environment"
            self.force.write_text("#!/bin/sh\nif test -e " + shlex.quote(str(self.hold)) + "; then\n"
                "  printf '%s\\n' \"$$\" >> " + shlex.quote(str(self.hold_pid)) + "\n"
                "  exec /bin/sleep 30\nfi\nexec /bin/sh -c \"$SSH_ORIGINAL_COMMAND\"\n")
            self.force.chmod(0o700)
            self.private_tmp = self.folder / "remote-tmp"
            self.private_tmp.mkdir(mode=0o700)
            launcher = self.folder / "sshd-namespace.py"
            self.namespace_evidence = self.folder / "sshd-namespace.json"
            self.namespace_evidence.touch(mode=0o600)
            launcher.write_text('''from pathlib import Path
import json,os,subprocess,sys
source=Path(sys.argv[1]);evidence=Path(sys.argv[2]);uid=int(sys.argv[3])
original=sys.argv[4];command=sys.argv[5:]
assert os.geteuid()==0 and uid!=0 and source.is_dir() and not source.is_symlink()
assert source.stat().st_uid==uid
namespace=os.readlink('/proc/self/ns/mnt');assert namespace!=original
subprocess.run(['/usr/bin/mount','--bind',str(source),'/tmp'],check=True)
assert os.stat('/tmp').st_dev==source.stat().st_dev and os.stat('/tmp').st_ino==source.stat().st_ino
evidence.write_text(json.dumps({'namespace':namespace,'original_namespace':original,
    'private_tmp':str(source),'public_tmp_unchanged':True,'argv':command},sort_keys=True)+'\\n')
os.execve(command[0],command,dict(os.environ))
''')
            launcher.chmod(0o600)
            self.environment_installed = False
            original_popen = subprocess.Popen

            def private_daemon(argv, *positional, **keywords):
                if [str(x) for x in argv[:6]] == ["/usr/bin/sudo", "-n", "/usr/sbin/sshd", "-D", "-e", "-f"]:
                    assert len(argv) == 7 and Path(argv[6]) == self.config
                    argv = ["/usr/bin/sudo", "-n", "/usr/bin/unshare", "--mount", "--propagation", "private",
                            "--fork", "/usr/bin/python3", "-I", "-S", "-B", str(launcher), str(self.private_tmp),
                            str(self.namespace_evidence), str(self.user.pw_uid), os.readlink("/proc/self/ns/mnt"),
                            "/usr/sbin/sshd", "-D", "-e", "-f", str(self.config)]
                return original_popen(argv, *positional, **keywords)

            with patch.object(f.subprocess, "Popen", private_daemon):
                super().start()
            assert json.loads(self.namespace_evidence.read_bytes())["private_tmp"] == str(self.private_tmp)

        def run(self, argv, timeout=30):
            if len(argv) > 4 and str(argv[2]) == "/usr/sbin/sshd" and argv[3] == "-t":
                assert not self.environment_installed
                with self.config.open("a") as stream:
                    stream.write("\nForceCommand " + str(self.force) + "\n")
                self.environment_installed = True
            return super().run(argv, timeout)

    build = json.loads((args.build / "BUILD.json").read_bytes())
    executable = args.build / "capture-fixture"
    assert PIN(executable) == build["executable"]
    before = {"executable": PIN(executable), "qualifier": PIN(Path(__file__)),
              "fixture": PIN(retained / "public_fixture.py"), "original": PIN(root / "src/mcp/runtime/process_ops.py")}
    report = dict(schema="hepta.runtime.host-processes-linux.capture-execution.v1", status="RUNNING",
        inputs=before, public_route_qualified=False, production_activated=False,
        isolated_ssh_listener=True, original_uid=True, cases=[], cleanup_errors=[])
    ssh = None
    save(out / "report.json", report)
    try:
        private = out / "private"
        private.mkdir(mode=0o700)
        ssh = ProcessPrivateSSH(private)
        ssh.environment = {"HOME": ssh.user.pw_dir, "USER": ssh.user.pw_name, "LOGNAME": ssh.user.pw_name,
                           "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C", "SHELL": "/bin/sh",
                           "TMPDIR": str(private)}
        ssh.start()
        report["target"] = ssh.target
        report["ssh_before"] = ssh.before

        def request(after=0, limit=1, mode=0):
            target = ssh.target.encode()
            helper = b"HPNQ0001" + Q(after, limit, 0)
            return Q(mode) + b"HPCPQ001" + Q(0, len(target), 32, 20000000000, 0, 0, 0) + target + helper

        def native(label, wire, timeout=30):
            folder = out / label
            folder.mkdir()
            trace = folder / "native-exec.trace"
            argv = ["/usr/bin/strace", "-f", "-qq", "-s", "4096", "-e", "trace=execve,execveat,kill,wait4,waitid",
                    "-o", str(trace), str(executable)]
            started = time.monotonic()
            result = subprocess.run(ssh.command(argv, label), input=wire, capture_output=True,
                                    env=ssh.environment, timeout=timeout)
            elapsed = time.monotonic() - started
            (folder / "request.bin").write_bytes(wire)
            (folder / "stdout.bin").write_bytes(result.stdout)
            (folder / "stderr.bin").write_bytes(result.stderr)
            event = dict(name=label, returncode=result.returncode, elapsed_seconds=elapsed,
                         request=PIN(folder / "request.bin"), stdout=PIN(folder / "stdout.bin"),
                         stderr=PIN(folder / "stderr.bin"), trace=PIN(trace))
            save(folder / "execution.json", event)
            assert result.returncode == 0 and not result.stderr, (label, result.returncode, result.stderr)
            observed = trace.read_text()
            assert '"ssh"' in observed or '"/usr/bin/ssh"' in observed, observed
            assert '"/usr/bin/python' not in observed and '"python' not in observed, observed
            return result.stdout, event

        original = root / "src/mcp/runtime/process_ops.py"
        original_command = "/usr/bin/python3 -c " + shlex.quote(original.read_text())
        reference_argv = ["/usr/bin/ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                          "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no", ssh.target, original_command]
        reference = subprocess.run(ssh.command(reference_argv, "original-reference"),
            input=b'{"op":"list","after_pid":0,"limit":1}', capture_output=True, env=ssh.environment, timeout=25)
        assert reference.returncode == 0, reference.stderr
        (out / "original-response.json").write_bytes(reference.stdout)
        expected = json.loads(reference.stdout)
        raw, event = native("real-helper-success", request())
        header = struct.unpack_from("<8Q", raw)
        assert raw[:8] == b"HPCPR001" and header[1:5] == (0, 0, 0, 0) and header[6:] == (0, 0), header
        assert len(raw) == 64 + header[5]
        value = json.loads(raw[64:])
        value["sampled_at_unix_ms"] = expected["sampled_at_unix_ms"]
        assert value == expected, (value, expected)
        event.update(passed=True, original_stable_process_equal=True, native_result_header=list(header))
        report["cases"].append(event)
        save(out / "report.json", report)
        raw, event = native("real-helper-empty-page", request(0xFFFFFFFF))
        header = struct.unpack_from("<8Q", raw)
        assert header[1:5] == (0, 0, 0, 0) and header[6:] == (0, 0)
        value = json.loads(raw[64:])
        assert value["processes"] == [] and value["has_more"] is False and value["next_after_pid"] == 0xFFFFFFFF
        event["passed"] = True
        report["cases"].append(event)
        ssh.hold.touch(mode=0o600)
        raw, event = native("caller-drop-reap-join", request(mode=1))
        assert raw == b"" and event["elapsed_seconds"] < 10
        assert ssh.hold_pid.exists() and ssh.hold_pid.read_text().strip(), "private remote command did not start"
        event.update(passed=True, remote_blocking_command_observed=True)
        report["cases"].append(event)
        raw, event = native("original-twenty-second-deadline", request(), timeout=30)
        header = struct.unpack_from("<8Q", raw)
        assert raw[:8] == b"HPCPR001" and header[1] == 1 and header[7] == 0, header
        assert 19.5 <= event["elapsed_seconds"] < 28, event
        event.update(passed=True, native_result_header=list(header))
        report["cases"].append(event)
        ssh.hold.unlink()
        assert before == {"executable": PIN(executable), "qualifier": PIN(Path(__file__)),
                          "fixture": PIN(retained / "public_fixture.py"), "original": PIN(original)}
        report["status"] = "NATIVE_CAPTURE_PASS"
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        if ssh is not None:
            report["cleanup_errors"] = ssh.close()
            report["ssh_after"] = ssh.account_configuration()
            report["account_configuration_unchanged"] = report["ssh_after"] == ssh.before
            if not report["cleanup_errors"]:
                for name in ("client_key", "host_key"):
                    (ssh.folder / name).unlink(missing_ok=True)
                report["ephemeral_private_keys_removed"] = True
        if report["cleanup_errors"]:
            report["status"] = "FAIL"
        save(out / "report.json", report)
    assert report["status"] == "NATIVE_CAPTURE_PASS", report
    print(json.dumps(dict(status=report["status"], passed=len(report["cases"]), output=str(out))))


if __name__ == "__main__":
    main()
