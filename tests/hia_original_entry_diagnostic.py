"""Observe one new harmless launch through the original public native roles.

This is a GitHub-hosted diagnostic, not a replay of the retained failed job and
not an MCP qualification. The only workload is the runner's /usr/bin/true. A
declared entry wrapper traces the unmodified native entry and its descendants.
No original job, source, receipt, budget or terminal classification is changed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import shlex
import stat
import struct
import subprocess
import sys
import time
import types
import zipfile

RUNTIME = "0a7727ea05da105dc13269b87c437d8f38c682f3"
HEPTA = "c3796719e1a57028d33ae3de28a67a39c14466d1"
ARTIFACT = (15857842852, 3013470386,
            "63acacaca4ccc34015141e8eaaf940503d960c6c0845ff6d1bfa3cb8b8c81160")
COMMON = (70715, "776672041617fc64198997cad7ff0d269a3cbd694051afc4be31025acdf13dc7",
          "2620cd95b456420af1fc532733b0a12763741351")
OWNER = (17601, "36946082b3345f45ee2b28f1f810a22936d182a586cd0404154dfb01b3bd53a2",
         "6f600ab75894859b9840c0311cc8891a67b6c53a")
ROLE_PREFIX = ("hia-current-rust-native/native/acceptance/default-distribution/omitted/ordinary-depot/"
               "4e02e8f2582607c014b42d2e4582451b0b8ef3fb949ce226e749b3e77a2cb10e/")
ROLES = {
    "hia-job-submit": (858294, "ef58dcbcc54e9830e30f1244cf829f7f5e1cc543e50cbdfb054540c1507927ec"),
    "hia-job-entry": (166035, "a8acb7e0c4c86ba85c19b73e85ad80711a59f011d6da705d19af26492f74c3a7"),
    "hia-job-launch": (600557, "b17454f57893e5dcfada68309251dc95c9c69b1e3d58195231a0652d1aafd86b"),
    "hia-job-supervisor": (443564, "2a5a14a31ada0092ea57030c7605b11541d43ac9facbf88fcb295edc44ae1126"),
    "hia-worker-prepare": (321288, "9f225ac172ca158621efc5bd26ef4e9358bc2920a53925f52cdc447c68404e3d"),
    "hia-job-receipt": (187327, "8e1a74c42f54ebe24dbddc4476e33eb4a11b7e178899142ff1c86754ea4c24d2"),
    "hia-job-observation": (700349, "8b9ac5cad1252078f30101a3cab422779814d3a6e407bacdff609d6307212cef"),
    "hia-job-cancel": (603763, "338c9ffa1f0bf68bba11c3312f9cfe60a355e117dda7e5166afdfaed22686f4f"),
}
FLAGS = (
    "hia_terminal_supervisor", "hia_owner_publication", "hia_workdir_authority",
    "hia_loop_authority", "hia_group_authority", "hia_child_publication",
    "hia_original_child_wait", "hia_native_output_capture", "hia_workload_spawn",
    "hia_supervisor_identity", "hia_owner_lock_admission", "hia_owner_record_encoding",
    "hia_owner_file_lock", "hia_owner_marker_observation", "hia_owner_custody", "hia_native_job_owner",
)
PUBLIC_ENVIRONMENT = ("PATH", "HOME", "LANG", "LC_ALL", "GITHUB_ACTIONS", "RUNNER_ENVIRONMENT",
                      "GITHUB_REPOSITORY", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA", "RUNNER_TEMP")


def require(value, message):
    if not value:
        raise RuntimeError(message)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                       allow_nan=False) + "\n").encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def physical(info):
    return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def complete_file(path, limit=None, *, keep=True):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, "ordinary literal input path required")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and (limit is None or before.st_size <= limit),
                "regular bounded input required")
        chunks, count, sha = [], 0, hashlib.sha256()
        while True:
            block = os.read(fd, 1 << 20)
            if not block:
                break
            count += len(block)
            require(count <= before.st_size, "input grew during complete read")
            sha.update(block)
            if keep:
                chunks.append(block)
        require(count == before.st_size and physical(os.fstat(fd)) == physical(before)
                and physical(path.lstat()) == physical(before), "input changed during complete read")
        return (b"".join(chunks) if keep else None,
                {"bytes": count, "sha256": sha.hexdigest(), "physical": physical(before)})
    finally:
        os.close(fd)


def save(path, raw, mode=0o400):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)
    return {"bytes": len(raw), "sha256": digest(raw)}


def captured(path, expected, name):
    raw, stamp = complete_file(path, 1 << 20)
    git = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    require((len(raw), digest(raw), git) == expected and stat.S_IMODE(stamp["physical"][2]) == 0o644,
            "original executable source identity or mode differs")
    module = types.ModuleType(name)
    module.__file__ = str(Path(path).absolute())
    exec(compile(raw, module.__file__, "exec"), module.__dict__)
    require(complete_file(path, 1 << 20) == (raw, stamp), "source changed during captured import")
    return module, (raw, stamp)


def original_roles(archive, output):
    _, pin = complete_file(archive, ARTIFACT[1], keep=False)
    require((pin["bytes"], pin["sha256"]) == ARTIFACT[1:], "original archive bytes differ")
    output.mkdir(mode=0o700)
    images, inventory = {}, {}
    with zipfile.ZipFile(archive) as zipped:
        names = [item.filename for item in zipped.infolist()]
        require(len(names) == len(set(names)), "duplicate original ZIP member")
        for name, expected in ROLES.items():
            item = zipped.getinfo(ROLE_PREFIX + name)
            mode = item.external_attr >> 16
            require(not item.is_dir() and stat.S_ISREG(mode) and stat.S_IMODE(mode) == 0o500
                    and item.file_size == expected[0], "original role ZIP identity differs")
            raw = zipped.read(item)
            require((len(raw), digest(raw)) == expected, "complete original role bytes differ")
            save(output / name, raw, 0o500)
            images[name] = raw
            _, readback = complete_file(output / name, 1 << 20)
            inventory[name] = {**readback, "original_zip_member": item.filename, "original_crc": item.CRC,
                               "original_zip_mode": mode}
    require(complete_file(archive, ARTIFACT[1], keep=False)[1] == pin,
            "original archive changed during selected extraction")
    return images, inventory, pin


def native_frame(request, images, stdin=b""):
    # This is the exact HIAJSB01 public wire layout used by the native bridge.
    # It carries complete original images; no program is replaced by a stub.
    request = dict(request)
    order = ("hia-worker-prepare", "hia-job-receipt", "hia-job-supervisor", "hia-job-launch")
    request["hia_terminal_publisher"] = dict(zip(("encoder", "writer", "supervisor"),
                                                 (digest(images[n]) for n in order[:3])))
    request["hia_job_launcher_sha256"] = digest(images[order[3]])
    metadata = encoded(request)
    inner = (struct.pack("<8s7Q", b"HIAJSB01", len(metadata), len(stdin),
                         *(len(images[n]) for n in order), 0)
             + metadata + b"".join(images[n] for n in order) + stdin)
    image = images["hia-job-submit"]
    outer = struct.pack("<8s3Q", b"HIAJEX01", 1, len(image), len(inner)) + digest(image).encode()
    return outer + image + inner, request


def request_for(area, entry_wrapper, run_id):
    require(run_id.isascii() and run_id.isdigit() and 1 <= len(run_id) <= 32, "fixed hosted run identity required")
    job = "entry-diag-" + run_id
    identity = digest(encoded({"scope": "original-entry-new-harmless-diagnostic", "run_id": run_id,
                               "runtime": RUNTIME, "hepta": HEPTA, "workload": "/usr/bin/true"}))
    return {"job_id": job, "job_dir": str(area / "state" / "jobs" / job),
            "unit": "hia-entry-diag-" + run_id, "request_fingerprint": identity,
            "request_digest": identity, "executable": "/usr/bin/true", "args": [],
            "cwd": str(area), "allowed_cwd_prefixes": [str(area)], "env": {"LC_ALL": "C.UTF-8"},
            "timeout_seconds": 20, "nice": 0, "cpu_quota_percent": 100,
            "memory_max_bytes": 1073741824, "allow_detached_fallback": False,
            "platform": "linux", "execution_mode": "operator", "allow_job_network": True,
            "hia_job_entry_path": str(entry_wrapper), **dict.fromkeys(FLAGS, True)}


def trace_wrapper(entry, trace):
    # Instrumentation is explicit in the diagnostic request. The actual entry
    # image is still exactly the original complete installed role.
    return ("#!/bin/sh\nexec /usr/bin/timeout --signal=TERM --kill-after=3s 40s "
            "/usr/bin/strace --kill-on-exit -f -qq -ttt -s 160 -yy -o "
            + shlex.quote(str(trace)) + " -- " + shlex.quote(str(entry)) + ' "$@"\n').encode()


def observed_command(argv, output, name, environment, *, stdin=None, timeout=15):
    save(output / (name + ".command.json"), encoded({"argv": argv, "timeout_seconds": timeout,
                                                    "stdin": None if stdin is None else
                                                    {"bytes": len(stdin), "sha256": digest(stdin)}}))
    began = time.monotonic_ns()
    with (output / (name + ".stdout")).open("xb") as stdout, (output / (name + ".stderr")).open("xb") as stderr:
        process = subprocess.Popen(argv, env=environment, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                                   stdout=stdout, stderr=stderr, start_new_session=True)
        timed_out = False
        try:
            process.communicate(input=stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            # Only this command's new, owned process group is signalled.
            import signal
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate(timeout=3)
    out, out_pin = complete_file(output / (name + ".stdout"), 64 << 20)
    err, err_pin = complete_file(output / (name + ".stderr"), 64 << 20)
    row = {"argv": argv, "returncode": process.returncode, "timed_out": timed_out,
           "elapsed_ns": time.monotonic_ns() - began, "stdout": out_pin, "stderr": err_pin}
    save(output / (name + ".result.json"), encoded(row))
    return row, out, err


def metadata_tree(root):
    result = {}
    if not root.exists():
        return result
    require(root.is_dir() and not root.is_symlink(), "ordinary diagnostic state required")
    for directory, subdirs, names in os.walk(root, followlinks=False):
        for name in subdirs:
            require(not (Path(directory) / name).is_symlink(), "linked diagnostic directory")
        for name in names:
            path = Path(directory) / name
            _, record = complete_file(path, 64 << 20, keep=False)
            result[str(path.relative_to(root))] = record
    return result


def child(args):
    require(sys.platform == "linux" and os.geteuid() == 1001
            and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/hepta-runtime",
            "this declared diagnostic requires the original hosted runner identity class")
    common, common_source = captured(args.common, COMMON, "_original_diagnostic_ssh_owner")
    output = args.output.absolute()
    images, inventory, archive_pin = original_roles(args.archive, output / "roles")
    save(output / "ORIGINAL-ROLES.json", encoded(inventory))
    save(output / "ACTUAL-HOST.json", encoded({"uid": os.getuid(), "effective_uid": os.geteuid(),
        "gid": os.getgid(), "user": pwd.getpwuid(os.getuid()).pw_name,
        "uname": list(os.uname()), "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "python_version": sys.version, "python_path": str(Path(sys.executable).resolve()),
        "python_image": complete_file(Path(sys.executable).resolve(), 64 << 20, keep=False)[1],
        "run_id": os.environ["GITHUB_RUN_ID"], "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
        "observer_commit": os.environ.get("GITHUB_SHA"),
        "identity_scope": "a new hosted runner; not the original discarded runner or original job"}))
    _, true_image = complete_file(Path("/usr/bin/true").resolve(), 1 << 20)
    save(output / "WORKLOAD-IMAGE.json", encoded({"declared_argv": ["/usr/bin/true"],
                                               "physical_path": str(Path("/usr/bin/true").resolve()), **true_image}))
    private = output / "private"
    private.mkdir(mode=0o700)
    area = output / "diagnostic"
    area.mkdir(mode=0o700)
    trace = area / "entry.trace"
    wrapper = area / "entry-with-declared-trace"
    save(wrapper, trace_wrapper(output / "roles" / "hia-job-entry", trace), 0o500)
    request = request_for(area, wrapper, os.environ["GITHUB_RUN_ID"])
    payload, metadata = native_frame(request, images)
    save(area / "SUBMISSION.json", encoded(metadata))
    save(area / "SUBMISSION.stdin", payload)
    report = {"schema": "hepta.runtime.original-entry-diagnostic.v1", "runtime": RUNTIME, "hepta": HEPTA,
              "original_artifact": {"id": ARTIFACT[0], **archive_pin}, "original_roles": inventory,
              "original_failed_job_replayed": False, "new_business_mcp_requests": 0,
              "harmless_workload": ["/usr/bin/true"], "traced_entry_wrapper_declared": True,
              "original_job_terminal_reclassified": False, "product_qualification_passed": False,
              "commands": [], "cleanup_errors": [], "error": None}
    ssh = common.DisposableSSH(private, output, common.clean_environment())
    environment = None
    ack = None
    owned_unit_namespace = False
    unit = request["unit"] + ".service"
    try:
        row, help_raw, _ = observed_command(["/usr/bin/strace", "--help"], output, "trace-capability",
                                            common.clean_environment())
        report["commands"].append(row)
        require(row["returncode"] == 0 and b"--kill-on-exit" in help_raw,
                "declared bounded diagnostic tracing is unavailable")
        ssh.start()
        environment = dict(ssh.env)
        environment["XDG_RUNTIME_DIR"] = "/run/user/" + str(os.geteuid())
        environment["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + environment["XDG_RUNTIME_DIR"] + "/bus"
        properties = ["LoadState", "ActiveState", "SubState", "MainPID", "ControlPID", "Result",
                      "ExecMainCode", "ExecMainStatus", "InvocationID", "ControlGroup"]
        show = ["/usr/bin/systemctl", "--user", "show", unit, "--no-pager"]
        show += ["--property=" + ",".join(properties)]
        row, raw, _ = observed_command(show, output, "unit-before", environment)
        report["commands"].append(row)
        require(b"LoadState=not-found\n" in raw, "new diagnostic unit already exists")
        save(area / "UNIT-OWNERSHIP-INTENT.json", encoded({"unit": unit, "run_id": os.environ["GITHUB_RUN_ID"],
                                                          "absent_before_sole_submit": True,
                                                          "job_id": request["job_id"]}))
        owned_unit_namespace = True
        command = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                   "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no", ssh.target,
                   shlex.quote(str(output / "roles" / "hia-job-entry"))]
        row, raw, _ = observed_command(command, output, "native-submit", environment, stdin=payload, timeout=20)
        report["commands"].append(row)
        if row["returncode"] == 0:
            ack = json.loads(raw)
            report["actual_submit_ack"] = ack
        deadline = time.monotonic() + 25
        for index in range(26):
            row, raw, _ = observed_command(show, output, "unit-observation-%02d" % index, environment)
            report["commands"].append(row)
            if b"ActiveState=inactive\n" in raw or b"ActiveState=failed\n" in raw:
                break
            if time.monotonic() >= deadline:
                break
            time.sleep(1)
        row, _, _ = observed_command(["/usr/bin/journalctl", "--user", "--unit", unit,
                                     "--no-pager", "--output=short-monotonic"],
                                    output, "original-systemd-journal", environment)
        report["commands"].append(row)
        report["observed_job_files_before_cleanup"] = metadata_tree(area / "state")
        report["started_json_observed"] = (Path(request["job_dir"]) / "started.json").is_file()
        report["native_exit_witness_observed"] = (Path(request["job_dir"]) / "exit.witness.json").is_file()
        # Presence is not a fabricated terminal authority. Keep the whole raw
        # records for the actual existing terminal reader to assess.
        report["native_outcome_classification"] = "UNASSESSED_RAW_DIAGNOSTIC"
    except BaseException as exc:
        report["error"] = type(exc).__name__ + ": " + str(exc)
    finally:
        if environment is not None and owned_unit_namespace:
            try:
                # This new unit name was frozen before its sole submit. No old
                # or discovered unit is targeted, regardless of submit reply.
                row, _, _ = observed_command(["/usr/bin/systemctl", "--user", "stop", unit],
                                            output, "own-diagnostic-unit-stop", environment)
                report["commands"].append(row)
                row, raw, _ = observed_command(show, output, "unit-after-cleanup", environment)
                report["commands"].append(row)
                report["systemd_unit_quiescence_observed"] = (b"ActiveState=inactive\n" in raw
                                                              and b"MainPID=0\n" in raw)
                if not report["systemd_unit_quiescence_observed"]:
                    report["cleanup_errors"].append("new diagnostic unit quiescence not confirmed")
            except BaseException as exc:
                report["cleanup_errors"].append(type(exc).__name__ + ": " + str(exc))
        try:
            report["cleanup_errors"].extend(ssh.close())
        except BaseException as exc:
            report["cleanup_errors"].append(type(exc).__name__ + ": " + str(exc))
        try:
            report["observed_job_files_after_cleanup"] = metadata_tree(area / "state")
            require(complete_file(args.common, 1 << 20) == common_source, "original SSH helper changed")
            for name, expected in inventory.items():
                require(complete_file(output / "roles" / name, 1 << 20)[1]
                        == {k: expected[k] for k in ("bytes", "sha256", "physical")}, "original role changed")
            require(complete_file(Path("/usr/bin/true").resolve(), 1 << 20)[1] == true_image,
                    "harmless executable changed")
        except BaseException as exc:
            report["cleanup_errors"].append(type(exc).__name__ + ": " + str(exc))
        report["diagnostic_observation_complete"] = report["error"] is None and not report["cleanup_errors"]
        save(output / "DIAGNOSTIC.json", encoded(report))
    return 0 if report["diagnostic_observation_complete"] else 1


def parent(args):
    output = args.output.absolute()
    require(not output.exists(), "new diagnostic output required; existing intents are never replayed")
    output.mkdir(parents=True, mode=0o700)
    owner, owner_source = captured(args.owner, OWNER, "_original_entry_diagnostic_owner")
    _, common_source = captured(args.common, COMMON, "_original_entry_diagnostic_common_preflight")
    source_raw, source_pin = complete_file(Path(__file__).absolute(), 1 << 20)
    environment = {key: os.environ[key] for key in PUBLIC_ENVIRONMENT if key in os.environ}
    command = [sys.executable, "-I", "-B", str(Path(__file__).absolute()),
               "--archive", str(args.archive.absolute()), "--common", str(args.common.absolute()),
               "--owner", str(args.owner.absolute()), "--output", str(output), "--child"]
    intent = {"schema": "hepta.runtime.original-entry-diagnostic-intent.v1", "command": command,
              "source": source_pin, "source_git_blob": hashlib.sha1(b"blob " + str(len(source_raw)).encode()
                                                                     + b"\0" + source_raw).hexdigest(),
              "original_artifact": ARTIFACT, "runtime": RUNTIME, "hepta": HEPTA,
              "declared_cases": ["one_new_traced_harmless_systemd_launch"],
              "qualification_seconds": 120, "cleanup_seconds": 3,
              "observer_commit": os.environ.get("GITHUB_SHA"),
              "original_job_id_for_evidence_only": "1a241b0d8ea-17bd6-1",
              "original_job_replay": False, "product_qualification": False}
    save(output / "INTENT.json", encoded(intent))
    result = owner.run_owned(command, cwd=output, env=environment,
                             stdout_path=output / "observer.stdout", stderr_path=output / "observer.stderr",
                             receipt_path=output / "OWNER.json", qualification_seconds=120, cleanup_seconds=3)
    require(complete_file(args.owner, 1 << 20) == owner_source
            and complete_file(args.common, 1 << 20) == common_source
            and complete_file(Path(__file__).absolute(), 1 << 20) == (source_raw, source_pin),
            "executed diagnostic source changed")
    save(output / "OWNER-READBACK.json", encoded(result))
    print(json.dumps({"diagnostic_owner_status": result["status"], "returncode": result.get("returncode"),
                      "product_qualification_passed": False, "original_job_replayed": False}, sort_keys=True))
    return 0 if result["status"] == "OWNED_PROCESS_COMPLETED" and result.get("returncode") == 0 else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "common", "owner", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--child", action="store_true")
    args = parser.parse_args()
    return child(args) if args.child else parent(args)


if __name__ == "__main__":
    raise SystemExit(main())
