"""One frozen systemd unit using the original bounded pipe helper; no retry."""
from pathlib import Path
import hashlib
import json
import os
import stat
import subprocess
import sys
import time


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def main():
    started = time.monotonic()
    cpu_before = time.process_time()
    need(len(sys.argv) == 3, "protocol path and SHA")
    path = Path(sys.argv[1])
    raw = path.read_bytes()
    need(hashlib.sha256(raw).hexdigest() == sys.argv[2], "protocol SHA")
    p = json.loads(raw)
    need(p.get("scientific_execution_authorized") is True, "prepared-only protocol cannot run")
    root = Path(p["event_root"])
    need(root.resolve(strict=True) == root, "canonical root")
    need(p["unit_name"] == "hepta-" + p["event_key"] + ".service", "unique unit identity")
    need(p["outer_cgroup"]["CPUQuotaPercent"] == 100 and p["outer_cgroup"]["MemoryMax"] == 1073741824
         and p["outer_cgroup"]["RuntimeMax_seconds"] == 280, "fixed unit resources")
    mine = Path(__file__).resolve()
    pins = [x for x in p["pins"] if Path(x["path"]) == mine]
    need(len(pins) == 1, "launcher source pin")
    sealed = Path(p["sealed_official_test"]["path"])
    seal_stat = sealed.lstat()  # Metadata only; no sealed test body read.
    need(stat.S_ISREG(seal_stat.st_mode) and sealed.resolve(strict=True) == sealed,
         "canonical sealed-test metadata")
    for source_path, expected_bytes in [(mine, pins[0]["bytes"]),
                                       (root / "source/bounded_support.py", p["support_identity"]["bytes"])]:
        st = source_path.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_size == expected_bytes
             and (st.st_dev, st.st_ino) != (seal_stat.st_dev, seal_stat.st_ino),
             "launcher/support are regular frozen sources, not sealed-test aliases")
    body = mine.read_bytes()
    need(len(body) == pins[0]["bytes"] and hashlib.sha256(body).hexdigest() == pins[0]["sha256"], "launcher bytes")
    support_bytes = (root / "source/bounded_support.py").read_bytes()
    need({"bytes": len(support_bytes), "sha256": hashlib.sha256(support_bytes).hexdigest()} == p["support_identity"], "support bytes")
    sys.path.insert(0, str(root / "source"))
    import bounded_support as support
    output = root / "launch"
    output.mkdir()
    unit = p["unit_name"]
    argv = ["/usr/bin/systemd-run", "--user", "--quiet", "--wait", "--pipe", "--collect", "--unit=" + unit,
            "-p", "CPUQuota=100%", "-p", "MemoryMax=1073741824", "-p", "RuntimeMaxSec=280s",
            "-p", "KillMode=control-group", "-p", "KillSignal=SIGKILL", "-p", "TimeoutStopSec=5s",
            "-p", "Restart=no", "-p", "Nice=15", "/usr/bin/python3.12", "-I", "-B",
            str(root / "source/replay_owner.py"), str(path), sys.argv[2]]
    env = dict(os.environ)
    env["XDG_RUNTIME_DIR"] = "/run/user/" + str(os.getuid())
    env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + env["XDG_RUNTIME_DIR"] + "/bus"
    outer = dict(p)
    outer["environment"] = env
    outer["driver_wall_seconds"] = 295
    cpu_start = support.cgroup_cpu_usecs()
    record = {"schema": "hcsn.full-replay.outer.v1", "event_key": p["event_key"], "unit": unit,
              "protocol_sha256": sys.argv[2], "argv": argv, "current_uid": os.getuid(), "automatic_retry": False,
              "scope": "one systemd client; model service has a separate one-core/one-GiB cgroup and original 180CPU/270wall owner gates"}
    support.put(output / "INTENT.json", record)
    step = {"argv": argv, "wall_seconds": 295}
    command = {"label": "one_bounded_systemd_service"}
    # Inherited helper uses cargo.* log basenames; this command is systemd-run,
    # not a Cargo invocation. It bounds both streams and preserves failed bytes.
    support.run_command(outer, step, output, command, started, cpu_start)
    record["command"] = command
    good = command.get("exit_code") == 0 and command.get("error") is None and command.get("all_logs_retained") is True
    if not good:
        try:
            killed = subprocess.run(["/usr/bin/systemctl", "--user", "kill", "--kill-whom=all", "--signal=SIGKILL", unit],
                                    env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3, check=False)
            record["own_unit_cleanup_returncode"] = killed.returncode
        except BaseException as error:
            record["own_unit_cleanup_error"] = repr(error)
    record["outer_CPU_seconds"] = time.process_time() - cpu_before
    record["outer_wall_seconds"] = time.monotonic() - started
    record["timing_boundary"] = "outer wrapper through command and cleanup; service CPU separately recorded by owner; final JSON excluded"
    record["h_process_deadline_required_seconds"] = 310
    record["passed"] = good and record["outer_wall_seconds"] < 305
    support.put(output / "TERMINAL.json", record)
    print(json.dumps(record, sort_keys=True, allow_nan=False))
    return 0 if record["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
