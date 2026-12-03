"""Source-only actual fixed-transport receiver controls, shared 300 seconds."""
from pathlib import Path
import argparse
import base64
import hashlib
import importlib.util
import io
import json
import os
import signal
import stat
import sys
import time
import traceback
import unittest

ROOT = Path(__file__).resolve().parents[1]
INDEX_PIN = {"bytes": 130133, "sha256": "609829357cb755d1fb3f9db4e0e98ebdb6e3371d97974ab31b1a7c4d4d58ef99"}
EXPECTED = {
    "scripts/admit_transported_crates.py": {"bytes": 17132, "sha256": "5f1f7792f6bd7436ad4ab9d800e0109b6770a699fcf0b15fdc5205f570a5d1dd"},
    "tests/test_admit_transported_crates.py": {"bytes":14494,"sha256":"b4f8d29f6e6ad7b8c43f5195db921e6a15d22107df40b65c27ef420e90235813"},
    "inputs/original_config.py": {"bytes": 19648, "sha256": "c10d6b7353856a777405127ec66b12ae993172deb1d38e698b98edcbe55e264a"},
    "inputs/original_cache.py": {"bytes": 29637, "sha256": "eb7f10ec89b91933c2808411582491b3179ef966e158ac230c6afc1333213817"},
}
DATA_COMMIT = "3a90ca7ba6b44b43f28890957daff2323584f780"


def need(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def load(name, path, raw, extra=None):
    from types import ModuleType
    module = ModuleType(name)
    module.__file__ = str(path)
    if extra:
        module.__dict__.update(extra)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def bootstrap_read(path, expected):
    """Read the original config before its exact held-dirFD reader is available."""
    path = Path(path)
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW
    fds, parents, leaf = [], [], None
    stamp = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_nlink,
                        s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    try:
        need(path.is_absolute() and ".." not in path.parts, "absolute bootstrap source")
        fds.append(os.open("/", flags | os.O_DIRECTORY))
        for name in path.parts[1:-1]:
            fd = os.open(name, flags | os.O_DIRECTORY, dir_fd=fds[-1])
            st = os.fstat(fd)
            parents.append((fds[-1], name, fd, (st.st_dev, st.st_ino, st.st_mode)))
            fds.append(fd)
        leaf = os.open(path.name, flags, dir_fd=fds[-1])
        before = os.fstat(leaf)
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
             and before.st_nlink == 1 and before.st_size == expected["bytes"],
             "fixed bootstrap source kind/size/owner/links")
        blocks, total = [], 0
        while block := os.read(leaf, 262144):
            total += len(block)
            need(total <= expected["bytes"], "bootstrap grew")
            blocks.append(block)
        raw = b"".join(blocks)
        need(pin(raw) == expected and stamp(os.fstat(leaf)) == stamp(before)
             and stamp(os.stat(path.name, dir_fd=fds[-1], follow_symlinks=False)) == stamp(before),
             "complete bootstrap bytes/leaf changed")
        for parent, name, fd, expected_parent in parents:
            for st in (os.fstat(fd), os.stat(name, dir_fd=parent, follow_symlinks=False)):
                need((st.st_dev, st.st_ino, st.st_mode) == expected_parent, "bootstrap parent changed")
        return raw
    finally:
        if leaf is not None:
            os.close(leaf)
        for fd in reversed(fds):
            os.close(fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--expected-self-sha256", required=True)
    args = parser.parse_args()
    start = time.monotonic()
    end = start + 300
    def remaining():
        left = end - time.monotonic()
        need(left > 0, "source-controls shared 300-second deadline")
        return left
    def alarm(signum, frame):
        raise TimeoutError("source-controls shared 300-second deadline")
    signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(signal.ITIMER_REAL, 300)
    out = Path(args.output)
    need(out.is_absolute() and ".." not in out.parts and not os.path.lexists(out),
         "new absolute owned observation output")
    out.mkdir(mode=0o700)
    report = {"schema": "hia.R5.fixed-transport-receiver-controls.v1", "passed": False,
              "scope": "Source-only fixed archive/FD/publication controls; original ROG cache600/offline30/config1200 still required",
              "work_seconds": 300, "outer_cleanup_seconds": 3, "cargo_or_native_executed": False,
              "configuration_qualified": False, "data_commit": DATA_COMMIT}
    original_sources = {}
    original_bytes = {}
    chunks = []
    log = io.StringIO()
    def write(name, raw):
        target = out / name
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            view = memoryview(raw)
            while view:
                size = os.write(fd, view)
                need(size > 0, "evidence write made no progress")
                view = view[size:]
            os.fsync(fd)
        finally:
            os.close(fd)
        return pin(raw)
    try:
        bootstrap = bootstrap_read(ROOT / "inputs/original_config.py", EXPECTED["inputs/original_config.py"])
        namespace = {"__name__": "fixed_config_bootstrap", "__file__": str(ROOT / "inputs/original_config.py")}
        exec(compile(bootstrap, namespace["__file__"], "exec"), namespace)
        from types import SimpleNamespace
        config = SimpleNamespace(**namespace)
        own_pin, own_raw = config.read_or_snapshot(Path(__file__).resolve(), 1 << 20)
        need(own_pin["sha256"] == args.expected_self_sha256, "actual observer source differs")
        for name, expected in EXPECTED.items():
            p, raw = config.read_or_snapshot(ROOT / name, 1 << 20)
            need(pin(raw) == expected, "full source pin differs: " + name)
            original_sources[name] = p
            original_bytes[name] = raw
        remaining()
        data = Path(args.data)
        index_pin, index_raw = config.read_or_snapshot(data / "index.json", 1 << 20)
        need(pin(index_raw) == INDEX_PIN, "fixed actual custody index differs")
        helper = load("control_transport_helper", ROOT / "scripts/admit_transported_crates.py", original_bytes["scripts/admit_transported_crates.py"])
        index = helper._json(index_raw)
        need(len(index["chunks"]) == 107 and set(index["items"]) == {"locked-crates.tar", "metadata.zip"},
             "fixed whole input inventory")
        bodies = {name: bytearray(value["bytes"]) for name, value in index["items"].items()}
        offsets = {name: 0 for name in bodies}
        for ordinal, row in enumerate(index["chunks"]):
            remaining()
            need(row["ordinal"] == ordinal and row["path"] == "raw/part-%03d.base64" % ordinal
                 and row["offset"] == offsets[row["item"]], "whole chunk order and extent")
            p, carrier = config.read_or_snapshot(data / row["path"], 700 << 10)
            need(pin(carrier) == row["carrier"]
                 and hashlib.sha1(b"blob " + str(len(carrier)).encode() + b"\0" + carrier).hexdigest() == row["git_blob"],
                 "complete original carrier/Git identity")
            raw = base64.b64decode(carrier, validate=True)
            need(base64.b64encode(raw) == carrier and pin(raw) == row["pin"], "complete canonical raw chunk")
            stop = row["offset"] + len(raw)
            need(stop <= len(bodies[row["item"]]), "raw chunk bounds")
            bodies[row["item"]][row["offset"]:stop] = raw
            offsets[row["item"]] = stop
            chunks.append({"path": row["path"], "pin": p})
        receiver_data = out / "receiver-input"
        receiver_data.mkdir(mode=0o700)
        cache_author = load("control_private_writer", ROOT / "inputs/original_cache.py", original_bytes["inputs/original_cache.py"])
        cache_author.CARGO_HOME = out
        cache_author.private_write(receiver_data / "index.json", index_raw, 0o600)
        for name, body in bodies.items():
            remaining()
            need(offsets[name] == len(body) and pin(body) == index["items"][name], "whole transport item bytes")
            cache_author.private_write(receiver_data / name, body, 0o600)
            p, copied = config.read_or_snapshot(receiver_data / name, 130 << 20)
            need(pin(copied) == index["items"][name], "private complete transport copy")
        del bodies
        scratch = out / "private-tests"
        scratch.mkdir(mode=0o700)
        os.environ["TMPDIR"] = str(scratch)
        os.environ["FIXED_CARGO_TRANSPORT_ROOT"] = str(receiver_data)
        os.environ["FIXED_CARGO_TEST_DEADLINE"] = str(end)
        module = load("fixed_transport_controls", ROOT / "tests/test_admit_transported_crates.py",
                      original_bytes["tests/test_admit_transported_crates.py"], {"PINNED_SOURCES": original_bytes})
        ids = []
        class Result(unittest.TextTestResult):
            def startTest(self, test):
                ids.append(test.id())
                super().startTest(test)
        suite = unittest.defaultTestLoader.loadTestsFromModule(module)
        result = unittest.TextTestRunner(stream=log, verbosity=2, resultclass=Result).run(suite)
        report["unittest"] = {"run": result.testsRun, "ids": ids, "failures": len(result.failures),
                              "errors": len(result.errors), "skipped": len(result.skipped)}
        write("tests.stderr", log.getvalue().encode())
        need(result.wasSuccessful() and result.testsRun == 22 and len(set(ids)) == 22
             and not result.skipped, "all 22 actual source controls required")
        report["actual_input_reports"] = module.ACTUAL_REPORTS
        need(set(module.ACTUAL_REPORTS) == {"all_missing", "all_existing"}, "both actual 360 admission paths")
        for name, p in original_sources.items():
            after, raw = config.read_or_snapshot(ROOT / name, 1 << 20)
            need(after == p and pin(raw) == EXPECTED[name], "original source changed after controls")
        for row in chunks:
            remaining()
            p, raw = config.read_or_snapshot(data / row["path"], 700 << 10)
            need(p == row["pin"], "original carrier changed after actual controls")
        p, raw = config.read_or_snapshot(data / "index.json", 1 << 20)
        need(p == index_pin and pin(raw) == INDEX_PIN, "original custody index changed")
        after, after_raw = config.read_or_snapshot(Path(__file__).resolve(), 1 << 20)
        need(after == own_pin and after_raw == own_raw, "complete observer source changed")
        report["complete_source_before_after"] = original_sources
        report["complete_original_carrier_before_after_count"] = len(chunks)
        remaining()
        report["passed"] = True
        report["status"] = "FIXED_TRANSPORT_HELPER_CONTROLS_PASS_NOT_CONFIGURED"
    except BaseException as error:
        report["passed"] = False
        report["status"] = "HOLD"
        report["error"] = {"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()}
        if not (out / "tests.stderr").exists():
            write("tests.stderr", log.getvalue().encode())
    terminal = {}
    try:
        remaining()
        report["elapsed_seconds"] = time.monotonic() - start
        raw_report = json.dumps(report, sort_keys=True, indent=2, allow_nan=False).encode() + b"\n"
        need(len(raw_report) <= 2 << 20, "bounded complete source control report")
        report_pin = write("report.json", raw_report)
        print("CARGO_RECEIVER_CONTROL_REPORT_BASE64 " + base64.b64encode(raw_report).decode(), flush=True)
        remaining()
        terminal = {"passed": report["passed"], "report": report_pin,
                    "elapsed_seconds": time.monotonic() - start, "tests": report.get("unittest")}
        print("CARGO_RECEIVER_CONTROL_TERMINAL " + json.dumps(terminal, sort_keys=True), flush=True)
        remaining()
        if not report["passed"]:
            write("HOLD.json", json.dumps({"passed": False, "late_output": False,
                                          "original_report": report_pin}, sort_keys=True).encode() + b"\n")
            return 1
        return 0
    except BaseException as error:
        signal.setitimer(signal.ITIMER_REAL, 0)
        hold = {"passed": False, "late_output": time.monotonic() >= end,
                "error": {"type": type(error).__name__, "message": str(error)},
                "original_terminal": terminal}
        raw_hold = json.dumps(hold, sort_keys=True, allow_nan=False).encode() + b"\n"
        need(len(raw_hold) <= 65536, "bounded terminal HOLD")
        if not (out / "HOLD.json").exists():
            write("HOLD.json", raw_hold)
        print("CARGO_RECEIVER_CONTROL_HOLD " + raw_hold.decode().strip(), flush=True)
        return 1
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)


if __name__ == "__main__":
    raise SystemExit(main())
