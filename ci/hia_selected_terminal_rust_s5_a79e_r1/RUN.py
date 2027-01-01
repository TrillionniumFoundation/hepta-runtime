#!/usr/bin/env python3
"""Fixed ordinary S5 Rust cloud observation; no ref updates or installed release claims."""
from __future__ import annotations

import argparse
import collections
import difflib
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import shutil
import signal
import stat
import subprocess
import sys
import time
import traceback
import xml.etree.ElementTree as ET
import zipfile

SCHEMA = "hepta.runtime.selected-terminal-rust-observation.v1"
NATIVE_FIELDS = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
                 "st_size", "st_mtime_ns", "st_ctime_ns")
START = time.monotonic()
DEADLINE = START + 9000.0
COMMANDS = []
CLOSURE = []
SOURCE = None
EVIDENCE = None
ENV = None
STORAGE_ROOT = None
MIN_FREE_BYTES = 8 * 1024 ** 3
MIN_OBSERVED_FREE_BYTES = None


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def native(value):
    return {name: getattr(value, name) for name in NATIVE_FIELDS}


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii")
                                     + b"\0" + raw).hexdigest()}


def write_json(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False,
                      allow_nan=False) + "\n").encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return pin(raw)


def regular_bytes(path, *, single_link=True):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and (not single_link or before.st_nlink == 1),
         "expected regular input with the selected link policy: " + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        opened = os.fstat(fd)
        need(native(opened) == native(before), "input changed while opening: " + str(path))
        chunks = []
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        raw = b"".join(chunks)
        need(native(os.fstat(fd)) == native(opened), "input changed while reading: " + str(path))
    finally:
        os.close(fd)
    need(native(path.lstat()) == native(before), "input path changed while reading: " + str(path))
    return raw, native(before)


def safe_relative(name):
    need(type(name) is str and name and "\0" not in name, "invalid relative path")
    value = PurePosixPath(name)
    need(not value.is_absolute() and value.as_posix() == name
         and all(part not in ("", ".", "..", ".git") for part in value.parts),
         "unsafe source path: " + name)
    return value


def inside(root, name):
    rel = safe_relative(name)
    parent = root
    for part in rel.parts[:-1]:
        parent = parent / part
        need(stat.S_ISDIR(parent.lstat().st_mode) and not parent.is_symlink(),
             "non-directory source ancestor: " + str(parent))
    return root.joinpath(*rel.parts)


def left():
    remaining = DEADLINE - time.monotonic()
    need(remaining > 0, "original 150-minute command observation expired")
    return remaining


def command(label, arguments, cwd, *, expected=0):
    left()
    folder = EVIDENCE / "commands" / ("%03d-" % (len(COMMANDS) + 1) + label)
    folder.mkdir(parents=True, exist_ok=False)
    request = {"arguments": list(arguments), "cwd": str(cwd),
               "observation_started_monotonic": time.monotonic(),
               "remaining_original_seconds": left(),
               "environment_projection": {k: ENV[k] for k in (
                   "CARGO_INCREMENTAL", "CARGO_BUILD_JOBS", "CARGO_TARGET_DIR",
                   "HEPTA_HIA_PENDING_VIEW_PROFILE", "HEPTA_HIA_BUILD_CONTRACT_PROFILE",
                   "GIT_OPTIONAL_LOCKS") if k in ENV},
               "home_preserved": ENV.get("HOME") == os.environ.get("HOME"),
               "cleanup_seconds": 3}
    write_json(folder / "REQUEST.json", request)
    started = time.monotonic()
    process = None
    result = {"label": label, "arguments": list(arguments), "cwd": str(cwd),
              "started": False, "timed_out": False, "returncode": None,
              "direct_child_reaped": False, "group_observation": "not_started",
              "cleanup_errors": []}
    with (folder / "STDOUT.bin").open("wb") as stdout, (folder / "STDERR.bin").open("wb") as stderr:
        print(json.dumps({"stage": label, "event": "START"}), flush=True)
        try:
            process = subprocess.Popen(arguments, cwd=cwd, env=ENV, stdin=subprocess.DEVNULL,
                                       stdout=stdout, stderr=stderr, start_new_session=True)
            result.update(started=True, pid=process.pid, process_group=process.pid)
            write_json(folder / "STARTED.json", result)
            try:
                result["returncode"] = guarded_wait(process)
                result["direct_child_reaped"] = True
            except subprocess.TimeoutExpired:
                result["timed_out"] = True
        except BaseException as error:
            result["exception"] = type(error).__name__ + ": " + str(error)
        finally:
            if process is not None:
                cleanup_end = time.monotonic() + min(3.0, max(0.0, DEADLINE - time.monotonic()))
                try:
                    os.killpg(process.pid, 0)
                except ProcessLookupError:
                    result["group_observation"] = "absent"
                except PermissionError as error:
                    result["group_observation"] = "unconfirmed"
                    result["cleanup_errors"].append(str(error))
                else:
                    result["group_observation"] = "present_after_command"
                    if not result["timed_out"]:
                        result["cleanup_errors"].append("command returned with an extant process group")
                    # Never signal a group after its original leader was reaped.
                    if not result["direct_child_reaped"]:
                        try:
                            os.killpg(process.pid, signal.SIGTERM)
                        except ProcessLookupError:
                            pass
                        except PermissionError as error:
                            result["cleanup_errors"].append(str(error))
                        if process.poll() is None:
                            try:
                                process.wait(timeout=max(0.0, cleanup_end - time.monotonic()))
                            except subprocess.TimeoutExpired:
                                try:
                                    os.killpg(process.pid, signal.SIGKILL)
                                except ProcessLookupError:
                                    pass
                                except PermissionError as error:
                                    result["cleanup_errors"].append(str(error))
                        if process.poll() is None:
                            try:
                                process.wait(timeout=max(0.0, cleanup_end - time.monotonic()))
                            except subprocess.TimeoutExpired:
                                result["cleanup_errors"].append("direct child remained unreaped")
                        result["direct_child_reaped"] = process.poll() is not None
                        result["returncode"] = process.poll()
                        try:
                            os.killpg(process.pid, 0)
                        except ProcessLookupError:
                            result["group_observation"] = "absent"
                        except PermissionError as error:
                            result["group_observation"] = "unconfirmed"
                            result["cleanup_errors"].append(str(error))
                        else:
                            result["group_observation"] = "present"
                            result["cleanup_errors"].append("process group remained present")
            stdout.flush()
            stderr.flush()
    result["elapsed_seconds"] = time.monotonic() - started
    result["stdout"] = pin((folder / "STDOUT.bin").read_bytes())
    result["stderr"] = pin((folder / "STDERR.bin").read_bytes())
    result["path"] = str(folder.relative_to(EVIDENCE))
    result["scope"] = "direct child and original command process group; not a business terminal receipt"
    write_json(folder / "RESULT.json", result)
    COMMANDS.append(result)
    write_json(EVIDENCE / "COMMANDS.json", COMMANDS)
    print(json.dumps({"stage": label, "event": "RETURNED", "returncode": result["returncode"],
                      "timed_out": result["timed_out"], "elapsed_seconds": result["elapsed_seconds"],
                      "cleanup_errors": result["cleanup_errors"]}), flush=True)
    if expected is not None:
        need(result["returncode"] == expected and not result["timed_out"]
             and result["direct_child_reaped"] and not result["cleanup_errors"],
             "command failed: " + label)
    return result, folder


def git(label, *args, cwd=None):
    result, folder = command(label, ["git", *args], cwd or SOURCE)
    return (folder / "STDOUT.bin").read_bytes()


def tree_rows(root):
    raw = git("tracked-tree", "ls-tree", "-rz", "--full-tree", "HEAD", cwd=root)
    result = {}
    for entry in raw.split(b"\0"):
        if not entry:
            continue
        head, name = entry.split(b"\t", 1)
        mode, kind, oid = head.decode("ascii").split(" ")
        path = name.decode("utf-8")
        safe_relative(path)
        need(kind == "blob" and mode in ("100644", "100755", "120000"),
             "unsupported tracked input kind: " + path)
        need(path not in result, "duplicate tracked path")
        result[path] = {"mode": mode, "git_blob": oid}
    need(result, "empty tracked source")
    return result


def snapshot(root, inventory):
    rows, observed = {}, {}
    for name in sorted(inventory):
        path = inside(root, name)
        expected = inventory[name]
        info = path.lstat()
        if expected["mode"] == "120000":
            need(stat.S_ISLNK(info.st_mode), "source link kind changed: " + name)
            raw = os.readlink(path).encode("utf-8")
            need(native(path.lstat()) == native(info), "source link changed: " + name)
            phys = native(info)
        else:
            raw, phys = regular_bytes(path)
            need(("100755" if info.st_mode & 0o111 else "100644") == expected["mode"],
                 "source executable mode changed: " + name)
            need(not info.st_mode & 0o022, "writable-by-others source: " + name)
        rows[name] = {"path": name, "mode": expected["mode"], **pin(raw)}
        observed[name] = {"path": name, **phys, **pin(raw)}
    return rows, observed


def logical_tree(rows):
    root = {}
    for name, row in rows.items():
        parts = name.split("/")
        node = root
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        need(parts[-1] not in node, "duplicate logical tree member")
        node[parts[-1]] = (row["mode"], row["git_blob"])
    def digest(node):
        entries = []
        for name, child in node.items():
            encoded = name.encode("utf-8")
            if type(child) is dict:
                mode, oid, order = "40000", digest(child), encoded + b"/"
            else:
                mode, oid = child
                order = encoded
            entries.append((order, mode.encode("ascii") + b" " + encoded + b"\0"
                            + bytes.fromhex(oid)))
        body = b"".join(entry for _, entry in sorted(entries))
        return hashlib.sha1(b"tree " + str(len(body)).encode("ascii") + b"\0" + body).hexdigest()
    return digest(root)


def git_physical(root):
    directory = root / ".git"
    need(stat.S_ISDIR(directory.lstat().st_mode), "source Git directory is not private")
    result = {}
    for parent, dirs, names in os.walk(directory, followlinks=False):
        dirs.sort()
        names.sort()
        for name in dirs:
            path = Path(parent) / name
            need(stat.S_ISDIR(path.lstat().st_mode) and not path.is_symlink(),
                 "unexpected Git directory link")
        for name in names:
            path = Path(parent) / name
            raw, observed = regular_bytes(path)
            result[path.relative_to(directory).as_posix()] = {**observed, **pin(raw)}
    need(result, "empty private Git capture")
    return result


def store_rows(name, rows):
    return write_json(EVIDENCE / name, [rows[path] for path in sorted(rows)])


def packet_check(packet, config):
    need(packet["schema"] == "hepta.runtime.selected-terminal-domain-routing.candidate.v1",
         "candidate schema changed")
    need(packet["source_runtime"]["commit"] == config["source"]["commit"]
         and packet["source_runtime"]["tree"] == config["source"]["tree"],
         "candidate source identity changed")
    need(packet["tests"]["natural_methods"] == config["new_test_methods"],
         "new test inventory changed")
    need([change["path"] for change in packet["changes"]] == config["candidate_paths"],
         "candidate path set or order changed")
    for change in packet["changes"]:
        after = change["after"].encode("utf-8")
        expected = next(row for row in packet["pins"] if row["path"] == change["path"])
        need(all(pin(after)[key] == expected[key] for key in ("bytes", "sha256", "git_blob")),
             "candidate after pin changed")
        if change.get("new_file"):
            need(change.get("before") is None, "new candidate has a before image")
            continue
        value = change["before"].encode("utf-8")
        need(all(pin(value)[key] == change["before_pin"][key]
                 for key in ("bytes", "sha256", "git_blob")), "candidate before pin changed")
        for span in change["spans"]:
            old, new = span["before"].encode("utf-8"), span["after"].encode("utf-8")
            offset = span["offset_utf8"]
            need(pin(value)["sha256"] == span["before_stage_sha256"]
                 and value[offset:offset + len(old)] == old, "candidate forward span changed")
            value = value[:offset] + new + value[offset + len(old):]
            need(pin(value)["sha256"] == span["after_stage_sha256"],
                 "candidate forward stage changed")
        need(value == after, "candidate complete forward image differs")
        for span in reversed(change["spans"]):
            old, new = span["before"].encode("utf-8"), span["after"].encode("utf-8")
            offset = span["offset_utf8"]
            need(value[offset:offset + len(new)] == new, "candidate inverse span changed")
            value = value[:offset] + old + value[offset + len(new):]
        need(value == change["before"].encode("utf-8"), "candidate complete inverse differs")


def capture_tools():
    tools = {}
    for name in ("rustc", "cargo", "rustfmt", "cargo-clippy", "clippy-driver"):
        result, folder = command("resolve-" + name,
            ["rustup", "which", "--toolchain", "1.95.0", name], SOURCE)
        selected = (folder / "STDOUT.bin").read_text().strip()
        path = Path(selected)
        need(path.is_absolute(), "relative Rust tool path")
        resolved = path.resolve(strict=True)
        raw, phys = regular_bytes(resolved, single_link=False)
        tools[name] = {"selected": selected, "resolved": str(resolved), **phys, **pin(raw)}
    for name in ("rustup", "cargo-nextest", "git", "python3", "cc", "ld", "rg", "ssh"):
        selected = shutil.which(name)
        need(selected is not None, "missing required original CI tool: " + name)
        resolved = Path(selected).resolve(strict=True)
        raw, phys = regular_bytes(resolved, single_link=False)
        tools[name] = {"selected": selected, "resolved": str(resolved), **phys, **pin(raw)}
    return tools


def tools_after(before):
    after = {}
    for name, old in before.items():
        resolved = Path(old["selected"]).resolve(strict=True)
        raw, phys = regular_bytes(resolved, single_link=False)
        after[name] = {"selected": old["selected"], "resolved": str(resolved), **phys, **pin(raw)}
    return after


def nextest_configuration(label, evidence):
    path = evidence / ("NEXTEST_" + label + ".toml")
    store = evidence / "nextest"
    body = ('[store]\ndir = ' + json.dumps(str(store)) +
            '\n[profile.default.junit]\npath = ' + json.dumps(label + ".xml") +
            '\nstore-success-output = true\nstore-failure-output = true\n')
    path.write_text(body, encoding="utf-8")
    return path, store / "default" / (label + ".xml")


def parse_discovery(path, config):
    value = json.loads(path.read_bytes())
    suites = value["rust-suites"]
    selected, ignored = [], []
    for binary, suite in sorted(suites.items()):
        for name, case in sorted(suite["testcases"].items()):
            if not any(name.startswith(prefix) for prefix in config["test_prefixes"]):
                need(case["filter-match"]["status"] != "matches",
                     "nextest selected a test outside the declared complete modules")
                continue
            row = {"binary_id": binary, "name": name, "ignored": case["ignored"]}
            if case["ignored"]:
                ignored.append(row)
            else:
                need(case["filter-match"]["status"] == "matches",
                     "declared natural test was filtered: " + name)
                selected.append(row)
    need(selected, "nextest selected no natural tests")
    for prefix in config["test_prefixes"]:
        need(any(row["name"].startswith(prefix) for row in selected),
             "declared natural module discovered no runnable tests: " + prefix)
    new_prefix = "mcp::hia_provider::tests::selected_terminal::"
    expected = {new_prefix + name for name in config["new_test_methods"]}
    actual = [row for row in selected if row["name"].startswith(new_prefix)]
    need({row["name"] for row in actual} == expected
         and not any(row["name"].startswith(new_prefix) for row in ignored),
         "new fifteen natural controls differ or are ignored")
    return {"selected": selected, "original_ignored": ignored,
            "new_test_definitions": len(expected), "new_test_instances": len(actual)}


def parse_junit(path, discovery):
    raw, _ = regular_bytes(path)
    root = ET.fromstring(raw)
    cases, errors, skipped = [], [], []
    for suite in root.iter("testsuite"):
        for case in suite.findall("testcase"):
            item = {"binary_id": suite.attrib.get("name"), "name": case.attrib["name"],
                    "classname": case.attrib.get("classname"), "time": case.attrib.get("time")}
            cases.append(item)
            if case.find("failure") is not None or case.find("error") is not None:
                errors.append(item)
            if case.find("skipped") is not None:
                skipped.append(item)
    actual = collections.Counter((row["classname"], row["name"]) for row in cases)
    expected = collections.Counter((row["binary_id"], row["name"]) for row in discovery["selected"])
    need(actual == expected, "JUnit exact binary/test identities and counts differ from actual discovery")
    return {"testcases": cases, "errors": errors, "skipped": skipped,
            "discovered": len(discovery["selected"]), "completed": len(cases),
            "junit": pin(raw)}


def archive_evidence():
    rows = []
    for path in sorted(EVIDENCE.rglob("*")):
        if path.is_file() and path.name not in ("ORIGINALS.zip", "ARCHIVE.json", "MANIFEST.json"):
            raw, _ = regular_bytes(path)
            rows.append({"path": path.relative_to(EVIDENCE).as_posix(), **pin(raw)})
    write_json(EVIDENCE / "MANIFEST.json", {"schema": SCHEMA + ".originals", "files": rows})
    archive = EVIDENCE / "ORIGINALS.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as output:
        for row in rows:
            output.write(EVIDENCE / row["path"], row["path"])
        output.write(EVIDENCE / "MANIFEST.json", "MANIFEST.json")
    checked = []
    with zipfile.ZipFile(archive, "r") as original:
        need(original.testzip() is None, "originals ZIP CRC failed")
        expected_names = {row["path"] for row in rows} | {"MANIFEST.json"}
        need(len(original.infolist()) == len(expected_names)
             and set(original.namelist()) == expected_names, "originals ZIP closure differs")
        for row in rows:
            current = pin(original.read(row["path"]))
            need(all(current[key] == row[key] for key in current), "originals ZIP member differs")
            checked.append(row["path"])
        need(original.read("MANIFEST.json") == (EVIDENCE / "MANIFEST.json").read_bytes(),
             "originals ZIP manifest differs")
    write_json(EVIDENCE / "ARCHIVE.json", {"archive": pin(archive.read_bytes()),
        "members": len(rows) + 1, "all_members_crc_and_sha_checked": True,
        "checked_originals": checked})


def guarded_wait(process):
    global MIN_OBSERVED_FREE_BYTES
    while True:
        remaining = DEADLINE - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(process.args, 9000.0)
        free = shutil.disk_usage(STORAGE_ROOT).free
        MIN_OBSERVED_FREE_BYTES = free if MIN_OBSERVED_FREE_BYTES is None else min(
            MIN_OBSERVED_FREE_BYTES, free)
        need(free >= MIN_FREE_BYTES, "private Rust observation reached its 8 GiB evidence reserve")
        try:
            return process.wait(timeout=min(2.0, remaining))
        except subprocess.TimeoutExpired:
            pass


def publish_terminal(terminal):
    write_json(EVIDENCE / "TERMINAL.json", terminal)
    print(json.dumps(terminal, sort_keys=True), flush=True)
    # The success boundary follows the actual terminal serialization and output.
    # A late publication remains failed even while its failure record is retained.
    if time.monotonic() >= DEADLINE:
        terminal["status"] = "FAIL"
        terminal["elapsed_seconds"] = time.monotonic() - START
        terminal["closure"].append("original deadline exceeded after terminal publication")
        terminal["terminal_publication_deadline_met"] = False
        write_json(EVIDENCE / "TERMINAL.json", terminal)
        print(json.dumps(terminal, sort_keys=True), flush=True)
        return 1
    return 0 if terminal["status"] == "PASS" else 1


def main():
    global EVIDENCE, SOURCE, ENV, START, DEADLINE, STORAGE_ROOT
    parser = argparse.ArgumentParser()
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--carrier", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--expected-carrier", required=True)
    args = parser.parse_args()
    os.umask(0o022)
    need(not args.work.exists(), "observation root already exists; do not repeat it")
    args.work.mkdir(parents=True)
    EVIDENCE = args.work / "evidence"
    EVIDENCE.mkdir()
    SOURCE = args.work / "source"
    STORAGE_ROOT = args.work
    ENV = dict(os.environ)
    ENV.update({"CARGO_INCREMENTAL": "0", "CARGO_BUILD_JOBS": "1",
                "CARGO_TARGET_DIR": str(args.work / "target"),
                "HEPTA_HIA_PENDING_VIEW_PROFILE": "reference",
                "HEPTA_HIA_BUILD_CONTRACT_PROFILE": "default",
                "GIT_OPTIONAL_LOCKS": "0", "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null", "PYTHONDONTWRITEBYTECODE": "1"})
    report = {"schema": SCHEMA, "status": "FAIL", "scope": "finite ordinary S5 Rust source observation",
              "execution_profile": "ordinary-s5-fixed-rust-cloud-v1",
              "source": None, "carrier": args.expected_carrier,
              "business_worker_qualified": False, "installed_release_qualified": False,
              "original_ci_qualified": False, "ref_updates": 0,
              "host": {"platform": platform.platform(), "machine": platform.machine(),
                       "python": sys.version, "python_executable": sys.executable},
              "feature_modes": {}, "closure": CLOSURE}
    baseline_git = None
    baseline_tools = None
    final_rows = None
    final_physical = None
    final_status = None
    inventory = None
    bundle_before = None
    original_source = None
    try:
        need(sys.platform == "linux" and platform.machine() == "x86_64",
             "this exact CI profile requires Linux x86_64")
        config_raw, _ = regular_bytes(args.bundle / "INPUT.json")
        config = json.loads(config_raw)
        need(config["schema"] == "hepta.runtime.selected-terminal-rust-observation.ordinary-s5.v1.input"
             and config["ready"] is True
             and config["execution_profile"] == "ordinary-s5-fixed-rust-cloud-v1",
             "unbound ordinary S5 cloud input refused")
        need(config["storage_policy"] == {"initial_free_required": 32 * 1024 ** 3,
                                         "minimum_free_reserved": MIN_FREE_BYTES},
             "original source/build/evidence storage limits changed")
        need(shutil.disk_usage(STORAGE_ROOT).free >= 32 * 1024 ** 3,
             "32 GiB free source/build/evidence admission missing")
        report["storage_policy"] = dict(config["storage_policy"])
        need(config["job_timeout_minutes"] == 150 and config["rust_toolchain"] == "1.95.0"
             and config["nextest_version"] == "0.9.137", "original CI tool/budget changed")
        need(config["feature_modes"] == ["all-features", "no-default-features"]
             and len(config["new_test_methods"]) == 15
             and len(set(config["new_test_methods"])) == 15,
             "original feature modes or complete new method set changed")
        for name in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER",
                     "RUSTC_WORKSPACE_WRAPPER", "NEXTEST_PROFILE"):
            need(not ENV.get(name), "unexpected compile/test selection in " + name)

        packet_raw, _ = regular_bytes(args.bundle / "CANDIDATE.json")
        need(pin(packet_raw) == config["candidate_packet"], "candidate packet pin changed")
        packet = json.loads(packet_raw)
        packet_check(packet, {**config, "source": config["candidate_source"]})
        bundle_before = {}
        for path in sorted(args.bundle.iterdir()):
            raw, observed = regular_bytes(path)
            bundle_before[path.name] = {**pin(raw), **observed}
        write_json(EVIDENCE / "CARRIER_BEFORE.json", bundle_before)
        (EVIDENCE / "INPUT.json").write_bytes(config_raw)
        (EVIDENCE / "CANDIDATE.json").write_bytes(packet_raw)
        report["source"] = config["source"]
        actual_carrier = git("carrier-head", "rev-parse", "HEAD", cwd=args.carrier).decode().strip()
        need(actual_carrier == args.expected_carrier, "carrier HEAD differs from actual push")
        command("clone-source", ["git", "clone", "--no-local", "--no-hardlinks",
                                "--no-checkout", str(args.carrier), str(SOURCE)], args.work)
        git("checkout-source", "checkout", "--detach", config["source"]["commit"])
        raw_commit = git("source-raw-commit", "cat-file", "commit", config["source"]["commit"])
        (EVIDENCE / "BASE_COMMIT.raw").write_bytes(raw_commit)
        commit_id = hashlib.sha1(b"commit " + str(len(raw_commit)).encode() + b"\0" + raw_commit).hexdigest()
        tree = git("source-tree", "rev-parse", "HEAD^{tree}").decode().strip()
        parents = [line.split(b" ", 1)[1].decode("ascii") for line in
                   raw_commit.split(b"\n\n", 1)[0].splitlines() if line.startswith(b"parent ")]
        need(commit_id == config["source"]["commit"] and tree == config["source"]["tree"]
             and parents == config["source"]["parents"]
             and pin(raw_commit) == config["source"]["raw_commit"],
             "actual ordinary S5 raw Git identity changed")
        git("source-fsck", "fsck", "--full", "--strict")
        need(git("source-clean", "status", "--porcelain=v1", "--untracked-files=all") == b"",
             "base source is not clean")
        inventory = tree_rows(SOURCE)
        original_source, original_physical = snapshot(SOURCE, inventory)
        need(logical_tree(original_source) == tree
             and len(original_source) == config["source"]["files"]
             and sum(row["bytes"] for row in original_source.values()) == config["source"]["bytes"],
             "full baseline bytes do not make ordinary S5 tree")
        for expected in config["source"]["changed_leaves"]:
            actual = original_source[expected["path"]]
            need(all(actual[key] == expected[key]
                     for key in ("path", "mode", "bytes", "sha256", "git_blob")),
                 "published ordinary S5 leaf changed: " + expected["path"])
        for key, path in (("ci", ".github/workflows/ci.yml"),
                          ("release", ".github/workflows/release.yml"),
                          ("agents", "AGENTS.md"),
                          ("release_requirements", ".agents/release.md")):
            policy = config["original_policy"][key]
            need(all(original_source[path][field] == policy[field]
                     for field in ("bytes", "sha256", "git_blob")),
                 "original source policy changed: " + path)

        store_rows("BASE_SOURCE_ROWS.json", original_source)
        write_json(EVIDENCE / "BASE_SOURCE_PHYSICAL.json", original_physical)
        baseline_git = git_physical(SOURCE)
        write_json(EVIDENCE / "GIT_BEFORE.json", baseline_git)
        candidate_rows, candidate_physical = snapshot(SOURCE, inventory)
        need(candidate_rows == original_source and candidate_physical == original_physical,
             "ordinary S5 source changed before tool admission")
        report["historical_candidate_source"] = config["candidate_source"]
        report["historical_candidate_applied"] = False
        store_rows("CANDIDATE_INPUT_ROWS.json", candidate_rows)
        write_json(EVIDENCE / "CANDIDATE_INPUT_PHYSICAL.json", candidate_physical)
        report["candidate_input_tree"] = logical_tree(candidate_rows)
        report["base_source_files"] = len(original_source)
        report["candidate_source_files"] = len(candidate_rows)
        command("install-rust", ["rustup", "toolchain", "install", "1.95.0", "--profile", "minimal"], SOURCE)
        command("install-components", ["rustup", "component", "add", "rustfmt", "clippy",
                                      "--toolchain", "1.95.0"], SOURCE)
        command("install-nextest", ["cargo", "+1.95.0", "install", "--locked",
                                   "--version", "=0.9.137", "cargo-nextest"], SOURCE)
        command("apt-update", ["sudo", "apt-get", "update"], SOURCE)
        command("original-integration-tools", ["sudo", "apt-get", "install", "--no-install-recommends",
                                               "-y", "ripgrep", "python3-jsonschema"], SOURCE)
        for label, argv, prefix in (
            ("rust-version", ["rustc", "+1.95.0", "--version", "--verbose"], "rustc 1.95.0 "),
            ("cargo-version", ["cargo", "+1.95.0", "--version", "--verbose"], "cargo 1.95.0 "),
            ("nextest-version", ["cargo", "+1.95.0", "nextest", "--version"], "cargo-nextest 0.9.137 ")):
            _, folder = command(label, argv, SOURCE)
            need((folder / "STDOUT.bin").read_text().split()[:2] == prefix.split(),
                 "actual pinned tool version differs: " + label)
        baseline_tools = capture_tools()
        write_json(EVIDENCE / "TOOLS_BEFORE.json", baseline_tools)
        before_format = {name: inside(SOURCE, name).read_bytes()
                         for name in inventory if name.endswith(".rs")}
        format_result, _ = command("format-real-candidate",
                                   ["cargo", "+1.95.0", "fmt", "--all"], SOURCE, expected=None)
        formatted_rows, formatted_physical = snapshot(SOURCE, inventory)
        format_changes = []
        diff_parts = []
        for name in sorted(inventory):
            if candidate_rows[name] == formatted_rows[name]:
                continue
            need(name.endswith(".rs"), "rustfmt changed a non-Rust input: " + name)
            before, after = before_format[name], regular_bytes(inside(SOURCE, name))[0]
            for directory, body in (("format-before", before), ("format-after", after)):
                saved = EVIDENCE / directory / name
                saved.parent.mkdir(parents=True, exist_ok=True)
                saved.write_bytes(body)
            format_changes.append({"path": name, "before": pin(before), "after": pin(after)})
            diff_parts.extend(difflib.unified_diff(
                before.decode("utf-8").splitlines(keepends=True),
                after.decode("utf-8").splitlines(keepends=True),
                fromfile="before-format/" + name, tofile="after-format/" + name))
        write_json(EVIDENCE / "FORMAT_CHANGES.json", format_changes)
        (EVIDENCE / "FORMAT.patch").write_text("".join(diff_parts), encoding="utf-8")
        store_rows("FORMATTED_SOURCE_ROWS.json", formatted_rows)
        write_json(EVIDENCE / "FORMATTED_SOURCE_PHYSICAL.json", formatted_physical)
        final_rows, final_physical = formatted_rows, formatted_physical
        report["formatted_source_tree"] = logical_tree(final_rows)
        report["format_changed_paths"] = [row["path"] for row in format_changes]
        need(formatted_rows == candidate_rows and formatted_physical == candidate_physical,
             "ordinary S5 rustfmt changed the published complete source")
        final_status = git("formatted-source-status", "status", "--porcelain=v1",
                           "--untracked-files=all", "-z")
        (EVIDENCE / "FORMATTED_STATUS.bin").write_bytes(final_status)
        need(final_status == b"", "ordinary S5 source is not clean after actual formatter")
        need(format_result["returncode"] == 0 and not format_result["timed_out"]
             and not format_result["cleanup_errors"], "original rustfmt command failed")
        command("format-check", ["cargo", "+1.95.0", "fmt", "--all", "--", "--check"], SOURCE)
        for mode in config["feature_modes"]:
            command("check-" + mode, ["cargo", "+1.95.0", "check", "--locked",
                    "--all-targets", "--" + mode], SOURCE)
        for mode in config["feature_modes"]:
            command("clippy-" + mode, ["cargo", "+1.95.0", "clippy", "--locked",
                    "--all-targets", "--" + mode, "--", "-D", "warnings"], SOURCE)
        filter_expression = " | ".join("test(/^" + prefix + "/)" for prefix in config["test_prefixes"])
        for mode in config["feature_modes"]:
            config_path, junit_path = nextest_configuration(mode, EVIDENCE)
            base = ["cargo", "+1.95.0", "nextest"]
            options = ["--locked", "--all-targets", "--" + mode,
                       "--config-file", str(config_path), "-E", filter_expression]
            _, listed = command("discover-" + mode,
                                base + ["list", "--message-format", "json", *options], SOURCE)
            discovery = parse_discovery(listed / "STDOUT.bin", config)
            write_json(EVIDENCE / ("DISCOVERED_" + mode + ".json"), discovery)
            need(not junit_path.exists(), "stale JUnit report")
            result, _ = command("tests-" + mode,
                                base + ["run", *options, "--test-threads", "1",
                                        "--retries", "0", "--no-fail-fast"], SOURCE, expected=None)
            mode_report = {"command": result, "discovery": discovery, "status": "FAIL"}
            report["feature_modes"][mode] = mode_report
            if junit_path.is_file():
                mode_report["actual"] = parse_junit(junit_path, discovery)
            need(result["returncode"] == 0 and not result["timed_out"]
                 and not result["cleanup_errors"] and "actual" in mode_report
                 and not mode_report["actual"]["errors"] and not mode_report["actual"]["skipped"],
                 "natural Rust tests failed: " + mode)
            mode_report["status"] = "PASS"
            current_rows, current_physical = snapshot(SOURCE, inventory)
            need(current_rows == final_rows and current_physical == final_physical,
                 "source changed during natural tests: " + mode)
            write_json(EVIDENCE / ("RESULT_" + mode + ".json"), mode_report)
        report["status"] = "PASS"
    except BaseException as error:
        report["failure"] = type(error).__name__ + ": " + str(error)
        (EVIDENCE / "TRACEBACK.txt").write_text(traceback.format_exc(), encoding="utf-8")
        print(json.dumps({"event": "FAIL", "reason": report["failure"]}), flush=True)
    finally:
        if SOURCE.exists() and inventory is not None:
            try:
                after_rows, after_physical = snapshot(SOURCE, inventory)
                store_rows("FINAL_SOURCE_ROWS.json", after_rows)
                write_json(EVIDENCE / "FINAL_SOURCE_PHYSICAL.json", after_physical)
                report["final_source_tree"] = logical_tree(after_rows)
                report["final_source_files"] = len(after_rows)
                report["final_source_bytes"] = sum(row["bytes"] for row in after_rows.values())
                if final_rows is not None:
                    need(after_rows == final_rows and after_physical == final_physical,
                         "final complete source/physical closure differs from formatted test input")
                    after_status = git("final-source-status", "status", "--porcelain=v1",
                                       "--untracked-files=all", "-z")
                    (EVIDENCE / "FINAL_STATUS.bin").write_bytes(after_status)
                    need(after_status == final_status, "untracked or indexed source status changed")

                if original_source is not None:
                    publication = []
                    for name in sorted(after_rows):
                        if after_rows[name] == original_source.get(name):
                            continue
                        after = regular_bytes(inside(SOURCE, name))[0]
                        target = EVIDENCE / "publication-after" / name
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(after)
                        before = None
                        if name in original_source:
                            before = git("publication-before", "cat-file", "blob",
                                         original_source[name]["git_blob"])
                            target = EVIDENCE / "publication-before" / name
                            target.parent.mkdir(parents=True, exist_ok=True)
                            target.write_bytes(before)
                        publication.append({"path": name, "before": pin(before) if before is not None else None,
                                            "after": pin(after), "mode": after_rows[name]["mode"]})
                    write_json(EVIDENCE / "PUBLICATION_FILES.json", publication)
            except BaseException as error:
                CLOSURE.append("source: " + type(error).__name__ + ": " + str(error))
        if baseline_git is not None:
            try:
                after_git = git_physical(SOURCE)
                write_json(EVIDENCE / "GIT_AFTER.json", after_git)
                need(after_git == baseline_git, "complete private Git bytes/physical identity changed")
            except BaseException as error:
                CLOSURE.append("Git: " + type(error).__name__ + ": " + str(error))
        if baseline_tools is not None:
            try:
                after_tools = tools_after(baseline_tools)
                write_json(EVIDENCE / "TOOLS_AFTER.json", after_tools)
                need(after_tools == baseline_tools, "selected actual tools changed")
            except BaseException as error:
                CLOSURE.append("tools: " + type(error).__name__ + ": " + str(error))
        if bundle_before is not None:
            try:
                bundle_after = {}
                for path in sorted(args.bundle.iterdir()):
                    raw, observed = regular_bytes(path)
                    bundle_after[path.name] = {**pin(raw), **observed}
                write_json(EVIDENCE / "CARRIER_AFTER.json", bundle_after)
                need(bundle_after == bundle_before, "complete carrier files changed")
            except BaseException as error:
                CLOSURE.append("carrier: " + type(error).__name__ + ": " + str(error))
        report["minimum_observed_free_bytes"] = MIN_OBSERVED_FREE_BYTES
        report["elapsed_seconds_before_archive"] = time.monotonic() - START
        report["job_timeout_minutes"] = 150
        report["command_observation_limit_seconds"] = 9000
        report["cleanup_scope"] = "original command process group, three seconds within remaining original observation; not a Worker terminal proof"
        if time.monotonic() >= DEADLINE:
            CLOSURE.append("original command observation deadline exceeded")
        if CLOSURE:
            report["status"] = "FAIL"
        write_json(EVIDENCE / "REPORT.json", report)
        try:
            archive_evidence()
        except BaseException as error:
            CLOSURE.append("archive: " + type(error).__name__ + ": " + str(error))
        terminal = {"schema": SCHEMA + ".terminal", "status": report["status"],
                    "elapsed_seconds": time.monotonic() - START, "closure": list(CLOSURE),
                    "report": pin((EVIDENCE / "REPORT.json").read_bytes()),
                    "actual_github_run": os.environ.get("GITHUB_RUN_ID"),
                    "actual_github_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
                    "actual_github_sha": os.environ.get("GITHUB_SHA")}
        if terminal["closure"] or time.monotonic() >= DEADLINE:
            terminal["status"] = "FAIL"
    return publish_terminal(terminal)


if __name__ == "__main__":
    raise SystemExit(main())
