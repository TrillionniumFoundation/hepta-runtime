"""Finite Rust provider/contract component on one complete candidate checkout.

This does not run Core production, SSH, installation or release qualification.
The official Cargo check/Clippy arguments and 3600-second nextest limit remain.
"""
import argparse, hashlib, json, os, pathlib, signal, stat, subprocess, time, traceback

def wire(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def pin(path):
    raw = path.read_bytes()
    return {"path": str(path), "bytes": len(raw), "sha256": sha(raw)}

def save(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    assert path.read_bytes() == raw
    return pin(path)

def native9(st):
    return [getattr(st, name) for name in
            ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
             "st_size", "st_mtime_ns", "st_ctime_ns")]

def snapshot(root, git, env):
    def call(*args):
        return subprocess.run([git, "-C", str(root), *args], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              check=True, timeout=60).stdout
    raw_commit = call("cat-file", "commit", "HEAD")
    head = call("rev-parse", "HEAD").decode().strip()
    tree = call("rev-parse", "HEAD^{tree}").decode().strip()
    assert hashlib.sha1(b"commit " + str(len(raw_commit)).encode() + b"\0" + raw_commit).hexdigest() == head
    rows = []
    for entry in call("ls-files", "-s", "-z").split(b"\0"):
        if not entry:
            continue
        header, relative = entry.split(b"\t", 1)
        mode, blob, stage = header.split()
        assert stage == b"0" and mode in (b"100644", b"100755")
        name = relative.decode("utf-8")
        path = root / name
        assert path.resolve(strict=True) == path and path.is_file()
        before = path.lstat()
        assert stat.S_ISREG(before.st_mode)
        raw = path.read_bytes()
        assert native9(path.lstat()) == native9(before)
        assert hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == blob.decode()
        rows.append({"path": name, "mode": mode.decode(), "git_blob": blob.decode(),
                     "bytes": len(raw), "sha256": sha(raw), "native9": native9(before)})
    return {"head": head, "tree": tree, "raw_commit_sha256": sha(raw_commit), "raw_commit_utf8": raw_commit.decode("utf-8"),
            "files": sorted(rows, key=lambda row: row["path"])}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=pathlib.Path, required=True)
    parser.add_argument("--plan", type=pathlib.Path, required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    started = time.monotonic()
    root = args.source.resolve(strict=True)
    output = args.output.absolute()
    assert not output.exists() and output.parent.resolve(strict=True) == output.parent
    output.mkdir(mode=0o700)
    plan_raw = args.plan.read_bytes()
    plan = json.loads(plan_raw)
    assert plan["schema"] == "runtime.module-selfhost.rust-component.v1"
    assert plan["component_seconds"] == 7200 and plan["nextest_seconds"] == 3600
    deadline = started + plan["component_seconds"]
    save(output / "PLAN.json", plan_raw)
    env = {key: os.environ[key] for key in ("HOME", "PATH") }
    env.update({"LANG": "C", "LC_ALL": "C", "TZ": "UTC",
                "CARGO_INCREMENTAL": "0", "CARGO_BUILD_JOBS": "1",
                "CARGO_TARGET_DIR": str(output.parent / "cargo-target"),
                "CARGO_HOME": str(output.parent / "cargo-home"),
                "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"})
    assert not pathlib.Path(env["CARGO_TARGET_DIR"]).exists()
    assert not pathlib.Path(env["CARGO_HOME"]).exists()
    pathlib.Path(env["CARGO_HOME"]).mkdir(mode=0o700)
    report = {"schema": plan["schema"], "status": "FAIL", "commands": [], "closure": [],
              "candidate": plan["candidate"], "core_execution": False,
              "ssh_execution": False, "installation_qualified": False, "final_runtime_tuple": None}
    before = None
    def run(name, argv, cap=None):
        folder = output / name
        folder.mkdir(mode=0o700)
        remaining = deadline - time.monotonic()
        timeout = min(remaining, cap) if cap is not None else remaining
        assert timeout > 3
        request = {"argv": argv, "cwd": str(root), "environment": dict(env),
                   "timeout_seconds": timeout, "cleanup_seconds": 3}
        save(folder / "REQUEST.json", wire(request))
        begin = time.monotonic()
        timed_out = False
        process = None
        code = None
        failure = None
        cleanup = []
        cleanup_deadline = None
        with (folder / "stdout.bin").open("xb") as stdout, (folder / "stderr.bin").open("xb") as stderr:
            try:
                process = subprocess.Popen(argv, cwd=root, env=env, stdin=subprocess.DEVNULL,
                                           stdout=stdout, stderr=stderr, start_new_session=True)
                try:
                    code = process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    cleanup_deadline = time.monotonic() + 3
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        code = process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        code = process.wait(timeout=max(0.001, cleanup_deadline - time.monotonic()))
            except BaseException as error:
                failure = repr(error)
            finally:
                if process is not None:
                    if cleanup_deadline is None:
                        cleanup_deadline = time.monotonic() + 3
                    if process.poll() is None:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait(timeout=max(0.001, cleanup_deadline - time.monotonic()))
                    try:
                        os.killpg(process.pid, 0)
                    except ProcessLookupError:
                        pass
                    else:
                        cleanup.append("residual process group")
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                stdout.flush(); stderr.flush()
                os.fsync(stdout.fileno()); os.fsync(stderr.fileno())
        record = {**request, "pid": None if process is None else process.pid, "returncode": code, "timed_out": timed_out,
                  "failure": failure, "cleanup": cleanup,
                  "elapsed_seconds": time.monotonic() - begin,
                  "stdout": pin(folder / "stdout.bin"), "stderr": pin(folder / "stderr.bin")}
        report["commands"].append(record)
        save(folder / "RESULT.json", wire(record))
        print(json.dumps({"event": "stage_complete", "name": name, "returncode": code,
                          "elapsed_seconds": record["elapsed_seconds"], "timed_out": timed_out}), flush=True)
        assert code == 0 and not timed_out and failure is None and not cleanup, name
        return (folder / "stdout.bin").read_bytes()
    try:
        before = snapshot(root, "/usr/bin/git", env)
        assert {key: before[key] for key in ("head", "tree")} == plan["candidate"]
        by_path = {row["path"]: row for row in before["files"]}
        for path, expected in plan["changed_sources"].items():
            assert all(by_path[path][key] == value for key, value in expected.items())
        report["source_before"] = save(output / "SOURCE_BEFORE.json", wire(before))
        report["cargo_lock"] = pin(root / "Cargo.lock")
        versions = {}
        for name, argv in [
            ("rustc", ["rustc", "--version", "--verbose"]),
            ("cargo", ["cargo", "--version"]),
            ("nextest", ["cargo", "nextest", "--version"]),
        ]:
            versions[name] = run("version-" + name, argv, 60).decode()
        assert "rustc 1.95.0 " in versions["rustc"]
        assert "cargo 1.95.0 " in versions["cargo"]
        assert "cargo-nextest 0.9.137 " in versions["nextest"]
        report["tool_versions"] = versions
        run("fmt", ["cargo", "fmt", "--all", "--", "--check"], 120)
        run("fetch", ["cargo", "fetch", "--locked"])
        env["CARGO_NET_OFFLINE"] = "true"
        for feature in ("all-features", "no-default-features"):
            run("check-" + feature, ["cargo", "check", "--locked", "--all-targets", "--" + feature])
            run("clippy-" + feature, ["cargo", "clippy", "--locked", "--all-targets",
                                     "--" + feature, "--", "-D", "warnings"])
            arguments = ["--locked", "--all-targets", "--" + feature, "-E", plan["nextest_filter"]]
            listing = run("list-" + feature, ["cargo", "nextest", "list", *arguments,
                                              "--message-format", "json"])
            discovered = json.loads(listing)
            names = []
            for suite in discovered["rust-suites"].values():
                for name, test in suite["testcases"].items():
                    if test["filter-match"]["status"] == "matches":
                        assert not test["ignored"], name
                        names.append(name)
            for expected in plan["new_test_methods"]:
                assert sum(name.endswith("::" + expected) for name in names) == 1, expected
            report.setdefault("discovery", {})[feature] = {
                "selected_names": names, "new_methods": plan["new_test_methods"],
                "selected_count": len(names), "ignored_selected": 0}
            run("test-" + feature,
                ["cargo", "nextest", "run", *arguments,
                 "--test-threads", "1", "--retries", "0", "--no-fail-fast"],
                plan["nextest_seconds"])
        report["status"] = "PASS_FINITE_RUST_PROVIDER_CONTRACT_CONTROLS"
    except BaseException as error:
        report.update(error=repr(error), traceback=traceback.format_exc())
        traceback.print_exc()
    finally:
        if before is not None:
            try:
                after = snapshot(root, "/usr/bin/git", env)
                report["source_after"] = save(output / "SOURCE_AFTER.json", wire(after))
                assert after == before, "complete tracked source changed"
            except BaseException as error:
                report["closure"].append("source: " + repr(error))
        report["elapsed_seconds"] = time.monotonic() - started
        if time.monotonic() >= deadline:
            report["closure"].append("independent finite component deadline")
        if report["closure"]:
            report["status"] = "FAIL"
        ref = save(output / "REPORT.json", wire(report))
        print(json.dumps({"status": report["status"], "report": ref, "closure": report["closure"]}), flush=True)
    return 0 if report["status"] == "PASS_FINITE_RUST_PROVIDER_CONTRACT_CONTROLS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
