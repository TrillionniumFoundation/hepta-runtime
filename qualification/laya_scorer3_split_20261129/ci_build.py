"""Build and attest the dependency-free Laya scorer3 split worker on one GitHub runner."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import time

ROOT = Path(__file__).resolve().parent
REPOSITORY = ROOT.parents[1]


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(path, root):
    raw = path.read_bytes()
    return {"path": str(path.relative_to(root)), "bytes": len(raw), "sha256": sha(raw)}


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--expected-commit", required=True)
    args = parser.parse_args()
    require(re.fullmatch(r"[0-9a-f]{40}", args.expected_commit), "exact commit")
    require(os.environ.get("GITHUB_ACTIONS") == "true", "GitHub runner required")
    destination = ROOT / "ci_artifact"
    destination.mkdir(mode=0o700, exist_ok=False)
    began = time.monotonic()
    result = {"schema": "hepta.laya.scorer3.github-build.v1", "status": "INCOMPLETE",
              "created_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
              "expected_source_commit": args.expected_commit, "host": list(platform.uname()),
              "github": {key: os.environ.get(key) for key in ["GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_WORKFLOW", "RUNNER_OS", "RUNNER_ARCH"]},
              "scope": "Standalone source-only build; no private checkpoint, golden arrays or model forwards.",
              "steps": [], "actual_checkpoint_model_forwards": 0, "fitting_steps": 0, "operator_host_build": False,
              "synthetic_source_controls_only": True}

    def run(name, command, timeout=180):
        start = time.monotonic()
        completed = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=timeout, check=False)
        stdout, stderr = destination / (name + ".stdout.txt"), destination / (name + ".stderr.txt")
        stdout.write_bytes(completed.stdout)
        stderr.write_bytes(completed.stderr)
        result["steps"].append({"name": name, "argv": command, "returncode": completed.returncode,
                                "wall_seconds": time.monotonic() - start, "stdout": pin(stdout, destination), "stderr": pin(stderr, destination)})
        if completed.returncode != 0:
            print(completed.stdout.decode(errors="replace"), end="")
            print(completed.stderr.decode(errors="replace"), end="", file=sys.stderr)
        require(completed.returncode == 0, name + " failed")
        return completed.stdout.decode()

    try:
        commit = run("commit", ["git", "rev-parse", "HEAD"]).strip()
        require(commit == args.expected_commit, "checkout differs from source head")
        result["source_commit"] = commit
        result["source_tree"] = run("tree", ["git", "rev-parse", "HEAD^{tree}"]).strip()
        manifest_raw = (ROOT / "SOURCE_PUBLISH_MANIFEST.json").read_bytes()
        manifest = json.loads(manifest_raw)
        for entry in manifest["files"]:
            path = REPOSITORY / entry["path"]
            require(path.resolve() == path and path.is_file() and not path.is_symlink(), "source type")
            actual = path.read_bytes()
            require(len(actual) == entry["bytes"] and sha(actual) == entry["sha256"], "published source identity")
            tracked = subprocess.run(["git", "show", commit + ":" + entry["path"]], cwd=REPOSITORY,
                                     capture_output=True, timeout=10, check=False)
            require(tracked.returncode == 0 and tracked.stdout == actual, "source differs from exact Git blob")
        result["source_manifest"] = pin(ROOT / "SOURCE_PUBLISH_MANIFEST.json", ROOT)
        result["source_files"] = manifest["files"]
        result["rustc_verbose"] = run("rustc", ["rustc", "-Vv"])
        result["cargo_version"] = run("cargo-version", ["cargo", "-V"])
        require(result["rustc_verbose"].startswith("rustc 1.95.0 "), "pinned rustc version")
        run("python-source", ["python3", "-I", "-B", "-c",
                              "import ast,pathlib; [ast.parse(p.read_text()) for p in pathlib.Path('.').glob('*.py')]"])
        run("format", ["cargo", "fmt", "--all", "--", "--check"])
        run("check", ["cargo", "check", "--offline", "--locked", "--all-targets"])
        run("clippy", ["cargo", "clippy", "--offline", "--locked", "--all-targets", "--", "-D", "warnings"])
        tests = run("tests", ["cargo", "test", "--offline", "--locked", "--all-targets", "--", "--test-threads=1"])
        require("test result: ok. 16 passed; 0 failed; 0 ignored" in tests, "all sixteen pure source controls required")
        run("checker-controls", ["python3", "-I", "-B", "test_check_laya_scorer3.py"])
        controls_stderr = (destination / "checker-controls.stderr.txt").read_text()
        require("Ran 8 tests in" in controls_stderr and "OK" in controls_stderr.splitlines(),
                "all eight independent numeric-checker source controls required")
        run("build", ["cargo", "build", "--offline", "--locked", "--release"])
        binary = ROOT / "target/release/hepta-laya-scorer3-split-research"
        require(binary.is_file() and binary.stat().st_size < 2000000, "release binary bound")
        target = destination / binary.name
        shutil.copyfile(binary, target)
        target.chmod(0o700)
        result["binary"] = pin(target, destination)
        result["dependency_lock"] = pin(ROOT / "Cargo.lock", ROOT)
        result["rustc_executable"] = {"path": shutil.which("rustc"), "sha256": sha(Path(shutil.which("rustc")).resolve().read_bytes()),
                                      "note": "Path may be rustup proxy; rustc -Vv and resolved sysroot are separately recorded."}
        sysroot = run("sysroot", ["rustc", "--print", "sysroot"]).strip()
        compiler = Path(sysroot) / "bin/rustc"
        result["actual_toolchain_rustc"] = {"path": str(compiler), "bytes": compiler.stat().st_size, "sha256": sha(compiler.read_bytes())}
        run("dynamic-libraries", ["ldd", str(binary)])
        result["status"] = "PASS_SOURCE_ONLY_GITHUB_BUILD"
    except BaseException as error:
        result["status"] = "FAIL"
        result["error"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        result["wall_seconds"] = time.monotonic() - began
        (destination / "BUILD_RESULT.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        files = [pin(path, destination) for path in sorted(destination.iterdir()) if path.is_file()]
        (destination / "ARTIFACT_MANIFEST.json").write_text(json.dumps({"source_commit": args.expected_commit, "files": files}, indent=2, sort_keys=True) + "\n")
        with tarfile.open(ROOT / "laya-scorer3-worker.tar.gz", "w:gz") as tar:
            for path in sorted(destination.iterdir()):
                tar.add(path, arcname=path.name, recursive=False)
        print(json.dumps({"status": result["status"], "package": pin(ROOT / "laya-scorer3-worker.tar.gz", ROOT)}))


if __name__ == "__main__":
    main()
