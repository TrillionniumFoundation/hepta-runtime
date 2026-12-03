"""Preserve original /usr/bin assembler bytes across one CI invocation.

Hosted jobs can use different Ubuntu image revisions. The unchanged readers
bind as, objcopy and ld to the producer's actual bytes. Transport the producer's
exact distribution packages and reinstall them only on ephemeral CI runners.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

TOOLS = ("as", "objcopy", "ld")
PACKAGES = ("binutils", "binutils-common", "binutils-x86-64-linux-gnu", "libbinutils",
            "libctf0", "libctf-nobfd0", "libgprofng0", "libsframe1", "libsframe0")
REQUIRED = set(PACKAGES[:4])
SELF = ".github/scripts/hia_native_toolchain.py"
SCHEMA = "hepta.runtime.native-invocation-binutils.v1"
SHA256 = re.compile(r"[0-9a-f]{64}\Z")

def require(condition, message):
    if not condition:
        raise ValueError(message)

def ordinary(path):
    path = Path(path).absolute()
    metadata = path.lstat()
    require(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
            and path.resolve(strict=True) == path, "ordinary unaliased file required")
    with path.open("rb") as stream:
        before = os.fstat(stream.fileno())
        raw = stream.read()
        after = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, key) == getattr(after, key) for key in fields)
            and len(raw) == before.st_size, "file changed while reading")
    return raw

def pin(raw):
    return {"size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def source_identity(source):
    source = source.absolute()
    require(source.resolve(strict=True) == source and source.is_dir(), "ordinary current source required")
    raw = ordinary(source / SELF)
    require(raw == Path(__file__).read_bytes(), "executing toolchain owner differs from source")
    head = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"], check=True,
                          stdout=subprocess.PIPE, text=True).stdout.strip()
    require(re.fullmatch(r"[0-9a-f]{40}", head), "complete Git head required")
    return {"head": head, "owner": pin(raw)}

def ephemeral_runner():
    require(sys.platform == "linux" and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("RUNNER_OS") == "Linux",
            "package mutation is restricted to ephemeral GitHub-hosted Linux jobs")

def tool_identities():
    result = {}
    for name in TOOLS:
        launch = Path("/usr/bin") / name
        resolved = launch.resolve(strict=True)
        require(resolved.parent == Path("/usr/bin") and os.access(resolved, os.X_OK),
                "original system assembler path differs")
        raw = ordinary(resolved)
        require(raw.startswith(b"\x7fELF"), "assembler must be an actual ELF executable")
        result[name] = {"launch_path": str(launch), "resolved_path": str(resolved), **pin(raw)}
    return result

def installed_packages():
    result = {}
    for name in PACKAGES:
        query = subprocess.run(["dpkg-query", "-W", "-f", "${Status}\t${Version}\t${Architecture}\n", name],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        fields = query.stdout.strip().split("\t")
        if query.returncode == 0 and len(fields) == 3 and fields[0] == "install ok installed":
            require(fields[2] in ("amd64", "all") and fields[1], "unexpected binutils architecture")
            result[name] = {"version": fields[1], "architecture": fields[2]}
    require(REQUIRED <= result.keys(), "complete Ubuntu binutils package family required")
    return result

def package_fields(path):
    query = subprocess.run(["dpkg-deb", "--field", str(path), "Package", "Version", "Architecture"],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    result = {}
    for line in query.stdout.splitlines():
        key, separator, value = line.partition(": ")
        require(separator and key not in result, "malformed package metadata")
        result[key] = value
    require(set(result) == {"Package", "Version", "Architecture"}, "incomplete package metadata")
    return result

def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()

def read_json(raw):
    def pairs(rows):
        result = {}
        for key, value in rows:
            require(key not in result, "duplicate manifest key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)

def directory_stamp(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and path.resolve(strict=True) == path,
            "ordinary producer package directory required")
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_mtime_ns, info.st_ctime_ns, tuple(sorted(item.name for item in path.iterdir())))

def prepare_pack(source, output, invocation):
    """Complete the original privileged refresh before any owned overlap."""
    ephemeral_runner()
    output = output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink(), "fresh independent package directory required")
    require(type(invocation) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", invocation),
            "bounded invocation identity required")
    identity = source_identity(source)
    # Refresh only the installed binutils family before recording its bytes;
    # an older hosted-image revision may no longer be in the apt index.
    packages = installed_packages()
    subprocess.run(["sudo", "apt-get", "update"], check=True)
    subprocess.run(["sudo", "apt-get", "install", "--only-upgrade", "--no-install-recommends", "-y",
                    *sorted(packages)], check=True)
    packages, tools_before = installed_packages(), tool_identities()
    output.mkdir(mode=0o755)
    return {"source": source, "output": output, "invocation": invocation,
            "identity": identity, "packages": packages, "tools_before": tools_before,
            "output_identity": directory_stamp(output)[:6]}


def download_command(capture):
    return ["apt-get", "download", *[name + ":" + row["architecture"] + "=" + row["version"]
            for name, row in sorted(capture["packages"].items())]]


def finish_pack(capture):
    """Run every original package, tool and source check before writing v1."""
    source, output, invocation = (capture[key] for key in ("source", "output", "invocation"))
    identity, packages, tools_before = (capture[key] for key in ("identity", "packages", "tools_before"))
    downloaded = directory_stamp(output)
    require(downloaded[:6] == capture["output_identity"], "producer package directory changed during download")
    records = {}
    for path in sorted(output.iterdir()):
        raw, fields = ordinary(path), package_fields(path)
        name = fields["Package"]
        require(path.name.endswith(".deb") and name in packages and name not in records
                and fields["Version"] == packages[name]["version"]
                and fields["Architecture"] == packages[name]["architecture"], "downloaded package differs")
        records[name] = {**packages[name], "file": path.name, **pin(raw)}
    require(set(records) == set(packages) and tool_identities() == tools_before
            and installed_packages() == packages and source_identity(source) == identity,
            "producer package or source changed during capture")
    require(directory_stamp(output) == downloaded,
            "downloaded package directory or complete names changed during verification")
    value = {"schema": SCHEMA, "invocation": invocation, "source": identity,
             "packages": records, "tools": tools_before, "source_or_behavior_qualified": False}
    raw = json_bytes(value)
    with (output / "manifest.json").open("xb") as stream:
        stream.write(raw)
    return pin(raw)["sha256"]


def pack(source, output, invocation):
    capture = prepare_pack(source, output, invocation)
    subprocess.run(download_command(capture), cwd=capture["output"], check=True)
    return finish_pack(capture)

def verify(source, output, invocation, expected_sha256):
    output = output.absolute()
    require(output.resolve(strict=True) == output and output.is_dir(), "ordinary package directory required")
    require(type(expected_sha256) is str and SHA256.fullmatch(expected_sha256), "complete producer SHA256 required")
    raw = ordinary(output / "manifest.json")
    require(pin(raw)["sha256"] == expected_sha256, "manifest differs from producer output")
    value = read_json(raw)
    require(set(value) == {"schema", "invocation", "source", "packages", "tools", "source_or_behavior_qualified"}
            and value["schema"] == SCHEMA and value["invocation"] == invocation
            and value["source"] == source_identity(source) and value["source_or_behavior_qualified"] is False,
            "toolchain source or invocation differs")
    packages = value["packages"]
    require(type(packages) is dict and REQUIRED <= packages.keys() <= set(PACKAGES)
            and type(value["tools"]) is dict and set(value["tools"]) == set(TOOLS), "package/tool domain differs")
    expected_files = {"manifest.json"}
    for name, row in packages.items():
        require(set(row) == {"version", "architecture", "file", "size", "sha256"}
                and type(row["size"]) is int and row["size"] > 0
                and type(row["sha256"]) is str and SHA256.fullmatch(row["sha256"])
                and type(row["file"]) is str and Path(row["file"]).name == row["file"]
                and row["file"].endswith(".deb") and row["file"] not in expected_files
                and row["architecture"] in ("amd64", "all") and type(row["version"]) is str,
                "retained package identity differs")
        path = output / row["file"]
        require(pin(ordinary(path)) == {key: row[key] for key in ("size", "sha256")}, "package bytes differ: " + name)
        require(package_fields(path) == {"Package": name, "Version": row["version"], "Architecture": row["architecture"]},
                "package metadata differs")
        expected_files.add(row["file"])
    require({path.name for path in output.iterdir()} == expected_files, "complete package file domain differs")
    for name, row in value["tools"].items():
        require(set(row) == {"launch_path", "resolved_path", "size", "sha256"}
                and row["launch_path"] == "/usr/bin/" + name
                and Path(row["resolved_path"]).parent == Path("/usr/bin")
                and type(row["size"]) is int and row["size"] > 0
                and type(row["sha256"]) is str and SHA256.fullmatch(row["sha256"]), "original tool identity differs")
    return value

def install(source, output, invocation, expected_sha256):
    ephemeral_runner()
    value = verify(source, output, invocation, expected_sha256)
    files = [str(output.absolute() / row["file"]) for _, row in sorted(value["packages"].items())]
    subprocess.run(["sudo", "dpkg", "--install", *files], check=True)
    require(verify(source, output, invocation, expected_sha256) == value, "package changed during installation")
    expected = {name: {key: row[key] for key in ("version", "architecture")} for name, row in value["packages"].items()}
    require(installed_packages() == expected and tool_identities() == value["tools"],
            "installed assembler bytes differ from the fresh producer")
    return value


def verify_producer(source, output, invocation, expected_sha256):
    """Recheck actual producer versions and ELF bytes immediately before cold."""
    value = verify(source, output, invocation, expected_sha256)
    expected = {name: {key: row[key] for key in ("version", "architecture")}
                for name, row in value["packages"].items()}
    require(installed_packages() == expected and tool_identities() == value["tools"],
            "producer assembler bytes differ from the complete frozen packages")
    require(verify(source, output, invocation, expected_sha256) == value,
            "producer package changed at terminal readback")
    return value

def main():
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
            "toolchain owner requires -I -B and enabled assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("pack", "install", "verify", "verify-producer"))
    for name in ("source", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--invocation", required=True)
    parser.add_argument("--github-output", type=Path)
    parser.add_argument("--expected-sha256")
    args = parser.parse_args()
    if args.action == "pack":
        require(args.github_output is not None and args.expected_sha256 is None, "producer output is required only for pack")
        digest = pack(args.source, args.output, args.invocation)
        verify(args.source, args.output, args.invocation, digest)
        with args.github_output.open("a") as stream:
            stream.write("toolchain_sha256=" + digest + "\n")
    else:
        require(args.github_output is None, "consumer cannot replace producer output")
        action = {"install": install, "verify": verify, "verify-producer": verify_producer}[args.action]
        action(args.source, args.output, args.invocation, args.expected_sha256)
        digest = args.expected_sha256
    print(json.dumps({"status": "EXACT_INVOCATION_BINUTILS_VERIFIED", "invocation": args.invocation,
                      "manifest_sha256": digest, "source_or_behavior_qualified": False}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
