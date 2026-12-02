#!/usr/bin/env python3
"""Keep one exact binutils package set across ephemeral CI runners.

This owner changes only the tool environment of GitHub-hosted Ubuntu runners.
Original shell builders and their live tool-byte assertions remain unchanged.
Every admitted package, package metadata record and tool is read in full.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile


SCHEMA = "hepta.runtime.binutils-package-custody.v1"
TOOLS = ("as", "objcopy", "ld")
SELF = ".github/scripts/hia_native_binutils_custody.py"
SOURCE_OWNER = "metadata/source-owner.json"
MAX_PACKAGE = 128 * 1024 * 1024
MAX_SET = 512 * 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]*(?::amd64)?\Z")


def need(value, message):
    if not value:
        raise ValueError(message)


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def strict_json(raw):
    def pairs(rows):
        obj = {}
        for key, value in rows:
            need(key not in obj, "duplicate JSON field")
            obj[key] = value
        return obj
    return json.loads(raw, object_pairs_hook=pairs)


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_uid)


class HeldPath:
    """Hold every parent directory while opening and rereading one file."""

    def __init__(self, path, *, owned=False):
        self.path = Path(path).absolute()
        need(str(self.path) == str(Path(path)) and ".." not in self.path.parts,
             "custody path must be absolute and normalized")
        self.fds = []
        self.links = []
        parent = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.fds.append(parent)
        try:
            for part in self.path.parts[1:-1]:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                dir_fd=parent)
                before = os.fstat(child)
                self.links.append((parent, part, child, before.st_dev, before.st_ino))
                self.fds.append(child)
                parent = child
            self.fd = os.open(self.path.name, os.O_RDONLY | os.O_NOFOLLOW,
                              dir_fd=parent)
            self.fds.append(self.fd)
            self.before = os.fstat(self.fd)
            need(stat.S_ISREG(self.before.st_mode) and self.before.st_nlink == 1,
                 "custody input must be an ordinary unaliased file")
            need(not owned or self.before.st_uid == os.getuid(),
                 "custody input must belong to the current runner user")
            self.parent = parent
        except BaseException:
            self.close()
            raise

    def read(self, maximum):
        need(0 <= self.before.st_size <= maximum, "custody input size is outside its bound")
        parts = []
        while True:
            chunk = os.read(self.fd, 1024 * 1024)
            if not chunk:
                break
            parts.append(chunk)
        raw = b"".join(parts)
        need(len(raw) == self.before.st_size, "custody input was not read completely")
        self.check()
        return raw

    def check(self):
        need(identity(os.fstat(self.fd)) == identity(self.before),
             "custody input changed during complete read")
        named = os.stat(self.path.name, dir_fd=self.parent, follow_symlinks=False)
        need(identity(named) == identity(self.before), "custody input was replaced")
        for parent, name, child, device, inode in self.links:
            actual = os.stat(name, dir_fd=parent, follow_symlinks=False)
            held = os.fstat(child)
            need(stat.S_ISDIR(actual.st_mode)
                 and (actual.st_dev, actual.st_ino) == (device, inode)
                 == (held.st_dev, held.st_ino), "custody parent chain was replaced")

    def close(self):
        for fd in reversed(self.fds):
            os.close(fd)
        self.fds = []

    def __enter__(self):
        return self

    def __exit__(self, *unused):
        self.close()


def read(path, maximum=MAX_PACKAGE, *, owned=False):
    with HeldPath(path, owned=owned) as held:
        raw = held.read(maximum)
        return raw, {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                     "mode": stat.S_IMODE(held.before.st_mode)}


def write_new(path, raw, mode=0o644):
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(mode)
    need(read(path, max(len(raw), 1), owned=True)[0] == raw, "new custody file readback differs")


def command(argv, *, cwd=None):
    try:
        return subprocess.run(argv, cwd=cwd, check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=180,
                              env={**os.environ, "LC_ALL": "C"}).stdout
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        # Preserve the exact setup failure in the ordinary CI log. No failed
        # package capture or installation can produce a successful seal.
        sys.stdout.buffer.write(error.stdout or b"")
        sys.stdout.buffer.flush()
        sys.stderr.buffer.write(error.stderr or b"")
        sys.stderr.buffer.flush()
        raise


def control_fields(raw):
    fields = {}
    for line in raw.decode().splitlines():
        if ": " in line and not line.startswith(" "):
            key, value = line.split(": ", 1)
            need(key not in fields, "package control metadata is ambiguous")
            fields[key] = value
    return fields


def check_package_control(path, package):
    fields = control_fields(command(["dpkg-deb", "--field", str(path)]))
    need(fields.get("Package") == package["name"].split(":")[0]
         and fields.get("Version") == package["version"]
         and fields.get("Architecture") == package["architecture"]
         and fields.get("Source", fields["Package"]).split()[0] == "binutils",
         "complete Debian control identity differs from the admitted binutils package")


def check_package_tools(root, packages, tools):
    """Bind actual producer ELF bytes to the contents of the accepted packages."""
    for package in packages:
        selected = {p["resolved_tool"].lstrip("/"): p for p in tools.values()
                    if p["package"] == package["name"]}
        if not selected:
            continue
        payload = command(["dpkg-deb", "--fsys-tarfile", str(Path(root) / package["path"])])
        need(len(payload) <= MAX_SET, "binutils tool package expanded beyond its physical bound")
        found = set()
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
            for member in archive:
                name = member.name.removeprefix("./")
                if name not in selected:
                    continue
                need(name not in found and member.isfile(), "actual tool package member is duplicated or aliased")
                found.add(name)
                pin = selected[name]
                need(member.size == pin["bytes"] and member.mode == pin["mode"],
                     "actual tool package size or mode differs from the producer")
                stream = archive.extractfile(member)
                need(stream is not None, "actual tool package member is unreadable")
                with stream:
                    raw = stream.read()
                need(len(raw) == pin["bytes"] and hashlib.sha256(raw).hexdigest() == pin["sha256"],
                     "actual producer tool differs from the complete package member")
        need(found == set(selected), "binutils package omitted an actual producer tool")


def runner_only():
    need(os.environ.get("GITHUB_ACTIONS") == "true"
         and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
         and os.environ.get("RUNNER_OS") == "Linux",
         "package installation is restricted to an ephemeral GitHub-hosted Linux runner")
    release = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines()
                   if "=" in line)
    need(release.get("ID", "").strip('"') == "ubuntu"
         and release.get("VERSION_ID", "").strip('"') == "24.04"
         and command(["dpkg", "--print-architecture"]).strip() == b"amd64",
         "the admitted package environment is Ubuntu 24.04 amd64")


def parameters(source_head, invocation):
    need(COMMIT.fullmatch(source_head) and re.fullmatch(r"[0-9]+-[0-9]+", invocation),
         "source or workflow invocation identity is malformed")


def inventory(root):
    root = Path(root).absolute()
    need(root.resolve(strict=True) == root and root.is_dir() and not root.is_symlink()
         and root.stat().st_uid == os.getuid(), "package artifact root is not owned")
    result = {}
    directories = set()
    for base, dirs, names in os.walk(root, followlinks=False):
        for name in dirs:
            path = Path(base) / name
            directories.add(path.relative_to(root).as_posix())
            need(path.resolve(strict=True) == path and stat.S_ISDIR(path.lstat().st_mode)
                 and path.stat().st_uid == os.getuid(), "package artifact directory differs")
        for name in names:
            path = Path(base) / name
            result[path.relative_to(root).as_posix()] = read(path, owned=True)[1]
    need(directories == {"metadata", "packages"}, "complete package directory inventory differs")
    return dict(sorted(result.items()))


def tool_pins():
    result = {}
    for name in TOOLS:
        tool = Path("/usr/bin", name).resolve(strict=True)
        raw, pin = read(tool)
        need(raw.startswith(b"\x7fELF"), "actual binutils tool is not an ELF")
        owner = command(["dpkg-query", "-S", str(tool)]).decode().strip()
        package, sep, selected = owner.partition(": ")
        need(sep and selected == str(tool) and PACKAGE.fullmatch(package),
             "actual binutils tool does not have one exact package owner")
        result[name] = {"resolved_tool": str(tool), "package": package, **pin}
    return result


def package_rows():
    rows = command(["dpkg-query", "-W", "-f=${source:Package}\t${binary:Package}\t${Version}\t${Architecture}\t${Status}\n"]).decode().splitlines()
    result = []
    for line in rows:
        source, name, version, arch, status = line.split("\t")
        if source != "binutils" or status != "install ok installed":
            continue
        need(PACKAGE.fullmatch(name) and arch in ("all", "amd64")
             and re.fullmatch(r"[0-9A-Za-z.+:~_-]+", version), "binutils package metadata differs")
        result.append({"name": name, "version": version, "architecture": arch})
    need(1 <= len(result) <= 64, "binutils package set is empty or unexpectedly large")
    need({"binutils", "binutils-common", "binutils-x86-64-linux-gnu", "libbinutils"}
         <= {p["name"].split(":")[0] for p in result},
         "complete installed Ubuntu binutils package family required")
    return sorted(result, key=lambda x: x["name"])


def source_identity(source, expected_head):
    """Bind the actual executing owner to complete current Git bytes and mode."""
    source = Path(source).absolute()
    need(source.resolve(strict=True) == source and source.is_dir(),
         "ordinary current package-owner source required")
    path = source / SELF
    with HeldPath(path, owned=True) as held:
        raw = held.read(MAX_PACKAGE)
        current, _ = read(Path(__file__).absolute())
        need(raw == current, "executing package owner differs from current source")
        head = command(["git", "-C", str(source), "rev-parse", "HEAD"]).decode().strip()
        tree = command(["git", "-C", str(source), "rev-parse", "HEAD^{tree}"]).decode().strip()
        need(head == expected_head and COMMIT.fullmatch(head) and COMMIT.fullmatch(tree),
             "package owner current source head or tree differs")
        record = command(["git", "-C", str(source), "ls-tree", "-z", head, "--", SELF])
        expected_blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        expected_mode = "100755" if stat.S_IMODE(held.before.st_mode) == 0o755 else "100644"
        need(stat.S_IMODE(held.before.st_mode) in (0o644, 0o755)
             and record == (expected_mode + " blob " + expected_blob + "\t" + SELF + "\0").encode(),
             "current package owner complete Git bytes or mode differs")
        held.check()
    return {"commit": head, "tree": tree,
            "owner": {"path": SELF, "bytes": len(raw),
                      "sha256": hashlib.sha256(raw).hexdigest(),
                      "mode": stat.S_IMODE(held.before.st_mode), "git_blob": expected_blob}}


def capture(root, source_head, invocation, *, source=None):
    runner_only()
    parameters(source_head, invocation)
    root = Path(root).absolute()
    need(root.parent.resolve(strict=True) == root.parent
         and root.parent == Path(os.environ["RUNNER_TEMP"]).resolve(strict=True),
         "package capture must use a new direct child of RUNNER_TEMP")
    root.mkdir(mode=0o700)
    (root / "packages").mkdir(mode=0o700)
    (root / "metadata").mkdir(mode=0o700)
    owner = source_identity(source, source_head) if source is not None else None
    if owner is not None:
        write_new(root / SOURCE_OWNER, encoded(owner))
    installed = package_rows()
    command(["sudo", "apt-get", "update"])
    command(["sudo", "apt-get", "install", "--only-upgrade", "--no-install-recommends", "-y",
             *[package["name"] for package in installed]])
    packages = package_rows()
    tools = tool_pins()
    need({v["package"] for v in tools.values()} <= {p["name"] for p in packages},
         "a live tool lies outside the complete installed binutils source-package set")
    total = 0
    for package in packages:
        selector = package["name"] + "=" + package["version"]
        metadata = command(["apt-cache", "show", "--no-all-versions", selector])
        fields = control_fields(metadata)
        need(fields.get("Version") == package["version"] and HEX.fullmatch(fields.get("SHA256", "")),
             "exact repository package digest or version is absent")
        prior = set((root / "packages").iterdir())
        command(["apt-get", "download", selector], cwd=root / "packages")
        created = set((root / "packages").iterdir()) - prior
        need(len(created) == 1, "package download did not create exactly one file")
        downloaded = created.pop()
        filename = package["name"].replace(":", "_") + ".deb"
        destination = root / "packages" / filename
        need(downloaded.suffix == ".deb", "package download is not a Debian archive")
        if destination != downloaded:
            need(not destination.exists(), "duplicate package destination")
            downloaded.rename(destination)
        destination.chmod(0o644)
        raw, pin = read(destination, owned=True)
        total += len(raw)
        need(total <= MAX_SET and len(raw) == int(fields["Size"])
             and pin["sha256"] == fields["SHA256"], "complete repository package bytes differ")
        check_package_control(destination, package)
        meta = "metadata/" + package["name"].replace(":", "_") + ".txt"
        write_new(root / meta, metadata)
        package.update(path="packages/" + filename, metadata=meta, pin=pin)
    need(tool_pins() == tools and package_rows() == [{k: p[k] for k in ("name", "version", "architecture")} for p in packages],
         "producer package or tool identity changed during capture")
    check_package_tools(root, packages, tools)
    need(owner is None or source_identity(source, source_head) == owner,
         "package owner source changed during complete capture")
    manifest = {"schema": SCHEMA, "source_head": source_head, "invocation": invocation,
                "packages": packages, "tools": tools, "files": inventory(root),
                "historical_evidence_requalified": False}
    write_new(root / "capture.json", encoded(manifest))
    return manifest


def verify(root, source_head, invocation, expected_sha256, prepared_sha256, *, source=None):
    parameters(source_head, invocation)
    need(HEX.fullmatch(expected_sha256) and HEX.fullmatch(prepared_sha256), "transport digest is malformed")
    root = Path(root).absolute()
    raw, seal_pin = read(root / "transport.json", 1024 * 1024, owned=True)
    need(seal_pin["sha256"] == expected_sha256, "package transport seal differs")
    seal = strict_json(raw)
    need(set(seal) == {"schema", "source_head", "invocation", "prepared_sha256", "files"}
         and seal["schema"] == SCHEMA + ".transport"
         and seal["source_head"] == source_head and seal["invocation"] == invocation
         and seal["prepared_sha256"] == prepared_sha256, "package transport source or prepared identity differs")
    actual = inventory(root)
    actual.pop("transport.json")
    need(actual == seal["files"], "complete package transport inventory differs")
    captured = strict_json(read(root / "capture.json", 1024 * 1024, owned=True)[0])
    need(set(captured) == {"schema", "source_head", "invocation", "packages", "tools", "files", "historical_evidence_requalified"}
         and captured["schema"] == SCHEMA and captured["source_head"] == source_head
         and captured["invocation"] == invocation and captured["historical_evidence_requalified"] is False,
         "package capture source identity or scope differs")
    expected_files = {"capture.json"}
    if source is not None:
        source_raw = read(root / SOURCE_OWNER, 1024 * 1024, owned=True)[0]
        need(strict_json(source_raw) == source_identity(source, source_head),
             "package owner current source binding differs")
        expected_files.add(SOURCE_OWNER)
    names = set()
    need(1 <= len(captured["packages"]) <= 64, "invalid package inventory")
    for package in captured["packages"]:
        need(set(package) == {"name", "version", "architecture", "path", "metadata", "pin"}
             and PACKAGE.fullmatch(package["name"]) and package["name"] not in names
             and package["architecture"] in ("amd64", "all")
             and re.fullmatch(r"[0-9A-Za-z.+:~_-]+", package["version"]),
             "package identity is duplicated or malformed")
        names.add(package["name"])
        basename = package["name"].replace(":", "_")
        need(package["path"] == "packages/" + basename + ".deb"
             and package["metadata"] == "metadata/" + basename + ".txt"
             and actual[package["path"]] == package["pin"], "package path or complete pin differs")
        expected_files.update((package["path"], package["metadata"]))
        metadata = control_fields(read(root / package["metadata"], owned=True)[0])
        need(metadata.get("Version") == package["version"]
             and int(metadata["Size"]) == package["pin"]["bytes"]
             and metadata.get("SHA256") == package["pin"]["sha256"],
             "repository metadata differs from the complete package bytes")
        check_package_control(root / package["path"], package)
    need(set(actual) == expected_files and set(captured["tools"]) == set(TOOLS)
         and {t["package"] for t in captured["tools"].values()} <= names,
         "complete binutils input or live tool ownership inventory differs")
    for name, tool in captured["tools"].items():
        need(set(tool) == {"resolved_tool", "package", "bytes", "sha256", "mode"}
             and Path(tool["resolved_tool"]).parent == Path("/usr/bin")
             and type(tool["bytes"]) is int and 0 < tool["bytes"] <= MAX_PACKAGE
             and HEX.fullmatch(tool["sha256"])
             and type(tool["mode"]) is int and 0 < tool["mode"] <= 0o777
             and tool["mode"] & 0o111,
             "actual producer tool identity is malformed")
    body = dict(actual)
    body.pop("capture.json")
    need(body == captured["files"], "capture does not enumerate every package and metadata byte")
    check_package_tools(root, captured["packages"], captured["tools"])
    return captured


def seal(root, source_head, invocation, prepared_sha256, *, source=None):
    runner_only()
    parameters(source_head, invocation)
    need(HEX.fullmatch(prepared_sha256), "prepared identity is malformed")
    root = Path(root).absolute()
    captured = strict_json(read(root / "capture.json", 1024 * 1024, owned=True)[0])
    need(captured["source_head"] == source_head and captured["invocation"] == invocation
         and captured["tools"] == tool_pins(), "actual producer tools changed after native build")
    current = inventory(root)
    need({k: v for k, v in current.items() if k != "capture.json"} == captured["files"],
         "package inputs changed after native build")
    value = {"schema": SCHEMA + ".transport", "source_head": source_head,
             "invocation": invocation, "prepared_sha256": prepared_sha256, "files": current}
    raw = encoded(value)
    write_new(root / "transport.json", raw)
    digest = hashlib.sha256(raw).hexdigest()
    verify(root, source_head, invocation, digest, prepared_sha256, source=source)
    return digest


def install(root, source_head, invocation, expected_sha256, prepared_sha256, *, source=None):
    runner_only()
    captured = verify(root, source_head, invocation, expected_sha256, prepared_sha256, source=source)
    paths = [str(Path(root).absolute() / p["path"]) for p in captured["packages"]]
    command(["sudo", "dpkg", "--install", *paths])
    verify(root, source_head, invocation, expected_sha256, prepared_sha256, source=source)
    need(tool_pins() == captured["tools"], "installed as/objcopy/ld differ from the actual producer")
    installed = {p["name"]: p for p in package_rows()}
    for p in captured["packages"]:
        need(installed.get(p["name"]) == {k: p[k] for k in ("name", "version", "architecture")},
             "installed package version or architecture differs from the producer")
    return {"status": "PASS", "schema": SCHEMA + ".installed", "tools": captured["tools"],
            "source_head": source_head, "invocation": invocation, "prepared_sha256": prepared_sha256,
            "transport_sha256": expected_sha256, "historical_evidence_requalified": False}


def main():
    need(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
         "package custody requires -I -B and enabled assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("capture", "seal", "verify", "install"))
    parser.add_argument("--artifact", required=True, type=Path)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--source-head", required=True)
    parser.add_argument("--invocation", required=True)
    parser.add_argument("--prepared-sha256")
    parser.add_argument("--expected-sha256")
    parser.add_argument("--github-output", type=Path)
    args = parser.parse_args()
    base = (args.artifact, args.source_head, args.invocation)
    if args.action == "capture":
        result = capture(*base, source=args.source)
    elif args.action == "seal":
        digest = seal(*base, args.prepared_sha256, source=args.source)
        if args.github_output:
            with args.github_output.open("a") as stream:
                stream.write("toolchain_sha256=" + digest + "\n")
        result = {"status": "PASS", "transport_sha256": digest}
    else:
        function = verify if args.action == "verify" else install
        result = function(*base, args.expected_sha256, args.prepared_sha256, source=args.source)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
