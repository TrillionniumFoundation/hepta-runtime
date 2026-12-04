#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Verify an SSH proxy build receipt and stage its capsule at a new path."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat

CAPSULE = "hepta-ssh-fdpass"
SCHEMA = "hepta.runtime.ssh-proxy-capsule.v1"
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
INPUT_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


def pin(pattern):
    def parse(value):
        if not re.fullmatch(pattern, value):
            raise argparse.ArgumentTypeError("expected a full lowercase hexadecimal digest")
        return value
    return parse


def verified_file(directory, name, sha256, size=None):
    """Hash the same ordinary-file snapshot that will be consumed."""
    fd = os.open(name, INPUT_FLAGS, dir_fd=directory)
    with os.fdopen(fd, "rb") as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError(f"not an ordinary artifact file: {name}")
        if size is None:
            # Do not allocate from the length of an unauthenticated manifest.
            if hashlib.file_digest(handle, "sha256").hexdigest() != sha256:
                raise ValueError(f"artifact SHA-256 mismatch: {name}")
            handle.seek(0)
            size = before.st_size
        if before.st_size != size:
            raise ValueError(f"artifact length mismatch: {name}")
        raw = handle.read(size + 1)
        after = os.fstat(handle.fileno())
    if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise ValueError(f"artifact changed while being read: {name}")
    if len(raw) != size:
        raise ValueError(f"artifact length mismatch: {name}")
    if hashlib.sha256(raw).hexdigest() != sha256:
        raise ValueError(f"artifact SHA-256 mismatch: {name}")
    return raw


def capsule_snapshot(bundle, expected_commit, expected_manifest_sha):
    directory = os.open(bundle, DIRECTORY_FLAGS)
    try:
        manifest = json.loads(verified_file(directory, "manifest.json", expected_manifest_sha))
        if manifest["schema"] != SCHEMA or manifest["target"] != "linux-x86_64":
            raise ValueError("unexpected SSH capsule schema or target")
        if not isinstance(manifest["scope"], str) or not manifest["scope"]:
            raise ValueError("missing SSH capsule build scope")
        if manifest["runtime"]["commit"] != expected_commit:
            raise ValueError("artifact belongs to a different Runtime commit")
        capsule = manifest["capsule"]
        if (capsule["name"] != CAPSULE or capsule["mode"] != "0500"
                or type(capsule["bytes"]) is not int or capsule["bytes"] <= 0
                or not re.fullmatch(r"[0-9a-f]{64}", capsule["sha256"])):
            raise ValueError("invalid SSH capsule receipt")
        raw = verified_file(directory, CAPSULE, capsule["sha256"], capsule["bytes"])
        return manifest, raw
    finally:
        os.close(directory)


class PublicationUnconfirmed(OSError):
    """The destination was linked, but the staging operation could not finish."""


class StagingInterrupted(Exception):
    """An interrupt was observed at a safe publication checkpoint."""


class Cancellation:
    def __init__(self):
        self.signum = None

    def request(self, signum, _frame):
        # An exception from the signal handler can land between acquiring a
        # resource and registering its cleanup, or after link but before
        # recording its result. Only record the first signal here.
        if self.signum is None:
            self.signum = signum

    def checkpoint(self):
        if self.signum is not None:
            raise StagingInterrupted


def publish(output, raw, *, cancellation=None):
    if cancellation is None:
        cancellation = Cancellation()
    cancellation.checkpoint()
    # Use a private scratch directory on the destination filesystem. Link is
    # atomic and never replaces an existing destination.
    if not output.name:
        raise ValueError("a new capsule filename is required")
    parent = os.open(output.parent, DIRECTORY_FLAGS)
    linked = False

    def sync_link():
        if linked:
            os.fsync(parent)

    try:
        with ExitStack() as cleanup:
            cleanup.callback(os.close, parent)
            # Sync after attempting scratch removal, even if cleanup fails.
            cleanup.callback(sync_link)
            scratch = ".ssh-proxy-stage-" + secrets.token_hex(16)
            os.mkdir(scratch, mode=0o700, dir_fd=parent)
            cleanup.callback(os.rmdir, scratch, dir_fd=parent)
            folder = os.open(scratch, DIRECTORY_FLAGS, dir_fd=parent)
            cleanup.callback(os.close, folder)
            fd = os.open(CAPSULE, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600, dir_fd=folder)
            cleanup.callback(os.unlink, CAPSULE, dir_fd=folder)
            cleanup.callback(os.close, fd)
            with os.fdopen(fd, "wb", closefd=False) as handle:
                handle.write(raw)
                handle.flush()
                os.fchmod(fd, 0o500)
                os.fsync(fd)
            cancellation.checkpoint()
            os.link(CAPSULE, output.name, src_dir_fd=folder, dst_dir_fd=parent, follow_symlinks=False)
            linked = True
    except OSError as error:
        if linked:
            # Do not unlink a visible destination: another process may
            # already have observed it or replaced the directory entry.
            raise PublicationUnconfirmed(str(error)) from error
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--runtime-commit", type=pin(r"[0-9a-f]{40}"), required=True)
    parser.add_argument("--manifest-sha256", type=pin(r"[0-9a-f]{64}"), required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    cancellation = Cancellation()
    for signum in (signal.SIGINT, signal.SIGTERM):
        if signal.getsignal(signum) != signal.SIG_IGN:
            signal.signal(signum, cancellation.request)
    completed = False
    try:
        cancellation.checkpoint()
        manifest, raw = capsule_snapshot(args.bundle, args.runtime_commit, args.manifest_sha256)
        publish(args.output, raw, cancellation=cancellation)
        completed = True
        cancellation.checkpoint()
    except StagingInterrupted:
        name = signal.Signals(cancellation.signum).name
        if completed:
            outcome = (f"linked and synced {args.output}, but no successful receipt was issued. "
                       "Use a different staging path before activation.")
        else:
            outcome = "no destination link was created by this invocation."
        parser.exit(128 + cancellation.signum, f"SSH proxy staging interrupted by {name}: {outcome}\n")
    except PublicationUnconfirmed as error:
        parser.exit(3, f"SSH proxy staging linked {args.output!s}, but durability or cleanup is unconfirmed: "
                    f"{error}\nUse a different staging path before activation.\n")
    except (OSError, ValueError, KeyError, TypeError, OverflowError) as error:
        parser.exit(1, f"SSH proxy staging refused: {error}\n")
    print(json.dumps({"staged": str(args.output), "runtime_commit": args.runtime_commit,
                      "manifest_sha256": args.manifest_sha256, "scope": manifest["scope"],
                      "capsule": manifest["capsule"]}))


if __name__ == "__main__":
    main()
