# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit source profiles around unchanged native/original pipeline entries.

The selected shell and filesystem sources travel with their actual native
shards. Every reader reopens both complete source closures before calling the
original full-byte evidence reader. The two current partition owners retain
their original scheduler, wait, cleanup and receipt verifier. This adapter
does not qualify a native case, transfer an earlier PASS, or change a budget.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_native_prepare as preparation
import hia_shell_process_observer_profile as shell_profile
import hia_shell_process_observer_pipeline as shell
import hia_native_filesystem_hex_profile as filesystem

PROFILE = "hepta.runtime.current-source-observers.v1"
FILESYSTEM_TRANSPORT = "current-filesystem-hex-v1"
IMPLEMENTATIONS = (
    "hia_native_observer_pipeline.py",
    "hia_shell_process_observer_profile.py",
    "hia_shell_process_observer_pipeline.py",
    "hia_native_filesystem_hex_profile.py",
)


def require(value, message):
    shell_profile.require(value, message)


def directories(names):
    return sorted({""} | {str(parent) for name in names for parent in Path(name).parents
                           if str(parent) != "."})


def filesystem_modes(inventory):
    require(set(filesystem.ORIGINAL) <= set(inventory),
            "complete original source inventory omits filesystem profile members")
    result = {}
    for name in filesystem.ORIGINAL:
        row = inventory[name]
        require(type(row) is dict and type(row.get("mode")) is int
                and 0 <= row["mode"] <= 0o777
                and row.get("bytes") == filesystem.ORIGINAL[name][0]
                and row.get("sha256") == filesystem.ORIGINAL[name][1],
                "original filesystem member binding differs")
        result[name] = row["mode"]
    result[filesystem.RECEIPT] = 0o400
    return result


def filesystem_closure(root, inventory, *, exact_modes=True):
    """Read all seven transported members, without following any path alias."""
    root = Path(root).absolute()
    modes = filesystem_modes(inventory)
    expected_directories = directories(modes)
    expected_children = {name: set() for name in expected_directories}
    for name in (*modes, *(name for name in expected_directories if name)):
        path = Path(name)
        parent = "" if str(path.parent) == "." else str(path.parent)
        expected_children[parent].add(path.name)
    before = {}
    for name in expected_directories:
        path = root / name
        before[name] = shell_profile.directory_identity(path)
        require(not exact_modes or stat.S_IMODE(path.lstat().st_mode) == 0o700,
                "filesystem transport directory mode differs")
        require({path.name for path in path.iterdir()} == expected_children[name],
                "filesystem transport contains an omitted or additional member")
    values = {}
    for name in filesystem.MEMBERS:
        pair = preparation.fusion_regular(root, name)
        require(pair is not None and (not exact_modes or pair[1] == modes[name]),
                "filesystem transport member or mode differs")
        raw = pair[0]
        if name != filesystem.RECEIPT:
            require((len(raw), hashlib.sha256(raw).hexdigest()) == filesystem.EXECUTION[name],
                    "filesystem execution source differs")
        values[name] = raw
    require(filesystem.unique_json(values[filesystem.RECEIPT]).get("schema") == filesystem.PROFILE,
            "filesystem transported receipt profile differs")
    require(all(shell_profile.directory_identity(root / name) == identity
                for name, identity in before.items()),
            "filesystem transport directory changed during complete read")
    return values


def write_filesystem_closure(root, inventory, values):
    """Create only the exact seven members; unchanged sources are not duplicated."""
    root = Path(root).absolute()
    modes = filesystem_modes(inventory)
    require(set(values) == set(filesystem.MEMBERS), "complete filesystem source closure required")
    filesystem._make_private(root, modes)
    for name in filesystem.MEMBERS:
        with filesystem._new_file(root, name, modes[name]) as descriptor:
            filesystem._write(descriptor, values[name])
    require(filesystem_closure(root, inventory) == values,
            "filesystem transport complete write/readback differs")


def transport_filesystem(selection, output):
    values = selection.transport()
    write_filesystem_closure(Path(output).absolute() / FILESYSTEM_TRANSPORT,
                             selection.expected, values)
    require(selection.transport() == values, "filesystem source changed during transport")


def restore_directory_modes(root, names):
    """Change modes through held directory FDs after original complete bytes bind."""
    root = Path(root).absolute()
    for name in names:
        path = root / name
        before = shell_profile.directory_identity(path)
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            opened = os.fstat(descriptor)
            stamp = lambda info: (info.st_dev, info.st_ino, info.st_mode,
                                  info.st_mtime_ns, info.st_ctime_ns)
            require(opened.st_uid == os.getuid() and stamp(opened) == before,
                    "filesystem directory changed before held mode restoration")
            os.fchmod(descriptor, 0o700)
            after = os.fstat(descriptor)
            require(stamp(after) == shell_profile.directory_identity(path)
                    and (after.st_dev, after.st_ino) == before[:2],
                    "filesystem directory changed during held mode restoration")
        finally:
            os.close(descriptor)


def admit_filesystem_transport(pipeline, inventory, data, receipt_path, report_path,
                               expected, invocation, *, exact_files):
    receipt = pipeline.read_json(receipt_path)
    binding = {"group": "view", "invocation": invocation, "prepared_sha256": expected,
               "tests": list(pipeline.partition_tests()["view"])}
    require(set(receipt) == {"schema", "binding", "files", "directories", "report_sha256"}
            and receipt["schema"] == "hepta.runtime.native-shard.v2"
            and shell_profile.encoded(receipt["binding"]) == shell_profile.encoded(binding)
            and pipeline.digest(report_path) == receipt["report_sha256"],
            "original view shard binding differs before filesystem restoration")
    root = Path(data).absolute() / FILESYSTEM_TRANSPORT
    values = filesystem_closure(root, inventory, exact_modes=not exact_files)
    modes = filesystem_modes(inventory)
    wanted = {FILESYSTEM_TRANSPORT + "/" + name:
              {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "mode": modes[name]}
              for name, raw in values.items()}
    require(type(receipt["files"]) is dict
            and shell_profile.encoded({name: row for name, row in receipt["files"].items()
                if name == FILESYSTEM_TRANSPORT or name.startswith(FILESYSTEM_TRANSPORT + "/")})
                == shell_profile.encoded(wanted),
            "original view receipt omits or changes a filesystem profile member")
    expected_directories = sorted(FILESYSTEM_TRANSPORT + ("/" + name if name else "")
                                  for name in directories(modes))
    require(type(receipt["directories"]) is list
            and [name for name in receipt["directories"]
                 if name == FILESYSTEM_TRANSPORT or name.startswith(FILESYSTEM_TRANSPORT + "/")]
                == expected_directories,
            "original view receipt filesystem directory domain differs")
    if exact_files:
        pipeline.verify_files(Path(data), wanted, restore_modes=True)
        restore_directory_modes(data, expected_directories)
    require(filesystem_closure(root, inventory) == values,
            "complete filesystem transport changed during mode restoration")
    return values


def reopen_filesystem(source, private, inventory, data):
    values = filesystem_closure(Path(data).absolute() / FILESYSTEM_TRANSPORT, inventory)
    private = Path(private).absolute()
    exists = private.exists() or private.is_symlink()
    selection = filesystem.Selection(source, private, inventory, create=not exists)
    require(selection.transport() == values,
            "reopened complete filesystem source differs from actual transported profile")
    selection.verify()
    return selection


class FilesystemBinding:
    """Admit the original source first; retain every original reader invocation."""

    def __init__(self, pipeline, source, output, inventory, *, create):
        self.pipeline = pipeline
        self.source, self.output = Path(source).absolute(), Path(output).absolute()
        self.private = self.output.with_name(self.output.name + ".filesystem-hex-v1")
        self.inventory, self.create = inventory, create
        self.selection, self.binding = None, None
        self.original_prepared = pipeline.admit_prepared
        self.original_export = pipeline.export_shard
        self.original_admit = pipeline.admit_shard

    def activate(self, selection):
        require(self.selection is None, "filesystem profile was already selected")
        self.selection = selection
        self.binding = selection.bind(self.pipeline.q)
        self.binding.__enter__()

    def __enter__(self):
        def prepared(output, hepta, expected, invocation, *, exact=True):
            result = self.original_prepared(output, hepta, expected, invocation, exact=exact)
            if self.create and self.selection is None:
                require(exact is True and Path(output).absolute() == self.output,
                        "filesystem selection requires original complete prepared admission")
                exists = self.private.exists() or self.private.is_symlink()
                self.activate(filesystem.Selection(self.source, self.private, self.inventory,
                                                    create=not exists))
            return result

        def export(output, destination, seal, report):
            require(Path(output).absolute() == self.output
                    and report.get("qualification_shard", {}).get("group") == "view"
                    and self.selection is not None,
                    "only the selected view shard may publish the filesystem profile")
            transport_filesystem(self.selection, output)
            return self.original_export(output, destination, seal, report)

        def admit(data, receipt_path, report_path, prepared, expected, invocation, group, *, exact_files):
            if group == "view":
                admitted = admit_filesystem_transport(self.pipeline, self.inventory, data, receipt_path,
                    report_path, expected, invocation, exact_files=exact_files)
                selection = reopen_filesystem(self.source, self.private, self.inventory, data)
                if self.selection is None:
                    self.activate(selection)
                else:
                    require(shell_profile.encoded(selection.description)
                            == shell_profile.encoded(self.selection.description),
                            "one pipeline contains mixed filesystem profiles")
                    self.selection.verify()
            elif exact_files:
                require(not (Path(data) / FILESYSTEM_TRANSPORT).exists()
                        and not (Path(data) / FILESYSTEM_TRANSPORT).is_symlink(),
                        "only the view shard may supply the filesystem profile")
            result = self.original_admit(data, receipt_path, report_path, prepared,
                                         expected, invocation, group, exact_files=exact_files)
            if group == "view":
                require(filesystem_closure(Path(data) / FILESYSTEM_TRANSPORT, self.inventory) == admitted,
                        "filesystem transport changed during original complete shard admission")
                self.selection.verify()
            return result

        self.pipeline.admit_prepared = prepared
        self.pipeline.export_shard = export
        self.pipeline.admit_shard = admit
        return self

    def require_output(self):
        require(self.selection is not None, "pipeline never admitted its selected filesystem source")
        require(filesystem_closure(self.output / FILESYSTEM_TRANSPORT, self.inventory)
                == self.selection.transport(), "final pipeline lost or replaced the filesystem closure")
        self.selection.verify()

    def __exit__(self, kind, error, trace):
        self.pipeline.admit_prepared = self.original_prepared
        self.pipeline.export_shard = self.original_export
        self.pipeline.admit_shard = self.original_admit
        if self.binding is not None:
            return self.binding.__exit__(kind, error, trace)
        return False


def implementation_identity():
    root = Path(__file__).resolve().parent
    return {name: shell_profile.pin(shell_profile.ordinary(root, name)) for name in IMPLEMENTATIONS}


class PartitionBinding:
    """Keep the original two-lane worker and OS owner, including their verifier.

    Both owner groups select the same explicit worker prefix and full adapter
    implementation pins. Only the original view group binds filesystem source.
    The existing worker, plan, scheduler, wait loop, cleanup and verify_owners
    functions execute unchanged; they call the three bound functions below.
    """

    def __init__(self, module, source, arguments, inventory):
        self.module, self.source, self.arguments, self.inventory = module, source, arguments, inventory
        self.original_identity = module.identity
        self.original_command = module.worker_command
        self.original_loader = module.load_pipeline
        self.contexts = ExitStack()
        self.selection = None
        self.loaded = False
        self.initial_implementation = implementation_identity()

    def __enter__(self):
        def identity(source):
            actual = implementation_identity()
            require(actual == self.initial_implementation, "explicit observer implementation changed")
            return {"schema": PROFILE, "original_partition": self.original_identity(source),
                    "implementations": actual,
                    "shell_profile": shell_profile.PROFILE, "filesystem_profile": filesystem.PROFILE,
                    "original_owner_and_schedule_unchanged": True,
                    "whole_pipeline_qualified": False, "historical_pass_relabelled": False}

        def command(source, hepta, output, destination, evidence, group, invocation, prepared_sha256, python=None):
            original = self.original_command(source, hepta, output, destination, evidence,
                                             group, invocation, prepared_sha256, python=python)
            require(original[1:3] == ["-I", "-B"] and original[3] == self.module.__file__
                    and original[4] == "worker", "original owner worker entry changed")
            return [*original[:3], str(Path(__file__).resolve()), "--profile", PROFILE,
                    "--source", str(Path(source).absolute()), "--entry", "partition", "--", *original[3:]]

        def load(source):
            require(not self.loaded and Path(source).absolute() == self.source,
                    "one original source-bound partition worker load required")
            self.loaded = True
            pipeline = self.original_loader(source)
            group = one_argument(self.arguments, "--group")
            if group == "view":
                self.selection = self.contexts.enter_context(FilesystemBinding(
                    pipeline, self.source, shell.output_argument(self.arguments), self.inventory, create=True))
            return pipeline

        self.module.identity, self.module.worker_command, self.module.load_pipeline = identity, command, load
        return self

    def require_output(self):
        if self.arguments[0] == "worker":
            require(self.loaded, "original partition worker did not load its complete pipeline")
            if one_argument(self.arguments, "--group") == "view":
                require(self.selection is not None, "view partition did not bind its selected source")
                self.selection.require_output()
        require(implementation_identity() == self.initial_implementation,
                "explicit observer implementation changed during partition execution")

    def __exit__(self, kind, error, trace):
        self.module.identity = self.original_identity
        self.module.worker_command = self.original_command
        self.module.load_pipeline = self.original_loader
        return self.contexts.__exit__(kind, error, trace)


def one_argument(arguments, name):
    require(arguments.count(name) == 1, "one explicit original argument required: " + name)
    position = arguments.index(name)
    require(position + 1 < len(arguments), "original argument value is missing: " + name)
    return arguments[position + 1]


def selected_arguments(kind, source, supplied):
    if kind != "partition":
        return shell.selected_arguments(kind, source, supplied)
    original = str(Path(__file__).resolve().with_name("hia_native_partition.py"))
    require(len(supplied) >= 2 and supplied[0] == original
            and supplied[1] in ("run", "worker", "verify"),
            "exact original current partition entry and action required")
    result = supplied[1:]
    require(one_argument(result, "--source") == str(source),
            "partition source differs from the explicit selected source")
    if result[0] != "verify":
        require(one_argument(result, "--group") in ("view", "system"),
                "complete original current partition group required")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=(PROFILE,), required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--entry", choices=("native", "partition", "original"), required=True)
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    source = args.source.absolute()
    supplied = args.arguments[1:] if args.arguments[:1] == ["--"] else args.arguments
    arguments = selected_arguments(args.entry, source, supplied)
    require(source.resolve(strict=True) == source, "ordinary complete original source root required")
    before = preparation.snapshot(source)
    require(all(before.get(name, {}).get("sha256") == pin for name, pin in shell.HISTORICAL.items()),
            "original pipeline or qualification source changed")
    initial_implementation = implementation_identity()
    saved_path, saved_argv = sys.path[:], sys.argv[:]
    sys.path.insert(0, str(source / "scripts"))
    try:
        with ExitStack() as contexts:
            required = []
            if args.entry == "partition":
                root = Path(__file__).resolve().parent
                entry = shell.load_module(root, "hia_native_partition.py", "hia_native_partition")
                chosen = contexts.enter_context(PartitionBinding(entry, source, arguments, before))
                required.append(chosen)
            else:
                output = shell.output_argument(arguments)
                pipeline = shell.load_module(source, "scripts/hia_native_pipeline.py", "hia_native_pipeline")
                require(pipeline.q.ROOT == source, "loaded original qualification source differs")
                shell_binding = contexts.enter_context(shell.PipelineBinding(
                    pipeline, source, output, before,
                    create=args.entry == "native" and arguments[0] == "shard"))
                required.append(shell_binding)
                if args.entry == "original" or arguments[0] == "collect":
                    fs_binding = contexts.enter_context(FilesystemBinding(
                        pipeline, source, output, before, create=False))
                    required.append(fs_binding)
                if args.entry == "original":
                    shell_binding.activate(shell.reopen(source, shell_binding.private, before, output))
                    fs_binding.activate(reopen_filesystem(source, fs_binding.private, before, output))
                    entry = shell.load_module(source, "scripts/hia_native_rust_pipeline.py", "hia_native_rust_pipeline")
                else:
                    entry = pipeline
            sys.argv = [entry.__file__, *arguments]
            result = entry.main()
            require(result == 0, "original selected pipeline entry failed")
            for chosen in required:
                chosen.require_output()
        require(shell_profile.encoded(preparation.snapshot(source)) == shell_profile.encoded(before),
                "complete original source changed during explicit profile execution")
        return result
    finally:
        sys.path[:], sys.argv[:] = saved_path, saved_argv
        require(shell_profile.encoded(preparation.snapshot(source)) == shell_profile.encoded(before)
                and implementation_identity() == initial_implementation,
                "original source or explicit observer implementation changed")


if __name__ == "__main__":
    raise SystemExit(main())
