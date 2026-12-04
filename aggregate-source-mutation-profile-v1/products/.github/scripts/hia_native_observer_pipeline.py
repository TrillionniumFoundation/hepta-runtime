# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit source profiles around unchanged native/original pipeline entries.

The selected shell, filesystem and copied view fixtures travel with their actual
native shards. Every reader reopens all selected source closures before calling the
original full-byte evidence reader. The two current partition owners retain
their original scheduler, wait, cleanup and receipt verifier. This adapter
does not qualify a native case, transfer an earlier PASS, or change a budget.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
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
import hia_native_view_fixture_profile as view_fixtures
import hia_native_view_public_pipeline_profile as view_public
import hia_native_view_public_original_profile as view_original

PROFILE = "hepta.runtime.current-source-observers.v2"
FILESYSTEM_TRANSPORT = "current-filesystem-hex-v1"
REAL_OS_PROFILE = "hepta.runtime.shell-real-os-esrch.v1"
REAL_OS_IMPLEMENTATIONS = ("hia_native_shell_real_os_profile.py", "hia_native_shell_real_os_pipeline.py")
BATCH_FIXTURE_PROFILE = "hepta.runtime.batch-fixture-copy.v1"
VIEW_PUBLIC_PROFILE = "hepta.runtime.view-public-pipeline-fixture.v1"
AGGREGATE_MUTATION_PROFILE = "hepta.runtime.aggregate-source-mutation-epochs.v1"
AGGREGATE_MUTATION_IMPLEMENTATIONS = ("hia_native_aggregate_mutation_profile.py",)
BATCH_FIXTURE_IMPLEMENTATIONS = ("hia_native_batch_fixture_copy_profile.py",)
IMPLEMENTATIONS = (
    "hia_native_observer_pipeline.py",
    "hia_shell_process_observer_profile.py",
    "hia_shell_process_observer_pipeline.py",
    "hia_native_filesystem_hex_profile.py",
    "hia_native_view_fixture_profile.py",
    "hia_native_view_public_pipeline_profile.py",
    "hia_native_view_public_original_profile.py",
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



def transport_view_fixtures(selection, output):
    values = selection.transport()
    view_fixtures.write_closure(Path(output).absolute() / view_fixtures.TRANSPORT, values)
    require(selection.transport() == values, "selected view fixtures changed during transport")


def admit_view_fixture_transport(pipeline, data, receipt_path, report_path,
                                 expected, invocation, *, exact_files):
    receipt = pipeline.read_json(receipt_path)
    binding = {"group": "view", "invocation": invocation, "prepared_sha256": expected,
               "tests": list(pipeline.partition_tests()["view"])}
    require(set(receipt) == {"schema", "binding", "files", "directories", "report_sha256"}
            and receipt["schema"] == "hepta.runtime.native-shard.v2"
            and shell_profile.encoded(receipt["binding"]) == shell_profile.encoded(binding)
            and pipeline.digest(report_path) == receipt["report_sha256"],
            "original view shard binding differs before fixture restoration")
    root = Path(data).absolute() / view_fixtures.TRANSPORT
    values = view_fixtures.closure(root, exact_modes=not exact_files)
    wanted = {view_fixtures.TRANSPORT + "/" + name:
              {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "mode": 0o400}
              for name, raw in values.items()}
    require(type(receipt["files"]) is dict
            and shell_profile.encoded({name: row for name, row in receipt["files"].items()
                if name == view_fixtures.TRANSPORT or name.startswith(view_fixtures.TRANSPORT + "/")})
                == shell_profile.encoded(wanted),
            "original view receipt omits or changes a selected fixture member")
    expected_directories = sorted(view_fixtures.TRANSPORT + ("/" + name if name else "")
                                  for name in directories(view_fixtures.MEMBERS))
    require(type(receipt["directories"]) is list
            and [name for name in receipt["directories"]
                 if name == view_fixtures.TRANSPORT or name.startswith(view_fixtures.TRANSPORT + "/")]
                == expected_directories,
            "original view receipt fixture directory domain differs")
    if exact_files:
        pipeline.verify_files(Path(data), wanted, restore_modes=True)
        restore_directory_modes(data, expected_directories)
    require(view_fixtures.closure(root) == values,
            "selected fixture transport changed during original mode restoration")
    return values


def reopen_view_fixtures(source, private, inventory, data):
    values = view_fixtures.closure(Path(data).absolute() / view_fixtures.TRANSPORT)
    private = Path(private).absolute()
    selection = view_fixtures.Selection(source, private, inventory,
        create=not (private.exists() or private.is_symlink()))
    require(selection.transport() == values,
            "reopened selected fixtures differ from the actual transported profile")
    selection.verify()
    return selection


@contextmanager
def bind_filesystem_original_callback(qualification, filesystem_record, view_record):
    """Connect the two held record owners for the original filesystem caller."""
    adapter = sys.modules.get(filesystem.MODULE)
    require(adapter is not None and qualification.record_check is view_record
            and filesystem_record is not view_record,
            "combined filesystem/view callback owners are missing")
    original = adapter.execute_original
    active = True

    def owned():
        require(active and sys.modules.get(filesystem.MODULE) is adapter
                and adapter.execute_original is execute
                and qualification.record_check is view_record,
                "combined filesystem/view callback ownership changed")
        rust = sys.modules.get("compare_hia_runtime_rust")
        require(rust is None or rust.record_check is view_record,
                "combined original filesystem caller alias changed")

    def execute(source, output, report, rustc, callback, completed):
        owned()
        # The admitted view wrapper delegates filesystem commands to this
        # exact filesystem owner. Unknown callbacks still reach the original
        # filesystem allowlist unchanged and are refused by that owner.
        selected_callback = filesystem_record if callback is view_record else callback
        try:
            result = original(source, output, report, rustc, selected_callback, completed)
        except BaseException as primary:
            try:
                owned()
            except BaseException as secondary:
                BaseException.add_note(primary, "Filesystem callback ownership: " + repr(secondary))
            raise
        owned()
        return result

    adapter.execute_original = execute
    primary = None
    try:
        owned()
        yield
    except BaseException as error:
        primary = error
        raise
    finally:
        failure = None
        try:
            owned()
        except BaseException as error:
            failure = error
        if adapter.execute_original is execute:
            adapter.execute_original = original
        active = False
        if failure is not None:
            if primary is None:
                raise failure
            BaseException.add_note(primary, "Filesystem callback restoration: " + repr(failure))


class FilesystemBinding:
    """Admit the original source first; retain every original reader invocation."""

    def __init__(self, pipeline, source, output, inventory, *, create, view_fixture_profile=False):
        self.pipeline = pipeline
        self.source, self.output = Path(source).absolute(), Path(output).absolute()
        self.private = self.output.with_name(self.output.name + ".filesystem-hex-v1")
        self.inventory, self.create = inventory, create
        self.selection, self.binding = None, None
        self.view_fixture_profile = view_fixture_profile
        self.view_private = self.output.with_name(self.output.name + ".view-fixture-copy-v1")
        self.view_selection = None
        self.original_prepared = pipeline.admit_prepared
        self.original_export = pipeline.export_shard
        self.original_admit = pipeline.admit_shard

    def activate(self, selection, view_selection=None):
        require(self.selection is None, "filesystem profile was already selected")
        require((view_selection is not None) == self.view_fixture_profile,
                "explicit combined view fixture profile selection differs")
        binding = ExitStack()
        binding.__enter__()
        try:
            # The original filesystem record wrapper must bind first. The view
            # wrapper delegates every other command to that exact owner.
            binding.enter_context(selection.bind(self.pipeline.q))
            if self.view_fixture_profile:
                filesystem_record = self.pipeline.q.record_check
                binding.enter_context(view_selection.bind(self.pipeline.q))
                binding.enter_context(bind_filesystem_original_callback(
                    self.pipeline.q, filesystem_record, self.pipeline.q.record_check))
        except BaseException:
            binding.__exit__(*sys.exc_info())
            raise
        self.selection, self.view_selection, self.binding = selection, view_selection, binding

    def __enter__(self):
        def prepared(output, hepta, expected, invocation, *, exact=True):
            result = self.original_prepared(output, hepta, expected, invocation, exact=exact)
            if self.create and self.selection is None:
                require(exact is True and Path(output).absolute() == self.output,
                        "filesystem selection requires original complete prepared admission")
                exists = self.private.exists() or self.private.is_symlink()
                fs_selection = filesystem.Selection(self.source, self.private, self.inventory,
                                                    create=not exists)
                view_selection = None
                if self.view_fixture_profile:
                    view_exists = self.view_private.exists() or self.view_private.is_symlink()
                    view_selection = view_fixtures.Selection(self.source, self.view_private,
                                                            self.inventory, create=not view_exists)
                self.activate(fs_selection, view_selection)
            return result

        def export(output, destination, seal, report):
            require(Path(output).absolute() == self.output
                    and report.get("qualification_shard", {}).get("group") == "view"
                    and self.selection is not None,
                    "only the selected view shard may publish the filesystem profile")
            transport_filesystem(self.selection, output)
            if self.view_fixture_profile:
                transport_view_fixtures(self.view_selection, output)
            return self.original_export(output, destination, seal, report)

        def admit(data, receipt_path, report_path, prepared, expected, invocation, group, *, exact_files):
            if group == "view":
                admitted = admit_filesystem_transport(self.pipeline, self.inventory, data, receipt_path,
                    report_path, expected, invocation, exact_files=exact_files)
                selection = reopen_filesystem(self.source, self.private, self.inventory, data)
                view_selection, view_admitted = None, None
                if self.view_fixture_profile:
                    view_admitted = admit_view_fixture_transport(self.pipeline, data, receipt_path,
                        report_path, expected, invocation, exact_files=exact_files)
                    view_selection = reopen_view_fixtures(self.source, self.view_private,
                                                           self.inventory, data)
                if self.selection is None:
                    self.activate(selection, view_selection)
                else:
                    require(shell_profile.encoded(selection.description)
                            == shell_profile.encoded(self.selection.description),
                            "one pipeline contains mixed filesystem profiles")
                    self.selection.verify()
                    if self.view_fixture_profile:
                        require(shell_profile.encoded(view_selection.description)
                                == shell_profile.encoded(self.view_selection.description),
                                "one pipeline contains mixed view fixture profiles")
                        self.view_selection.verify()
            elif exact_files:
                require(not (Path(data) / FILESYSTEM_TRANSPORT).exists()
                        and not (Path(data) / FILESYSTEM_TRANSPORT).is_symlink(),
                        "only the view shard may supply the filesystem profile")
                if self.view_fixture_profile:
                    require(not (Path(data) / view_fixtures.TRANSPORT).exists()
                            and not (Path(data) / view_fixtures.TRANSPORT).is_symlink(),
                            "only the view shard may supply selected view fixtures")
            result = self.original_admit(data, receipt_path, report_path, prepared,
                                         expected, invocation, group, exact_files=exact_files)
            if group == "view":
                require(filesystem_closure(Path(data) / FILESYSTEM_TRANSPORT, self.inventory) == admitted,
                        "filesystem transport changed during original complete shard admission")
                self.selection.verify()
                if self.view_fixture_profile:
                    require(view_fixtures.closure(Path(data) / view_fixtures.TRANSPORT) == view_admitted,
                            "selected fixtures changed during original complete shard admission")
                    self.view_selection.verify()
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
        if self.view_fixture_profile:
            require(self.view_selection is not None
                    and view_fixtures.closure(self.output / view_fixtures.TRANSPORT)
                    == self.view_selection.transport(),
                    "final pipeline lost or replaced its selected view fixtures")
            self.view_selection.verify()

    def __exit__(self, kind, error, trace):
        self.pipeline.admit_prepared = self.original_prepared
        self.pipeline.export_shard = self.original_export
        self.pipeline.admit_shard = self.original_admit
        if self.binding is not None:
            return self.binding.__exit__(kind, error, trace)
        return False


def implementation_identity(*, shell_real_os_profile=False, batch_fixture_profile=False, aggregate_mutation_profile=False):
    root = Path(__file__).resolve().parent
    names = (IMPLEMENTATIONS + (REAL_OS_IMPLEMENTATIONS if shell_real_os_profile else ())
             + (BATCH_FIXTURE_IMPLEMENTATIONS if batch_fixture_profile else ())
             + (AGGREGATE_MUTATION_IMPLEMENTATIONS if aggregate_mutation_profile else ()))
    return {name: list(shell_profile.pin(shell_profile.ordinary(root, name))) for name in names}


class PartitionBinding:
    """Keep the original two-lane worker and OS owner, including their verifier.

    Both owner groups select the same explicit worker prefix and full adapter
    implementation pins. Only the original view group binds filesystem source.
    The existing worker, plan, scheduler, wait loop, cleanup and verify_owners
    functions execute unchanged; they call the three bound functions below.
    """

    def __init__(self, module, source, arguments, inventory, *, view_fixture_profile=False, shell_real_os_profile=False):
        self.module, self.source, self.arguments, self.inventory = module, source, arguments, inventory
        self.shell_real_os_profile = shell_real_os_profile
        self.view_fixture_profile = view_fixture_profile
        self.original_identity = module.identity
        self.original_command = module.worker_command
        self.original_loader = module.load_pipeline
        self.contexts = ExitStack()
        self.selection = None
        self.loaded = False
        self.initial_implementation = (implementation_identity(shell_real_os_profile=True)
                                       if self.shell_real_os_profile else implementation_identity())

    def __enter__(self):
        def identity(source):
            actual = (implementation_identity(shell_real_os_profile=True)
                      if self.shell_real_os_profile else implementation_identity())
            require(actual == self.initial_implementation, "explicit observer implementation changed")
            return {"schema": PROFILE, "original_partition": self.original_identity(source),
                    **({"shell_real_os_profile": REAL_OS_PROFILE} if self.shell_real_os_profile else {}),
                    "implementations": actual,
                    "shell_profile": shell_profile.PROFILE, "filesystem_profile": filesystem.PROFILE,
                    "view_fixture_profile": view_fixtures.PROFILE if self.view_fixture_profile else None,
                    "original_owner_and_schedule_unchanged": True,
                    "whole_pipeline_qualified": False, "historical_pass_relabelled": False}

        def command(source, hepta, output, destination, evidence, group, invocation, prepared_sha256, python=None):
            original = self.original_command(source, hepta, output, destination, evidence,
                                             group, invocation, prepared_sha256, python=python)
            require(original[1:3] == ["-I", "-B"] and original[3] == self.module.__file__
                    and original[4] == "worker", "original owner worker entry changed")
            return [*original[:3], str(Path(__file__).resolve()), "--profile", PROFILE,
                    "--source", str(Path(source).absolute()), "--entry", "partition",
                    *(["--shell-real-os-profile", REAL_OS_PROFILE] if self.shell_real_os_profile else []),
                    "--", *original[3:]]

        def load(source):
            require(not self.loaded and Path(source).absolute() == self.source,
                    "one original source-bound partition worker load required")
            self.loaded = True
            pipeline = self.original_loader(source)
            group = one_argument(self.arguments, "--group")
            if group == "view":
                options = {"view_fixture_profile": True} if self.view_fixture_profile else {}
                self.selection = self.contexts.enter_context(FilesystemBinding(
                    pipeline, self.source, shell.output_argument(self.arguments), self.inventory,
                    create=True, **options))
            return pipeline

        self.module.identity, self.module.worker_command, self.module.load_pipeline = identity, command, load
        return self

    def require_output(self):
        if self.arguments[0] == "worker":
            require(self.loaded, "original partition worker did not load its complete pipeline")
            if one_argument(self.arguments, "--group") == "view":
                require(self.selection is not None, "view partition did not bind its selected source")
                self.selection.require_output()
        require((implementation_identity(shell_real_os_profile=True)
                 if self.shell_real_os_profile else implementation_identity()) == self.initial_implementation,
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
    parser.add_argument("--shell-real-os-profile", choices=(REAL_OS_PROFILE,))
    parser.add_argument("--batch-fixture-profile", choices=(BATCH_FIXTURE_PROFILE,))
    parser.add_argument("--view-public-profile", choices=(VIEW_PUBLIC_PROFILE,))
    parser.add_argument("--aggregate-mutation-profile", choices=(AGGREGATE_MUTATION_PROFILE,))
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--entry", choices=("native", "partition", "original"), required=True)
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    require(not args.batch_fixture_profile or args.entry == "original",
            "batch fixture profile requires an explicit original entry")
    require(not args.view_public_profile or args.entry == "original",
            "public view profile requires an explicit original entry")
    source = args.source.absolute()
    supplied = args.arguments[1:] if args.arguments[:1] == ["--"] else args.arguments
    arguments = selected_arguments(args.entry, source, supplied)
    require(not args.aggregate_mutation_profile or (args.entry == "original" and arguments[0] == "collect"
            and args.batch_fixture_profile and args.view_public_profile),
            "aggregate mutation epochs require the explicit original collect and held fixture profiles")
    require(source.resolve(strict=True) == source, "ordinary complete original source root required")
    before = preparation.snapshot(source)
    require(all(before.get(name, {}).get("sha256") == pin for name, pin in shell.HISTORICAL.items()),
            "original pipeline or qualification source changed")
    initial_implementation = implementation_identity(
        shell_real_os_profile=bool(args.shell_real_os_profile),
        batch_fixture_profile=bool(args.batch_fixture_profile),
        **({"aggregate_mutation_profile": True} if args.aggregate_mutation_profile else {}))
    aggregate_binding, aggregate_complete = None, False
    saved_path, saved_argv = sys.path[:], sys.argv[:]
    sys.path.insert(0, str(source / "scripts"))
    try:
        with ExitStack() as contexts:
            required = []
            if args.entry == "partition":
                root = Path(__file__).resolve().parent
                entry = shell.load_module(root, "hia_native_partition.py", "hia_native_partition")
                chosen = contexts.enter_context(PartitionBinding(entry, source, arguments, before,
                                                                  view_fixture_profile=True,
                    **({"shell_real_os_profile": True} if args.shell_real_os_profile else {})))
                required.append(chosen)
            else:
                output = shell.output_argument(arguments)
                pipeline = shell.load_module(source, "scripts/hia_native_pipeline.py", "hia_native_pipeline")
                require(pipeline.q.ROOT == source, "loaded original qualification source differs")
                shell_binding = contexts.enter_context(shell.PipelineBinding(
                    pipeline, source, output, before,
                    create=args.entry == "native" and arguments[0] == "shard"))
                required.append(shell_binding)
                real_os_binding = None
                if args.shell_real_os_profile:
                    import hia_native_shell_real_os_pipeline as real_os
                    real_os_binding = contexts.enter_context(real_os.PipelineBinding(
                        pipeline, source, output, before,
                        create=args.entry == "native" and arguments[0] == "shard"))
                    required.append(real_os_binding)
                if args.entry == "original" or arguments[0] == "collect":
                    fs_binding = contexts.enter_context(FilesystemBinding(
                        pipeline, source, output, before, create=False, view_fixture_profile=True))
                    required.append(fs_binding)
                if args.entry == "original":
                    shell_binding.activate(shell.reopen(source, shell_binding.private, before, output))
                    if real_os_binding is not None:
                        real_os_binding.activate(real_os.reopen(source, real_os_binding.private, before, output))
                    fs_binding.activate(reopen_filesystem(source, fs_binding.private, before, output),
                        reopen_view_fixtures(source, fs_binding.view_private, before, output))
                    if args.view_public_profile:
                        public_binding = contexts.enter_context(view_public.Binding(fs_binding.view_selection, output))
                    entry = shell.load_module(source, "scripts/hia_native_rust_pipeline.py", "hia_native_rust_pipeline")
                    if args.view_public_profile:
                        required.append(contexts.enter_context(view_original.Binding(entry, public_binding, arguments)))
                    if args.batch_fixture_profile:
                        import hia_native_batch_fixture_copy_profile as batch_fixtures
                        batch_binding = contexts.enter_context(batch_fixtures.Binding(
                            entry, source, output, before, arguments))
                        required.append(batch_binding)
                    if real_os_binding is not None:
                        contexts.enter_context(real_os_binding.selection.bind_original(entry.r))
                    if args.aggregate_mutation_profile:
                        import hia_native_aggregate_mutation_profile as mutation_epochs
                        aggregate_binding = contexts.enter_context(mutation_epochs.Binding(
                            entry, source, output, before, arguments,
                            (fs_binding.selection, fs_binding.view_selection, batch_binding.selection)))
                        required.append(aggregate_binding)
                else:
                    entry = pipeline
            sys.argv = [entry.__file__, *arguments]
            result = entry.main() if aggregate_binding is None else aggregate_binding.capture_main()
            require(result == 0, "original selected pipeline entry failed")
            for chosen in required:
                chosen.require_output()
        require(shell_profile.encoded(preparation.snapshot(source)) == shell_profile.encoded(before),
                "complete original source changed during explicit profile execution")
        aggregate_complete = True
        return result
    finally:
        sys.path[:], sys.argv[:] = saved_path, saved_argv
        if aggregate_binding is None:
            require(shell_profile.encoded(preparation.snapshot(source)) == shell_profile.encoded(before)
                    and implementation_identity(shell_real_os_profile=bool(args.shell_real_os_profile),
                        batch_fixture_profile=bool(args.batch_fixture_profile)) == initial_implementation,
                    "original source or explicit observer implementation changed")
        else:
            def original_guard():
                require(shell_profile.encoded(preparation.snapshot(source)) == shell_profile.encoded(before)
                        and implementation_identity(shell_real_os_profile=bool(args.shell_real_os_profile),
                            batch_fixture_profile=bool(args.batch_fixture_profile),
                            aggregate_mutation_profile=True) == initial_implementation,
                        "original source or explicit observer implementation changed")
            aggregate_binding.final_source_guard(sys.exc_info()[1], original_guard)
            if aggregate_complete:
                aggregate_binding.publish_stdout()


if __name__ == "__main__":
    raise SystemExit(main())
