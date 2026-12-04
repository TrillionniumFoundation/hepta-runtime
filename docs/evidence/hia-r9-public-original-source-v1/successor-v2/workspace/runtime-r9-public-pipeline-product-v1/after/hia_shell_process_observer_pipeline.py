# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit execution and collection adapter for the shell observer v2.

Original scripts, schemas, native images, process budgets and checks remain
unchanged. The three private source files travel in the shell shard. A later
reader consumes those complete bytes, reopens the same logical source closure,
and binds both original command calculation and evidence-module selection.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import stat
import sys
import types

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_native_prepare as preparation
import hia_shell_process_observer_profile as profile

TRANSPORT = "current-shell-observer-v2"
MEMBERS = (profile.OBSERVER, profile.CASES, profile.RECEIPT)
HISTORICAL = {
    "scripts/hia_native_pipeline.py": "2b1ad75b1c7e3f60d4cca8a0c80e77e2cf3e8e21806800af2e1abbbdb9dc7665",
    "scripts/qualify_hia_runtime_native.py": "12c0841eff3743cb8b3a5527e1d5a7a3815fe894bbb21a587a5a36cb6cb3220f",
}


def require(value, message):
    profile.require(value, message)


def closure(root, *, exact_modes=True):
    root = Path(root).absolute()
    for name in ("", "tests", "tests/hia_native"):
        profile.directory_identity(root / name)
        require(not exact_modes or stat.S_IMODE((root / name).lstat().st_mode) == 0o700,
                "transported profile directory mode differs")
    require({p.name for p in root.iterdir()} == {"tests", profile.RECEIPT}
            and {p.name for p in (root / "tests").iterdir()} == {"hia_native"}
            and {p.name for p in (root / "tests/hia_native").iterdir()}
                == {"shell_process_transport.py", "shell_process_cases.py"},
            "transported profile closure is incomplete or has additional members")
    values = {}
    for name in MEMBERS:
        pair = preparation.fusion_regular(root, name)
        require(pair is not None and (not exact_modes or pair[1] == 0o400),
                "transported profile file or mode differs")
        values[name] = pair[0]
    require(profile.pin(values[profile.OBSERVER]) == profile.SUCCESSOR
            and profile.pin(values[profile.CASES]) == profile.CASE_PIN,
            "transported execution source bytes differ")
    require(profile.unique_json(values[profile.RECEIPT]).get("schema") == profile.PROFILE,
            "transported source profile schema differs")
    return values


def write_closure(root, values):
    root.mkdir(mode=0o700)
    (root / "tests").mkdir(mode=0o700)
    (root / "tests/hia_native").mkdir(mode=0o700)
    for name in MEMBERS:
        profile.write_new(root / name, values[name])
    for name in ("tests/hia_native", "tests", ""):
        descriptor = os.open(root / name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    require(closure(root) == values, "transported closure write differs")


def transport(selection, output):
    selection.verify()
    values = closure(selection.private)
    write_closure(Path(output).absolute() / TRANSPORT, values)
    selection.verify()


def admit_transport(pipeline, data, receipt_path, report_path, expected, invocation, *, exact_files):
    """Restore only the three fully bound source members after ordinary ZIP transport."""
    receipt = pipeline.read_json(receipt_path)
    binding = {"group": "shell", "invocation": invocation, "prepared_sha256": expected,
               "tests": list(pipeline.partition_tests()["shell"])}
    require(set(receipt) == {"schema", "binding", "files", "directories", "report_sha256"}
            and receipt["schema"] == "hepta.runtime.native-shard.v2"
            and profile.encoded(receipt["binding"]) == profile.encoded(binding)
            and pipeline.digest(report_path) == receipt["report_sha256"],
            "original shell shard binding differs before source restoration")
    root = Path(data).absolute() / TRANSPORT
    values = closure(root, exact_modes=not exact_files)
    wanted = {TRANSPORT + "/" + name: {"bytes": len(raw),
              "sha256": hashlib.sha256(raw).hexdigest(), "mode": 0o400}
              for name, raw in values.items()}
    require(type(receipt["files"]) is dict
            and profile.encoded({name: info for name, info in receipt["files"].items()
                 if name == TRANSPORT or name.startswith(TRANSPORT + "/")}) == profile.encoded(wanted),
            "original receipt omitted or changed the complete private source closure")
    directories = [TRANSPORT, TRANSPORT + "/tests", TRANSPORT + "/tests/hia_native"]
    require(type(receipt["directories"]) is list
            and [name for name in receipt["directories"]
                 if name == TRANSPORT or name.startswith(TRANSPORT + "/")] == directories,
            "original receipt private source directories differ")
    if exact_files:
        # This is the original full-byte-before-chmod primitive, restricted to
        # these three sources. The original whole-shard reader still runs next.
        pipeline.verify_files(Path(data), wanted, restore_modes=True)
        for name in directories:
            path = Path(data) / name
            before = profile.directory_identity(path)
            descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                opened = os.fstat(descriptor)
                stamp = lambda info: (info.st_dev, info.st_ino, info.st_mode,
                                      info.st_mtime_ns, info.st_ctime_ns)
                require(opened.st_uid == os.getuid() and stamp(opened) == before,
                        "held private source directory differs before mode restoration")
                os.fchmod(descriptor, 0o700)
                after = os.fstat(descriptor)
                require(stamp(after) == profile.directory_identity(path)
                        and (after.st_dev, after.st_ino) == before[:2],
                        "held private source directory changed during mode restoration")
            finally:
                os.close(descriptor)
    require(closure(root) == values, "complete private source changed during mode restoration")
    return values


def reopen(source, private, expected_inventory, data):
    values = closure(Path(data).absolute() / TRANSPORT)
    private = Path(private).absolute()
    if private.exists() or private.is_symlink():
        require(closure(private) == values, "existing private closure differs from transported bytes")
    else:
        require(private.parent.resolve(strict=True) == private.parent,
                "ordinary private source parent required")
        write_closure(private, values)
    selection = profile.Selection(source, private, expected_inventory, create=False)
    require(closure(private) == values, "reopened source differs from complete transported bytes")
    selection.verify()
    return selection


class PipelineBinding:
    """Select after original prepared admission; preserve each original call."""

    def __init__(self, pipeline, source, output, inventory, *, create):
        self.pipeline = pipeline
        self.source = Path(source).absolute()
        self.output = Path(output).absolute()
        self.private = self.output.with_name(self.output.name + ".shell-observer-v2")
        self.inventory = inventory
        self.selection = None
        self.binding = None
        self.original_export = pipeline.export_shard
        self.original_admit = pipeline.admit_shard
        self.original_prepared = pipeline.admit_prepared
        self.create = create

    def activate(self, selection):
        require(self.selection is None, "a pipeline profile was already selected")
        self.selection = selection
        self.binding = selection.bind(self.pipeline.q)
        self.binding.__enter__()

    def __enter__(self):
        def prepared(output, hepta, expected, invocation, *, exact=True):
            result = self.original_prepared(output, hepta, expected, invocation, exact=exact)
            if self.create and self.selection is None:
                require(exact is True and Path(output).absolute() == self.output,
                        "first source selection requires the original complete prepared admission")
                exists = self.private.exists() or self.private.is_symlink()
                self.activate(profile.Selection(self.source, self.private, self.inventory,
                                                create=not exists))
            return result

        def export(output, destination, seal, report):
            require(Path(output).absolute() == self.output
                    and report.get("qualification_shard", {}).get("group") == "shell"
                    and self.selection is not None,
                    "only the selected shell shard may publish this source closure")
            transport(self.selection, output)
            return self.original_export(output, destination, seal, report)

        def admit(data, receipt_path, report_path, prepared, expected, invocation, group, *, exact_files):
            if group == "shell":
                admitted = admit_transport(self.pipeline, data, receipt_path, report_path,
                                             expected, invocation, exact_files=exact_files)
                selection = reopen(self.source, self.private, self.inventory, data)
                if self.selection is None:
                    self.activate(selection)
                else:
                    require(selection.description == self.selection.description,
                            "one pipeline contains mixed shell observer profiles")
                    self.selection.verify()
            elif exact_files:
                require(not (Path(data) / TRANSPORT).exists()
                        and not (Path(data) / TRANSPORT).is_symlink(),
                        "only the shell shard may supply the private observer")
            result = self.original_admit(data, receipt_path, report_path, prepared, expected,
                                         invocation, group, exact_files=exact_files)
            if group == "shell":
                require(closure(Path(data) / TRANSPORT) == admitted,
                        "transported private source changed during original shard admission")
                self.selection.verify()
            return result

        self.pipeline.admit_prepared = prepared
        self.pipeline.export_shard = export
        self.pipeline.admit_shard = admit
        return self

    def require_output(self):
        require(self.selection is not None, "the pipeline never admitted the selected shell source")
        values = closure(self.output / TRANSPORT)
        require(values == closure(self.private), "final pipeline lost or replaced the transported closure")
        self.selection.verify()

    def __exit__(self, kind, error, trace):
        self.pipeline.admit_prepared = self.original_prepared
        self.pipeline.export_shard = self.original_export
        self.pipeline.admit_shard = self.original_admit
        if self.binding is not None:
            return self.binding.__exit__(kind, error, trace)
        return False


def load_module(source, relative, name):
    raw = profile.ordinary(source, relative)
    require(name not in sys.modules, "pipeline module was loaded before explicit source admission")
    module = types.ModuleType(name)
    module.__file__ = str(source / relative)
    module.__package__ = ""
    sys.modules[name] = module
    exec(compile(raw, module.__file__, "exec"), module.__dict__)
    return module


def output_argument(arguments):
    require(arguments.count("--output") == 1, "one original output path is required")
    position = arguments.index("--output")
    require(position + 1 < len(arguments), "original output argument is missing")
    output = Path(arguments[position + 1])
    require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent,
            "original absolute output location required")
    return output


def selected_arguments(kind, source, arguments):
    relative = {"native": "scripts/hia_native_pipeline.py",
                "original": "scripts/hia_native_rust_pipeline.py"}
    require(kind in relative and len(arguments) >= 2
            and arguments[0] == str(Path(source).absolute() / relative[kind]),
            "the exact original pipeline entry must be passed explicitly")
    result = arguments[1:]
    require(result[0] in ("prepare", "shard", "collect"), "original pipeline phase required")
    if kind == "native":
        require(result[0] in ("shard", "collect"), "native prepare keeps its original entry")
        if result[0] == "shard":
            require(result.count("--group") == 1, "one original shell group required")
            index = result.index("--group")
            require(index + 1 < len(result) and result[index + 1] == "shell",
                    "only the shell native partition selects this profile")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=(profile.PROFILE,), required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--entry", choices=("native", "original"), required=True)
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    supplied = args.arguments[1:] if args.arguments[:1] == ["--"] else args.arguments
    source = args.source.absolute()
    arguments = selected_arguments(args.entry, source, supplied)
    output = output_argument(arguments)
    require(source.resolve(strict=True) == source, "ordinary original source root required")
    before = preparation.snapshot(source)
    require(all(before.get(name, {}).get("sha256") == expected for name, expected in HISTORICAL.items()),
            "original pipeline or qualification source changed")
    saved_path, saved_argv = sys.path[:], sys.argv[:]
    sys.path.insert(0, str(source / "scripts"))
    pipeline = load_module(source, "scripts/hia_native_pipeline.py", "hia_native_pipeline")
    require(pipeline.q.ROOT == source, "loaded qualification source differs")
    binding = PipelineBinding(pipeline, source, output, before,
                              create=args.entry == "native" and arguments[0] == "shard")
    try:
        with binding:
            if args.entry == "original":
                binding.activate(reopen(source, binding.private, before, output))
                entry = load_module(source, "scripts/hia_native_rust_pipeline.py",
                                    "hia_native_rust_pipeline")
            else:
                entry = pipeline
            sys.argv = [entry.__file__, *arguments]
            result = entry.main()
            require(result == 0, "original selected pipeline entry failed")
            binding.require_output()
        require(profile.encoded(preparation.snapshot(source)) == profile.encoded(before),
                "original source changed during explicit selected execution")
        return result
    finally:
        sys.path[:], sys.argv[:] = saved_path, saved_argv
        require(profile.encoded(preparation.snapshot(source)) == profile.encoded(before),
                "original source changed on pipeline failure")


if __name__ == "__main__":
    raise SystemExit(main())
