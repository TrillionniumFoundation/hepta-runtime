# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit five-member real-OS source transport around the original pipeline.

Original prepared and whole-shard admission run unchanged. This adapter selects
the original 38-case command, physical refusal controls, retirement reader and
later native/original consumers from one fully read transported source closure.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat

import hia_native_shell_real_os_profile as profile


def require(value, message):
    profile.require(value, message)


def transport(selection, output):
    values = selection.transport()
    profile.write_closure(Path(output).absolute() / profile.TRANSPORT, values)
    selection.verify()


def admit_transport(pipeline, data, receipt_path, report_path, expected, invocation, *, exact_files):
    receipt = pipeline.read_json(receipt_path)
    binding = {"group": "shell", "invocation": invocation, "prepared_sha256": expected,
               "tests": list(pipeline.partition_tests()["shell"])}
    require(set(receipt) == {"schema", "binding", "files", "directories", "report_sha256"}
            and receipt["schema"] == "hepta.runtime.native-shard.v2"
            and profile.encoded(receipt["binding"]) == profile.encoded(binding)
            and pipeline.digest(report_path) == receipt["report_sha256"],
            "original shell shard binding differs before real-OS source restoration")
    root = Path(data).absolute() / profile.TRANSPORT
    values = profile.closure(root, exact_modes=not exact_files)
    wanted = {profile.TRANSPORT + "/" + name:
              {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "mode": 0o400}
              for name, raw in values.items()}
    require(type(receipt["files"]) is dict
            and profile.encoded({name: value for name, value in receipt["files"].items()
                 if name == profile.TRANSPORT or name.startswith(profile.TRANSPORT + "/")})
                == profile.encoded(wanted),
            "original receipt omitted or changed selected real-OS source bytes")
    directories = [profile.TRANSPORT + ("/" + name if name else "") for name in profile.DIRECTORIES]
    require(type(receipt["directories"]) is list
            and [name for name in receipt["directories"]
                 if name == profile.TRANSPORT or name.startswith(profile.TRANSPORT + "/")] == directories,
            "original receipt real-OS directory set differs")
    if exact_files:
        pipeline.verify_files(Path(data), wanted, restore_modes=True)
        for name in directories:
            path = Path(data).absolute() / name
            before = profile._identity(path, True)
            descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                require(profile._stamp(os.fstat(descriptor)) == before,
                        "held real-OS directory changed before restoring its mode")
                os.fchmod(descriptor, 0o700)
                after = os.fstat(descriptor)
                require(profile._stamp(after) == profile._identity(path, True)
                        and (after.st_dev, after.st_ino) == before[:2],
                        "held real-OS directory changed during mode restoration")
            finally:
                os.close(descriptor)
    require(profile.closure(root) == values,
            "complete real-OS transport changed during original mode restoration")
    return values


def reopen(source, private, inventory, data):
    values = profile.closure(Path(data).absolute() / profile.TRANSPORT)
    private = Path(private).absolute()
    if private.exists() or private.is_symlink():
        require(profile.closure(private) == values,
                "existing real-OS closure differs from the actual transported source")
    else:
        profile.write_closure(private, values)
    selection = profile.Selection(source, private, inventory, create=False)
    require(selection.transport() == values,
            "reopened real-OS selection differs from all five transported members")
    return selection


class PipelineBinding:
    def __init__(self, pipeline, source, output, inventory, *, create):
        self.pipeline = pipeline
        self.source, self.output = Path(source).absolute(), Path(output).absolute()
        self.private = self.output.with_name(self.output.name + ".shell-real-os-esrch-v1")
        self.inventory, self.create = inventory, create
        self.selection, self.binding = None, None
        self.original_prepared = pipeline.admit_prepared
        self.original_export = pipeline.export_shard
        self.original_admit = pipeline.admit_shard

    def activate(self, selection):
        require(self.selection is None, "real-OS source was already selected")
        binding = selection.bind(self.pipeline.q)
        binding.__enter__()
        self.selection, self.binding = selection, binding

    def __enter__(self):
        def prepared(output, hepta, expected, invocation, *, exact=True):
            result = self.original_prepared(output, hepta, expected, invocation, exact=exact)
            if self.create and self.selection is None:
                require(exact is True and Path(output).absolute() == self.output,
                        "real-OS source selection requires original complete prepared admission")
                exists = self.private.exists() or self.private.is_symlink()
                self.activate(profile.Selection(self.source, self.private, self.inventory, create=not exists))
            return result

        def export(output, destination, seal, report):
            require(Path(output).absolute() == self.output and self.selection is not None
                    and report.get("qualification_shard", {}).get("group") == "shell",
                    "only the selected shell partition may publish real-OS source")
            transport(self.selection, output)
            return self.original_export(output, destination, seal, report)

        def admit(data, receipt_path, report_path, prepared, expected, invocation, group, *, exact_files):
            if group == "shell":
                values = admit_transport(self.pipeline, data, receipt_path, report_path,
                                         expected, invocation, exact_files=exact_files)
                selection = reopen(self.source, self.private, self.inventory, data)
                if self.selection is None:
                    self.activate(selection)
                else:
                    require(profile.encoded(selection.description) == profile.encoded(self.selection.description),
                            "one pipeline contains mixed real-OS source profiles")
                    self.selection.verify()
            elif exact_files:
                require(not (Path(data) / profile.TRANSPORT).exists()
                        and not (Path(data) / profile.TRANSPORT).is_symlink(),
                        "only the shell shard may carry the real-OS observer closure")
            result = self.original_admit(data, receipt_path, report_path, prepared,
                                         expected, invocation, group, exact_files=exact_files)
            if group == "shell":
                require(profile.closure(Path(data) / profile.TRANSPORT) == values,
                        "real-OS transport changed during original whole-shard admission")
                self.selection.verify()
            return result

        self.pipeline.admit_prepared, self.pipeline.export_shard, self.pipeline.admit_shard = prepared, export, admit
        return self

    def require_output(self):
        require(self.selection is not None, "pipeline did not admit the explicit real-OS source")
        require(profile.closure(self.output / profile.TRANSPORT) == self.selection.transport(),
                "final pipeline lost or replaced the complete real-OS closure")
        self.selection.verify()

    def __exit__(self, kind, error, trace):
        self.pipeline.admit_prepared = self.original_prepared
        self.pipeline.export_shard = self.original_export
        self.pipeline.admit_shard = self.original_admit
        if self.binding is not None:
            return self.binding.__exit__(kind, error, trace)
        return False
