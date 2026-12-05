# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Select only the existing real-OS shell observer for the regular pipeline.

The original native and Rust pipeline commands still execute in full. Their
five-member source closure carries the selected observer and complete consumers
through original shard export, native collection, sealing and original groups.
The six-case shell, filesystem and view selectors are not entered by this route.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_native_prepare as preparation
import hia_shell_process_observer_pipeline as original_pipeline
import hia_native_shell_real_os_profile as profile
import hia_native_shell_real_os_pipeline as real_os

PROFILE = "hepta.runtime.regular-shell-real-os-esrch.v1"
IMPLEMENTATIONS = (
    "hia_native_regular_shell_profile.py",
    "hia_native_prepare.py",
    "hia_shell_process_observer_profile.py",
    "hia_shell_process_observer_pipeline.py",
    "hia_native_shell_real_os_profile.py",
    "hia_native_shell_real_os_pipeline.py",
)


def require(value, message):
    profile.require(value, message)


def implementation_identity():
    root = Path(__file__).resolve().parent
    return {name: list(profile.pin(profile.ordinary(root, name)))
            for name in IMPLEMENTATIONS}


def final_guard(source, before, implementation):
    require(profile.encoded(preparation.snapshot(source)) == profile.encoded(before),
            "complete original source changed during regular real-OS selection")
    require(implementation_identity() == implementation,
            "regular real-OS implementation changed")


def execute(source, kind, supplied):
    source = Path(source).absolute()
    require(source.resolve(strict=True) == source,
            "ordinary complete original source root required")
    # This unchanged admission permits native shell/collect only and original
    # prepare/shard/collect, with the exact physical original entry path.
    arguments = original_pipeline.selected_arguments(kind, source, supplied)
    before = preparation.snapshot(source)
    require(all(before.get(name, {}).get("sha256") == digest
                for name, digest in original_pipeline.HISTORICAL.items()),
            "original pipeline or qualification source changed")
    implementation = implementation_identity()
    output = original_pipeline.output_argument(arguments)
    saved_path, saved_argv = sys.path[:], sys.argv[:]
    contexts = ExitStack()
    first_error = None
    sys.path.insert(0, str(source / "scripts"))
    try:
        pipeline = original_pipeline.load_module(
            source, "scripts/hia_native_pipeline.py", "hia_native_pipeline")
        require(pipeline.q.ROOT == source,
                "loaded original qualification source differs")
        binding = contexts.enter_context(real_os.PipelineBinding(
            pipeline, source, output, before,
            create=kind == "native" and arguments[0] == "shard"))
        if kind == "original":
            binding.activate(real_os.reopen(source, binding.private, before, output))
            entry = original_pipeline.load_module(
                source, "scripts/hia_native_rust_pipeline.py", "hia_native_rust_pipeline")
            contexts.enter_context(binding.selection.bind_original(entry.r))
        else:
            entry = pipeline
        sys.argv = [entry.__file__, *arguments]
        result = entry.main()
        require(type(result) is int and result == 0,
                "original regular real-OS pipeline entry failed")
        binding.require_output()
        return result
    except BaseException as error:
        first_error = error
        raise
    finally:
        later = []
        try:
            contexts.__exit__(type(first_error) if first_error is not None else None,
                              first_error,
                              first_error.__traceback__ if first_error is not None else None)
        except BaseException as error:
            later.append(error)
        sys.path[:], sys.argv[:] = saved_path, saved_argv
        try:
            final_guard(source, before, implementation)
        except BaseException as error:
            later.append(error)
        if later:
            if first_error is not None:
                for error in later:
                    BaseException.add_note(first_error,
                        "regular real-OS finalization: " + type(error).__name__ + ": " + str(error))
            else:
                first = later[0]
                for error in later[1:]:
                    BaseException.add_note(first,
                        "regular real-OS finalization: " + type(error).__name__ + ": " + str(error))
                raise first


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=(PROFILE,), required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--entry", choices=("native", "original"), required=True)
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    supplied = args.arguments[1:] if args.arguments[:1] == ["--"] else args.arguments
    return execute(args.source, args.entry, supplied)


if __name__ == "__main__":
    raise SystemExit(main())

