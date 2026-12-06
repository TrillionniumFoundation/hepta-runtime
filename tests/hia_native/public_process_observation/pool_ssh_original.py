#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete original Core arguments/effective under an observed capture seam."""
import ast
import json
import os
from pathlib import Path
import tomllib

BUILD_SUPPORT = "249494e0f165fb2308c0f3754b17b556525c2398d8bbd6daa015fbd30078d8f7"


def derive(args, guard, support):
    author_path = args.source / "author_pool_ssh_policy.py"
    author = support.module("pool_ssh_original_author", author_path, guard.capture(author_path))
    source_path = args.runtime / "src/mcp/runtime/ssh_observation_pool.rs"
    source = guard.capture(source_path)
    assert support.pin(source)["sha256"] == author.PINS[source_path.relative_to(args.runtime).as_posix()]
    arguments, effective, mode = author.original_items(source.decode())
    driver_path = args.source / "pool_ssh_original_driver.rs"
    driver = guard.capture(driver_path).decode()
    parts = dict(ORIGINAL_MODE=mode, ORIGINAL_ARGUMENTS=arguments, ORIGINAL_EFFECTIVE=effective)
    original_driver = driver
    for name, text in parts.items():
        assert driver.count(name) == 1
        driver = driver.replace(name, text)
    inverse = driver
    for name, text in reversed(tuple(parts.items())):
        assert inverse.count(text) == 1
        inverse = inverse.replace(text, name)
    assert inverse == original_driver
    # Bind the actual fixed library sources supporting UTF-8/str::lines as
    # well as the binary compiler and complete rustlib bound by original build.
    standard = {}
    for name in ("str/mod.rs", "str/iter.rs", "str/validations.rs"):
        path = args.rust_std.parents[1] / "core/src" / name
        raw = guard.capture(path)
        standard[str(path)] = support.pin(raw)
    return driver.encode(), b"// No helper executable is used by this pure captured-result oracle.\n", dict(
        full_original_methods={name: support.pin(text.encode()) for name, text in parts.items()},
        original_source=support.pin(source), driver_source=support.pin(original_driver.encode()),
        generated_source=support.pin(driver.encode()), driver_whole_inverse_exact=True,
        fixed_core_sources=standard, actual_ssh_capture_qualified=False,
        captured_result_is_explicit_test_transport=True, complete_original_method_bodies_unmodified=True)


def build(args, guard, commands, support):
    path = args.original_build_support
    raw = guard.capture(path)
    assert support.pin(raw)["sha256"] == BUILD_SUPPORT
    text = raw.decode()
    node, = [n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef) and n.name == "build"]
    assert not node.decorator_list
    body = ast.get_source_segment(text, node)
    module = support.module("pool_ssh_complete_original_build", path, body,
        dict(derive=derive, Path=Path, os=os, json=json, tomllib=tomllib))
    binary, proof = module.build(args, guard, commands, support)
    proof.update(complete_build_function=support.pin(body.encode()),
        original_build_source=support.pin(raw), build_function_byte_exact=True,
        package_name_is_retained_original_test_builder_name=True)
    return binary, proof
