#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit current F/D execution reader; the historical module is unchanged.

The three execution methods are mechanically derived from the retained complete
chain. Native argv, receipts, full source/tool manifests, seven root comparisons,
cold/post/release requirements and original budgets keep their original bodies.
Only the selected distribution reader and captured Runtime dependency namespace
differ. No target is executed by this reader.
"""
from __future__ import annotations

from hashlib import sha1, sha256
import importlib.util
import os
from pathlib import Path
import stat
import struct
import subprocess

MIB = 1024 * 1024
LEGACY_SOURCES = {
    "tests/hia_native_execution_chain.py": {
        "bytes": 13670,
        "sha256": "31aefa3a8c55ed828f669607d5c5c2efcc1a8abbb18f97bfccc0d93bea66860f",
        "blob": "190d2a3a64c6c7ea2c9460b9b337a7aaba2b28b1"
    },
    "tests/hia_native_bootstrap_distribution.py": {
        "bytes": 15459,
        "sha256": "b002bc78b2fa4d17321002e3bdb55547911f978160ce252834c4bfbb3683d512",
        "blob": "ebb9d62e4317265de32a99a9e3c326d708a66825"
    },
    "tests/hia_native_helper_mcp_integration.py": {
        "bytes": 70715,
        "sha256": "776672041617fc64198997cad7ff0d269a3cbd694051afc4be31025acdf13dc7",
        "blob": "2620cd95b456420af1fc532733b0a12763741351"
    },
    "tests/hia_native_execution_trace.py": {
        "bytes": 16024,
        "sha256": "f44cb510253ba5c7491ece4fcc8efee0649cfa235435de723866177e9f99fd90",
        "blob": "2e2f1de79b34ed702da6f20fa3866c8bf308bd44"
    }
}


def require(value, message):
    if not value:
        raise ValueError(message)


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class CurrentExecution:
    def __init__(self, runtime_source, expected_runtime_source):
        self.runtime = Path(runtime_source).absolute()
        self.expected = expected_runtime_source
        self.files, self.directories = {}, {}
        require(self.runtime.resolve(strict=True) == self.runtime
                and Path(__file__).absolute() == self.runtime / "tests/hia_current_native_execution_chain.py",
                "current execution reader is outside the selected canonical Runtime source")
        require(type(self.expected) is str and len(self.expected) == 40
                and all(char in "0123456789abcdef" for char in self.expected)
                and self.expected != "0" * 40, "expected Runtime commit is incomplete")
        require(self.git("rev-parse", "HEAD").decode().strip() == self.expected,
                "current execution Runtime HEAD differs before loading dependencies")
        names = ("tests/hia_current_native_execution_chain.py",
                 "tests/hia_current_bootstrap_distribution.py", *LEGACY_SOURCES)
        for name in names:
            self.capture(name)
        # Every dependency has first been read completely and bound to both the
        # explicit Runtime commit and its physical input. Do not use pyc loaders.
        self.distribution_reader = self.load("tests/hia_current_bootstrap_distribution.py")
        self.custody = self.load("tests/hia_native_helper_mcp_integration.py")
        self.observer = self.load("tests/hia_native_execution_trace.py")
        self.verify()

    def git(self, *args):
        return subprocess.check_output(
            ["git", "--no-replace-objects", "-C", str(self.runtime), *args],
            env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0"),
            stderr=subprocess.PIPE, timeout=30)

    def capture(self, name):
        path = self.runtime / name
        for directory in (path.parent, self.runtime):
            info = directory.lstat()
            require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode),
                    "current source directory is redirected")
            current = (stamp(info), tuple(sorted(os.listdir(directory))))
            require(directory not in self.directories or self.directories[directory] == current,
                    "current source directory changed")
            self.directories[directory] = current
        require(not any(parent.is_symlink() for parent in (path, *path.parents)),
                "current source ancestor is redirected")
        before = path.lstat()
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and stat.S_IMODE(before.st_mode) == 0o644 and before.st_size <= MIB,
                "current execution dependency is not a protected ordinary source")
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            require(stamp(os.fstat(stream.fileno())) == stamp(before), "source changed before open")
            raw = stream.read(MIB + 1)
            require(len(raw) == before.st_size and stamp(os.fstat(stream.fileno())) == stamp(before),
                    "source changed during captured read")
        require(stamp(path.lstat()) == stamp(before)
                and self.git("show", self.expected + ":" + name) == raw,
                "source physical identity or complete Git bytes differ")
        if name in LEGACY_SOURCES:
            row = LEGACY_SOURCES[name]
            require(len(raw) == row["bytes"] and sha256(raw).hexdigest() == row["sha256"]
                    and sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == row["blob"],
                    "retained execution authority differs from the complete reviewed source")
        self.files[name] = (raw, stamp(before))

    def load(self, name):
        path = self.runtime / name
        spec = importlib.util.spec_from_file_location("current_bound_" + path.stem, path)
        module = importlib.util.module_from_spec(spec)
        exec(compile(self.files[name][0], str(path), "exec"), module.__dict__)
        return module

    def verify(self):
        require(self.git("rev-parse", "HEAD").decode().strip() == self.expected,
                "Runtime source HEAD changed during execution readback")
        for name, expected in self.files.items():
            path = self.runtime / name
            before = path.lstat()
            require(stamp(before) == expected[1], "execution source physical identity changed")
            fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                require(stamp(os.fstat(stream.fileno())) == expected[1], "execution source open changed")
                raw = stream.read(len(expected[0]) + 1)
                require(raw == expected[0] and stamp(os.fstat(stream.fileno())) == expected[1],
                        "execution source full bytes changed")
            require(stamp(path.lstat()) == expected[1], "execution source path changed")
        for path, expected in self.directories.items():
            require((stamp(path.lstat()), tuple(sorted(os.listdir(path)))) == expected,
                    "execution source directory inventory changed")

    def recipe_layout(self, hepta, name, sources):
        """Read the frozen native recipe's own stage and publication boundaries."""
        authority_name = "examples/hia_bootstrap/cold_build_sources.hiadat"
        self.custody.require(name in sources and authority_name in sources, "native recipe is outside frozen source custody")
        authority = self.custody.ordinary_bytes(hepta / authority_name, MIB)
        self.custody.require(sha256(authority).hexdigest() == sources[authority_name],
                        "native recipe authority changed after frozen source admission")
        self.custody.require(len(authority) >= 32 and authority[:8] == b"HIATBS01"
                        and struct.unpack_from("<3Q", authority, 8) == (1, len(sources), 0),
                        "native recipe authority differs from the frozen source count")
        paths, cursor = [], 32
        for _ in sources:
            self.custody.require(cursor + 8 <= len(authority), "native recipe authority is truncated")
            size, = struct.unpack_from("<Q", authority, cursor)
            cursor += 8
            extent = size + (-size) % 8
            self.custody.require(1 <= size <= 4095 and cursor + extent <= len(authority)
                            and not any(authority[cursor + size:cursor + extent]),
                            "native recipe authority has an invalid path extent")
            path = authority[cursor:cursor + size].decode("ascii")
            self.distribution_reader.relative_name(path)
            paths.append(path)
            cursor += extent
        self.custody.require(cursor == len(authority) and paths == sorted(sources),
                        "native recipe authority differs from the complete frozen source")
        raw = self.custody.ordinary_bytes(hepta / name, 2 * MIB)
        self.custody.require(sha256(raw).hexdigest() == sources[name], "native construction recipe changed after source admission")
        self.custody.require(len(raw) >= 128 and raw[:8] == b"HIATBR01", "native construction recipe has an invalid header")
        words = struct.unpack_from("<16Q", raw)
        _, version, stages, bindings, publications, count, stage_at, binding_at, publication_at, extent, *reserved = words
        self.custody.require(version == 1 and 1 <= stages <= 64 and stages * 2 <= bindings <= 4096
                        and 1 <= publications <= 4096 and count == len(sources) and not any(reserved)
                        and stage_at == 128 and binding_at == stage_at + stages * 64
                        and publication_at == binding_at + bindings * 128
                        and extent == len(raw) == publication_at + publications * 320,
                        "native construction recipe has invalid counts or offsets")
        stage_rows, next_binding, next_publication = [], 0, 0
        for index in range(stages):
            row = struct.unpack_from("<8Q", raw, stage_at + index * 64)
            self.custody.require(row[0] == index and row[1] < len(paths)
                            and row[2] == next_binding and 2 <= row[3] <= 64
                            and row[4] == next_publication and row[5] > 0 and row[6:] == (0, 0),
                            "native construction recipe stage inventory is inconsistent")
            next_binding += row[3]
            next_publication += row[5]
            stage_rows.append({"id": index, "plan": paths[row[1]]})
        self.custody.require((next_binding, next_publication) == (bindings, publications),
                        "native construction recipe stages do not cover their records")
        installed = {}
        for index in range(publications):
            at = publication_at + index * 320
            size, path_size, mode, flag, maximum, *reserved = struct.unpack_from("<8Q", raw, at)
            self.custody.require(1 <= size <= 63 and path_size <= 191 and mode in (0o400, 0o500)
                            and flag in (0, 1) and maximum <= 64 * MIB and not any(reserved)
                            and not any(raw[at + 64 + size:at + 128])
                            and not any(raw[at + 128 + path_size:at + 320]),
                            "native construction publication has invalid bounds or mode")
            self.distribution_reader.relative_name(raw[at + 64:at + 64 + size].decode("ascii"))
            if flag:
                path = raw[at + 128:at + 128 + path_size].decode("ascii")
                self.distribution_reader.relative_name(path)
                self.custody.require(path not in installed, "native construction publication repeats a path")
                installed[path] = {"mode": mode, "maximum": maximum}
            else:
                self.custody.require(path_size == 0, "private native publication declares an installed path")
        self.custody.require(bool(installed), "native construction recipe has no installed outputs")
        return stage_rows, installed


    def admit_construction(self, hepta, output, sources, *, magic, recipe):
        """Read physical stage journals and source/tool manifests bound by stdout."""
        stages, installed = self.recipe_layout(hepta, recipe, sources)
        receipt_path = output / "build.receipt"
        receipt = self.custody.ordinary_bytes(receipt_path, 128)
        self.custody.require(len(receipt) == 128 and receipt[:8] == magic,
                        "native construction receipt belongs to another domain")
        source_raw = self.custody.ordinary_bytes(output / "source.manifest.hiasxm", MIB)
        tool_raw = self.custody.ordinary_bytes(output / "toolchain.manifest.hiasxm", MIB)
        self.custody.require(struct.unpack_from("<7Q", receipt, 8)
                        == (1, len(stages), len(sources), len(installed), len(source_raw), len(tool_raw), 0)
                        and receipt[64:96] == sha256(source_raw).digest()
                        and receipt[96:128] == sha256(tool_raw).digest(),
                        "native construction receipt does not bind its exact recipe and manifests")
        source_rows = self.custody.native_file_manifest(source_raw)
        self.custody.require(source_rows == {name: {"bytes": (hepta / name).stat().st_size, "sha256": pin}
                                       for name, pin in sources.items()},
                        "native construction source manifest differs from frozen F")
        tools = self.custody.native_file_manifest(tool_raw)
        self.custody.require(set(tools) == set(installed), "native construction tool inventory differs from its frozen recipe")
        for name, row in tools.items():
            path = output / name
            raw = self.custody.ordinary_bytes(path, installed[name]["maximum"])
            self.custody.require(len(raw) == row["bytes"] and sha256(raw).hexdigest() == row["sha256"]
                            and stat.S_IMODE(path.stat().st_mode) == installed[name]["mode"],
                            "native construction output differs from its bound manifest: " + name)
        evidence = []
        for stage in stages:
            plan = self.custody.ordinary_bytes(hepta / stage["plan"], 64 * MIB)
            self.custody.require(sha256(plan).hexdigest() == sources[stage["plan"]],
                            "native construction plan changed after source admission")
            self.custody.require(len(plan) >= 32 and plan[:8] == b"HIAQPL01", "native construction plan has an invalid header")
            nodes, = struct.unpack_from("<Q", plan, 8)
            directory = output / "build-evidence" / ("s" + str(stage["id"]))
            driver = self.custody.ordinary_bytes(directory / "driver.receipt", 64)
            journal = self.observer.pin(directory / "evidence.hiaqj")
            self.custody.require(len(driver) == 64 and driver[:8] == b"HIAQOK01"
                            and struct.unpack_from("<3Q", driver, 8) == (nodes, len(plan), journal["bytes"])
                            and driver[32:].hex() == journal["sha256"],
                            "native construction stage receipt differs from its physical plan or journal")
            evidence.append({**stage, "nodes": nodes, "plan": self.observer.pin(hepta / stage["plan"]),
                             "receipt": {"bytes": len(driver), "sha256": sha256(driver).hexdigest()}, "journal": journal})
        return tools, {"receipt": self.observer.pin(receipt_path), "source_manifest": self.observer.pin(output / "source.manifest.hiasxm"),
                       "tool_manifest": self.observer.pin(output / "toolchain.manifest.hiasxm"), "stages": evidence,
                       "tools": tools}


    def admit_chain(self, *, hepta, source, distribution, distribution_commit, staging, toolchain,
                    prebuild_execution, cold_report, cold_execution, post, post_execution,
                    release_execution=None, release_package=None, release_receipt=None):
        """Select all four entries/argv from F/D and native predecessor products."""
        self.verify()
        self.custody.require(all(value is not None for value in (hepta, source, distribution, distribution_commit,
                        staging, toolchain, prebuild_execution, cold_report, cold_execution, post, post_execution)),
                        "native qualification requires its complete distribution and prebuild execution chain")
        hepta, distribution, staging, toolchain, post = (
            Path(value).absolute() for value in (hepta, distribution, staging, toolchain, post))
        cold_report = Path(cold_report).absolute()
        cold = cold_report.parent
        binding, sources = self.distribution_reader.admit_staged_distribution(
            hepta, distribution, source, distribution_commit, staging,
            runtime_source=self.runtime, expected_runtime_source=self.expected)
        source_path, roots = staging / "source", staging / "bootstrap"
        entry = staging / self.distribution_reader.ENTRY
        entry_pin = {key: binding["executables"][self.distribution_reader.ENTRY][key] for key in ("bytes", "sha256")}
        result = {"distribution": binding,
            "prebuild": self.observer.admit_execution(prebuild_execution, source=source, stage="prebuild",
                expected_argv=[str(entry), "--source", str(source_path), "--bootstrap", str(roots), "--output", str(toolchain)],
                expected_entry=entry_pin, expected_result=toolchain / "build.receipt",
                owner_receipt=toolchain / "process-owner.receipt")}
        pre_tools, result["prebuild_products"] = self.admit_construction(hepta, toolchain, sources,
            magic=b"HIATBOK1", recipe="examples/hia_bootstrap/cold_build_recipe.hiadat")
        self.custody.require({"hia-cold", "hia-source-bootstrap", "hia-cold-build", "cold-bundle.hiadat"} <= pre_tools.keys(),
                        "native prebuild does not publish its required successor entries")
        for name in (*self.distribution_reader.ROOT_NAMES, self.distribution_reader.ENTRY):
            self.custody.require(pre_tools.get(name) == {key: binding["executables"][name][key] for key in ("bytes", "sha256")},
                            "native prebuild did not reconstruct the admitted initial root or entry: " + name)
        result["cold"] = self.observer.admit_execution(cold_execution, source=source, stage="cold",
            expected_argv=[str(toolchain / "hia-cold"), "--source", str(source_path), "--output", str(cold),
                           "--toolchain", str(toolchain), "--bundle", str(toolchain / "cold-bundle.hiadat")],
            expected_entry=pre_tools["hia-cold"], expected_result=cold_report,
            owner_receipt=cold / "process-owner.receipt")
        result["post"] = self.observer.admit_execution(post_execution, source=source, stage="post",
            expected_argv=[str(toolchain / "hia-source-bootstrap"), "--source", str(source_path), "--cold", str(cold),
                           "--bootstrap", str(roots), "--output", str(post)],
            expected_entry=pre_tools["hia-source-bootstrap"], expected_result=post / "build.receipt",
            owner_receipt=post / "process-owner.receipt")
        post_tools, result["post_products"] = self.admit_construction(hepta, post, sources,
            magic=b"HIASBOK1", recipe="examples/hia_bootstrap/cold_source_bootstrap_recipe.hiadat")
        self.custody.require(post_tools.get("hia-source-bootstrap") == pre_tools["hia-source-bootstrap"]
                        and "hia-release-build" in post_tools,
                        "native post-cold products do not preserve their entry or release successor")
        release_inputs = (release_execution, release_package, release_receipt)
        self.custody.require(all(value is not None for value in release_inputs) or all(value is None for value in release_inputs),
                        "native release execution requires its package and original stdout receipt")
        if release_execution is not None:
            release_execution, release_package, release_receipt = (Path(value).absolute() for value in release_inputs)
            self.custody.require(release_package.name == "store.hiapack" and release_receipt == release_execution / "stdout",
                            "native release paths do not select its original published output")
            result["release"] = self.observer.admit_execution(release_execution, source=source, stage="release",
                expected_argv=[str(post / "hia-release-build"), "--output", str(release_package.parent),
                               "--compiler", str(cold / "qualification/base/B3.flat"), "--cold-report", str(cold_report),
                               "--source", str(source_path), "--timeout-seconds", "1800"],
                expected_entry=post_tools["hia-release-build"])
        self.verify()
        return result


def admit_chain(*, runtime_source, expected_runtime_source, **arguments):
    execution = CurrentExecution(runtime_source, expected_runtime_source)
    return execution.admit_chain(**arguments)
