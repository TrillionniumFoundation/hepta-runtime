#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind an explicit current service source domain with complete predecessor inverses.

The retained public and inode readers keep their original physical domains.
This author admits reviewed source bytes; it does not transfer native results.
"""
from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import tempfile
import time
import types

HERE = "authoring/current_registry_source_v2/"
FROZEN_HERE = "authoring/current_service_source_a205_v1/"
SELF = HERE + "integrate_source.py"
RELATION = HERE + "SOURCE_RELATION.json"
INPUTS = HERE + "INPUTS.json"
BASELINE = HERE + "BASELINE.json"
FROZEN_RELATION = FROZEN_HERE + "FROZEN_B8_SOURCE_SUCCESSOR.json"
FROZEN_RELATION_PIN = {"bytes": 445693, "sha256": "1abef4be8b0e6ea2fe44f263712e1603a61cb2bed3b733079067bb2e1cd7376f"}
FROZEN_RETAINED = (
    "CURRENT_ADAPTER_SOURCE_RELATION.json",
    "authoring/public_hia_service_current/docs/HIA_MCP_CURRENT_AUTHOR_SOURCES_V1.json",
    "authoring/public_hia_service_current/docs/HIA_MCP_SEALED_CONFIG_BOOTSTRAP_V1.json",
    "authoring/public_hia_service_current/hepta/hia_native_helpers.py",
    "authoring/public_hia_service_current/tools/generate_hia_mcp_service_sealed_config.py",
    "native/public_hia_service_current_sources.json",
)
BASELINE_PIN = {'bytes': 4986, 'sha256': 'b26e46b20b0532eee510dc778f2d7b904dcf05115c1a213c90417420b34bee5f'}
INPUTS_PIN = {'bytes': 149737, 'sha256': 'ff62eae70a05119a72ec43d66a74be97b8a142dd70a3368de661b0ae228dc6b6'}
BASE_API = "authoring/postfork_process_wait_v1/source_domain.py"
BASE_API_PIN = {"bytes": 20546, "sha256": "863b3e2cb3ce8a78bd35b354f1fe0bdc352a5da12bf8500db1b864c3d306ab31"}
BINDING = "native/runtime_mcp_sources.json"
MAP = ".github/scripts/hia_runtime_public_source_relation.json"
OWNER = "scripts/hia_native_public_source.py"
PREPARE = ".github/scripts/hia_native_prepare.py"
README = "native/README.md"

# Retain the reviewed main documentation when the registry writer replays its frozen input.
README_CURRENT_SCOPE_CHANGES = (
    ("This directory holds the current HIA implementations, ABI contracts and\nreproducible qualification inputs. The production target has **136 MCP\nhandlers**; no production handler is declared replaced. `whole_runtime_replaced`,\n`production_activated` and `old_stack_removal_qualified` remain **false**.",
     "This directory holds the current HIA implementations, ABI contracts and\nreproducible qualification inputs. The retained migration target has **136 MCP\nhandlers**; this is not today's production declaration count. No production\nhandler is declared replaced. `whole_runtime_replaced`, `production_activated`\nand `old_stack_removal_qualified` remain **false**."),
    ("| Production target (`main` snapshot) | `d3d75c30719db966b004756f610007a7c723729e` |",
     "| Retained migration target (`migration_target.json`) | `0d6496483b0119bc8a55ee08779ac4e4d4ec0366` |"),
    ("<!-- BEGIN CURRENT HIA SOURCE REGISTRATION -->",
     "### Frozen registration and current production declarations\n\nThe generated block below describes the retained 136-name declaration input\nin `hia/tests/hia_native/catalog_policy_ci/source/catalog-input.json`, which matches\nthe tool inventory in `hia/native/migration_target.json`. Its 39 registered and 97\nunregistered routes are snapshot counts, not today's production denominator.\nAt Runtime `89d4996c01cbdeabc8ba0b9fc84b53517b792712`, `src/mcp/server.rs`\ndeclares 138 handlers: 39 are registered by that native subset and 99 are\nunregistered. `hia_slot_status` and `process_retire_unobserved` are outside the\nretained declaration input. These are source counts, not an installed tool\nlisting or a production replacement qualification.\n\nFor the current checkout, run from the repository root:\n\n```sh\npython3 -B scripts/check_hia_rewrite_coverage.py\npython3 -B scripts/check_hia_rewrite_coverage.py --require-source-complete\n```\n\nThe second command returns 2 while current source registration is incomplete.\nThe compact registration gate below still checks its original frozen domain;\nits recorded declarations, qualification flags and evidence remain unchanged.\n\n<!-- BEGIN CURRENT HIA SOURCE REGISTRATION -->"),
)
MIGRATION = "native/migration.json"
BUILDER = "scripts/public_nine_build.py"
ENTRY = "scripts/hia_native_runtime_mcp_build.py"
REGISTRY = "scripts/hia_native_compact_dispatch_registry.py"
CHANGED = ('authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_member_compiler.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'scripts/public_hia_service_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/public_nine_build.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py', 'tests/test_hia_current_service_helper_g3.py')
PRIMARY_RETAINED = ('native/runtime_mcp_sources.json', '.github/scripts/hia_runtime_public_source_relation.json', 'scripts/hia_native_public_source.py', '.github/scripts/hia_native_prepare.py', 'native/README.md', 'native/migration.json', 'authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'tests/test_hia_current_service_helper_g3.py', 'scripts/public_hia_service_compiler.py', 'scripts/public_nine_build.py')
EXTRA_RETAINED = ('authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'scripts/public_current_member_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py')
RETAINED = PRIMARY_RETAINED + EXTRA_RETAINED
FRAMEWORK = tuple(sorted((SELF, RELATION, INPUTS, BASELINE, HERE + "source_controls.py",
                         HERE + "README.md",
                         *(HERE + "retained/" + name for name in RETAINED))))
PRIOR_COMMIT = "8e967256058165e388d79595d3e76fa8c9833fa4"
PRIOR_TREE = "111b43fc5f689d7039b4b7b090b186fd35cdf072"
PRIOR_COUNT = 3321
PROFILE = "public-current-registry-source-v2"
# Exact independently retained main 58276 source tuple. This grants no execution.
RETAINED_SOURCE_PROFILES = {'public-current-source-closure-v1': {'binding': {'bytes': 690561, 'sha256': '3399f570e61ad80d33a62a271d2c4770d7b02ba8198bed0490acb07b8dded1cc', 'git_blob': '8952270adbf4e9765d9ac652f550ac35681b9215'}, 'map': {'bytes': 973986, 'sha256': 'e22d4ebd6a874ef9423207dd599430da4e9fd964d4f15e92244a0ccd23aeb464', 'git_blob': '76ec431008de201ccbf597478d430b797c55f445'}, 'helper': {'bytes': 21519, 'sha256': '81ecea236b7450ebb33763812d059f290fe4ebaed087b0c94d3b03f64382a284', 'git_blob': 'fe6426315abfdda90fc22547450916b845de9fbe'}}}
FALSE_FLAGS = ("native_qualified", "complete_cold_qualified", "installed_qualified",
               "current_product_qualified", "production_activated",
               "historical_qualification_transferred", "whole_runtime_replaced",
               "old_stack_removal_qualified", "old_pins_changed")

# Fixed historical publication: original private bytes are not embedded here.
HISTORICAL_PUBLICATION = {'schema': 'hepta.runtime.historical-source-publication.v1', 'path': 'qualification/public_hia_worker_v1/summary.json', 'original_source': {'commit': '8dadd4d2a2beb46cbe730bfeca941320ffdcf712', 'tree': '1f0a999685fd85e853d28cb5774e5f025bd49c38', 'path': 'hia/qualification/public_hia_worker_v1/summary.json', 'identity': {'bytes': 39682, 'sha256': 'f6aff61621faa573436e93a18b44c6b570bd1219175c0fc070a44bc9a4b6afcc', 'git_blob': 'c05709ee33a842bd821c91668e5e64bb70105190', 'mode': 420}}, 'published_source': {'commit': '4e0225bf4d426743ee800189d326e4d68fed0a59', 'identity': {'bytes': 39722, 'sha256': '5f2e1aba907b72f4ee122eb5fc51c61a0ddcffa8ef17b15619a3dbee0e6e4b0c', 'git_blob': '8e71fcfcee22a13fad1be5e127fbe02a6fb4fadc', 'mode': 420}}, 'string_leaf_changes': [{'original_value_utf8': {'bytes': 136, 'sha256': '245373cfff34dc8ad1bd9898fe16191fa29222e39e5a3d94afec678f6dec7640'}, 'path': ['actual_native_worker_processes', 0, 'argv', 0], 'published_value': '/home/REDACTED_OPERATOR/HeptaRuntimeTasks/hia-provider-c523-20261204/worker-dispatch-f011c-install-v1/private/native-installation/hia-agent-worker', 'published_value_utf8': {'bytes': 146, 'sha256': '1107ef77e7ef5c335fe83f603150277ee67744b257c9250a5b58deed3be96893'}}, {'original_value_utf8': {'bytes': 107, 'sha256': 'ab58453903afbf88da438672fa4daf1208764ec33c145229203240022a0ec409'}, 'path': ['actual_native_worker_processes', 0, 'argv', 7], 'published_value': '/home/REDACTED_OPERATOR/HeptaRuntimeTasks/public-hia11-748da-20261204/public-eleven-cancellation/private/worker-state', 'published_value_utf8': {'bytes': 117, 'sha256': 'cca4dcac9882a00f81ed155d332af4469f1f7581bfc34f5b8fbbe47f79ae8add'}}, {'original_value_utf8': {'bytes': 106, 'sha256': 'd4c9b8221e20e5882c1f30565d4608c232fb56a0150debf18928811690b6c73d'}, 'path': ['actual_native_worker_processes', 0, 'argv', 15], 'published_value': '/home/REDACTED_OPERATOR/HeptaRuntimeTasks/hia-provider-c523-20261204/worker-dispatch-f011c-install-v1/private/inputs', 'published_value_utf8': {'bytes': 116, 'sha256': '326eadfc5b6b8bbadf8d4bc6138b0740747e79f1ad815e66c3f7d70f108559e4'}}, {'original_value_utf8': {'bytes': 131, 'sha256': '45e99c70a44acd4addb2e18e8d2aa7f60e765d9711794b5eae8de3b41b2a65ee'}, 'path': ['actual_native_worker_processes', 0, 'argv', 17], 'published_value': '/home/REDACTED_OPERATOR/HeptaRuntimeTasks/hia-provider-c523-20261204/worker-dispatch-f011c-install-v1/private/native-installation/worker.json', 'published_value_utf8': {'bytes': 141, 'sha256': '38a43ebfb7da4a526d0620552b8c111e2e09cfd9bd51d1b37822b7420956f04a'}}], 'native_qualified': False, 'installed_qualified': False, 'current_product_qualified': False, 'historical_qualification_transferred': False, 'production_activated': False, 'original_source_identity_replaced': False, 'published_payload_is_original_source': False}
HISTORICAL_PUBLICATION_PIN = {'bytes': 3431, 'sha256': '677baeaf1c17ed9f78d49b953c04a215d74154e7af7202afc351ef286defc893'}



def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def api_at(root):
    path = Path(root) / BASE_API
    require(path.resolve(strict=True) == path and path.is_file()
            and path.stat().st_nlink == 1, "canonical retained source API required")
    raw = path.read_bytes()
    require(pin(raw) == BASE_API_PIN, "complete retained source API differs")
    value = types.ModuleType("current_service_retained_source_api")
    value.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), value.__dict__)
    require(value.__file__ == str(path), "retained source API changed its origin")
    require(value.read(root, BASE_API) == raw, "retained source API changed during execution")
    return value


class Capture:
    def __init__(self, root, api):
        self.root, self.api = root, api
        self.rows = {}

    def take(self, name):
        body, identity = self.api.physical(self.api.source_path(self.root, name))
        if name in self.rows:
            require(self.rows[name] == (body, identity),
                    "captured source changed before reuse: " + name)
        self.rows[name] = (body, identity)
        return body

    def record(self, name):
        body = self.take(name)
        mode = stat.S_IMODE(self.rows[name][1]["st_mode"])
        return self.api.record(body, mode)

    def recheck(self):
        for name, expected in self.rows.items():
            actual = self.api.physical(self.api.source_path(self.root, name))
            require(actual == expected, "captured source changed after admission: " + name)


def publication_declaration(api):
    require(pin(api.encode(HISTORICAL_PUBLICATION)) == HISTORICAL_PUBLICATION_PIN,
            "fixed historical publication declaration differs")
    return copy.deepcopy(HISTORICAL_PUBLICATION)


def publication_leaf(value, path):
    for key in path:
        if type(key) is str:
            require(type(value) is dict and key in value,
                    "historical publication object path differs")
        else:
            require(type(key) is int and type(value) is list and 0 <= key < len(value),
                    "historical publication array path differs")
        value = value[key]
    require(type(value) is str, "historical publication leaf is not a string")
    return value


def published_summary(api, capture, old):
    declaration = publication_declaration(api)
    name = declaration["path"]
    prior = declaration["original_source"]["identity"]
    require(api.decode(old[MAP])["additions"][name] == prior
            and api.decode(old[BINDING])["sources"][name] ==
                {key: prior[key] for key in ("bytes", "sha256")},
            "historical summary is not the fixed original addition")
    raw = capture.take(name)
    require(capture.record(name) == declaration["published_source"]["identity"],
            "complete published historical summary differs")
    value = api.decode(raw)
    for row in declaration["string_leaf_changes"]:
        leaf = publication_leaf(value, row["path"])
        require(leaf == row["published_value"]
                and pin(leaf.encode()) == row["published_value_utf8"],
                "fixed published string leaf differs")
    return declaration


def historical_summary_relation(api, original_raw, published_raw):
    declaration = publication_declaration(api)
    require(api.record(original_raw) == declaration["original_source"]["identity"],
            "complete private predecessor summary differs")
    require(api.record(published_raw) == declaration["published_source"]["identity"],
            "complete published historical summary differs")
    original, published = api.decode(original_raw), api.decode(published_raw)
    expected = {tuple(row["path"]): row for row in declaration["string_leaf_changes"]}
    require(len(expected) == 4, "historical publication leaf domain differs")
    changed = set()
    def compare(left, right, path=()):
        require(type(left) is type(right), "historical publication JSON type differs")
        if type(left) is dict:
            require(left.keys() == right.keys(), "historical publication JSON keys differ")
            for key in left:
                compare(left[key], right[key], (*path, key))
        elif type(left) is list:
            require(len(left) == len(right), "historical publication JSON length differs")
            for index, (before, after) in enumerate(zip(left, right, strict=True)):
                compare(before, after, (*path, index))
        elif left != right:
            require(type(left) is str and path in expected,
                    "undeclared historical publication change")
            row = expected[path]
            require(pin(left.encode()) == row["original_value_utf8"]
                    and right == row["published_value"]
                    and pin(right.encode()) == row["published_value_utf8"],
                    "historical publication string relation differs")
            changed.add(path)
    compare(original, published)
    require(changed == set(expected), "historical publication change set differs")
    return {"string_leaf_changes": 4, "all_other_json_values_unchanged": True,
            "complete_original_and_published_identities_checked": True,
            "historical_qualification_transferred": False}


def private_history_read(path, maximum):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "absolute canonical private fixture path required")
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
              "st_size", "st_mtime_ns", "st_ctime_ns")
    identity = lambda value: {key: getattr(value, key) for key in fields}
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and before.st_uid == os.geteuid() and stat.S_IMODE(before.st_mode) == 0o600
            and 0 < before.st_size <= maximum,
            "owned single-link mode-0600 private fixture required")
    expected = identity(before)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        require(identity(os.fstat(fd)) == expected, "private fixture changed before read")
        chunks, remaining = [], before.st_size + 1
        while remaining:
            part = os.read(fd, min(remaining, 65536))
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
        raw = b"".join(chunks)
        require(len(raw) == before.st_size and identity(os.fstat(fd)) == expected
                and identity(path.lstat()) == expected
                and path.resolve(strict=True) == path,
                "private fixture changed during read")
        return raw, expected
    finally:
        os.close(fd)


class HistoricalFixture:
    def __init__(self, manifest, source_root, api):
        require(manifest is not None, "explicit --historical-fixture manifest is required; "
                "prepare the fixed 8dadd predecessor fixture before original source controls")
        self.path, self.root, self.api = Path(manifest), Path(source_root), api
        require(self.path.is_absolute() and self.path.resolve(strict=True) == self.path
                and self.path.name == "MANIFEST.json",
                "canonical private history manifest required")
        require(self.root.parent != self.path.parent
                and self.root.parent not in self.path.parents,
                "historical fixture must remain outside the Runtime source checkout")
        directory = self.path.parent.lstat()
        require(stat.S_ISDIR(directory.st_mode) and directory.st_uid == os.geteuid()
                and stat.S_IMODE(directory.st_mode) == 0o700,
                "owned mode-0700 private fixture directory required")
        self.directory = (directory.st_dev, directory.st_ino, directory.st_mode,
                          directory.st_uid, directory.st_gid)
        declaration = publication_declaration(api)
        self.expected = {
            "schema": "hepta.runtime.private-historical-source-fixture.v1",
            "original_source": declaration["original_source"],
            "publication": HISTORICAL_PUBLICATION_PIN,
            "file": "summary.json",
            "task_private": True,
            "native_qualified": False,
            "installed_qualified": False,
            "historical_qualification_transferred": False,
        }
        self.manifest = private_history_read(self.path, 16384)
        require(api.decode(self.manifest[0]) == self.expected
                and api.encode(self.expected) == self.manifest[0],
                "private history manifest identity or scope differs")
        self.payload_path = self.path.parent / self.expected["file"]
        self.payload = private_history_read(self.payload_path, 39682)
        self.published = api.physical(api.source_path(self.root, declaration["path"]))
        historical_summary_relation(api, self.payload[0], self.published[0])
        self.recheck()

    def read(self):
        self.recheck()
        return self.payload

    def recheck(self):
        require(private_history_read(self.path, 16384) == self.manifest
                and private_history_read(self.payload_path, 39682) == self.payload,
                "captured private historical fixture changed")
        directory = self.path.parent.lstat()
        require((directory.st_dev, directory.st_ino, directory.st_mode,
                 directory.st_uid, directory.st_gid) == self.directory
                and self.path.parent.resolve(strict=True) == self.path.parent,
                "private fixture directory changed")
        require(self.api.physical(self.api.source_path(
                    self.root, HISTORICAL_PUBLICATION["path"])) == self.published,
                "published summary changed after private fixture admission")


def history_git(root, arguments, end_at, observations, input_bytes=None):
    require(os.name == "posix", "private historical preparation requires POSIX child custody")
    available = min(30.0, end_at - time.monotonic())
    require(available > 0, "private historical preparation deadline expired")
    argv = ["/usr/bin/git", "--no-replace-objects", "-C", str(root), *arguments]
    environment = {
        "PATH": "/usr/bin:/bin", "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1",
        "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0",
    }
    started, process, expired = time.monotonic(), None, False
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        process = subprocess.Popen(argv, stdin=subprocess.PIPE if input_bytes is not None
                                   else subprocess.DEVNULL,
                                   stdout=output, stderr=errors, env=environment,
                                   start_new_session=True)
        try:
            process.communicate(input_bytes, timeout=available)
        except subprocess.TimeoutExpired:
            expired = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=3)
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=3)
        group_remaining = False
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            pass
        else:
            group_remaining = True
            os.killpg(process.pid, signal.SIGKILL)
        reaped = False
        try:
            os.waitpid(process.pid, os.WNOHANG)
        except ChildProcessError:
            reaped = True
        output.seek(0)
        errors.seek(0)
        stdout, stderr = output.read(524289), errors.read(524289)
    observations.append({"argv": argv, "exit_code": process.returncode,
                         "timed_out": expired, "elapsed_seconds": time.monotonic() - started,
                         "budget_seconds": 30, "cleanup_seconds": 3,
                         "original_child_reaped": reaped, "group_remaining": group_remaining,
                         "stdout": pin(stdout), "stderr": pin(stderr)})
    require(not expired and reaped and not group_remaining and process.returncode == 0
            and len(stdout) <= 524288 and len(stderr) <= 524288,
            "bounded normal Git history command failed: " + arguments[0])
    require(time.monotonic() <= end_at, "private historical preparation deadline expired")
    return stdout


def history_git_source(root, end_at, observations):
    root = Path(root)
    require(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir(),
            "canonical explicit historical Git root required")
    raw = history_git(root, ["config", "--local", "--no-includes", "--null", "--list"],
                      end_at, observations)
    blocked = {"core.fsmonitor", "core.hookspath", "core.worktree", "core.sshcommand",
               "core.gitproxy", "core.pager", "core.editor", "core.attributesfile",
               "core.alternaterefscommand", "diff.external", "credential.helper",
               "gpg.program", "sequence.editor", "extensions.partialclone", "include.path"}
    for item in raw.split(b"\0"):
        if not item:
            continue
        key, separator, _value = item.partition(b"\n")
        require(separator, "malformed historical Git configuration")
        key = key.decode("ascii").lower()
        require(key not in blocked and not key.startswith(
                    ("alias.", "pager.", "filter.", "includeif."))
                and not (key.startswith("remote.")
                         and key.endswith((".promisor", ".partialclonefilter")))
                and not (key.startswith(("diff.", "merge.", "credential."))
                         and key.endswith((".command", ".textconv", ".driver", ".helper"))),
                "unreviewed historical Git configuration")
    require(not history_git(root, ["for-each-ref", "--format=%(refname)", "refs/replace"],
                            end_at, observations).strip(),
            "historical Git replacement objects are not permitted")
    alternate = history_git(root, ["rev-parse", "--git-path", "objects/info/alternates"],
                            end_at, observations).decode().strip()
    alternate_path = Path(alternate) if Path(alternate).is_absolute() else root / alternate
    require(not alternate_path.exists() and not alternate_path.is_symlink(),
            "historical Git alternates are not a declared fixture input")
    return root


def prepare_historical_fixture(root, output, git_root, fetch_missing=False):
    started, end_at = time.monotonic(), time.monotonic() + 90.0
    root, output = Path(root).resolve(strict=True), Path(output)
    require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent
            and root.parent != output and root.parent not in output.parents,
            "new private fixture directory must be outside the Runtime source checkout")
    require(git_root is not None, "--historical-git-root is required for explicit preparation")
    api = api_at(root)
    capture = Capture(root, api)
    capture.take(BASE_API)
    old = retained(root, api, capture)
    declaration = published_summary(api, capture, old)
    observations = []
    output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.private-historical-source-preparation.v1",
              "passed": False, "fixed_original_source": declaration["original_source"],
              "publication": HISTORICAL_PUBLICATION_PIN,
              "whole_budget_seconds": 90, "commands": observations,
              "network_fetch_requested": fetch_missing, "network_fetch_performed": False,
              "whole_runtime_qualified": False, "historical_qualification_transferred": False}
    def private_write(path, raw):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                     | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    primary = None
    try:
        selected = history_git_source(git_root, end_at, observations)
        commit = declaration["original_source"]["commit"]
        probe = history_git(selected, ["cat-file", "--batch-check=%(objectname) %(objecttype)"],
                            end_at, observations, (commit + "\n").encode())
        if probe == (commit + " missing\n").encode():
            require(fetch_missing,
                    "fixed 8dadd Git object is missing; explicitly prepare from an admitted "
                    "normal donor or request the bounded fixed-origin fetch")
            selected = output / "source.git"
            history_git(output, ["init", "--bare", "--quiet", str(selected)],
                        end_at, observations)
            # This fresh normal repository is task private. No existing refs,
            # worktree, credentials, shallow file or qualification input is edited.
            report["network_fetch_performed"] = True
            history_git(output, ["-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0",
                        "-c", "maintenance.auto=false", "-c", "credential.helper=",
                        "-C", str(selected), "fetch", "--no-tags", "--depth=1",
                        "--no-write-fetch-head", "--no-auto-gc",
                        "https://github.com/TrillionniumFoundation/hepta-runtime.git", commit],
                        end_at, observations)
            selected = history_git_source(selected, end_at, observations)
            probe = history_git(selected, ["cat-file", "--batch-check=%(objectname) %(objecttype)"],
                                end_at, observations, (commit + "\n").encode())
        require(probe == (commit + " commit\n").encode(),
                "fixed historical Git commit is not available")
        raw_commit = history_git(selected, ["cat-file", "commit", commit], end_at, observations)
        require(hashlib.sha1(b"commit " + str(len(raw_commit)).encode() + b"\0"
                            + raw_commit).hexdigest() == commit
                and raw_commit.startswith(("tree " + declaration["original_source"]["tree"]
                                           + "\n").encode()),
                "complete historical Git commit/tree identity differs")
        original = declaration["original_source"]
        expected_tree = ("100644 blob " + original["identity"]["git_blob"] + "\t"
                         + original["path"] + "\0").encode()
        require(history_git(selected, ["ls-tree", "-z", commit, "--", original["path"]],
                            end_at, observations) == expected_tree,
                "fixed historical tree entry differs")
        raw = history_git(selected, ["cat-file", "blob", original["identity"]["git_blob"]],
                          end_at, observations)
        report["publication_relation"] = historical_summary_relation(
            api, raw, capture.take(declaration["path"]))
        manifest = {
            "schema": "hepta.runtime.private-historical-source-fixture.v1",
            "original_source": original, "publication": HISTORICAL_PUBLICATION_PIN,
            "file": "summary.json", "task_private": True,
            "native_qualified": False, "installed_qualified": False,
            "historical_qualification_transferred": False,
        }
        private_write(output / "summary.json", raw)
        private_write(output / "MANIFEST.json", api.encode(manifest))
        fixture = HistoricalFixture(output / "MANIFEST.json", root, api)
        fixture.recheck()
        capture.recheck()
        require(time.monotonic() <= end_at, "private historical preparation deadline expired")
        report["manifest"] = {"path": str(output / "MANIFEST.json"), **pin(api.encode(manifest))}
        report["private_payload"] = original["identity"]
        report["source_git_root"] = str(selected)
        report["original_source_checkout_write_requested"] = False
        report["passed"] = True
    except BaseException as error:
        primary = error
        report["error"] = type(error).__name__ + ": " + str(error)
    finally:
        try:
            capture.recheck()
        except BaseException as error:
            report["passed"] = False
            report["closure_error"] = type(error).__name__ + ": " + str(error)
            if primary is None:
                primary = error
        report["elapsed_seconds"] = time.monotonic() - started
        private_write(output / "PREPARATION.json", api.encode(report))
    if primary is not None:
        raise primary
    return report


def retained(root, api, capture):
    raw = capture.take(BASELINE)
    require(pin(raw) == BASELINE_PIN, "complete predecessor manifest differs")
    value = api.decode(raw)
    require(value == {"schema": "hepta.runtime.current-registry-retained-source.v2",
                      "source_commit": PRIOR_COMMIT, "source_tree": PRIOR_TREE,
                      "source_root": "hia", "source_count": PRIOR_COUNT,
                      "files": value["files"], "historical_qualification_transferred": False}
            and set(value["files"]) == set(PRIMARY_RETAINED), "complete predecessor identity differs")
    result = {}
    for name, expected in value["files"].items():
        selected = HERE + "retained/" + name
        body = capture.take(selected)
        require(capture.record(selected) == expected, "complete retained source differs: " + name)
        result[name] = body
    require(len(api.decode(result[BINDING])["sources"]) == PRIOR_COUNT,
            "complete predecessor source count differs")
    prior_sources = api.decode(result[BINDING])["sources"]
    prior_additions = api.decode(result[MAP])["additions"]
    for name in EXTRA_RETAINED:
        selected = HERE + "retained/" + name
        body = capture.take(selected)
        require(pin(body) == prior_sources[name]
                and capture.record(selected) == prior_additions[name],
                "complete additional predecessor source differs: " + name)
        result[name] = body
    return result


def inputs(root, api, capture, old):
    raw = capture.take(INPUTS)
    require(pin(raw) == INPUTS_PIN, "complete reviewed input manifest differs")
    value = api.decode(raw)
    require(value.get("schema") == "hepta.runtime.current-registry-reviewed-source-inputs.v2"
            and value.get("retained_baseline") == BASELINE_PIN
            and type(value.get("files")) is dict and value["files"]
            and value.get("source_file_count") == len(value["files"])
            and value.get("changed_bound_paths") == sorted(CHANGED)
            and all(value.get(name) is False for name in FALSE_FLAGS),
            "reviewed source domain or qualification scope differs")
    prior = api.decode(old[BINDING])["sources"]
    require(set(value["files"]) & set(prior) == set(CHANGED)
            and set(value["files"]).isdisjoint(FRAMEWORK),
            "reviewed source domain replaced an undeclared predecessor input")
    for name, expected in value["files"].items():
        require(capture.record(name) == expected, "complete reviewed source differs: " + name)
    new = set(value["files"]) - set(prior)
    require(value.get("added_source_count") == len(new), "reviewed added source count differs")
    require(value.get("current_source_count") == PRIOR_COUNT + len(new) + len(FRAMEWORK),
            "reviewed complete source count differs")
    return value


def replace(raw, pairs):
    current = raw.decode("utf-8")
    for before, after in pairs:
        require(type(before) is str and type(after) is str and before and after
                and before != after and current.count(before) == 1,
                "complete source transform anchor differs")
        current = current.replace(before, after, 1)
    inverse = current
    for before, after in reversed(pairs):
        require(inverse.count(after) == 1, "complete source inverse anchor differs")
        inverse = inverse.replace(after, before, 1)
    require(inverse.encode() == raw, "whole predecessor source inverse differs")
    result = current.encode()
    return result, {"prior": pin(raw), "current": pin(result), "changes": pairs,
                    "whole_original_source_inverse_exact": True}


def programs(api, capture, old):
    prior = api.decode(old[BINDING])["sources"]
    result = {}
    for name in CHANGED:
        require(pin(old[name]) == prior[name], "retained changed input is not originally bound")
        current = capture.take(name)
        rebuilt, proof = replace(old[name], [[old[name].decode(), current.decode()]])
        require(rebuilt == current, "whole current source replay differs")
        result[name] = proof
    return result


def source_paths(reviewed, old, api):
    return tuple(sorted(set(FRAMEWORK) | (set(reviewed["files"]) - set(api.decode(old[BINDING])["sources"]))))


def frozen_source_relation(api, capture, reviewed):
    raw = capture.take(FROZEN_RELATION)
    require(pin(raw) == FROZEN_RELATION_PIN, "complete frozen current-source relation differs")
    value = api.decode(raw)
    require(value.get("schema") == "hepta.runtime.frozen-current-service-source-successor.v1"
            and value.get("predecessor_source") == {
                "commit": "b8fa324d4d10c3b9baa4daba6db27daba1842e60",
                "tree": "54a601df95b719fc1aa5aa89f2d484961c791718"}
            and value.get("current_source") == reviewed["hepta_source"]
            and value.get("prepared_file_count") == 232
            and value.get("whole_original_source_inverse_exact") is True
            and value.get("native_qualification_transferred") is False
            and value.get("production_activated") is False
            and len(value["changed"]) == 6 and len(value["unchanged"]) == 226,
            "frozen source domain or qualification scope differs")
    require({row["retained_path"] for row in value["changed"].values()} ==
            {FROZEN_HERE + "frozen_b8/" + name for name in FROZEN_RETAINED},
            "complete retained frozen-source domain differs")
    prepared = []
    for name, row in value["changed"].items():
        before, after = capture.take(row["retained_path"]), capture.take(name)
        require(capture.record(row["retained_path"]) == row["prior"]
                and capture.record(name) == row["current"]
                and row["changes"] == [[before.decode(), after.decode()]]
                and row["whole_original_source_inverse_exact"] is True,
                "complete frozen-source inverse differs: " + name)
        require(replace(before, row["changes"])[0] == after,
                "complete current frozen-source derivation differs")
        prepared.append(row["prepared_path"])
    for name, row in value["unchanged"].items():
        require(capture.record(name) == {key: row[key] for key in ("bytes", "sha256", "git_blob", "mode")},
                "unchanged frozen source differs: " + name)
        prepared.append(row["prepared_path"])
    require(len(prepared) == len(set(prepared)) == 232
            and not any(name.endswith(".hepta") for name in value["changed"])
            and sum(name.endswith(".hepta") for name in value["unchanged"]) ==
                value["hia_programs_unchanged"] == 66,
            "complete frozen HIA source domain differs")
    return {"relation": pin(raw), "predecessor": value["predecessor_source"],
            "current": value["current_source"], "whole_original_source_inverse_exact": True,
            "unchanged_prepared_files": 226, "unchanged_hia_programs": 66,
            "native_qualification_transferred": False}


def expected_relation(root, api, capture, old, reviewed):
    names = source_paths(reviewed, old, api)
    relation = {"schema": "hepta.runtime.current-registry-source-successor.v2",
                "predecessor_commit": PRIOR_COMMIT, "predecessor_tree": PRIOR_TREE,
                "predecessor_source_count": PRIOR_COUNT,
                "predecessor_source_successor": api.decode(old[MAP])["current_service_source_successor"],
                "current_source_count": reviewed["current_source_count"],
                "retained_manifest": BASELINE_PIN, "reviewed_inputs": INPUTS_PIN,
                "integration_base": reviewed["integration_base"],
                "hepta_source": reviewed["hepta_source"],
                "frozen_source_successor": frozen_source_relation(api, capture, reviewed),
                "new_source_paths": list(names), "programs": programs(api, capture, old),
                "historical_publication": published_summary(api, capture, old),
                "source_inputs": {name: capture.record(name) for name in names if name != RELATION},
                "whole_predecessor_binding_inverse_exact": True,
                "whole_predecessor_map_inverse_exact": True,
                "original_public_source_count": 1554, "original_inode_source_count": 1539,
                "original_native_source_count": 296,
                "original_source_registration_unchanged": True,
                **dict.fromkeys(FALSE_FLAGS, False)}
    return relation


def mapping_from(api, capture, old, relation, relation_raw):
    value = api.decode(old[MAP])
    if BUILDER in CHANGED:
        value["builder_changes"].extend(relation["programs"][BUILDER]["changes"])
        value["current_builder"] = relation["programs"][BUILDER]["current"]
    if ENTRY in CHANGED:
        entry = value["replacement_files"][ENTRY]
        entry["changes"].extend(relation["programs"][ENTRY]["changes"])
        entry["current"] = relation["programs"][ENTRY]["current"]
    for name in CHANGED:
        if name in (BUILDER, ENTRY):
            continue
        require(name in value["additions"] and value["additions"][name] == capture.record(HERE + "retained/" + name),
                "retained addition is not originally bound: " + name)
        value["additions"][name] = capture.record(name)
    publication = published_summary(api, capture, old)
    require(relation["historical_publication"] == publication,
            "historical publication source relation differs")
    value["additions"][publication["path"]] = capture.record(publication["path"])
    for name in relation["new_source_paths"]:
        require(name not in value["additions"], "new attachment replaced an old source")
        value["additions"][name] = api.record(relation_raw) if name == RELATION else capture.record(name)
    value["native_implementation_additions"] = sorted(name for name in value["additions"]
        if name.startswith("native/") and Path(name).suffix not in {".json", ".md", ".txt", ".pseudo"})
    value["current_service_source_successor"] = {"path": RELATION, **pin(relation_raw)}
    return value


def inverse_mapping(api, old, current, relation):
    value = copy.deepcopy(current)
    prior = api.decode(old[MAP])
    require(value.pop("current_service_source_successor") == {"path": RELATION,
                **pin(api.encode(relation))}, "source successor map identity differs")
    value["current_service_source_successor"] = prior["current_service_source_successor"]
    for name in relation["new_source_paths"]:
        del value["additions"][name]
    for name in CHANGED:
        if name not in (BUILDER, ENTRY):
            value["additions"][name] = prior["additions"][name]
    publication = publication_declaration(api)
    name = publication["path"]
    require(relation["historical_publication"] == publication
            and value["additions"][name] == publication["published_source"]["identity"]
            and prior["additions"][name] == publication["original_source"]["identity"],
            "historical publication map inverse differs")
    value["additions"][name] = prior["additions"][name]
    if BUILDER in CHANGED:
        changes = relation["programs"][BUILDER]["changes"]
        require(value["builder_changes"][-len(changes):] == changes, "complete builder successor differs")
        del value["builder_changes"][-len(changes):]
        value["current_builder"] = prior["current_builder"]
    if ENTRY in CHANGED:
        replacement = value["replacement_files"][ENTRY]
        changes = relation["programs"][ENTRY]["changes"]
        require(replacement["changes"][-len(changes):] == changes, "complete entry successor differs")
        del replacement["changes"][-len(changes):]
        replacement["current"] = prior["replacement_files"][ENTRY]["current"]
    value["native_implementation_additions"] = prior["native_implementation_additions"]
    require(api.encode(value) == old[MAP], "whole predecessor map inverse differs")
    return api.encode(value)


def inverse_binding(api, old, current, relation):
    value = copy.deepcopy(current)
    prior = api.decode(old[BINDING])
    require(set(value["sources"]) == set(prior["sources"]) | set(relation["new_source_paths"]),
            "complete source successor domain differs")
    for name in relation["new_source_paths"]:
        del value["sources"][name]
    for name in (*CHANGED, OWNER, MAP):
        value["sources"][name] = pin(old[name])
    publication = publication_declaration(api)
    name = publication["path"]
    require(relation["historical_publication"] == publication
            and value["sources"][name] == {key: publication["published_source"]["identity"][key]
                                           for key in ("bytes", "sha256")}
            and prior["sources"][name] == {key: publication["original_source"]["identity"][key]
                                           for key in ("bytes", "sha256")},
            "historical publication binding inverse differs")
    value["sources"][name] = prior["sources"][name]
    value["public_hia_service_extension"] = prior["public_hia_service_extension"]
    require(api.encode(value) == old[BINDING], "whole 3321-source binding inverse differs")
    return api.encode(value)


def preparation(api, old, binding, mapping, owner):
    full = lambda raw: {key: value for key, value in api.record(raw).items() if key != "mode"}
    profile = {"binding": full(binding), "map": full(mapping), "helper": full(owner)}
    anchor = "NATIVE_PUBLIC_PROFILES = {\n"
    profiles = {PROFILE: profile, **RETAINED_SOURCE_PROFILES}
    require(PROFILE not in RETAINED_SOURCE_PROFILES,
            "current and historical preparation domains overlap")
    added = "".join('    "' + name + '": ' +
                    json.dumps(value, indent=4).replace("\n", "\n    ") + ",\n"
                    for name, value in profiles.items())
    return replace(old[PREPARE], [[anchor, anchor + added]])[0]


MAIN_DOCUMENTATION_PUBLICATION = ('authoring/main_documentation_merge_v1/PUBLICATION.json', {'bytes': 3619, 'sha256': '50aff313813af1d88315933d0ee78dcefd7c403ef9e7641b563c30af0a3385e1'})


def documentation_publication(api, capture, old_readme):
    require(MAIN_DOCUMENTATION_PUBLICATION == ('authoring/main_documentation_merge_v1/PUBLICATION.json', {'bytes': 3619, 'sha256': '50aff313813af1d88315933d0ee78dcefd7c403ef9e7641b563c30af0a3385e1'}),
            "fixed main documentation declaration differs")
    publication = capture.take(MAIN_DOCUMENTATION_PUBLICATION[0])
    require(type(publication) is bytes
            and pin(publication) == MAIN_DOCUMENTATION_PUBLICATION[1],
            "complete main documentation publication differs")
    document = api.decode(publication)
    base = capture.take(document["base"]["path"])
    current = capture.take(document["main"]["path"])

    def identity(raw):
        require(type(raw) is bytes, "immutable complete documentation bytes required")
        return {**pin(raw), "git_blob": hashlib.sha1(
            b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

    require(identity(base) == document["base"]["identity"],
            "complete base documentation differs")
    require(identity(current) == document["main"]["identity"],
            "complete main documentation differs")
    require(identity(old_readme) == document["retained"]["identity"],
            "complete retained documentation differs")
    replayed, proof = replace(base, document["changes"])
    require(replayed == current and proof["whole_original_source_inverse_exact"] is True,
            "whole main documentation publication inverse differs")
    result, proof = replace(old_readme, document["changes"])
    require(proof["whole_original_source_inverse_exact"] is True,
            "whole retained documentation publication inverse differs")

    def parts(raw):
        begin = b"<!-- BEGIN CURRENT HIA SOURCE REGISTRATION -->"
        end = b"<!-- END CURRENT HIA SOURCE REGISTRATION -->"
        require(raw.count(begin) == raw.count(end) == 1,
                "unique documentation registration block required")
        start, stop = raw.index(begin), raw.index(end) + len(end)
        require(start < stop, "documentation registration block order differs")
        return raw[:start], raw[start:stop], raw[stop:]

    before, upstream, retained, published = map(parts, (base, current, old_readme, result))
    require(before[1] == upstream[1],
            "main documentation changed the retained registration block")
    require((before[0], before[2]) == (retained[0], retained[2]),
            "retained documentation context differs from the main base")
    require(retained[1] == published[1]
            and (published[0], published[2]) == (upstream[0], upstream[2]),
            "main documentation publication changed an undeclared byte")
    return result


def generate(root, write=False):
    root = Path(root).resolve(strict=True)
    api = api_at(root)
    capture = Capture(root, api)
    capture.take(BASE_API)
    old = retained(root, api, capture)
    reviewed = inputs(root, api, capture, old)

    def publish(name, raw, mode=0o644):
        path = api.source_path(root, name)
        if write:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists():
                api.physical(path)
            path.write_bytes(raw)
            path.chmod(mode)
        require(api.read(root, name) == raw, "complete source replay differs: " + name)

    relation = expected_relation(root, api, capture, old, reviewed)
    relation_raw = api.encode(relation)
    publish(RELATION, relation_raw)
    mapping = mapping_from(api, capture, old, relation, relation_raw)
    inverse_mapping(api, old, mapping, relation)
    mapping_raw = api.encode(mapping)
    publish(MAP, mapping_raw)
    owner, _ = replace(old[OWNER], [["MAP_PIN = " + repr(pin(old[MAP])) + "\n",
                                    "MAP_PIN = " + repr(pin(mapping_raw)) + "\n"]])
    publish(OWNER, owner)
    owner_module = api.module(root, OWNER, owner)
    binding_raw = owner_module.bind_sources(root)
    publish(BINDING, binding_raw)
    current, previous = api.decode(binding_raw), api.decode(old[BINDING])
    require(len(current["sources"]) == reviewed["current_source_count"], "current source count differs")
    for name in ("source_registration", "current_layout", "current_catalog_validator"):
        require(current[name] == previous[name], "retained registration or current layout changed")
    inverse_binding(api, old, current, relation)
    require(api.read(root, MIGRATION) == old[MIGRATION], "source author changed migration qualification")
    registry = api.module(root, REGISTRY)
    documentation, _ = replace(old[README], README_CURRENT_SCOPE_CHANGES)
    require(documentation == documentation_publication(api, capture, old[README]),
            "current and main documentation publications differ")
    documentation = documentation.decode("utf-8")
    start, end = documentation.index(registry.BEGIN), documentation.index(registry.END) + len(registry.END)
    section = registry.readme_registration(current["source_registration"], current["current_layout"],
                                            reviewed["current_source_count"])
    publish(README, (documentation[:start] + section + documentation[end:]).encode())
    publish(PREPARE, preparation(api, old, binding_raw, mapping_raw, owner))
    require(owner_module.verify_current(root)["current_binding"] == pin(binding_raw),
            "actual original public source owner differs")
    require(registry.verify_registry_documents(root) == current["source_registration"],
            "actual registry documents differ")
    require(api.read(root, RELATION) == relation_raw and api.read(root, MAP) == mapping_raw
            and api.read(root, OWNER) == owner and api.read(root, BINDING) == binding_raw
            and api.read(root, PREPARE) == preparation(api, old, binding_raw, mapping_raw, owner),
            "generated complete source changed after admission")
    capture.recheck()
    return {"status": "SOURCE_SUCCESSOR_REPLAY_PASS", "profile": PROFILE,
            "predecessor_source_count": PRIOR_COUNT, "current_source_count": len(current["sources"]),
            "reviewed_source_inputs": len(reviewed["files"]),
            "whole_predecessor_binding_inverse_exact": True,
            "whole_predecessor_map_inverse_exact": True,
            "original_registration_unchanged": True, "current_binding": pin(binding_raw),
            "source_map": pin(mapping_raw), "source_owner": pin(owner),
            "source_relation": pin(relation_raw), **dict.fromkeys(FALSE_FLAGS, False)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--write", action="store_true")
    choice.add_argument("--check", action="store_true")
    choice.add_argument("--prepare-historical-fixture", type=Path, metavar="PRIVATE_DIRECTORY")
    parser.add_argument("--historical-git-root", type=Path)
    parser.add_argument("--fetch-missing-history", action="store_true",
                        help="explicitly fetch only the fixed predecessor into a new private Git repository")
    args = parser.parse_args()
    if args.prepare_historical_fixture is not None:
        value = prepare_historical_fixture(args.source, args.prepare_historical_fixture,
                                           args.historical_git_root, args.fetch_missing_history)
    else:
        if args.historical_git_root is not None or args.fetch_missing_history:
            parser.error("historical preparation options require --prepare-historical-fixture")
        value = generate(args.source, args.write)
    print(json.dumps(value, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
