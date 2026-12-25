#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# Licensed under the Apache License, Version 2.0.
"""Verify one pinned historical deidentification without replaying any probe.

Validation is offline and fails if the original Git objects are absent. The
separate explicit fetch-source command acquires only the fixed two-commit source
closure. Historical private strings stay in memory and are never printed.
"""

from __future__ import annotations

import argparse
import base64
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


DERIVED_SCHEMA = "hepta.rea.compatibility-environment.derived.v2"
PROVENANCE_KEY = "documentary_provenance"
ORIGINAL_SCHEMA = "hepta.rea.compatibility-environment.v1"
REPOSITORY = "https://github.com/TrillionniumFoundation/hepta-runtime.git"
MAX_OBJECT_BYTES = 1024 * 1024
HISTORICAL_CONTRACT = {'schema': 'hepta.rea.historical-deidentification.v1',
 'scope': 'Only the fixed historical documentary representation. Seven original stdout identities '
          'are rechecked from pinned Git objects, not recovered durable stdout files. No host, '
          'probe, provider, model, or behavioral qualification is executed.',
 'original_source': {'repository': 'TrillionniumFoundation/hepta-runtime',
                     'commit': '2e5b9c38d0f22b95ef4abd6dffeac735de84dbee',
                     'path': 'docs/rea-native/compatibility/REA_6_8_0_ENVIRONMENT.json',
                     'blob': '92a68922ba2689d084c33e32f9e6a7164a494455',
                     'bytes': 70207,
                     'sha256': 'b1bd6c31cf869b4d27154e5221cd6e3358d6f6e96873629cdae77076f18488b4'},
 'deidentified_source': {'commit': 'd47af0debb9c5dc3d07f334aa21ee8c9697b5f41',
                         'parent': '2e5b9c38d0f22b95ef4abd6dffeac735de84dbee',
                         'blob': '467465760a3efaefa38e716f56acb8cd86456e94',
                         'bytes': 70415,
                         'sha256': 'dcb524d077418c32d818af3c0c1b59d707477e422eeb2bfef48e09588150f6b6'},
 'original_stdout': {'codec': 'UTF-8 of Python json.dumps(observation, sort_keys=True) followed by '
                              'one LF',
                     'records': [{'host': 'desktop',
                                  'job_id': '1a1a4deeb1f-fc05-14fb',
                                  'stdout_sha256': '36abb3704732c4cfad6c975fd09befdd9db29c88f13e14add619dc7fbc64aa0a'},
                                 {'host': 'mac',
                                  'job_id': '1a1a4df52d9-fc05-14ff',
                                  'stdout_sha256': '6905b7ece1b6f5f4b2e24199a6f4a72464b37939cda593dca61a611e48cfecad'},
                                 {'host': 'main',
                                  'job_id': '1a1a4df64fd-fc05-1503',
                                  'stdout_sha256': '208e7107ed82c97bc826610092d1ccc99c34b5dae2ee05b6b114a2282a47c6fa'},
                                 {'host': 'x230',
                                  'job_id': '1a1a4df4637-fc05-14fd',
                                  'stdout_sha256': 'ddb07de02d9c7322a3d67f0f0b0d8b05b1c83741a41d6d21e9404e47b6998653'},
                                 {'host': 'pocket4',
                                  'job_id': '1a1a4df6ef0-fc05-1504',
                                  'stdout_sha256': '56bc7cb2f6dc7606414e9ac511ab94f2f67afdb1d8a080fcb816b098e1d5bb91'},
                                 {'host': 'rog',
                                  'job_id': '1a1a4df7848-fc05-1507',
                                  'stdout_sha256': '9813da42e7beb80ac096a440fdf907d6ffad1acfbfb1f98a10648e0639270a02'},
                                 {'host': 'ai395',
                                  'job_id': '1a1a4df5b97-fc05-1500',
                                  'stdout_sha256': '83532b9bbcad2f614cae0c873070da86bfb71b2d43eeb4fe7bf0a6ce475626e8'}]},
 'derivation': {'changed_string_count': 19,
                'changed_strings': [{'pointer': '/observations/0/observation/bounded_directories/4/root',
                                     'replacement': '/home/REDACTED_OPERATOR/.local/bin'},
                                    {'pointer': '/observations/0/observation/bounded_directories/5/root',
                                     'replacement': '/home/REDACTED_OPERATOR/tools'},
                                    {'pointer': '/observations/0/observation/bounded_directories/6/root',
                                     'replacement': '/home/REDACTED_OPERATOR/work'},
                                    {'pointer': '/observations/1/observation/bounded_directories/4/root',
                                     'replacement': '/Users/REDACTED_OPERATOR/.local/bin'},
                                    {'pointer': '/observations/1/observation/bounded_directories/5/root',
                                     'replacement': '/Users/REDACTED_OPERATOR/tools'},
                                    {'pointer': '/observations/1/observation/bounded_directories/6/root',
                                     'replacement': '/Users/REDACTED_OPERATOR/work'},
                                    {'pointer': '/observations/2/observation/bounded_directories/4/root',
                                     'replacement': '/Users/REDACTED_OPERATOR/.local/bin'},
                                    {'pointer': '/observations/2/observation/bounded_directories/5/root',
                                     'replacement': '/Users/REDACTED_OPERATOR/tools'},
                                    {'pointer': '/observations/2/observation/bounded_directories/6/root',
                                     'replacement': '/Users/REDACTED_OPERATOR/work'},
                                    {'pointer': '/observations/4/observation/bounded_directories/4/root',
                                     'replacement': '/home/REDACTED_OPERATOR/.local/bin'},
                                    {'pointer': '/observations/4/observation/bounded_directories/5/root',
                                     'replacement': '/home/REDACTED_OPERATOR/tools'},
                                    {'pointer': '/observations/4/observation/bounded_directories/6/root',
                                     'replacement': '/home/REDACTED_OPERATOR/work'},
                                    {'pointer': '/observations/4/observation/commands_on_process_path/adb',
                                     'replacement': '/home/REDACTED_OPERATOR/.local/bin/adb'},
                                    {'pointer': '/observations/5/observation/bounded_directories/4/root',
                                     'replacement': '/home/REDACTED_OPERATOR/.local/bin'},
                                    {'pointer': '/observations/5/observation/bounded_directories/5/root',
                                     'replacement': '/home/REDACTED_OPERATOR/tools'},
                                    {'pointer': '/observations/5/observation/bounded_directories/6/root',
                                     'replacement': '/home/REDACTED_OPERATOR/work'},
                                    {'pointer': '/selected_path_observation/observation/known_engine_paths/0/path',
                                     'replacement': '/home/REDACTED_OPERATOR/work/hepta-rea-engines-20261103-r1/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless'},
                                    {'pointer': '/selected_path_observation/observation/known_engine_paths/1/path',
                                     'replacement': '/home/REDACTED_OPERATOR/work/hepta-rea-engines-20261103-r1/jdk25/jdk-25.0.5+8/bin/java'},
                                    {'pointer': '/selected_path_observation/observation/known_engine_paths/2/path',
                                     'replacement': '/home/REDACTED_OPERATOR/work/hepta-rea-engines-20261103-r1/jadx'}]},
 'representation': {'projection': 'Remove documentary_provenance and restore schema '
                                  'hepta.rea.compatibility-environment.v1; no other fields are '
                                  'ignored.',
                    'codec': 'SHA256 of UTF-8 Python json.dumps(value, ensure_ascii=True, '
                             'allow_nan=False, sort_keys=True, separators=(comma,colon)), without '
                             'LF',
                    'sha256': 'fb6e5817c58ee860bb301df57def9f8d6a6e87415f20daace0c7f9280838c82a'},
 'selected_path_scope': 'Historical path-existence documentation only; the original '
                        'selected_path_observation has no stdout_sha256 and is not an eighth '
                        'authenticated stdout.'}


class ProvenanceError(ValueError):
    """The declared historical or derived identity could not be established."""


def require(condition, message):
    if not condition:
        raise ProvenanceError(message)


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def git_object_id(kind, raw):
    # Git object interoperability, not an alternate stdout digest.
    return hashlib.sha1(kind.encode() + b" " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def git_environment():
    # Disable lazy network fetches and replacement objects even in a partial
    # clone. Parent credential/config overrides cannot change object selection.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1",
               GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0",
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    return env


def git_read(root, arguments, limit):
    try:
        completed = subprocess.run(
            ["git", "--no-replace-objects", "-C", str(root), *arguments],
            env=git_environment(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            check=False, timeout=20,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise ProvenanceError("fixed historical Git source is unavailable (offline)") from error
    require(completed.returncode == 0,
            "fixed historical Git source is unavailable (offline); run explicit fetch-source first")
    require(len(completed.stdout) <= limit, "historical Git response exceeds its byte allowance")
    return completed.stdout


def object_bytes(root, oid, kind, *, size=None, digest=None):
    require(isinstance(oid, str) and re.fullmatch(r"[0-9a-f]{40}", oid),
            "invalid fixed Git object identity")
    length = git_read(root, ["cat-file", "-s", oid], 32).strip()
    require(re.fullmatch(rb"[0-9]+", length), "invalid historical Git object size")
    length = int(length)
    require(0 < length <= MAX_OBJECT_BYTES and (size is None or length == size),
            "historical Git object size mismatch")
    raw = git_read(root, ["cat-file", kind, oid], length)
    require(len(raw) == length and git_object_id(kind, raw) == oid,
            "historical Git object identity mismatch")
    if digest is not None:
        require(sha256(raw) == digest, "historical Git file digest mismatch")
    return raw


def source_documents(root, contract):
    original = contract["original_source"]
    derived = contract["deidentified_source"]
    source_commit = object_bytes(root, original["commit"], "commit")
    derived_commit = object_bytes(root, derived["commit"], "commit")
    require(source_commit.startswith(b"tree ") and derived_commit.startswith(b"tree "),
            "invalid historical commit structure")
    parents = [line[7:].decode("ascii") for line in derived_commit.split(b"\n\n", 1)[0].splitlines()
               if line.startswith(b"parent ")]
    require(parents == [original["commit"]] and derived["parent"] == original["commit"],
            "deidentification parent identity mismatch")
    values = []
    for item in (original, derived):
        path = original["path"]
        row = git_read(root, ["ls-tree", "-z", item["commit"], "--", path], 4096)
        expected = ("100644 blob " + item["blob"] + "\t" + path + "\0").encode()
        require(row == expected, "historical commit/path/blob binding mismatch")
        values.append(object_bytes(root, item["blob"], "blob",
                                   size=item["bytes"], digest=item["sha256"]))
    return tuple(values)


def record_bindings(document):
    try:
        return [{key: row[key] for key in ("host", "job_id", "stdout_sha256")}
                for row in document["observations"]]
    except (KeyError, TypeError) as error:
        raise ProvenanceError("historical observation identity fields are missing") from error


def replace_string(document, pointer, replacement):
    require(isinstance(pointer, str) and pointer.startswith("/") and "~" not in pointer,
            "unsupported deidentification pointer")
    require(isinstance(replacement, str), "deidentification replacement must be a string")
    parts = pointer.split("/")[1:]
    value = document
    try:
        for part in parts[:-1]:
            if isinstance(value, list):
                require(re.fullmatch(r"0|[1-9][0-9]*", part), "noncanonical array index")
                value = value[int(part)]
            else:
                value = value[part]
        key = parts[-1]
        if isinstance(value, list):
            require(re.fullmatch(r"0|[1-9][0-9]*", key), "noncanonical array index")
            key = int(key)
        require(isinstance(value[key], str) and value[key] != replacement,
                "deidentification must replace an existing changed string")
        value[key] = replacement
    except (KeyError, IndexError, TypeError, ValueError) as error:
        # No old/private value is included in an exception or a diff.
        raise ProvenanceError("invalid fixed deidentification pointer") from error


def verify(root, environment, *, parse_json, digest_json, validate_original):
    """Return a bounded public receipt after all original and derived checks."""
    contract = HISTORICAL_CONTRACT
    require(environment.get("schema") == DERIVED_SCHEMA, "unsupported derived environment schema")
    require(environment.get(PROVENANCE_KEY) == contract,
            "documentary provenance differs from the fixed approved contract")
    original_raw, derived_raw = source_documents(root, contract)
    original = parse_json(original_raw, "fixed historical environment")
    derived = parse_json(derived_raw, "fixed deidentified environment")
    require(original.get("schema") == derived.get("schema") == ORIGINAL_SCHEMA,
            "unexpected historical document schema")
    require(record_bindings(original) == contract["original_stdout"]["records"],
            "original host/job/stdout binding mismatch")
    # This is the unchanged v1 probe and seven original stdout validation path.
    validate_original(root, original)
    projected = deepcopy(original)
    changes = contract["derivation"]["changed_strings"]
    pointers = [row["pointer"] for row in changes]
    require(len(pointers) == len(set(pointers)) == contract["derivation"]["changed_string_count"],
            "duplicate or missing deidentification pointer")
    for row in changes:
        require(set(row) == {"pointer", "replacement"}, "unknown deidentification mapping field")
        replace_string(projected, row["pointer"], row["replacement"])
    require(projected == derived, "historical deidentification differs outside the fixed string mapping")
    require(record_bindings(derived) == contract["original_stdout"]["records"],
            "derived host/job/stdout binding mismatch")
    require(digest_json(derived) == contract["representation"]["sha256"],
            "deidentified representation digest mismatch")
    require(set(environment) == set(derived) | {PROVENANCE_KEY},
            "derived document has missing or unrecognized fields")
    current = {key: value for key, value in environment.items() if key != PROVENANCE_KEY}
    current["schema"] = ORIGINAL_SCHEMA
    require(current == derived and digest_json(current) == contract["representation"]["sha256"],
            "current documentary representation differs from pinned deidentification")
    return {"schema": "hepta.rea.documentary-source-verification.v1",
            "original_stdout_records": len(contract["original_stdout"]["records"]),
            "changed_strings": len(changes), "source_custody": "PINNED_GIT_OBJECTS",
            "original_durable_stdout_files_recovered": False,
            "new_probe_runs": 0, "provider_qualification": "NOT_ESTABLISHED",
            "selected_path_stdout_identity": "NOT_PRESENT_IN_ORIGINAL_RECORD",
            "representation_sha256": contract["representation"]["sha256"]}


def fetch_source(root):
    """An explicit bounded acquisition; validation never calls this function."""
    head = git_read(root, ["rev-parse", "HEAD"], 64)
    env = git_environment()
    token = env.pop("HEPTA_REA_SOURCE_TOKEN", None)
    # A CI read token stays in this child environment, never argv or Git config
    # files. Clear credential helpers; do not use an interactive sign-in path.
    configs = [("credential.helper", ""), ("core.askPass", ""),
               ("core.hooksPath", os.devnull), ("gc.auto", "0"), ("maintenance.auto", "false"),
               ("http.extraHeader", ""), ("http.https://github.com/.extraHeader", "")]
    if token:
        header = base64.b64encode(("x-access-token:" + token).encode()).decode("ascii")
        configs.append(("http.https://github.com/.extraHeader", "AUTHORIZATION: basic " + header))
    env["GIT_CONFIG_COUNT"] = str(len(configs))
    for index, (key, value) in enumerate(configs):
        env["GIT_CONFIG_KEY_" + str(index)] = key
        env["GIT_CONFIG_VALUE_" + str(index)] = value
    command = ["git", "--no-replace-objects", "-C", str(root), "fetch", "--no-tags",
               "--no-write-fetch-head", "--recurse-submodules=no", "--no-auto-maintenance", "--depth=2",
               REPOSITORY, HISTORICAL_CONTRACT["deidentified_source"]["commit"]]
    try:
        result = subprocess.run(command, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, check=False, timeout=120)
    except (OSError, subprocess.SubprocessError) as error:
        raise ProvenanceError("explicit fixed historical source acquisition failed") from error
    require(result.returncode == 0, "explicit fixed historical source acquisition failed (credentials omitted)")
    require(git_read(root, ["rev-parse", "HEAD"], 64) == head,
            "source acquisition changed the selected checkout HEAD")
    source_documents(root, HISTORICAL_CONTRACT)
    return {"schema": "hepta.rea.documentary-source-acquisition.v1",
            "commit": HISTORICAL_CONTRACT["deidentified_source"]["commit"],
            "parent": HISTORICAL_CONTRACT["original_source"]["commit"],
            "requested_depth": 2, "checkout_head_unchanged": True,
            "private_strings_emitted": False, "provider_execution": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("fetch-source",))
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    print(json.dumps(fetch_source(args.root), sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ProvenanceError as error:
        print(json.dumps({"documentary_source": "FAIL", "error": str(error)}), file=sys.stderr)
        raise SystemExit(2)
