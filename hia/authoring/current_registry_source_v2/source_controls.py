#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Physical source refusal controls, with no native or installed execution."""
from __future__ import annotations

import argparse
import ast
from contextlib import contextmanager
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
HERE = "authoring/current_registry_source_v2/"
HISTORICAL_FIXTURE = None
# These three ordinary files existed in the retained physical reader domain,
# outside its public binding. Their newly reviewed current entries must not
# erase them when reconstructing that same 4532-file physical input.
PHYSICAL_PREDECESSOR = {
    "authoring/worker_terminal_failure_v1/failure_evidence.py":
        "97fe446df77beff11894b925e5316d35e7f18a6b94ed7dca2c886c9565786429",
    "authoring/worker_terminal_failure_v1/kernel_audit_tests.py":
        "e78b67ca83609934f37b807ffa4b64e9846f7d3760c94cbcc6569f268b61b27d",
    "authoring/worker_terminal_failure_v1/observe_kernel_audit.py":
        "048693a521c545974e2a74b320dd3ee123e8fe14b307bbb3838da4dbe4547863",
}


def module(name, path):
    raw = path.read_bytes()
    result = types.ModuleType(name)
    result.__file__ = str(path)
    sys.modules[name] = result
    try:
        exec(compile(raw, str(path), "exec", dont_inherit=True), result.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return result


PUBLICATION_AUTHOR_FUNCTIONS = {'publication_declaration': '4a58f626eed64474e18894e59f202b83cf934fcf3bb58ca33b0ebbe11f5824e6', 'publication_leaf': 'd062ef41a3731f06bc8464f3ee2b65d52644a440bc4989820493250b097d72fc', 'published_summary': '83d4ec63c831a30a6a20ee72dd0388d1bb4a796137ba2e83154a5a1de71bcaaf', 'historical_summary_relation': '017aa3533e84cb943f0c1905dbe9764f4e01e34aab6766efdf0513f6fb042496', 'private_history_read': '930d46d0bcb7597de0d2190bd72a47d044458d77fbae2d4dd974089dcfe9bd99', 'HistoricalFixture': '1692f6c761e3a047a88a5b44e14a803c14af3842a9c74437a96095ec7ef73323', 'history_git': '87105d080fdf3d34c223474fca2bed515f555bd2aac7734dbd8b3c212fbe8bba', 'history_git_source': '3e455d5337efddc102c75aed9c046c276a739017f1a4b00c5353111fa930d0c2', 'prepare_historical_fixture': 'dff5fadbae43200f70f47e509a343fab2f9ab6af8aca8144a69a142742b0a6ed'}
PUBLICATION_AUTHOR_EDITS = [['import json\nfrom pathlib import Path\nimport stat\nimport types\n', 'import json\nimport os\nfrom pathlib import Path\nimport signal\nimport stat\nimport subprocess\nimport tempfile\nimport time\nimport types\n'], ['                "new_source_paths": list(names), "programs": programs(api, capture, old),\n', '                "new_source_paths": list(names), "programs": programs(api, capture, old),\n                "historical_publication": published_summary(api, capture, old),\n'], ['    for name in relation["new_source_paths"]:\n        require(name not in value["additions"], "new attachment replaced an old source")\n', '    publication = published_summary(api, capture, old)\n    require(relation["historical_publication"] == publication,\n            "historical publication source relation differs")\n    value["additions"][publication["path"]] = capture.record(publication["path"])\n    for name in relation["new_source_paths"]:\n        require(name not in value["additions"], "new attachment replaced an old source")\n'], ['    if BUILDER in CHANGED:\n        changes = relation["programs"][BUILDER]["changes"]\n', '    publication = publication_declaration(api)\n    name = publication["path"]\n    require(relation["historical_publication"] == publication\n            and value["additions"][name] == publication["published_source"]["identity"]\n            and prior["additions"][name] == publication["original_source"]["identity"],\n            "historical publication map inverse differs")\n    value["additions"][name] = prior["additions"][name]\n    if BUILDER in CHANGED:\n        changes = relation["programs"][BUILDER]["changes"]\n'], ['    value["public_hia_service_extension"] = prior["public_hia_service_extension"]\n', '    publication = publication_declaration(api)\n    name = publication["path"]\n    require(relation["historical_publication"] == publication\n            and value["sources"][name] == {key: publication["published_source"]["identity"][key]\n                                           for key in ("bytes", "sha256")}\n            and prior["sources"][name] == {key: publication["original_source"]["identity"][key]\n                                           for key in ("bytes", "sha256")},\n            "historical publication binding inverse differs")\n    value["sources"][name] = prior["sources"][name]\n    value["public_hia_service_extension"] = prior["public_hia_service_extension"]\n'], ['    choice.add_argument("--check", action="store_true")\n    args = parser.parse_args()\n    print(json.dumps(generate(args.source, args.write), sort_keys=True, indent=2))\n', '    choice.add_argument("--check", action="store_true")\n    choice.add_argument("--prepare-historical-fixture", type=Path, metavar="PRIVATE_DIRECTORY")\n    parser.add_argument("--historical-git-root", type=Path)\n    parser.add_argument("--fetch-missing-history", action="store_true",\n                        help="explicitly fetch only the fixed predecessor into a new private Git repository")\n    args = parser.parse_args()\n    if args.prepare_historical_fixture is not None:\n        value = prepare_historical_fixture(args.source, args.prepare_historical_fixture,\n                                           args.historical_git_root, args.fetch_missing_history)\n    else:\n        if args.historical_git_root is not None or args.fetch_missing_history:\n            parser.error("historical preparation options require --prepare-historical-fixture")\n        value = generate(args.source, args.write)\n    print(json.dumps(value, sort_keys=True, indent=2))\n']]


def inverse_receive_time_diagnostic_author(source, testcase, reviewed_inputs):
    """Restore the complete 9873 domain before this additive diagnostic."""
    identity = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    testcase.assertIs(type(source), str)
    testcase.assertIs(type(reviewed_inputs), bytes)
    testcase.assertEqual(identity(source.encode()), {'bytes': 52336, 'sha256': '1e51e6c59998fdd9b7fa4dd510e8ed72c35c8ee1aa2f03f7882ec44edfbf731e'})
    testcase.assertEqual(identity(reviewed_inputs), {'bytes': 145329, 'sha256': '103fc31968c44f7139bd01a896f4b7efdb0572e11a1fd22ae800093e6c215508'})
    current = json.loads(reviewed_inputs)
    new_rows = {'authoring/worker_terminal_failure_v1/failure_evidence.py': {'bytes': 8819, 'sha256': '3868d7633960bd62ba50daf6b56de84fd4265c01f8673cba7dcaf3570cddde68', 'git_blob': 'c4b48d601f196c23e653eecc477332ad149c3ddf', 'mode': 420}, 'authoring/worker_terminal_failure_v1/kernel_audit_tests.py': {'bytes': 42588, 'sha256': '406fd483f10720f5b73ba1583cb166515222027a43cb521667fae98e45acbaa5', 'git_blob': '6e43c6844682d84665a9db51fb095a07b9fa0ec9', 'mode': 420}, 'authoring/worker_terminal_failure_v1/kernel_denial_index.py': {'bytes': 18163, 'sha256': '34e315c5b7fcbbab4806c7db8f18c7ad2330acabfcf9cb59c53985c71cfcbde7', 'git_blob': '676039e5ba4aa76f8a08be13a0a4a679be646a7e', 'mode': 420}, 'authoring/worker_terminal_failure_v1/kernel_receive_time_exclusions_tests.py': {'bytes': 16986, 'sha256': '4c6fa88e3d19200018b8ef9b764010f25bee3cae39684d8ba73c0d15860db901', 'git_blob': 'ba35205d7d686d04b939034103058b24598f1f05', 'mode': 420}}
    old_rows = {'authoring/worker_terminal_failure_v1/failure_evidence.py': {'bytes': 7593, 'git_blob': '215429f9e07008793c997e762272e7f099faae7d', 'mode': 420, 'sha256': '822471a70199e6bdd6b1e8dabf8f93a5ebc7ef05bcaa3715c23fd4659bb7ab5d'}, 'authoring/worker_terminal_failure_v1/kernel_audit_tests.py': {'bytes': 42512, 'git_blob': '8a77bdf41fcffb6b3d90da8c810be1bafa8574a0', 'mode': 420, 'sha256': 'ace39b25375f80411572dd4de4c55997e96be4c011e46a610a46e1f7935e272e'}, 'authoring/worker_terminal_failure_v1/kernel_denial_index.py': {'bytes': 12595, 'git_blob': '438b6ddefd8f6282785d90a74d5ea9fd8888963a', 'mode': 420, 'sha256': '41bf4ce72047b7cecf088c68d00e2daa5b19f8594cf9a55930f4b32faaacd407'}}
    testcase.assertEqual((current['source_file_count'], current['added_source_count'],
                          current['current_source_count']), (511, 489, 3844))
    for name, row in new_rows.items():
        testcase.assertEqual(current['files'][name], row)
    current['files'].update(old_rows)
    del current['files']['authoring/worker_terminal_failure_v1/kernel_receive_time_exclusions_tests.py']
    for key in ('source_file_count', 'added_source_count', 'current_source_count'):
        current[key] -= 1
    prior_inputs = (json.dumps(current, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    testcase.assertEqual(identity(prior_inputs), {'bytes': 145050, 'sha256': '35870f231cf549fe0c9925c243f1822d32385b65b3fda5b7ca37726ca1a515d5'})
    after = "INPUTS_PIN = {'bytes': 145329, 'sha256': '103fc31968c44f7139bd01a896f4b7efdb0572e11a1fd22ae800093e6c215508'}"
    before = "INPUTS_PIN = {'bytes': 145050, 'sha256': '35870f231cf549fe0c9925c243f1822d32385b65b3fda5b7ca37726ca1a515d5'}"
    testcase.assertEqual(source.count(after), 1)
    prior_source = source.replace(after, before, 1)
    testcase.assertEqual(identity(prior_source.encode()), {'bytes': 52336, 'sha256': 'b0c0abedfec7a12c5c89d7ba87c6c19a5cce8fd04b11d61ae78dc3cbf719b4ff'})
    return prior_source, prior_inputs


def inverse_receive_time_diagnostic_sources(sources, testcase):
    """Check every complete current source before reversing its sole insertion."""
    identity = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    current_pins = {'authoring/worker_terminal_failure_v1/failure_evidence.py': {'bytes': 8819, 'sha256': '3868d7633960bd62ba50daf6b56de84fd4265c01f8673cba7dcaf3570cddde68'}, 'authoring/worker_terminal_failure_v1/kernel_audit_tests.py': {'bytes': 42588, 'sha256': '406fd483f10720f5b73ba1583cb166515222027a43cb521667fae98e45acbaa5'}, 'authoring/worker_terminal_failure_v1/kernel_denial_index.py': {'bytes': 18163, 'sha256': '34e315c5b7fcbbab4806c7db8f18c7ad2330acabfcf9cb59c53985c71cfcbde7'}, 'authoring/worker_terminal_failure_v1/kernel_receive_time_exclusions_tests.py': {'bytes': 16986, 'sha256': '4c6fa88e3d19200018b8ef9b764010f25bee3cae39684d8ba73c0d15860db901'}}
    previous_pins = {'authoring/worker_terminal_failure_v1/failure_evidence.py': {'bytes': 7593, 'sha256': '822471a70199e6bdd6b1e8dabf8f93a5ebc7ef05bcaa3715c23fd4659bb7ab5d'}, 'authoring/worker_terminal_failure_v1/kernel_audit_tests.py': {'bytes': 42512, 'sha256': 'ace39b25375f80411572dd4de4c55997e96be4c011e46a610a46e1f7935e272e'}, 'authoring/worker_terminal_failure_v1/kernel_denial_index.py': {'bytes': 12595, 'sha256': '41bf4ce72047b7cecf088c68d00e2daa5b19f8594cf9a55930f4b32faaacd407'}}
    additions = {'authoring/worker_terminal_failure_v1/failure_evidence.py': b'    if result.get("status") == "RETAINED" and "kernel_exec_denial" in result:\n        # Secondary indexing may add context, never replace the original result.\n        try:\n            result["kernel_receive_time_exclusions"] = kernel_denial_index.receive_time_exclusions(\n                Path(output) / case, value, result["kernel_exec_denial"])\n        except Exception as error:\n            result["kernel_receive_time_exclusions"] = {\n                "schema": "hepta.runtime.original-worker-receive-time-exclusions.v1",\n                "status": "UNAVAILABLE", "diagnostic_only": True,\n                "execution_proved": False, "lease_release_authorized": False,\n                "permission_cause_determined": False,\n                "kernel_events_attributed_to_worker": False,\n                "kernel_event_birth_identity_proved": False,\n                "journal_receive_time_only": True,\n                "original_matcher_result_changed": False,\n                "original_window_widened": False,\n                "source_timestamp_substituted": False,\n                "new_kernel_observation_started": False,\n                "observation_error": (type(error).__name__ + ": " + str(error))[:EXCERPT_LIMIT],\n            }\n', 'authoring/worker_terminal_failure_v1/kernel_audit_tests.py': b'from kernel_receive_time_exclusions_tests import ReceiveTimeExclusionsTests\n', 'authoring/worker_terminal_failure_v1/kernel_denial_index.py': b'\n\ndef receive_time_exclusions(root, case, original_index):\n    """Explain time exclusions without changing or extending the original match.\n\n    All original custody and matching checks run unchanged before and after this\n    bounded read of the same retained stream. An excluded receive timestamp is\n    not a syscall timestamp, child-birth binding, cause or authorization.\n    """\n    result = {\n        "schema": "hepta.runtime.original-worker-receive-time-exclusions.v1",\n        "status": "UNAVAILABLE", "diagnostic_only": True,\n        "execution_proved": False, "lease_release_authorized": False,\n        "permission_cause_determined": False,\n        "kernel_events_attributed_to_worker": False,\n        "kernel_event_birth_identity_proved": False,\n        "journal_receive_time_only": True,\n        "original_matcher_result_changed": False,\n        "original_window_widened": False,\n        "source_timestamp_substituted": False,\n        "new_kernel_observation_started": False,\n    }\n    try:\n        root = Path(root)\n        verified = index(root, case)\n        require(type(original_index) is dict\n                and p.canonical(verified) == p.canonical(original_index),\n                "original matcher result changed before exclusion indexing")\n        require(verified.get("status") in (\n                    "MATCHING_REPORTED_DENIAL", "NO_UNIQUE_MATCH")\n                and type(verified.get("matched_event_count")) is int,\n                "complete original matcher result is unavailable")\n        original_case = p.capture(root / "CASE.json", LIMIT)\n        require(digest(original_case) == verified["original_case_sha256"],\n                "original failed case changed before exclusion indexing")\n        fixed_case = p.decode(original_case)\n        require(p.canonical(fixed_case) == p.canonical(case),\n                "original failed case value changed")\n        window = fixed_case["kernel_audit_window"]\n        diagnostic = fixed_case["failure_observations"]["files"][\n            "worker-release-launch-diagnostic.json"]["value"]\n        record = diagnostic["child_preexec"]["record"]\n        image = record["image"]\n        profile = record["kernel_context"]["lsm_current"]["value"]["text"][:-11]\n        uids = record["process_status"]["fields"]["Uid"].split()\n        started, observed = record["started_monotonic"], diagnostic["observed_monotonic"]\n        lower = math.floor(started * 1e6)\n        upper = math.ceil(observed * 1e6)\n        wanted = {"apparmor": "DENIED", "operation": "exec", "class": "file", "error": "-13",\n            "profile": profile, "name": diagnostic["target"], "pid": str(record["pid"]),\n            "fsuid": uids[3], "ouid": str(image["uid"]), "requested_mask": "x", "denied_mask": "x"}\n        stream = window["original_streams"]["stdout"]\n        raw = retained(root, stream, "kernel-audit.stdout.bin")\n        lines = raw.splitlines()\n        require(len(lines) <= RECORD_LIMIT, "journal record limit reached")\n        excluded = []\n        boot = uuid.UUID(window["before_start"]["boot_id"]).hex\n        for line_number, line in enumerate(lines, 1):\n            event = p.decode(line)\n            require(event.get("_BOOT_ID") == boot\n                    and event.get("_TRANSPORT") in ("kernel", "audit"),\n                    "journal envelope differs")\n            fields = message_fields(event.get("MESSAGE"))\n            if fields is None or any(fields.get(key) != value for key, value in wanted.items()):\n                continue\n            receive = event.get("__MONOTONIC_TIMESTAMP")\n            require(type(receive) is str and re.fullmatch(r"[0-9]{1,20}", receive),\n                    "journal receive time unavailable")\n            receive = int(receive)\n            if lower <= receive <= upper:\n                continue\n            excluded.append({\n                "line": line_number,\n                "line_sha256": digest(line),\n                "journal_receive_monotonic_us": receive,\n                "position": "before_lower_bound" if receive < lower else "after_upper_bound",\n                "distance_to_original_window_us": lower - receive if receive < lower else receive - upper,\n            })\n        require(p.capture(root / "CASE.json", LIMIT) == original_case,\n                "original failed case changed during exclusion indexing")\n        require(retained(root, stream, "kernel-audit.stdout.bin") == raw,\n                "original journal changed during exclusion indexing")\n        require(p.canonical(index(root, fixed_case)) == p.canonical(verified),\n                "original matcher result changed during exclusion indexing")\n        # Do not copy unbounded message text or choose an excluded event as a match.\n        result.update(\n            status="RETAINED_RECEIVE_TIME_EXCLUSIONS",\n            original_matcher_status=verified["status"],\n            original_matched_event_count=verified["matched_event_count"],\n            original_matcher_sha256=digest(p.canonical(verified)),\n            original_case_sha256=digest(original_case),\n            kernel_stdout={key: stream[key] for key in ("path", "bytes", "sha256")},\n            original_receive_window_us={"lower_inclusive": lower, "upper_inclusive": upper},\n            compared_field_names=list(wanted),\n            compared_fields_sha256=digest(p.canonical(wanted)),\n            excluded_event_count=len(excluded),\n            excluded_events=excluded,\n        )\n    except Exception as error:\n        result["observation_error"] = (type(error).__name__ + ": " + str(error))[:4096]\n    return result\n'}
    testcase.assertIs(type(sources), dict)
    testcase.assertEqual(set(sources), set(current_pins))
    for name, raw in sources.items():
        testcase.assertIs(type(raw), bytes)
        testcase.assertEqual(identity(raw), current_pins[name])
    result = {}
    for name, inserted in additions.items():
        current = sources[name]
        testcase.assertEqual(current.count(inserted), 1)
        previous = current.replace(inserted, b'', 1)
        testcase.assertEqual(identity(previous), previous_pins[name])
        result[name] = previous
    testcase.assertEqual(set(result), set(previous_pins))
    return result


def inverse_usage_projection_author(source, testcase, reviewed_inputs):
    """Restore the complete source before the two exact usage additions."""
    source, reviewed_inputs = inverse_receive_time_diagnostic_author(source, testcase, reviewed_inputs)
    identity = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    testcase.assertIs(type(source), str)
    testcase.assertIs(type(reviewed_inputs), bytes)
    testcase.assertEqual(identity(source.encode()),
                        {'bytes': 52336, 'sha256': 'b0c0abedfec7a12c5c89d7ba87c6c19a5cce8fd04b11d61ae78dc3cbf719b4ff'})
    testcase.assertEqual(identity(reviewed_inputs),
                        {'bytes': 145050, 'sha256': '35870f231cf549fe0c9925c243f1822d32385b65b3fda5b7ca37726ca1a515d5'})
    current = json.loads(reviewed_inputs)
    rows = {
        'native/request_usage_projection_v1.hepta': {
            'bytes': 68037, 'git_blob': '78d9d928cea4a4c1f44ab4a2b6d7d1e9d0dd3639', 'mode': 420,
            'sha256': 'cc441549010ea17d5cec123855a843dd869e113b3457f4cd768b81d13a64cf4e'},
        'scripts/generate_hia_request_usage_projection_v1.py': {
            'bytes': 9908, 'git_blob': '9d4106fd5d87adf7f01694170571d474fc461195', 'mode': 420,
            'sha256': '821ee38d946d2438b717699822bf3292f5fae8abe92d742dada25e815b2df068'},
    }
    testcase.assertEqual((current['source_file_count'], current['added_source_count'],
                          current['current_source_count']), (510, 488, 3843))
    for name, expected in rows.items():
        testcase.assertEqual(current['files'][name], expected)
        del current['files'][name]
    for key in ('source_file_count', 'added_source_count', 'current_source_count'):
        current[key] -= 2
    original_inputs = (json.dumps(current, sort_keys=True, indent=2) + "\n").encode()
    testcase.assertEqual(identity(original_inputs),
                        {'bytes': 144554, 'sha256': 'f96c4412046daf5c5754672cacf5e6f85368ef06ee5147a73270eb13e70b1f98'})
    after = "INPUTS_PIN = {'bytes': 145050, 'sha256': '35870f231cf549fe0c9925c243f1822d32385b65b3fda5b7ca37726ca1a515d5'}"
    before = "INPUTS_PIN = {'bytes': 144554, 'sha256': 'f96c4412046daf5c5754672cacf5e6f85368ef06ee5147a73270eb13e70b1f98'}"
    testcase.assertEqual(source.count(after), 1)
    original_source = source.replace(after, before, 1)
    testcase.assertEqual(identity(original_source.encode()),
                        {'bytes': 52336, 'sha256': '0e207cb2f4a249a0882473150601e098e3da8ce6bd6d20b985af8dc609eabedc'})
    return original_source, original_inputs


def inverse_frozen_read_author(source, testcase, reviewed_inputs):
    """Reverse ordered reads and both complete original-source inverse bindings."""
    source, reviewed_inputs = inverse_usage_projection_author(source, testcase, reviewed_inputs)
    testcase.assertIs(type(reviewed_inputs), bytes)
    identity = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    testcase.assertEqual(identity(reviewed_inputs), {'bytes': 144554, 'sha256': 'f96c4412046daf5c5754672cacf5e6f85368ef06ee5147a73270eb13e70b1f98'})
    current = json.loads(reviewed_inputs)
    new_rows = {'authoring/current_g3_fresh_profile_v1/source_controls.py': {'bytes': 31248, 'sha256': 'f7d075cfd38f853049f5d99d42c55979147150120b3fffa28ddc94e3bd57b0dd', 'git_blob': '30aa222a030009433a0c7efc2a86ec3f09b58a37', 'mode': 420}, 'authoring/current_g3_session_v1/SOURCE_INVERSE.json': {'bytes': 653849, 'sha256': '3d362bc23af24d428453a51a8c53244423b2abe7466fa121dc40332d4669ed79', 'git_blob': 'f18ea3baea21fe9fa8f9731c16cd854e4c3b9cd3', 'mode': 420}, 'authoring/current_g3_session_v1/test_parallel_frozen_reads.py': {'bytes': 25801, 'sha256': '3807226f91bec6e3e5aed0206557d60b0c144b7371d751adf7abdac944e4e2cb', 'git_blob': '26c721c4ac4bbcd17834821a575aba034293cb25', 'mode': 420}, 'authoring/current_service_helper_g3/SOURCE_INVERSE.json': {'bytes': 146522, 'sha256': 'd2d4880a0889aad6555d9af3227d835f6b5ab657666386d5ca4513c92e84eff2', 'git_blob': '9780a0b387e74bfbc49836f904584b0d264cc10b', 'mode': 420}, 'native/request_history_page_v1.hepta': {'bytes': 122315, 'sha256': 'f4d2b36a89bf353a216f98deec8089e5491aa11187711e945b8e5a76b55bc354', 'git_blob': '01b65800034dc7e38a88b2f4a3c1b49511a1e461', 'mode': 420}, 'scripts/public_hia_service_g3.py': {'bytes': 60375, 'sha256': '41b11eb33ec6f1219425a2e48227b05cceed27b031f1a00262a031a0efdce411', 'git_blob': '204d2c91220d9b1d914caa1f1151cdf6a30d56a8', 'mode': 420}, 'scripts/service_current_g3/current_consumer_admission.py': {'bytes': 64379, 'sha256': '6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd', 'git_blob': '918b0b9c2586872e85b19027e12eb9b365292b37', 'mode': 420}}
    old_rows = {'authoring/current_g3_fresh_profile_v1/source_controls.py': {'bytes': 28366, 'git_blob': 'fb43c5cf5a2da775dcfec3063c2952708a174c08', 'mode': 420, 'sha256': 'e9963413705956898e084ef8f0a8e04388ae3b33db4a617a060ab7e583d0e59c'}, 'authoring/current_g3_session_v1/SOURCE_INVERSE.json': {'bytes': 512364, 'git_blob': '93b4bfd08b309bc7ed123868a2d034f87b6d3fb0', 'mode': 420, 'sha256': 'ef4c73ac50241f920aa6208dbbd04d460387848c91922572f2c14d69b4705ce3'}, 'authoring/current_service_helper_g3/SOURCE_INVERSE.json': {'bytes': 85187, 'git_blob': 'bb463c2fae7872d02d1815e5725525a18078fe37', 'mode': 420, 'sha256': 'b39a71096874299d5837fd16b50f5cd40d0d5a90e78a59d1e5dac8ae9a5119c5'}, 'scripts/public_hia_service_g3.py': {'bytes': 60375, 'git_blob': '49130ec72c9edb78d6542910e7ab2a3e12debc6d', 'mode': 420, 'sha256': 'debb07086f04bec9b85467c056cb62b8e062a165dd7ccafb30241cfe1894cd7f'}, 'scripts/service_current_g3/current_consumer_admission.py': {'bytes': 54707, 'git_blob': '83a620a162e8d72fae55831d5cd6db9005315f25', 'mode': 420, 'sha256': '0bd6f7e878c97f112fdf4e76adb9848924c387aa0dbd991b688d71f9882e470e'}}
    testcase.assertEqual((current["source_file_count"], current["added_source_count"],
                          current["current_source_count"]), (508, 486, 3841))
    for name, row in new_rows.items():
        testcase.assertEqual(current["files"][name], row)
    prior = copy.deepcopy(current)
    del prior["files"]['authoring/current_g3_session_v1/test_parallel_frozen_reads.py']
    del prior["files"]['native/request_history_page_v1.hepta']
    prior["files"].update(old_rows)
    prior["source_file_count"] -= 2
    prior["added_source_count"] -= 2
    prior["current_source_count"] -= 2
    prior_raw = (json.dumps(prior, sort_keys=True, indent=2) + "\n").encode()
    testcase.assertEqual(identity(prior_raw), {'bytes': 144049, 'sha256': '376c59490ac5372215c0017102adb9929a34060d03024a9d19f59bd409512bda'})
    declarations = [node for node in ast.parse(source).body if isinstance(node, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == "INPUTS_PIN"
                            for target in node.targets)]
    testcase.assertEqual(len(declarations), 1)
    declaration = ast.get_source_segment(source, declarations[0])
    testcase.assertEqual(declaration, "INPUTS_PIN = {'bytes': 144554, 'sha256': 'f96c4412046daf5c5754672cacf5e6f85368ef06ee5147a73270eb13e70b1f98'}")
    testcase.assertEqual(source.count(declaration), 1)
    restored = source.replace(declaration, "INPUTS_PIN = {'bytes': 144049, 'sha256': '376c59490ac5372215c0017102adb9929a34060d03024a9d19f59bd409512bda'}", 1)
    testcase.assertEqual(identity(restored.encode()), {'bytes': 52336, 'sha256': 'db9e256dbbf75e8abf8c92e1397df795111835b4731aee1a9d4169293ae3a90b'})
    return restored, prior_raw


def inverse_elf_toolchain_author(source, testcase, reviewed_inputs, reviewed_baseline):
    """Reverse only the fully pinned ELF toolchain source metadata addition."""
    testcase.assertIs(type(reviewed_inputs), bytes)
    testcase.assertIs(type(reviewed_baseline), bytes)
    identity = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    encode = lambda value: (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    testcase.assertEqual(identity(reviewed_inputs), {'bytes': 144049, 'sha256': '376c59490ac5372215c0017102adb9929a34060d03024a9d19f59bd409512bda'})
    testcase.assertEqual(identity(reviewed_baseline), {'bytes': 4986, 'sha256': 'b26e46b20b0532eee510dc778f2d7b904dcf05115c1a213c90417420b34bee5f'})
    current_inputs = json.loads(reviewed_inputs)
    current_baseline = json.loads(reviewed_baseline)
    testcase.assertEqual(current_inputs["retained_baseline"], identity(reviewed_baseline))
    new_rows = {'scripts/public_nine_build.py': {'bytes': 80688, 'sha256': '725ed8e485732e25553399c3e217523c3fc972be391f15ce05966a2d00a6686a', 'git_blob': '75a8bce85e99c4a21a8d1fbe15953948ebb1f98c', 'mode': 420}, 'scripts/public_linux_elf_toolchain.py': {'bytes': 19742, 'sha256': 'd6ceff39267b3cac2b59676154412075c9e2859c0ad2b9ead6de686a9043b5ae', 'git_blob': '7239d27678581c02264b65d954fadf54f09d2821', 'mode': 420}, 'tests/test_hia_public_linux_elf_toolchain.py': {'bytes': 26001, 'sha256': 'f44511cd3705d5b28c1a6e25959ecb37267512135a334fe312f1c6a8af432481', 'git_blob': 'ed8059a241bacc71344a1581e17ca1bb5c2e7463', 'mode': 420}}
    testcase.assertEqual({name: current_inputs["files"][name] for name in new_rows}, new_rows)
    testcase.assertEqual(current_baseline["files"]["scripts/public_nine_build.py"], {'bytes': 78920, 'sha256': 'fcb150db82c1ee0d0d849bc89dd7c8c071fb5700619d852a1f0c06691a716fcb', 'git_blob': 'd28f4c5b0561699a8657997617f461900ac5588c', 'mode': 420})
    testcase.assertEqual(current_inputs["changed_bound_paths"], ['authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'scripts/public_hia_service_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/public_nine_build.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py', 'tests/test_hia_current_service_helper_g3.py'])
    testcase.assertEqual((current_inputs["source_file_count"], current_inputs["added_source_count"],
                          current_inputs["current_source_count"]), (506, 484, 3839))
    prior_inputs = copy.deepcopy(current_inputs)
    for name in new_rows:
        del prior_inputs["files"][name]
    prior_inputs["changed_bound_paths"].remove("scripts/public_nine_build.py")
    prior_inputs["source_file_count"] -= 3
    prior_inputs["added_source_count"] -= 2
    prior_inputs["current_source_count"] -= 3
    prior_baseline = copy.deepcopy(current_baseline)
    del prior_baseline["files"]["scripts/public_nine_build.py"]
    prior_baseline_raw = encode(prior_baseline)
    testcase.assertEqual(identity(prior_baseline_raw), {'bytes': 4755, 'sha256': 'edfcf63be9e347d54bd770a55b3f7c7a0e26887a232751c9cb6b2246ec3b460f'})
    prior_inputs["retained_baseline"] = identity(prior_baseline_raw)
    prior_inputs_raw = encode(prior_inputs)
    testcase.assertEqual(identity(prior_inputs_raw), {'bytes': 143295, 'sha256': '70f6b9c93dde4d2613bb6438124540de42054f08886c115fe86bbb6ad55b1af3'})
    definitions = {'BASELINE_PIN': ("BASELINE_PIN = {'bytes': 4755, 'sha256': 'edfcf63be9e347d54bd770a55b3f7c7a0e26887a232751c9cb6b2246ec3b460f'}", "BASELINE_PIN = {'bytes': 4986, 'sha256': 'b26e46b20b0532eee510dc778f2d7b904dcf05115c1a213c90417420b34bee5f'}"), 'INPUTS_PIN': ("INPUTS_PIN = {'bytes': 143295, 'sha256': '70f6b9c93dde4d2613bb6438124540de42054f08886c115fe86bbb6ad55b1af3'}", "INPUTS_PIN = {'bytes': 144049, 'sha256': '376c59490ac5372215c0017102adb9929a34060d03024a9d19f59bd409512bda'}"), 'CHANGED': ("CHANGED = ('authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'scripts/public_hia_service_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py', 'tests/test_hia_current_service_helper_g3.py')", "CHANGED = ('authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'scripts/public_hia_service_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/public_nine_build.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py', 'tests/test_hia_current_service_helper_g3.py')"), 'PRIMARY_RETAINED': ("PRIMARY_RETAINED = ('native/runtime_mcp_sources.json',\n '.github/scripts/hia_runtime_public_source_relation.json',\n 'scripts/hia_native_public_source.py',\n '.github/scripts/hia_native_prepare.py',\n 'native/README.md',\n 'native/migration.json',\n 'authoring/current_service_helper_g3/SOURCE_INVERSE.json',\n 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py',\n 'authoring/current_service_helper_g3/run_source_controls.py',\n 'authoring/worker_terminal_failure_v1/HOSTED_CI.md',\n 'authoring/worker_terminal_failure_v1/qualify_ci.py',\n 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py',\n 'authoring/worker_terminal_failure_v1/qualify_worker.py',\n 'authoring/worker_terminal_failure_v1/support.py',\n 'scripts/public_current_service_helper_g3.py',\n 'scripts/public_hia_service_build.py',\n 'tests/test_hia_current_service_helper_g3.py',\n 'scripts/public_hia_service_compiler.py')", "PRIMARY_RETAINED = ('native/runtime_mcp_sources.json', '.github/scripts/hia_runtime_public_source_relation.json', 'scripts/hia_native_public_source.py', '.github/scripts/hia_native_prepare.py', 'native/README.md', 'native/migration.json', 'authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'tests/test_hia_current_service_helper_g3.py', 'scripts/public_hia_service_compiler.py', 'scripts/public_nine_build.py')")}
    restored = source
    tree = ast.parse(source)
    for name, (before, after) in definitions.items():
        nodes = []
        for node in tree.body:
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if any(isinstance(target, ast.Name) and target.id == name for target in targets):
                    nodes.append(node)
        testcase.assertEqual(len(nodes), 1)
        testcase.assertIsInstance(nodes[0], ast.Assign)
        testcase.assertEqual(len(nodes[0].targets), 1)
        testcase.assertEqual(ast.get_source_segment(source, nodes[0]), after)
        testcase.assertEqual(restored.count(after), 1)
        restored = restored.replace(after, before, 1)
    testcase.assertEqual(identity(restored.encode()), {'bytes': 52289, 'sha256': 'c0a1077cec089c3a26f34bed796b01630aef6805b24da4b74e66298594cf2e0a'})
    return restored, prior_inputs_raw


def inverse_main_documentation_author(source, testcase, reviewed_inputs):
    testcase.assertIs(type(reviewed_inputs), bytes)
    reviewed_pin = {"bytes": len(reviewed_inputs),
                    "sha256": hashlib.sha256(reviewed_inputs).hexdigest()}
    testcase.assertEqual(reviewed_pin, {'bytes': 143295, 'sha256': '70f6b9c93dde4d2613bb6438124540de42054f08886c115fe86bbb6ad55b1af3'})
    tree = ast.parse(source)
    declarations = []
    inputs_declarations = []
    helpers = []
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(target, ast.Name)
                   and target.id == "MAIN_DOCUMENTATION_PUBLICATION" for target in targets):
                declarations.append(node)
            if any(isinstance(target, ast.Name)
                   and target.id == "INPUTS_PIN" for target in targets):
                inputs_declarations.append(node)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name == "documentation_publication":
                helpers.append(node)
    testcase.assertEqual(len(inputs_declarations), 1)
    testcase.assertIsInstance(inputs_declarations[0], ast.Assign)
    current_inputs = ast.get_source_segment(source, inputs_declarations[0])
    testcase.assertEqual(current_inputs, "INPUTS_PIN = " + repr(reviewed_pin))
    original_inputs = "INPUTS_PIN = {'bytes': 138675, 'sha256': 'ca09231a8d5118ceeb9895326eb46b1cf2e32b373a28912eb0be6ee41f6934ec'}"
    testcase.assertEqual(source.count(current_inputs), 1)
    testcase.assertEqual(len(declarations), 1)
    testcase.assertIsInstance(declarations[0], ast.Assign)
    testcase.assertEqual(ast.get_source_segment(source, declarations[0]), "MAIN_DOCUMENTATION_PUBLICATION = ('authoring/main_documentation_merge_v1/PUBLICATION.json', {'bytes': 3619, 'sha256': '50aff313813af1d88315933d0ee78dcefd7c403ef9e7641b563c30af0a3385e1'})")
    testcase.assertEqual(len(helpers), 1)
    testcase.assertIsInstance(helpers[0], ast.FunctionDef)
    testcase.assertEqual(ast.get_source_segment(source, helpers[0]), 'def documentation_publication(api, capture, old_readme):\n    require(MAIN_DOCUMENTATION_PUBLICATION == (\'authoring/main_documentation_merge_v1/PUBLICATION.json\', {\'bytes\': 3619, \'sha256\': \'50aff313813af1d88315933d0ee78dcefd7c403ef9e7641b563c30af0a3385e1\'}),\n            "fixed main documentation declaration differs")\n    publication = capture.take(MAIN_DOCUMENTATION_PUBLICATION[0])\n    require(type(publication) is bytes\n            and pin(publication) == MAIN_DOCUMENTATION_PUBLICATION[1],\n            "complete main documentation publication differs")\n    document = api.decode(publication)\n    base = capture.take(document["base"]["path"])\n    current = capture.take(document["main"]["path"])\n\n    def identity(raw):\n        require(type(raw) is bytes, "immutable complete documentation bytes required")\n        return {**pin(raw), "git_blob": hashlib.sha1(\n            b"blob " + str(len(raw)).encode() + b"\\0" + raw).hexdigest()}\n\n    require(identity(base) == document["base"]["identity"],\n            "complete base documentation differs")\n    require(identity(current) == document["main"]["identity"],\n            "complete main documentation differs")\n    require(identity(old_readme) == document["retained"]["identity"],\n            "complete retained documentation differs")\n    replayed, proof = replace(base, document["changes"])\n    require(replayed == current and proof["whole_original_source_inverse_exact"] is True,\n            "whole main documentation publication inverse differs")\n    result, proof = replace(old_readme, document["changes"])\n    require(proof["whole_original_source_inverse_exact"] is True,\n            "whole retained documentation publication inverse differs")\n\n    def parts(raw):\n        begin = b"<!-- BEGIN CURRENT HIA SOURCE REGISTRATION -->"\n        end = b"<!-- END CURRENT HIA SOURCE REGISTRATION -->"\n        require(raw.count(begin) == raw.count(end) == 1,\n                "unique documentation registration block required")\n        start, stop = raw.index(begin), raw.index(end) + len(end)\n        require(start < stop, "documentation registration block order differs")\n        return raw[:start], raw[start:stop], raw[stop:]\n\n    before, upstream, retained, published = map(parts, (base, current, old_readme, result))\n    require(before[1] == upstream[1],\n            "main documentation changed the retained registration block")\n    require((before[0], before[2]) == (retained[0], retained[2]),\n            "retained documentation context differs from the main base")\n    require(retained[1] == published[1]\n            and (published[0], published[2]) == (upstream[0], upstream[2]),\n            "main documentation publication changed an undeclared byte")\n    return result')
    addition = 'MAIN_DOCUMENTATION_PUBLICATION = (\'authoring/main_documentation_merge_v1/PUBLICATION.json\', {\'bytes\': 3619, \'sha256\': \'50aff313813af1d88315933d0ee78dcefd7c403ef9e7641b563c30af0a3385e1\'})\n\n\ndef documentation_publication(api, capture, old_readme):\n    require(MAIN_DOCUMENTATION_PUBLICATION == (\'authoring/main_documentation_merge_v1/PUBLICATION.json\', {\'bytes\': 3619, \'sha256\': \'50aff313813af1d88315933d0ee78dcefd7c403ef9e7641b563c30af0a3385e1\'}),\n            "fixed main documentation declaration differs")\n    publication = capture.take(MAIN_DOCUMENTATION_PUBLICATION[0])\n    require(type(publication) is bytes\n            and pin(publication) == MAIN_DOCUMENTATION_PUBLICATION[1],\n            "complete main documentation publication differs")\n    document = api.decode(publication)\n    base = capture.take(document["base"]["path"])\n    current = capture.take(document["main"]["path"])\n\n    def identity(raw):\n        require(type(raw) is bytes, "immutable complete documentation bytes required")\n        return {**pin(raw), "git_blob": hashlib.sha1(\n            b"blob " + str(len(raw)).encode() + b"\\0" + raw).hexdigest()}\n\n    require(identity(base) == document["base"]["identity"],\n            "complete base documentation differs")\n    require(identity(current) == document["main"]["identity"],\n            "complete main documentation differs")\n    require(identity(old_readme) == document["retained"]["identity"],\n            "complete retained documentation differs")\n    replayed, proof = replace(base, document["changes"])\n    require(replayed == current and proof["whole_original_source_inverse_exact"] is True,\n            "whole main documentation publication inverse differs")\n    result, proof = replace(old_readme, document["changes"])\n    require(proof["whole_original_source_inverse_exact"] is True,\n            "whole retained documentation publication inverse differs")\n\n    def parts(raw):\n        begin = b"<!-- BEGIN CURRENT HIA SOURCE REGISTRATION -->"\n        end = b"<!-- END CURRENT HIA SOURCE REGISTRATION -->"\n        require(raw.count(begin) == raw.count(end) == 1,\n                "unique documentation registration block required")\n        start, stop = raw.index(begin), raw.index(end) + len(end)\n        require(start < stop, "documentation registration block order differs")\n        return raw[:start], raw[start:stop], raw[stop:]\n\n    before, upstream, retained, published = map(parts, (base, current, old_readme, result))\n    require(before[1] == upstream[1],\n            "main documentation changed the retained registration block")\n    require((before[0], before[2]) == (retained[0], retained[2]),\n            "retained documentation context differs from the main base")\n    require(retained[1] == published[1]\n            and (published[0], published[2]) == (upstream[0], upstream[2]),\n            "main documentation publication changed an undeclared byte")\n    return result\n\n\n'
    before, after = '    documentation = old[README].decode()\n', '    documentation = documentation_publication(api, capture, old[README]).decode()\n'
    testcase.assertEqual(source.count(addition), 1)
    testcase.assertEqual(source.count(after), 1)
    restored = source.replace(addition, "", 1).replace(after, before, 1)
    restored = restored.replace(current_inputs, original_inputs, 1)
    testcase.assertEqual(len(restored.encode()), 49327)
    testcase.assertEqual(hashlib.sha256(restored.encode()).hexdigest(),
                         "3d03b77d945bb423904fd913451d47d17c323189ca22a6c7c72540be765fbffd")
    return restored

def inverse_publication_author(source, testcase):
    tree = ast.parse(source)
    selected = [node for node in tree.body
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                and node.name in PUBLICATION_AUTHOR_FUNCTIONS]
    testcase.assertEqual(len(selected), len(PUBLICATION_AUTHOR_FUNCTIONS))
    testcase.assertEqual({node.name for node in selected}, set(PUBLICATION_AUTHOR_FUNCTIONS))
    captured_source = source
    for node in selected:
        segment = ast.get_source_segment(captured_source, node)
        testcase.assertEqual(hashlib.sha256(segment.encode()).hexdigest(),
                             PUBLICATION_AUTHOR_FUNCTIONS[node.name])
        testcase.assertEqual(source.count(segment), 1)
        source = source.replace(segment, "", 1)
    for before, after in reversed(PUBLICATION_AUTHOR_EDITS):
        testcase.assertEqual(source.count(after), 1)
        source = source.replace(after, before, 1)
    return source


class CurrentServiceSourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Put the physical fixture on the source filesystem, not a RAM-backed
        # system temporary directory. Every file is an independent ordinary copy.
        cls.temporary = tempfile.TemporaryDirectory(prefix="current-service-source-",
                                                     dir=ROOT.parent.parent)
        cls.base = Path(cls.temporary.name)
        cls.source = cls.base / "source"
        shutil.copytree(ROOT, cls.source, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        cls.author = module("current_service_source_under_test", cls.source / HERE / "integrate_source.py")
        cls.api = cls.author.api_at(cls.source)
        cls.original = cls.api.decode((cls.source / HERE / "retained/native/runtime_mcp_sources.json").read_bytes())
        cls.history = cls.author.HistoricalFixture(HISTORICAL_FIXTURE, ROOT, cls.author.api_at(ROOT))
        cls.reviewed = cls.api.decode((cls.source / HERE / "INPUTS.json").read_bytes())
        cls.verified = cls.author.generate(cls.source)

    @classmethod
    def tearDownClass(cls):
        try:
            cls.history.recheck()
        finally:
            cls.temporary.cleanup()

    @contextmanager
    def changed(self, name, body=None, mode=None):
        path = self.source / name
        before, old_mode = path.read_bytes(), stat.S_IMODE(path.stat().st_mode)
        try:
            if body is not None:
                path.write_bytes(body)
            if mode is not None:
                path.chmod(mode)
            yield path
        finally:
            path.write_bytes(before)
            path.chmod(old_mode)

    def rejects(self):
        with self.assertRaises((ValueError, FileNotFoundError, KeyError, TypeError)):
            self.author.generate(self.source)


    @contextmanager
    def private_history_case(self):
        with tempfile.TemporaryDirectory(prefix="private-history-control-",
                                         dir=self.base.parent) as temporary:
            directory = Path(temporary)
            directory.chmod(0o700)
            for name, raw in (("MANIFEST.json", self.history.manifest[0]),
                              ("summary.json", self.history.read()[0])):
                path = directory / name
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(raw)
            yield directory

    def test_complete_replay_keeps_original_registration_and_false_qualification(self):
        result = self.author.generate(self.source)
        current = self.api.decode((self.source / self.author.BINDING).read_bytes())
        self.assertEqual(result, self.verified)
        self.assertEqual(result["predecessor_source_count"], 3321)
        self.assertEqual(result["current_source_count"], self.reviewed["current_source_count"])
        for name in ("source_registration", "current_layout", "current_catalog_validator"):
            self.assertEqual(current[name], self.original[name])
        for name in self.author.FALSE_FLAGS:
            self.assertIs(result[name], False)

    def test_author_function_bodies_preserve_original_checks(self):
        original = (self.source / "authoring/current_registry_source_v1/integrate_source.py").read_text()
        current = (self.source / self.author.SELF).read_text()
        reviewed_inputs = (self.source / self.author.INPUTS).read_bytes()
        admitted_source = current
        current, frozen_prior_inputs = inverse_frozen_read_author(current, self, reviewed_inputs)
        self.assertEqual(frozen_prior_inputs,
                         inverse_frozen_read_author(admitted_source, self, reviewed_inputs)[1])
        for changed in (admitted_source.replace("INPUTS_PIN = ", "INPUTS_PIN = {} # ", 1),
                        admitted_source + "\nINPUTS_PIN = {}\n",
                        admitted_source.replace("def inputs(", "def other_inputs(", 1)):
            with self.subTest(frozen_source_inverse=changed[-120:]):
                with self.assertRaises((AssertionError, ValueError, SyntaxError)):
                    inverse_frozen_read_author(changed, self, reviewed_inputs)
        changed_inputs = json.loads(reviewed_inputs)
        del changed_inputs["files"]["authoring/current_g3_session_v1/test_parallel_frozen_reads.py"]
        for changed in (reviewed_inputs + b"\n",
                        (json.dumps(changed_inputs, sort_keys=True, indent=2) + "\n").encode()):
            with self.subTest(frozen_input_inverse=hashlib.sha256(changed).hexdigest()):
                with self.assertRaises((AssertionError, ValueError, SyntaxError)):
                    inverse_frozen_read_author(admitted_source, self, changed)
        current, prior_inputs = inverse_elf_toolchain_author(current, self,
            frozen_prior_inputs, (self.source / self.author.BASELINE).read_bytes())
        current = inverse_main_documentation_author(current, self, prior_inputs)
        admitted_publication = current
        current = inverse_publication_author(current, self)
        altered = admitted_publication.replace(
            'require(pin(api.encode(HISTORICAL_PUBLICATION)) == HISTORICAL_PUBLICATION_PIN,',
            'require(True,', 1)
        self.assertNotEqual(altered, admitted_publication)
        with self.assertRaises(AssertionError):
            inverse_publication_author(altered, self)
        # The only new author behavior is one complete preparation transform.
        # Verify the exact reviewed body and historical tuple before reversing it;
        # the final comparison still includes every original top-level function.
        original_preparation = 'def preparation(api, old, binding, mapping, owner):\n    full = lambda raw: {key: value for key, value in api.record(raw).items() if key != "mode"}\n    profile = {"binding": full(binding), "map": full(mapping), "helper": full(owner)}\n    anchor = "NATIVE_PUBLIC_PROFILES = {\\n"\n    added = \'    "\' + PROFILE + \'": \' + json.dumps(profile, indent=4).replace("\\n", "\\n    ") + ",\\n"\n    return replace(old[PREPARE], [[anchor, anchor + added]])[0]'
        current_preparation = 'def preparation(api, old, binding, mapping, owner):\n    full = lambda raw: {key: value for key, value in api.record(raw).items() if key != "mode"}\n    profile = {"binding": full(binding), "map": full(mapping), "helper": full(owner)}\n    anchor = "NATIVE_PUBLIC_PROFILES = {\\n"\n    profiles = {PROFILE: profile, **RETAINED_SOURCE_PROFILES}\n    require(PROFILE not in RETAINED_SOURCE_PROFILES,\n            "current and historical preparation domains overlap")\n    added = "".join(\'    "\' + name + \'": \' +\n                    json.dumps(value, indent=4).replace("\\n", "\\n    ") + ",\\n"\n                    for name, value in profiles.items())\n    return replace(old[PREPARE], [[anchor, anchor + added]])[0]'
        expected_history = {'public-current-source-closure-v1': {'binding': {'bytes': 690561, 'sha256': '3399f570e61ad80d33a62a271d2c4770d7b02ba8198bed0490acb07b8dded1cc', 'git_blob': '8952270adbf4e9765d9ac652f550ac35681b9215'}, 'map': {'bytes': 973986, 'sha256': 'e22d4ebd6a874ef9423207dd599430da4e9fd964d4f15e92244a0ccd23aeb464', 'git_blob': '76ec431008de201ccbf597478d430b797c55f445'}, 'helper': {'bytes': 21519, 'sha256': '81ecea236b7450ebb33763812d059f290fe4ebaed087b0c94d3b03f64382a284', 'git_blob': 'fe6426315abfdda90fc22547450916b845de9fbe'}}}
        original_node, = [node for node in ast.parse(original).body
                          if isinstance(node, ast.FunctionDef) and node.name == "preparation"]
        self.assertEqual(ast.get_source_segment(original, original_node), original_preparation)
        def inverse_preparation(source):
            tree = ast.parse(source)
            def literal(name):
                assignments = []
                for node in tree.body:
                    targets = node.targets if isinstance(node, ast.Assign) else (
                        [node.target] if isinstance(node, (ast.AnnAssign, ast.AugAssign)) else [])
                    if any(isinstance(target, ast.Name) and target.id == name for target in targets):
                        assignments.append(node)
                self.assertEqual(len(assignments), 1)
                node = assignments[0]
                self.assertIsInstance(node, ast.Assign)
                self.assertEqual(len(node.targets), 1)
                self.assertIsInstance(node.targets[0], ast.Name)
                for item in ast.walk(node.value):
                    if isinstance(item, ast.Dict):
                        self.assertTrue(all(isinstance(key, ast.Constant) and type(key.value) is str
                                            for key in item.keys))
                        keys = [key.value for key in item.keys]
                        self.assertEqual(len(keys), len(set(keys)))
                return ast.literal_eval(node.value)
            self.assertEqual(literal("PROFILE"), "public-current-registry-source-v2")
            self.assertEqual(literal("RETAINED_SOURCE_PROFILES"), expected_history)
            nodes = [node for node in tree.body
                     if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                     and node.name == "preparation"]
            self.assertEqual(len(nodes), 1)
            self.assertEqual(ast.get_source_segment(source, nodes[0]), current_preparation)
            self.assertEqual(source.count(current_preparation), 1)
            return source.replace(current_preparation, original_preparation, 1)
        admitted = current
        current = inverse_preparation(admitted)
        declaration, = [line for line in admitted.splitlines()
                         if line.startswith("RETAINED_SOURCE_PROFILES = ")]
        refusal = ('    require(PROFILE not in RETAINED_SOURCE_PROFILES,\n'
                   '            "current and historical preparation domains overlap")\n')
        self.assertEqual(admitted.count(refusal), 1)
        mutations = {
            "removed overlap refusal": admitted.replace(refusal, "", 1),
            "omitted historical tuple": admitted.replace(
                "profiles = {PROFILE: profile, **RETAINED_SOURCE_PROFILES}",
                "profiles = {PROFILE: profile}", 1),
            "mixed historical binding": admitted.replace(
                expected_history["public-current-source-closure-v1"]["binding"]["sha256"], "0" * 64, 1),
            "duplicate declaration": admitted.replace(declaration, declaration + "\n" + declaration, 1),
            "duplicate profile key": admitted.replace("RETAINED_SOURCE_PROFILES = {",
                "RETAINED_SOURCE_PROFILES = {'public-current-source-closure-v1': {}, ", 1),
            "unknown profile key": admitted.replace("RETAINED_SOURCE_PROFILES = {",
                "RETAINED_SOURCE_PROFILES = {'unreviewed-profile': {}, ", 1),
            "current historical collision": admitted.replace(
                'PROFILE = "public-current-registry-source-v2"',
                'PROFILE = "public-current-source-closure-v1"', 1),
        }
        for name, mutated in mutations.items():
            with self.subTest(preparation_mutation=name):
                self.assertNotEqual(mutated, admitted)
                with self.assertRaises((AssertionError, ValueError, SyntaxError)):
                    inverse_preparation(mutated)
        for before, after in (
            ("hepta.runtime.current-registry-retained-source.v1", "hepta.runtime.current-registry-retained-source.v2"),
            ("hepta.runtime.current-registry-reviewed-source-inputs.v1", "hepta.runtime.current-registry-reviewed-source-inputs.v2"),
            ("hepta.runtime.current-registry-source-successor.v1", "hepta.runtime.current-registry-source-successor.v2"),
            ("whole 3296-source binding inverse differs", "whole 3321-source binding inverse differs"),
        ):
            self.assertEqual(current.count(after), 1)
            current = current.replace(after, before, 1)
        functions = lambda text: {node.name: ast.dump(node, include_attributes=False)
                                  for node in ast.parse(text).body
                                  if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
        self.assertEqual(functions(current), functions(original))

    def test_all_complete_retained_bodies_are_required(self):
        for name in self.author.RETAINED:
            selected = HERE + "retained/" + name
            with self.subTest(name=name), self.changed(selected, (self.source / selected).read_bytes() + b"\n"):
                self.rejects()

    def test_current_compiler_and_worker_inputs_are_not_replaced_by_new_hashes(self):
        for name in ("scripts/public_hia_service_g3.py",
                     "authoring/worker_terminal_failure_v1/qualify_worker.py",
                     "native/public_hia_service_current_sources.json"):
            with self.subTest(name=name), self.changed(name, (self.source / name).read_bytes() + b"\n"):
                self.rejects()

    def test_actual_input_modes_and_symlink_are_refused(self):
        name = "scripts/public_hia_service_g3.py"
        for mode in (0o600, 0o755):
            with self.subTest(mode=mode), self.changed(name, mode=mode):
                self.rejects()
        path = self.source / name
        raw = path.read_bytes()
        replacement = self.base / "original-g3.py"
        replacement.write_bytes(raw)
        path.unlink()
        try:
            path.symlink_to(replacement)
            self.rejects()
        finally:
            path.unlink()
            path.write_bytes(raw)
            path.chmod(0o644)


        with self.assertRaisesRegex(ValueError, "explicit --historical-fixture"):
            self.author.HistoricalFixture(None, self.source, self.api)
        for mutation in ("published payload masquerade", "changed original", "manifest extra key",
                         "wrong fixed commit", "path escape", "duplicate key",
                         "public file mode", "public directory mode", "hard link", "symlink"):
            with self.subTest(private_fixture=mutation), self.private_history_case() as private:
                manifest, payload = private / "MANIFEST.json", private / "summary.json"
                if mutation == "published payload masquerade":
                    payload.write_bytes((self.source / self.author.HISTORICAL_PUBLICATION["path"]).read_bytes())
                elif mutation == "changed original":
                    raw = payload.read_bytes()
                    payload.write_bytes(b"[" + raw[1:])
                elif mutation in ("manifest extra key", "wrong fixed commit", "path escape"):
                    value = self.api.decode(manifest.read_bytes())
                    if mutation == "manifest extra key":
                        value["unreviewed"] = False
                    elif mutation == "wrong fixed commit":
                        value["original_source"]["commit"] = "0" * 40
                    else:
                        value["file"] = "../summary.json"
                    manifest.write_bytes(self.api.encode(value))
                elif mutation == "duplicate key":
                    raw = manifest.read_bytes()
                    manifest.write_bytes(raw.replace(b"{\n", b'{\n  "file": "summary.json",\n', 1))
                elif mutation == "public file mode":
                    payload.chmod(0o644)
                elif mutation == "public directory mode":
                    private.chmod(0o755)
                elif mutation == "hard link":
                    os.link(payload, private / "other-link")
                else:
                    raw = payload.read_bytes()
                    payload.unlink()
                    target = private / "other"
                    target.write_bytes(raw)
                    target.chmod(0o600)
                    payload.symlink_to(target)
                with self.assertRaises((ValueError, FileNotFoundError, KeyError, TypeError)):
                    self.author.HistoricalFixture(manifest, self.source, self.api)
        for mutation in ("same bytes new inode", "changed bytes after admission"):
            with self.subTest(private_fixture=mutation), self.private_history_case() as private:
                value = self.author.HistoricalFixture(private / "MANIFEST.json", self.source, self.api)
                path = private / "summary.json"
                raw = path.read_bytes()
                if mutation == "same bytes new inode":
                    replacement = private / "replacement"
                    replacement.write_bytes(raw)
                    replacement.chmod(0o600)
                    os.replace(replacement, path)
                else:
                    path.write_bytes(b"[" + raw[1:])
                with self.assertRaisesRegex(ValueError, "captured private historical fixture changed"):
                    value.read()
        self.history.recheck()

    def test_reviewed_manifest_is_complete_and_duplicate_json_is_refused(self):
        path = self.source / self.author.INPUTS
        original = path.read_bytes()
        for mutated in (original + b"\n", b'{"files":{},"files":{}}\n'):
            with self.subTest(raw=mutated[:60]), self.changed(self.author.INPUTS, mutated):
                self.rejects()
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.api.decode(b'{"one":1,"one":2}')

    def test_all_whole_program_inverses_preserve_every_old_byte(self):
        relation = self.api.decode((self.source / self.author.RELATION).read_bytes())
        self.assertEqual(set(relation["programs"]), set(self.author.CHANGED))
        for name, row in relation["programs"].items():
            old = (self.source / HERE / "retained" / name).read_bytes()
            current = (self.source / name).read_bytes()
            rebuilt, proof = self.author.replace(old, row["changes"])
            self.assertEqual(rebuilt, current)
            self.assertEqual(proof, row)
            self.assertEqual(row["changes"], [[old.decode(), current.decode()]])

    def test_extra_and_missing_binding_member_are_rejected(self):
        path = self.source / self.author.BINDING
        original = self.api.decode(path.read_bytes())
        for mutation in ("extra", "missing"):
            current = copy.deepcopy(original)
            if mutation == "extra":
                current["sources"]["unreviewed.py"] = {"bytes": 0, "sha256": "0" * 64}
            else:
                del current["sources"]["scripts/public_hia_service_g3.py"]
            with self.subTest(mutation=mutation), self.changed(self.author.BINDING, self.api.encode(current)):
                self.rejects()

    def test_map_additions_and_qualification_flags_are_not_blindly_rehashed(self):
        path = self.source / self.author.MAP
        original = self.api.decode(path.read_bytes())
        for mutation in ("new_hash", "qualification", "missing_native"):
            current = copy.deepcopy(original)
            if mutation == "new_hash":
                current["additions"]["scripts/public_hia_service_g3.py"]["sha256"] = "0" * 64
            elif mutation == "qualification":
                current["production_activated"] = True
            else:
                current["native_implementation_additions"].pop()
            with self.subTest(mutation=mutation), self.changed(self.author.MAP, self.api.encode(current)):
                self.rejects()


        name = self.author.HISTORICAL_PUBLICATION["path"]
        published = (self.source / name).read_bytes()
        declaration = self.author.publication_declaration(self.api)
        self.assertEqual(self.author.historical_summary_relation(
            self.api, self.history.read()[0], published), {
                "string_leaf_changes": 4, "all_other_json_values_unchanged": True,
                "complete_original_and_published_identities_checked": True,
                "historical_qualification_transferred": False})
        self.assertEqual(self.api.decode((self.source / self.author.RELATION).read_bytes())[
            "historical_publication"], declaration)
        for mutation in ("extra semantic key", "wrong published leaf", "wrong scalar type",
                         "different serialization"):
            value = self.api.decode(published)
            if mutation == "extra semantic key":
                value["undeclared_publication_change"] = True
            elif mutation == "wrong published leaf":
                value["actual_native_worker_processes"][0]["argv"][7] += "/changed"
            elif mutation == "wrong scalar type":
                value["actual_native_worker_processes"][0]["argv"][15] = False
            raw = self.api.encode(value) if mutation != "different serialization" else published + b"\n"
            with self.subTest(publication_mutation=mutation), self.changed(name, raw):
                with self.assertRaisesRegex(ValueError, "complete published historical summary differs"):
                    self.author.generate(self.source)
        for mutation in ("self-signed public pin", "unknown publication member", "authority",
                         "extra leaf", "old identity"):
            changed = copy.deepcopy(declaration)
            if mutation == "self-signed public pin":
                changed["published_source"]["identity"] = self.api.record(published + b"\n")
            elif mutation == "unknown publication member":
                changed["unreviewed"] = {}
            elif mutation == "authority":
                changed["historical_qualification_transferred"] = True
            elif mutation == "extra leaf":
                changed["string_leaf_changes"].append(copy.deepcopy(
                    changed["string_leaf_changes"][0]))
            else:
                changed["original_source"]["identity"]["sha256"] = "0" * 64
            with self.subTest(publication_declaration=mutation), patch.object(
                    self.author, "HISTORICAL_PUBLICATION", changed):
                with self.assertRaisesRegex(ValueError, "fixed historical publication declaration differs"):
                    self.author.generate(self.source)

    def test_original_source_owner_is_changed_only_at_its_explicit_map_pin(self):
        path = self.source / self.author.OWNER
        old = (self.source / HERE / "retained" / self.author.OWNER).read_bytes()
        mapping = (self.source / self.author.MAP).read_bytes()
        before = "MAP_PIN = " + repr(self.author.pin((self.source / HERE / "retained" / self.author.MAP).read_bytes())) + "\n"
        after = "MAP_PIN = " + repr(self.author.pin(mapping)) + "\n"
        expected, _ = self.author.replace(old, [[before, after]])
        self.assertEqual(path.read_bytes(), expected)
        with self.changed(self.author.OWNER, expected + b"\n"):
            self.rejects()

    def test_preparation_keeps_all_original_profiles_and_function_bodies(self):
        old = (self.source / HERE / "retained" / self.author.PREPARE).read_bytes()
        new = (self.source / self.author.PREPARE).read_bytes()
        functions = lambda raw: {node.name: ast.dump(node, include_attributes=False)
                                for node in ast.parse(raw).body
                                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
        self.assertEqual(functions(old), functions(new))
        def profiles(raw):
            node, = [node for node in ast.parse(raw).body if isinstance(node, ast.Assign)
                     and any(isinstance(target, ast.Name) and target.id == "NATIVE_PUBLIC_PROFILES"
                             for target in node.targets)]
            self.assertIsInstance(node.value, ast.Dict)
            self.assertTrue(all(isinstance(key, ast.Constant) and isinstance(key.value, str)
                                for key in node.value.keys))
            names = [key.value for key in node.value.keys]
            self.assertEqual(len(names), len(set(names)))
            # Original profiles contain named constants as well as literals.
            # Compare their complete expression trees without evaluating or
            # rewriting the original source, including each constant reference.
            return {key.value: ast.dump(value, include_attributes=False)
                    for key, value in zip(node.value.keys, node.value.values, strict=True)}
        before, after = profiles(old), profiles(new)
        self.assertEqual(set(after) - set(before),
                         {self.author.PROFILE, *self.author.RETAINED_SOURCE_PROFILES})
        for name, expected in self.author.RETAINED_SOURCE_PROFILES.items():
            self.assertEqual(after[name],
                             ast.dump(ast.parse(repr(expected), mode="eval").body,
                                      include_attributes=False))
        self.assertEqual({name: after[name] for name in before}, before)
        self.assertEqual((self.source / self.author.MIGRATION).read_bytes(),
                         (self.source / HERE / "retained" / self.author.MIGRATION).read_bytes())

    def test_original_physical_readers_keep_1554_1539_and_296_domains(self):
        prepare = module("current_service_original_preparation", self.source / self.author.PREPARE)
        restored, excluded, report = prepare.historical_native_graph(self.source)
        self.assertEqual(report["public_extension_prior_source_count"], 1554)
        self.assertEqual(report["complete_prior_bound_sources"], 1539)
        self.assertEqual(report["historical_input_native_sources"], 296)
        self.assertIs(report["complete_prior_source_bytes_and_modes_checked"], True)
        self.assertIs(report["historical_admission_only"], True)
        self.assertIs(report["current_product_qualified"], False)
        self.assertTrue(restored)
        self.assertTrue(excluded)
        unknown = self.source / "native/unreviewed-current-service-control.S"
        unknown.write_bytes(b"unreviewed current native source\n")
        try:
            with self.assertRaisesRegex(ValueError, "unknown or mixed members"):
                prepare.historical_native_graph(self.source)
        finally:
            unknown.unlink()

    def test_whole_predecessor_binding_and_map_inverses_are_byte_identical(self):
        capture = self.author.Capture(self.source, self.api)
        old = self.author.retained(self.source, self.api, capture)
        relation = self.api.decode((self.source / self.author.RELATION).read_bytes())
        mapping = self.api.decode((self.source / self.author.MAP).read_bytes())
        binding = self.api.decode((self.source / self.author.BINDING).read_bytes())
        self.assertEqual(self.author.inverse_mapping(self.api, old, mapping, relation), old[self.author.MAP])
        self.assertEqual(self.author.inverse_binding(self.api, old, binding, relation), old[self.author.BINDING])
        capture.recheck()

    def test_path_replacement_after_actual_owner_admission_is_refused(self):
        api = self.author.api_at(self.source)
        original_module = api.module
        selected = "native/request_pending_transition_v2.hepta"
        path = self.source / selected
        raw = path.read_bytes()
        changed = False
        def loader(root, name, captured=None):
            nonlocal changed
            value = original_module(root, name, captured)
            if name == self.author.OWNER:
                verify = value.verify_current
                def observe_then_replace(candidate):
                    nonlocal changed
                    report = verify(candidate)
                    replacement = self.base / "changed-after-owner.md"
                    replacement.write_bytes(raw + b"changed after actual admission\n")
                    replacement.chmod(0o644)
                    os.replace(replacement, path)
                    changed = True
                    return report
                value.verify_current = observe_then_replace
            return value
        try:
            with patch.object(self.author, "api_at", return_value=api), patch.object(api, "module", side_effect=loader):
                with self.assertRaisesRegex(ValueError, "captured source changed after admission"):
                    self.author.generate(self.source)
            self.assertTrue(changed)
        finally:
            path.write_bytes(raw)
            path.chmod(0o644)


    def test_complete_3321_source_predecessor_replays_unchanged_v1_author(self):
        previous = self.base / "complete-predecessor-3321"
        previous.mkdir()
        capture = self.author.Capture(self.source, self.api)
        retained = self.author.retained(self.source, self.api, capture)
        names = set(self.original["sources"]) | set(self.author.RETAINED)
        for name in sorted(names):
            if name == self.author.HISTORICAL_PUBLICATION["path"]:
                raw, _identity = self.history.read()
                mode = 0o644
            elif name in retained:
                raw = retained[name]
                mode = stat.S_IMODE((self.source / HERE / "retained" / name).stat().st_mode)
            else:
                source = self.source / name
                raw = source.read_bytes()
                mode = stat.S_IMODE(source.stat().st_mode)
            if name in self.original["sources"]:
                self.assertEqual(self.author.pin(raw), self.original["sources"][name])
            destination = previous / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(raw)
            destination.chmod(mode)
        original_author = "authoring/current_registry_source_v1/integrate_source.py"
        prior = module("unchanged_3321_source_predecessor", previous / original_author)
        result = prior.generate(previous)
        self.assertEqual(result["predecessor_source_count"], 3296)
        self.assertEqual(result["current_source_count"], 3321)
        self.assertEqual((previous / prior.BINDING).read_bytes(), retained[self.author.BINDING])
        self.assertEqual((previous / prior.MAP).read_bytes(), retained[self.author.MAP])
        self.assertEqual((previous / prior.PREPARE).read_bytes(), retained[self.author.PREPARE])
        for name in prior.FALSE_FLAGS:
            self.assertIs(result[name], False)
        capture.recheck()


    def test_original_executable_qualifier_modes_are_preserved(self):
        name = "authoring/worker_terminal_failure_v1/qualify_worker.py"
        for selected in (name, "authoring/current_registry_source_v1/retained/" + name):
            with self.subTest(path=selected):
                self.assertEqual(stat.S_IMODE((self.source / selected).stat().st_mode), 0o755)
                with self.changed(selected, mode=0o644):
                    self.rejects()


    def test_original_predecessor_source_controls_execute_unchanged(self):
        previous = self.base / "predecessor-original-controls-3321"
        previous.mkdir()
        capture = self.author.Capture(self.source, self.api)
        retained = self.author.retained(self.source, self.api, capture)
        relation = self.api.decode((self.source / self.author.RELATION).read_bytes())
        additions = set(relation["new_source_paths"])
        present = {path.relative_to(self.source).as_posix()
                   for path in self.source.rglob("*") if path.is_file()}
        self.assertTrue(additions <= present)
        prior_paths = (present - additions) | set(PHYSICAL_PREDECESSOR)
        physical_retained = {}
        for name, expected_sha256 in PHYSICAL_PREDECESSOR.items():
            selected = HERE + "retained_physical_92d/" + Path(name).name
            self.assertIn(name, additions)
            self.assertIn(selected, additions)
            self.assertEqual(self.author.pin(capture.take(selected))["sha256"], expected_sha256)
            self.assertEqual(capture.record(selected), self.reviewed["files"][selected])
            physical_retained[name] = selected
        # The original inode reader also owns native attachments outside the
        # 3321-member public binding. Its complete physical predecessor has
        # 4532 files; a binding-only copy cannot exercise the original reader.
        self.assertEqual(len(prior_paths), 4532)
        self.assertTrue(set(self.original["sources"]) <= prior_paths)
        identities = {}
        for name in sorted(prior_paths):
            selected = physical_retained.get(name, HERE + "retained/" + name if name in retained else name)
            source = self.source / selected
            if name == self.author.HISTORICAL_PUBLICATION["path"]:
                raw, before = self.history.read()
                copied_mode = 0o644
            else:
                raw, before = self.api.physical(source)
                copied_mode = stat.S_IMODE(source.stat().st_mode)
            if name in self.original["sources"]:
                self.assertEqual(self.author.pin(raw), self.original["sources"][name])
            target = previous / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            target.chmod(copied_mode)
            copied, after = self.api.physical(target)
            self.assertEqual(copied, raw)
            identities[name] = (selected, before, after)
        # Keep the complete bytes in independent owned files while the original
        # controls allocate their own snapshots. Recheck both physical identities
        # and every copied byte afterward without a second in-memory source tree.
        del raw, copied
        original = module("unchanged_registry_v1_controls",
                          previous / "authoring/current_registry_source_v1/source_controls.py")
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(original.CurrentServiceSourceControls)
        self.assertEqual(suite.countTestCases(), 16)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        self.assertEqual(result.testsRun, 16)
        self.assertTrue(result.wasSuccessful())
        self.assertFalse(result.skipped or result.expectedFailures or result.unexpectedSuccesses)
        for name, (selected, before, after) in identities.items():
            if name == self.author.HISTORICAL_PUBLICATION["path"]:
                current, current_identity = self.history.read()
            else:
                current, current_identity = self.api.physical(self.source / selected)
            copied, copy_identity = self.api.physical(previous / name)
            self.assertEqual(current_identity, before)
            self.assertEqual(copy_identity, after)
            self.assertEqual(current, copied)
        capture.recheck()

    def test_usage_projection_source_extension_is_exact_and_reversible(self):
        current = (self.source / self.author.SELF).read_text()
        raw = (self.source / self.author.INPUTS).read_bytes()
        original, original_inputs = inverse_usage_projection_author(current, self, raw)
        self.assertEqual(self.author.pin(original.encode()),
                         {'bytes': 52336, 'sha256': '0e207cb2f4a249a0882473150601e098e3da8ce6bd6d20b985af8dc609eabedc'})
        self.assertEqual(self.author.pin(original_inputs),
                         {'bytes': 144554, 'sha256': 'f96c4412046daf5c5754672cacf5e6f85368ef06ee5147a73270eb13e70b1f98'})
        names = ('native/request_usage_projection_v1.hepta',
                 'scripts/generate_hia_request_usage_projection_v1.py')
        for name in names:
            with self.subTest(source=name), self.changed(name, (self.source / name).read_bytes() + b"\n"):
                self.rejects()
            changed = json.loads(raw)
            del changed['files'][name]
            changed_raw = (json.dumps(changed, sort_keys=True, indent=2) + "\n").encode()
            with self.subTest(missing=name), self.assertRaises(AssertionError):
                inverse_usage_projection_author(current, self, changed_raw)
        for key in ('source_file_count', 'added_source_count', 'current_source_count'):
            changed = json.loads(raw)
            changed[key] -= 1
            changed_raw = (json.dumps(changed, sort_keys=True, indent=2) + "\n").encode()
            with self.subTest(count=key), self.assertRaises(AssertionError):
                inverse_usage_projection_author(current, self, changed_raw)
        with self.assertRaises(AssertionError):
            inverse_usage_projection_author(current + "\n", self, raw)

    def test_receive_time_diagnostic_source_extension_is_exact_and_reversible(self):
        source = (self.source / self.author.SELF).read_text()
        raw = (self.source / self.author.INPUTS).read_bytes()
        previous_source, previous_inputs = inverse_receive_time_diagnostic_author(source, self, raw)
        self.assertEqual(self.author.pin(previous_source.encode()), {'bytes': 52336, 'sha256': 'b0c0abedfec7a12c5c89d7ba87c6c19a5cce8fd04b11d61ae78dc3cbf719b4ff'})
        self.assertEqual(self.author.pin(previous_inputs), {'bytes': 145050, 'sha256': '35870f231cf549fe0c9925c243f1822d32385b65b3fda5b7ca37726ca1a515d5'})
        names = ('authoring/worker_terminal_failure_v1/failure_evidence.py', 'authoring/worker_terminal_failure_v1/kernel_audit_tests.py', 'authoring/worker_terminal_failure_v1/kernel_denial_index.py', 'authoring/worker_terminal_failure_v1/kernel_receive_time_exclusions_tests.py')
        for name in names:
            with self.subTest(source=name), self.changed(name, (self.source / name).read_bytes() + b"\n"):
                self.rejects()
            changed = json.loads(raw)
            del changed['files'][name]
            with self.subTest(missing=name), self.assertRaises(AssertionError):
                inverse_receive_time_diagnostic_author(source, self, self.api.encode(changed))
        for key in ('source_file_count', 'added_source_count', 'current_source_count'):
            changed = json.loads(raw)
            changed[key] -= 1
            with self.subTest(count=key), self.assertRaises(AssertionError):
                inverse_receive_time_diagnostic_author(source, self, self.api.encode(changed))
        for value in (True, 0, 0.0, None):
            changed = json.loads(raw)
            changed['historical_qualification_transferred'] = value
            with self.subTest(authority=value), self.assertRaises(AssertionError):
                inverse_receive_time_diagnostic_author(source, self, self.api.encode(changed))
        with self.assertRaises(AssertionError):
            inverse_receive_time_diagnostic_author(source + "\n", self, raw)

    def test_receive_time_diagnostic_complete_source_inverses_preserve_original_controls(self):
        names = ('authoring/worker_terminal_failure_v1/failure_evidence.py', 'authoring/worker_terminal_failure_v1/kernel_audit_tests.py', 'authoring/worker_terminal_failure_v1/kernel_denial_index.py', 'authoring/worker_terminal_failure_v1/kernel_receive_time_exclusions_tests.py')
        sources = {name: (self.source / name).read_bytes() for name in names}
        previous = inverse_receive_time_diagnostic_sources(sources, self)
        self.assertEqual(set(previous), set(names[:-1]))
        for name in names:
            changed = dict(sources)
            changed[name] += b"\n"
            with self.subTest(source=name), self.assertRaises(AssertionError):
                inverse_receive_time_diagnostic_sources(changed, self)
        original_tests = (self.source / 'authoring/worker_terminal_failure_v1/kernel_denial_index_tests.py').read_bytes()
        self.assertEqual(self.author.pin(original_tests), {'bytes': 16634, 'sha256': '28ac223bb9b76d54f7f4a7cf4239c41a23b49c9bd7a2502e8f73d49498422566'})
        node, = [node for node in ast.parse(original_tests).body
                 if isinstance(node, ast.ClassDef) and node.name == 'KernelDenialIndexTests']
        self.assertEqual(len([item for item in node.body if isinstance(item, ast.FunctionDef)
                              and item.name.startswith('test_')]), 13)

    def test_each_added_component_input_retains_its_complete_reviewed_bytes(self):
        for name in self.reviewed["files"]:
            with self.subTest(path=name), self.changed(name, (self.source / name).read_bytes() + b"\n"):
                self.rejects()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--historical-fixture", required=True, type=Path,
                        help="explicit task-private MANIFEST.json from the fixed 8dadd Git source")
    HISTORICAL_FIXTURE = parser.parse_args().historical_fixture
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CurrentServiceSourceControls)
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    complete = expected == 21 and result.testsRun == expected
    clean = not (result.errors or result.failures or result.skipped
                 or result.expectedFailures or result.unexpectedSuccesses)
    raise SystemExit(0 if complete and clean and result.wasSuccessful() else 1)
