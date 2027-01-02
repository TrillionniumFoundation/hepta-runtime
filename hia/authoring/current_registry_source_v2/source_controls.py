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


def inverse_physical_byte_author(source, testcase, reviewed_inputs):
    """Restore the complete 62bae author/inputs for the private physical layer."""
    testcase.assertIs(type(source), str)
    testcase.assertIs(type(reviewed_inputs), bytes)
    identity = lambda raw: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
    testcase.assertEqual(identity(source.encode()), {'bytes': 52426, 'sha256': '82f4c038369af8e2eb630a261f1e4814fb68bdcb93e686f03d8d8f327d940775'})
    testcase.assertEqual(identity(reviewed_inputs), {'bytes': 149737, 'sha256': 'ba33af3c91679ff3efbfe62fda638c31a2c8df9cde54b66d864825f33753b9f3'})
    current = json.loads(reviewed_inputs)
    previous = copy.deepcopy(current)
    rows = {'scripts/public_hia_service_g3.py': [{'bytes': 60834, 'git_blob': '384dc50fc8c099cd18e246cc2252b8baf3eb0957', 'mode': 420, 'sha256': 'c9ead49c762a79b4befe59451d14af322767452376749d00c7ddf7b5e5b0ac7f'}, {'bytes': 65086, 'sha256': 'fb8f6ec45fed15e2e46b66bfd140a65b881cd2b1d532f108153c28a91c536e4f', 'git_blob': '14999c5e677827e23dd18741ecdaef90f5a0ec3c', 'mode': 420}], 'authoring/current_source_digest_v1/source_inverse.py': [{'bytes': 767943, 'git_blob': 'e0a5c807bbb17103ef1978c3f12fd2fe20e287bb', 'mode': 420, 'sha256': '471f9e7119c587d055f8e366dbe0854f0ee48f06d9e378d42cdc126759e9bbc0'}, {'bytes': 780069, 'sha256': 'cf9668f094123ac3063e4ed0e436f1e61051513cdd7841035eb771ebdbd774c4', 'git_blob': '02495e0c5a8d9485862aff39c69243b3bf9f70dc', 'mode': 420}], 'authoring/current_g3_session_v1/SOURCE_INVERSE.json': [{'bytes': 946386, 'git_blob': '9baf90bb5b1d701158da37582f076c74fdf571ef', 'mode': 420, 'sha256': '36fa88b2d4e49ae8a641852b5bad6a764063cb0d183f475f3390e97b92b535a7'}, {'bytes': 951254, 'sha256': '6815aeb5703f9f35aa99cf9cd8d6038c7be9a736d0f966c025b07cd98f82849c', 'git_blob': '877fb5304b4751edef316c86ca79cf4349675ef4', 'mode': 420}], 'authoring/current_product_byte_witnesses_v1/source_controls.py': [{'bytes': 41356, 'git_blob': '449dba1045c6bd6c6ee21363985f57202e07dc29', 'mode': 420, 'sha256': '6c8e9ebf4cdd3f8f50d6da3f8c541e58b6196959efd27d67da2fc8625da113fe'}, {'bytes': 53103, 'sha256': '0da9e05a859817c5658b783f579ac6ad5adb25f744761366a68f2da81bcba2fd', 'git_blob': '92daf54b366120017ebfec78e063b6135aea41e4', 'mode': 420}], 'authoring/current_physical_byte_witnesses_v1/test_physical_byte_pins.py': [None, {'bytes': 27225, 'sha256': '112afb531d04c46b75a4d287ebb9cd1ae315064fd2ee4d5798d8ca2c1ccbe5e0', 'git_blob': 'e0339e575c3f954cb7a537188e125cbc203d401a', 'mode': 420}], 'authoring/current_physical_byte_witnesses_v1/test_initial_issuance.py': [None, {'bytes': 2272, 'sha256': 'cb73dc11c2d69413ef371b8b5f9dfd4adb2b98ce325f591eba33d3e85c284054', 'git_blob': 'd5f51ee02fa338b432eea4df8d3724990adf0387', 'mode': 420}], 'authoring/current_physical_byte_witnesses_v1/test_original_receipt_subset.py': [None, {'bytes': 2187, 'sha256': '064173a710d33b6dce1988711f1a3740cae371a1c87729414091f82e880708de', 'git_blob': 'c828901a41e23257f3636e47a85a2cead972430c', 'mode': 420}], 'authoring/current_physical_byte_witnesses_v1/test_concurrent_issuance.py': [None, {'bytes': 10357, 'sha256': 'eb263e5de629494a7b23f6cfb847e1caef56c54fcfdb44a5ae89bb2ec8b98991', 'git_blob': 'e0d884ca850802441033c5454479ab2bed87a94e', 'mode': 420}], 'authoring/current_physical_byte_witnesses_v1/reproduce_capacity_race.py': [None, {'bytes': 4423, 'sha256': '6d66850956fa557da42d1d9feafde5140233940430441e31f3aa2b5d8e56d6c0', 'git_blob': '0bb0f3c8254cb9630b3eff9b7a148a820b785c4a', 'mode': 420}], 'authoring/current_physical_byte_witnesses_v1/source_controls.py': [None, {'bytes': 11666, 'sha256': '5bd208b587205992ebf75612e0cb1278a371dc34b62bd907ab140d952dd0c4d0', 'git_blob': 'de84947a9e167d0950383f65730a6b66ad47e68d', 'mode': 420}]}
    for name, (before, after) in rows.items():
        testcase.assertEqual(current['files'][name], after)
        if before is None:
            del previous['files'][name]
        else:
            previous['files'][name] = before
    testcase.assertEqual((current['source_file_count'], current['added_source_count'], current['current_source_count']), (527, 504, 3860))
    previous['source_file_count'], previous['added_source_count'], previous['current_source_count'] = (521, 498, 3854)
    original_inputs = (json.dumps(previous, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    testcase.assertEqual(identity(original_inputs), {'bytes': 148100, 'sha256': 'a057781b45b7f2616c2a773a34657cef8c1ef90cbeb00b9bcdb47d35ffe382f2'})
    before, after = ("INPUTS_PIN = {'bytes': 148100, 'sha256': 'a057781b45b7f2616c2a773a34657cef8c1ef90cbeb00b9bcdb47d35ffe382f2'}", "INPUTS_PIN = {'bytes': 149737, 'sha256': 'ba33af3c91679ff3efbfe62fda638c31a2c8df9cde54b66d864825f33753b9f3'}")
    testcase.assertEqual(source.count(after), 1)
    restored = source.replace(after, before, 1)
    testcase.assertEqual(identity(restored.encode()), {'bytes': 52426, 'sha256': '51c4b339bc1e8a6826e58ab6b78c3dfcbeb40c369ba4bf76f1827a9585be7bcc'})
    return restored, original_inputs


def inverse_compiler_api_author(source, testcase, reviewed_inputs):
    """Invert only the exact real-witness API export and its reviewed metadata."""
    testcase.assertIs(type(source), str)
    testcase.assertIs(type(reviewed_inputs), bytes)
    source, reviewed_inputs = inverse_physical_byte_author(source, testcase, reviewed_inputs)
    identity = lambda raw: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
    testcase.assertEqual(identity(source.encode()), {'bytes': 52426, 'sha256': '51c4b339bc1e8a6826e58ab6b78c3dfcbeb40c369ba4bf76f1827a9585be7bcc'})
    testcase.assertEqual(identity(reviewed_inputs), {'bytes': 148100, 'sha256': 'a057781b45b7f2616c2a773a34657cef8c1ef90cbeb00b9bcdb47d35ffe382f2'})
    current = json.loads(reviewed_inputs)
    previous = copy.deepcopy(current)
    rows = {'scripts/public_hia_service_compiler.py': [{'bytes': 38655, 'sha256': 'cc9ce5e2e00129f9a039d95f889274e38114cc361c4bba698c30bc16f7f15fb5', 'git_blob': '5181b8c2b85ba4af08acd3202afa4ef61fcdb725', 'mode': 420}, {'bytes': 38741, 'sha256': '31f9df0a2f16f471070617b909f91793653dfa7d3512c5b5508088f0b84e3971', 'git_blob': '5bc185cd7945fca9fbd80c6149640ef6e5881679', 'mode': 420}], 'authoring/current_product_byte_witnesses_v1/source_controls.py': [{'bytes': 39386, 'sha256': 'af1d7dd8d3e7edd4ff79597730eb043927d957695c1ed6d803604ad866d0b6e3', 'git_blob': 'c8d7602f9367238b6c20283c36fb5fb9340f6d3b', 'mode': 420}, {'bytes': 41356, 'sha256': '6c8e9ebf4cdd3f8f50d6da3f8c541e58b6196959efd27d67da2fc8625da113fe', 'git_blob': '449dba1045c6bd6c6ee21363985f57202e07dc29', 'mode': 420}], 'authoring/current_service_1419_v1/SOURCE_ADAPTERS.json': [{'bytes': 88461, 'sha256': 'e65979e324cf5d4dcc6421800287b04d64fd5b856671c8a739b3233e709775ad', 'git_blob': 'b8b70f94c5be2d9482fe2993299ed126c01b15e7', 'mode': 420}, {'bytes': 88774, 'sha256': '2a0712cefb736cc5f9bdf84dd287c06027557b86a0618e7435fd160597c30a6b', 'git_blob': 'b24fb538308b5f40f1f16cfc072155ad9a5ad024', 'mode': 420}], 'authoring/current_source_digest_v1/source_inverse.py': [{'bytes': 761938, 'sha256': '378e753d6511475bc0d6a715a299c8f814ae81fbdf53fd2cc8d9b5629fb106f7', 'git_blob': '9118a17629b9cab48cd19a8a7bd4fcdea3c72d10', 'mode': 420}, {'bytes': 767943, 'sha256': '471f9e7119c587d055f8e366dbe0854f0ee48f06d9e378d42cdc126759e9bbc0', 'git_blob': 'e0a5c807bbb17103ef1978c3f12fd2fe20e287bb', 'mode': 420}], 'authoring/current_g3_session_v1/SOURCE_INVERSE.json': [{'bytes': 946065, 'sha256': '0dbafe46654ca161fbbcef20752a498991a0d16c459b8f05a643d953a17e3d90', 'git_blob': '4eec91f8847a39956bfdfc51c4cfb1df7e422c31', 'mode': 420}, {'bytes': 946386, 'sha256': '36fa88b2d4e49ae8a641852b5bad6a764063cb0d183f475f3390e97b92b535a7', 'git_blob': '9baf90bb5b1d701158da37582f076c74fdf571ef', 'mode': 420}]}
    for name, (before, after) in rows.items():
        testcase.assertEqual(current['files'][name], after)
        previous['files'][name] = before
    testcase.assertEqual((current['source_file_count'], current['added_source_count'], current['current_source_count']), (521, 498, 3854))
    original_inputs = (json.dumps(previous, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    testcase.assertEqual(identity(original_inputs), {'bytes': 148100, 'sha256': 'c83af2501dca16a1be545ae37f63923ffbd6b006daa3164301f49de426f2fc5a'})
    before, after = ("INPUTS_PIN = {'bytes': 148100, 'sha256': 'c83af2501dca16a1be545ae37f63923ffbd6b006daa3164301f49de426f2fc5a'}", "INPUTS_PIN = {'bytes': 148100, 'sha256': 'a057781b45b7f2616c2a773a34657cef8c1ef90cbeb00b9bcdb47d35ffe382f2'}")
    testcase.assertEqual(source.count(after), 1)
    restored = source.replace(after, before, 1)
    testcase.assertEqual(identity(restored.encode()), {'bytes': 52426, 'sha256': '7130386582e3c321868daeaff487c5eb6568d51124c9c3928e88af533d9556e8'})
    return restored, original_inputs


def inverse_product_byte_author(source, testcase, reviewed_inputs):
    """Restore the complete 24b7 author/input preimage for the product-only layer."""
    source, reviewed_inputs = inverse_compiler_api_author(source, testcase, reviewed_inputs)
    identity = lambda raw: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
    testcase.assertEqual(identity(source.encode()), {'bytes': 52426, 'sha256': '7130386582e3c321868daeaff487c5eb6568d51124c9c3928e88af533d9556e8'})
    testcase.assertEqual(identity(reviewed_inputs), {'bytes': 148100, 'sha256': 'c83af2501dca16a1be545ae37f63923ffbd6b006daa3164301f49de426f2fc5a'})
    current = json.loads(reviewed_inputs)
    previous = copy.deepcopy(current)
    rows = {'scripts/service_current_g3/current_consumer_admission.py': [{'bytes': 78834, 'git_blob': '21280314a7f73662e1658e020657f17ceab77019', 'mode': 420, 'sha256': 'c128d21f1578999c4632bda917234cb09630d2281c044a093af8e5f58df73bf6'}, {'bytes': 81608, 'sha256': '2b80967736cf8f33433e36754840382d1b317d1a8fd09bdb9801475e8c948591', 'git_blob': 'e1f268721c6a97b32d175b65c4dddf369af538ba', 'mode': 420}], 'scripts/public_hia_service_g3.py': [{'bytes': 60375, 'git_blob': '35454c862723bd4be9e88986a062bf1fb8281e9b', 'mode': 420, 'sha256': '8f7d5462b4fca9e6ce067bcfed8f7590142547775cabf82f091683e6d9fc8fbe'}, {'bytes': 60834, 'sha256': 'c9ead49c762a79b4befe59451d14af322767452376749d00c7ddf7b5e5b0ac7f', 'git_blob': '384dc50fc8c099cd18e246cc2252b8baf3eb0957', 'mode': 420}], 'authoring/current_source_digest_v1/source_inverse.py': [{'bytes': 736527, 'git_blob': 'f40239b4dead0fa33b7aa61380e9f25049cd259d', 'mode': 420, 'sha256': '588c97fcd069617da72cf3bd2e016f8ea37485febbf4949f112c0dbb75aaf4ad'}, {'bytes': 761938, 'sha256': '378e753d6511475bc0d6a715a299c8f814ae81fbdf53fd2cc8d9b5629fb106f7', 'git_blob': '9118a17629b9cab48cd19a8a7bd4fcdea3c72d10', 'mode': 420}], 'authoring/current_g3_session_v1/SOURCE_INVERSE.json': [{'bytes': 937264, 'git_blob': 'bdc624d421082b26e1a5657e42d40e5e78bc73e4', 'mode': 420, 'sha256': '6a156f557089db32d3c813add5bb70041b2a94f14cc543aa2fd10e5aa9c4ffab'}, {'bytes': 946065, 'sha256': '0dbafe46654ca161fbbcef20752a498991a0d16c459b8f05a643d953a17e3d90', 'git_blob': '4eec91f8847a39956bfdfc51c4cfb1df7e422c31', 'mode': 420}], 'authoring/current_product_byte_witnesses_v1/source_controls.py': [None, {'bytes': 39386, 'sha256': 'af1d7dd8d3e7edd4ff79597730eb043927d957695c1ed6d803604ad866d0b6e3', 'git_blob': 'c8d7602f9367238b6c20283c36fb5fb9340f6d3b', 'mode': 420}]}
    for name, (before, after) in rows.items():
        testcase.assertEqual(current['files'][name], after)
        if before is None:
            del previous['files'][name]
        else:
            previous['files'][name] = before
    testcase.assertEqual((current['source_file_count'], current['added_source_count'], current['current_source_count']), (521, 498, 3854))
    previous['source_file_count'], previous['added_source_count'], previous['current_source_count'] = (520, 497, 3853)
    original_inputs = (json.dumps(previous, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    testcase.assertEqual(identity(original_inputs), {'bytes': 147835, 'sha256': '4fc9ce1901c7bbcceea83e85bfe1f028d63337bf54be214a1b8c615b4af90192'})
    before, after = ("INPUTS_PIN = {'bytes': 147835, 'sha256': '4fc9ce1901c7bbcceea83e85bfe1f028d63337bf54be214a1b8c615b4af90192'}", "INPUTS_PIN = {'bytes': 148100, 'sha256': 'c83af2501dca16a1be545ae37f63923ffbd6b006daa3164301f49de426f2fc5a'}")
    testcase.assertEqual(source.count(after), 1)
    restored = source.replace(after, before, 1)
    testcase.assertEqual(identity(restored.encode()), {'bytes': 52426, 'sha256': 'f2ed3d9789d16dea8c183c8bcf3d0f7117cd7405cef2f8e0a104ce6c86636d14'})
    return restored, original_inputs


def inverse_source_byte_author(source, testcase, reviewed_inputs):
    """Restore the exact f551 author and complete source-byte metadata layer."""
    testcase.assertIs(type(source), str)
    testcase.assertIs(type(reviewed_inputs), bytes)
    source, reviewed_inputs = inverse_product_byte_author(source, testcase, reviewed_inputs)
    identity = lambda raw: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
    testcase.assertEqual(identity(reviewed_inputs), {'bytes': 147835, 'sha256': '4fc9ce1901c7bbcceea83e85bfe1f028d63337bf54be214a1b8c615b4af90192'})
    testcase.assertEqual(identity(source.encode()), {'bytes': 52426, 'sha256': 'f2ed3d9789d16dea8c183c8bcf3d0f7117cd7405cef2f8e0a104ce6c86636d14'})
    current = json.loads(reviewed_inputs)
    previous = copy.deepcopy(current)
    rows = {'authoring/current_g3_fresh_profile_v1/source_controls.py': [{'bytes': 32387, 'git_blob': '953063f25671e47d2c195539391077228562d4ac', 'mode': 420, 'sha256': 'ef753671f23a7d84dbb9e613523a5f8b1f2534a6d5471d6dc1ea4fc593494aa8'}, {'bytes': 32965, 'sha256': 'f78dc725c7df9de8163d71209ca6e61e6dd7d438b68bda2f6041d042bbf340de', 'git_blob': 'c256cfc3e1df780738b54db39f6caffbd44cc8cf', 'mode': 420}], 'authoring/current_g3_session_v1/SOURCE_INVERSE.json': [{'bytes': 921508, 'git_blob': '59ed4fa8a5da2d5b3376550ce64be897bdf210e0', 'mode': 420, 'sha256': 'e426bde4dc9b4c884606f83763cab52f2048b0a608ef347066a38e237e19f45b'}, {'bytes': 937264, 'sha256': '6a156f557089db32d3c813add5bb70041b2a94f14cc543aa2fd10e5aa9c4ffab', 'git_blob': 'bdc624d421082b26e1a5657e42d40e5e78bc73e4', 'mode': 420}], 'authoring/current_g3_session_v1/source_controls.py': [{'bytes': 14592, 'git_blob': 'eeae4593ff880f87f2cb23f9d6ecee651eec79a4', 'mode': 420, 'sha256': 'b21dd281b536ce0232ebc1f7419a0419556e83d719e715b18eeb84606c69d05e'}, {'bytes': 15067, 'sha256': '7435d4595511fea7fb4c2796ae85c85e676735597d7638ec385d1daabf03169f', 'git_blob': '3c707d231334ef671ef3d66fe548c2557e22b9ab', 'mode': 420}], 'authoring/current_g3_session_v1/test_absolute_member_index.py': [{'bytes': 6945, 'git_blob': 'faabed52bc137ea5bf9c0012a8b27286a1b1f10e', 'mode': 420, 'sha256': '5f1d72d0033713526df23184a80f6d734dd149f48671afe6ada27508eadf3746'}, {'bytes': 7053, 'sha256': '3db3f67c67242480d468caa98ef2c04b93c4e3452844d8082d5ca6dc1c68a652', 'git_blob': '6c263e601e9d012398986ce59e8286fa7eea8ba1', 'mode': 420}], 'authoring/current_g3_session_v1/test_complete_read_source_contract.py': [{'bytes': 14701, 'git_blob': 'fb1405dc3ce04cee5e6400ce0c9dedf052361872', 'mode': 420, 'sha256': '93fe1e2ba778a3835e398802db9e65626efb3e8bf798fc3edc2f2de22de5e451'}, {'bytes': 15900, 'sha256': '30ab3c4a820b6fd327ba0865ab999f4dffb708390ebbd584063ebf1d5380eda9', 'git_blob': '08127ee67f5d7e9f008f8b305921c840ab97eda0', 'mode': 420}], 'authoring/current_g3_session_v1/test_fork_read_worker_policy.py': [{'bytes': 19842, 'git_blob': '820de36d683dab2b05e51abdc515c524adae7502', 'mode': 420, 'sha256': '48f5f7cea2b4181692601347a43a8264d7dae97f260774faa4d46baf519646e0'}, {'bytes': 20280, 'sha256': '9e8261079b72bed2483ece6b4692917974f14551d66431e444fab71ef56f1d85', 'git_blob': '39414b8368140dcab6af33a34c74987b17fe8c18', 'mode': 420}], 'authoring/current_g3_session_v1/test_ordered_context_boundary.py': [{'bytes': 11535, 'git_blob': '81bc525fcc426b0cf7348082239f8324295d05ef', 'mode': 420, 'sha256': '50f78385cb5eb7efa36ec86da5391cf14d4850d290ae046762fb0087859f1a67'}, {'bytes': 12011, 'sha256': '40d92705c6563f60e9b20b8b79b1412d67d645a9df4ebb2ba7dd63faf3b6f828', 'git_blob': 'c78995e6412265d33bc96e027d1ada1aa49216ec', 'mode': 420}], 'authoring/current_g3_session_v1/test_retained_evidence_bytes.py': [{'bytes': 12486, 'git_blob': '7fc27fa9671a923e6d2e46dcc414aea1f6eae6aa', 'mode': 420, 'sha256': '4b71d10a3f05beca86ecefb4b99af1c32f704ecfb282ad8434bb7ccc56449873'}, {'bytes': 12602, 'sha256': '4cee6bcf2bf4abc49c1cc30584e6a79cf584b27ac5c89ca6b72575ec5afc11de', 'git_blob': 'ce9e72ba9015de050375e912132e1e479ee81450', 'mode': 420}], 'authoring/current_service_1419_v1/SOURCE_ADAPTERS.json': [{'bytes': 83712, 'git_blob': '855124d4d6d88f51ee5821059c135fd177651ebb', 'mode': 420, 'sha256': '241e738fc2208a43c8e3f649eb46279a4e55e593d5b7c996c016bea834e32f60'}, {'bytes': 88461, 'sha256': 'e65979e324cf5d4dcc6421800287b04d64fd5b856671c8a739b3233e709775ad', 'git_blob': 'b8b70f94c5be2d9482fe2993299ed126c01b15e7', 'mode': 420}], 'authoring/current_source_digest_v1/source_controls.py': [None, {'bytes': 19983, 'sha256': '92d1f341732857ff4b485d97562e27f5e8fcd0aeaf4612c5a474b0cc0169c7dc', 'git_blob': '5e8cca0b4aab9dbc7c4d6539b2f1d8df8b4425cf', 'mode': 420}], 'authoring/current_source_digest_v1/source_inverse.py': [None, {'bytes': 736527, 'sha256': '588c97fcd069617da72cf3bd2e016f8ea37485febbf4949f112c0dbb75aaf4ad', 'git_blob': 'f40239b4dead0fa33b7aa61380e9f25049cd259d', 'mode': 420}], 'authoring/current_source_digest_v1/source_inverse_controls.py': [None, {'bytes': 6067, 'sha256': 'bc30b2f314a6ffa1a6b41975334ad748f8ef52f13d69c45c93436a1e200b8209', 'git_blob': '35f3ea2a075616aea630c73257c3d63c2e869815', 'mode': 420}], 'scripts/public_current_member_compiler.py': [{'bytes': 38216, 'git_blob': 'e9b36dd4359e3b0ae29dbfb31856b5d823ab76f7', 'mode': 420, 'sha256': '13c4dfcc4f55b07838e33f530b26738050a4e2210f0e2ee71cc8f7d0891815ac'}, {'bytes': 40056, 'sha256': 'af33c9452ff0887f565d19b2b48b6351e2e59640e7d101c435f0ce565d9ce292', 'git_blob': '23e4bf646c393feab412b8805948e611ee41b95b', 'mode': 420}], 'scripts/public_hia_service_compiler.py': [{'bytes': 36864, 'git_blob': 'eedc53b12e26b7347d55937b7eaf3b096fd6351a', 'mode': 420, 'sha256': 'ff582dd9706cd901c57ee7694a82bf9684d29b8ee1a85a9005c05df35348f8e0'}, {'bytes': 38655, 'sha256': 'cc9ce5e2e00129f9a039d95f889274e38114cc361c4bba698c30bc16f7f15fb5', 'git_blob': '5181b8c2b85ba4af08acd3202afa4ef61fcdb725', 'mode': 420}], 'scripts/public_hia_service_g3.py': [{'bytes': 60375, 'git_blob': '8c4870d1db84514b76b847e6c169bbeba9ff2ffd', 'mode': 420, 'sha256': '8ee98ff9d48acaf64928aa187bdce4f01dbe0d6ad35b932d833cf2422b3c3c21'}, {'bytes': 60375, 'sha256': '8f7d5462b4fca9e6ce067bcfed8f7590142547775cabf82f091683e6d9fc8fbe', 'git_blob': '35454c862723bd4be9e88986a062bf1fb8281e9b', 'mode': 420}], 'scripts/service_current_g3/current_consumer_admission.py': [{'bytes': 75527, 'git_blob': '37ebbd241e9234a291d25b0d5e4b7aac906caa08', 'mode': 420, 'sha256': 'f0d2c9703400db0c33d7d6734607e4ac79142bbf6a3b6fc5b377f9aecf5eb478'}, {'bytes': 78834, 'sha256': 'c128d21f1578999c4632bda917234cb09630d2281c044a093af8e5f58df73bf6', 'git_blob': '21280314a7f73662e1658e020657f17ceab77019', 'mode': 420}]}
    for name, (before, after) in rows.items():
        testcase.assertEqual(current['files'][name], after)
        if before is None:
            del previous['files'][name]
        else:
            previous['files'][name] = before
    testcase.assertEqual((current['source_file_count'], current['added_source_count'], current['current_source_count']), (520, 497, 3853))
    previous['source_file_count'], previous['added_source_count'], previous['current_source_count'] = (517, 494, 3850)
    original_inputs = (json.dumps(previous, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    testcase.assertEqual(identity(original_inputs), {'bytes': 147060, 'sha256': 'dece3e82bd8afdb77e514776a9c5133164ab1ee6c39ffc23541a66bed3ecd991'})
    before, after = ("INPUTS_PIN = {'bytes': 147060, 'sha256': 'dece3e82bd8afdb77e514776a9c5133164ab1ee6c39ffc23541a66bed3ecd991'}", "INPUTS_PIN = {'bytes': 147835, 'sha256': '4fc9ce1901c7bbcceea83e85bfe1f028d63337bf54be214a1b8c615b4af90192'}")
    testcase.assertEqual(source.count(after), 1)
    restored = source.replace(after, before, 1)
    testcase.assertEqual(identity(restored.encode()), {'bytes': 52426, 'sha256': 'd0a0cdc76818f00e81241f950e23c1a48f2aced82b5e895d982741b02a3c2599'})
    return restored, original_inputs


def inverse_complete_read_author(source, testcase, reviewed_inputs):
    """Invert the exact current full-read metadata without changing prior checks."""
    testcase.assertIs(type(source), str)
    testcase.assertIs(type(reviewed_inputs), bytes)
    identity = lambda raw: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
    testcase.assertEqual(identity(reviewed_inputs), {'bytes': 147060, 'sha256': 'dece3e82bd8afdb77e514776a9c5133164ab1ee6c39ffc23541a66bed3ecd991'})
    current = json.loads(reviewed_inputs)
    rows = {'authoring/current_g3_fresh_profile_v1/source_controls.py': [{'bytes': 31248, 'git_blob': '30aa222a030009433a0c7efc2a86ec3f09b58a37', 'mode': 420, 'sha256': 'f7d075cfd38f853049f5d99d42c55979147150120b3fffa28ddc94e3bd57b0dd'}, {'bytes': 32387, 'sha256': 'ef753671f23a7d84dbb9e613523a5f8b1f2534a6d5471d6dc1ea4fc593494aa8', 'git_blob': '953063f25671e47d2c195539391077228562d4ac', 'mode': 420}], 'authoring/current_g3_session_v1/SOURCE_INVERSE.json': [{'bytes': 653849, 'git_blob': 'f18ea3baea21fe9fa8f9731c16cd854e4c3b9cd3', 'mode': 420, 'sha256': '3d362bc23af24d428453a51a8c53244423b2abe7466fa121dc40332d4669ed79'}, {'bytes': 921508, 'sha256': 'e426bde4dc9b4c884606f83763cab52f2048b0a608ef347066a38e237e19f45b', 'git_blob': '59ed4fa8a5da2d5b3376550ce64be897bdf210e0', 'mode': 420}], 'authoring/current_g3_session_v1/runtime_source_reference/current_consumer_admission_runtime_predecessor.py': [None, {'bytes': 69756, 'sha256': 'eda7915aafe35e3161cdd1b54f6b5ae23304f06cef1ddb8726fed33738a6f8e4', 'git_blob': '1ddea4ece6711c42cb7e225518e957cb24e485a8', 'mode': 420}], 'authoring/current_g3_session_v1/runtime_source_reference/public_current_member_compiler_106c.py': [None, {'bytes': 36528, 'sha256': '17ec1f2a41cf84082b406bf93d4130a59a97c25e6eaed4b1c9b033d74ff7bc9f', 'git_blob': '62ad2a8664f1ff2fac5b1bcf999cb3b543da8fed', 'mode': 420}], 'authoring/current_g3_session_v1/source_controls.py': [{'bytes': 12906, 'git_blob': '8de771ba29e102b63a0360cf53e027b46a987836', 'mode': 420, 'sha256': '170441be8c5fa8d62b5b1e1afd54ba93ff8f9f61f0a3a298412b461c82c46f83'}, {'bytes': 14592, 'sha256': 'b21dd281b536ce0232ebc1f7419a0419556e83d719e715b18eeb84606c69d05e', 'git_blob': 'eeae4593ff880f87f2cb23f9d6ecee651eec79a4', 'mode': 420}], 'authoring/current_g3_session_v1/test_absolute_member_index.py': [None, {'bytes': 6945, 'sha256': '5f1d72d0033713526df23184a80f6d734dd149f48671afe6ada27508eadf3746', 'git_blob': 'faabed52bc137ea5bf9c0012a8b27286a1b1f10e', 'mode': 420}], 'authoring/current_g3_session_v1/test_complete_read_source_contract.py': [None, {'bytes': 14701, 'sha256': '93fe1e2ba778a3835e398802db9e65626efb3e8bf798fc3edc2f2de22de5e451', 'git_blob': 'fb1405dc3ce04cee5e6400ce0c9dedf052361872', 'mode': 420}], 'authoring/current_g3_session_v1/test_context_boundary_domain.py': [None, {'bytes': 1984, 'sha256': '75dc3d3c7ee0f6aadc04e76a79be981c99241dcbe526e4178f63c75002c35815', 'git_blob': 'e01bcc83d83bcfef4b75ec4572babf426fa60f1e', 'mode': 420}], 'authoring/current_g3_session_v1/test_fine_grained_read_groups.py': [None, {'bytes': 11929, 'sha256': '9ed1ad8725f6afe634a664349f0a29585e7494e10271d699ac080c16f227d29b', 'git_blob': '1ddc112214ecf498e1df5019f36469e4bd2ce37b', 'mode': 420}], 'authoring/current_g3_session_v1/test_fork_read_worker_policy.py': [{'bytes': 12156, 'git_blob': 'd154fb88a98ff19eeab8dc6ed9359c8ed51c32a1', 'mode': 420, 'sha256': '757dd4ea7cf252e139c13b09993c8571ba4b945a498e5d52682a06a241e370b1'}, {'bytes': 19842, 'sha256': '48f5f7cea2b4181692601347a43a8264d7dae97f260774faa4d46baf519646e0', 'git_blob': '820de36d683dab2b05e51abdc515c524adae7502', 'mode': 420}], 'authoring/current_g3_session_v1/test_ordered_context_boundary.py': [None, {'bytes': 11535, 'sha256': '50f78385cb5eb7efa36ec86da5391cf14d4850d290ae046762fb0087859f1a67', 'git_blob': '81bc525fcc426b0cf7348082239f8324295d05ef', 'mode': 420}], 'authoring/current_g3_session_v1/test_parallel_runtime_source_reads.py': [None, {'bytes': 29208, 'sha256': '3d14ad43248e15e0d8bb697ed9cf6bd01513243163813d99c31f5ad3e57be1ff', 'git_blob': '2ad57441544652966f2df88afe48e94b4361cace', 'mode': 420}], 'authoring/current_g3_session_v1/test_retained_evidence_bytes.py': [{'bytes': 12424, 'git_blob': '2ae0a9a2b5631bccf0c162056bf91512b3373c66', 'mode': 420, 'sha256': '8297aa5d39e7745fd5d79df6a9d9fd4a2f01a1ee2136bd1e272bc357db5932e8'}, {'bytes': 12486, 'sha256': '4b71d10a3f05beca86ecefb4b99af1c32f704ecfb282ad8434bb7ccc56449873', 'git_blob': '7fc27fa9671a923e6d2e46dcc414aea1f6eae6aa', 'mode': 420}], 'scripts/public_current_member_compiler.py': [None, {'bytes': 38216, 'sha256': '13c4dfcc4f55b07838e33f530b26738050a4e2210f0e2ee71cc8f7d0891815ac', 'git_blob': 'e9b36dd4359e3b0ae29dbfb31856b5d823ab76f7', 'mode': 420}], 'scripts/public_hia_service_g3.py': [{'bytes': 60375, 'git_blob': '204d2c91220d9b1d914caa1f1151cdf6a30d56a8', 'mode': 420, 'sha256': '41b11eb33ec6f1219425a2e48227b05cceed27b031f1a00262a031a0efdce411'}, {'bytes': 60375, 'sha256': '8ee98ff9d48acaf64928aa187bdce4f01dbe0d6ad35b932d833cf2422b3c3c21', 'git_blob': '8c4870d1db84514b76b847e6c169bbeba9ff2ffd', 'mode': 420}], 'scripts/service_current_g3/current_consumer_admission.py': [{'bytes': 64379, 'git_blob': '918b0b9c2586872e85b19027e12eb9b365292b37', 'mode': 420, 'sha256': '6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd'}, {'bytes': 75527, 'sha256': 'f0d2c9703400db0c33d7d6734607e4ac79142bbf6a3b6fc5b377f9aecf5eb478', 'git_blob': '37ebbd241e9234a291d25b0d5e4b7aac906caa08', 'mode': 420}]}
    prior = copy.deepcopy(current)
    for name, (before, after) in rows.items():
        testcase.assertEqual(current['files'][name], after)
        if before is None:
            del prior['files'][name]
        else:
            prior['files'][name] = before
    testcase.assertEqual(current['changed_bound_paths'], ['authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_member_compiler.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'scripts/public_hia_service_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/public_nine_build.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py', 'tests/test_hia_current_service_helper_g3.py'])
    prior['changed_bound_paths'] = ['authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'scripts/public_hia_service_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/public_nine_build.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py', 'tests/test_hia_current_service_helper_g3.py']
    testcase.assertEqual((current['source_file_count'], current['added_source_count'], current['current_source_count']), (517, 494, 3850))
    prior['source_file_count'], prior['added_source_count'], prior['current_source_count'] = (508, 486, 3841)
    prior_raw = (json.dumps(prior, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    testcase.assertEqual(identity(prior_raw), {'bytes': 144554, 'sha256': 'f96c4412046daf5c5754672cacf5e6f85368ef06ee5147a73270eb13e70b1f98'})
    declarations = {'INPUTS_PIN': ("INPUTS_PIN = {'bytes': 144554, 'sha256': 'f96c4412046daf5c5754672cacf5e6f85368ef06ee5147a73270eb13e70b1f98'}", "INPUTS_PIN = {'bytes': 147060, 'sha256': 'dece3e82bd8afdb77e514776a9c5133164ab1ee6c39ffc23541a66bed3ecd991'}"), 'CHANGED': ("CHANGED = ('authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'scripts/public_hia_service_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/public_nine_build.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py', 'tests/test_hia_current_service_helper_g3.py')", "CHANGED = ('authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_member_compiler.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'scripts/public_hia_service_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/public_nine_build.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py', 'tests/test_hia_current_service_helper_g3.py')"), 'EXTRA_RETAINED': ("EXTRA_RETAINED = ('authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'scripts/public_hia_service_g3.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py')", "EXTRA_RETAINED = ('authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'scripts/public_current_member_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py')")}
    for name, (before, after) in declarations.items():
        nodes = [node for node in ast.parse(source).body if isinstance(node, ast.Assign)
                 and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
        testcase.assertEqual(len(nodes), 1)
        testcase.assertEqual(ast.get_source_segment(source, nodes[0]), after)
        testcase.assertEqual(source.count(after), 1)
        source = source.replace(after, before, 1)
    testcase.assertEqual(identity(source.encode()), {'bytes': 52336, 'sha256': '0e207cb2f4a249a0882473150601e098e3da8ce6bd6d20b985af8dc609eabedc'})
    return source, prior_raw


def inverse_frozen_read_author(source, testcase, reviewed_inputs):
    """Reverse ordered reads and both complete original-source inverse bindings."""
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


def inverse_scoped_history_author(source, testcase, reviewed_inputs):
    """Require the complete new pair and restore the exact 2f3397 source pair."""
    testcase.assertIs(type(source), str)
    testcase.assertIs(type(reviewed_inputs), bytes)
    identity = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    testcase.assertEqual(identity(source.encode()), {'bytes': 52806, 'sha256': '98216796cf67735b16f5473281c3969df731e9f3773928f6949912e8b5cf303f'})
    testcase.assertEqual(identity(reviewed_inputs), {'bytes': 152078, 'sha256': '5bb06ee93b73f552cbb31701de5e336c5a3378a4567d3dd477e71702f9db08ce'})
    value = json.loads(reviewed_inputs)
    testcase.assertEqual(tuple(value[key] for key in
                               ("source_file_count", "added_source_count", "current_source_count")),
                         (536, 513, 3869))
    for name, expected in {'native/request_history_page_v2.hepta': {'bytes': 200137, 'sha256': '867c2696061df94eb154294d521106a1eb740f188e71ed2dc8b131c115d1cf61', 'git_blob': '8904cac30fc20b343e19d54b7dae0baa75321d40', 'mode': 420}, 'scripts/generate_hia_request_history_page_v2.py': {'bytes': 13791, 'sha256': '6ee1f736a1218f94b40dd1166bb6003c4455edc32a044cf58da8e07d1768a045', 'git_blob': '7d05fa96d405857025d4e96fccb94f46bbfcd281', 'mode': 420}}.items():
        testcase.assertEqual(value["files"].pop(name), expected)
    for name, (before, after) in {'authoring/public_process_list_page_native_v1/SOURCE_COMPOSITION.json': [{'bytes': 85884, 'git_blob': 'ff7afb6f5aee2c476faeb115a596fd0ab72fd977', 'mode': 420, 'sha256': '957af9b140b937a5e2d9c975a834afb51fc744bec41a27c0051d3065bf16685d'}, {'bytes': 151707, 'sha256': '9bb9c8c18dfdd269839e765b23ded968332287b912020095f36fa1ff1540f6a1', 'git_blob': '586c95348d4f7ca13e2ae56267bc01db4d3aef04', 'mode': 420}], 'authoring/public_process_list_page_native_v1/SOURCE_DOMAIN.json': [{'bytes': 14587, 'git_blob': '84ef77a2cce69292628243489c8fc6b5fed8fc17', 'mode': 420, 'sha256': '0dadd9da58bd3b843102146fa9380f49632a522070f5edbdc744bf0c76db6a57'}, {'bytes': 19574, 'sha256': '7c3df60e2e992fc6ccee9d6f37a37bb56a5b90f1a48d7b4e63c9129f59658019', 'git_blob': '509269f125826e0dc31a2be648ffc21fb35d0fae', 'mode': 420}], 'authoring/public_process_list_page_native_v1/source_domain.py': [{'bytes': 20270, 'git_blob': '57629fa9040272aa2446da552aa2016cee3556c1', 'mode': 420, 'sha256': '6adcfffde6f60e0c0115fa0c226b621fc2d9785d085ad90615473b5dc3103676'}, {'bytes': 22525, 'sha256': '9546747f9ba1a9766a4616c9b28d97a8bfd81b2cd69f1f966955986d5461ca7f', 'git_blob': '8531449401dd50e5358858b197d55660c2ad53f3', 'mode': 420}]}.items():
        testcase.assertEqual(value["files"][name], after)
        value["files"][name] = before
    value["source_file_count"], value["added_source_count"], value["current_source_count"] = (534, 511, 3867)
    restored_inputs = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    testcase.assertEqual(identity(restored_inputs), {'bytes': 151587, 'sha256': '5da8bcb6285a59085a5f9a09b6c82501504c4f9766bc7bbf57469f567fd9d9a4'})
    before, after = ("INPUTS_PIN = {'bytes': 151587, 'sha256': '5da8bcb6285a59085a5f9a09b6c82501504c4f9766bc7bbf57469f567fd9d9a4'}", "INPUTS_PIN = {'bytes': 152078, 'sha256': '5bb06ee93b73f552cbb31701de5e336c5a3378a4567d3dd477e71702f9db08ce'}")
    testcase.assertEqual(source.count(after), 1)
    restored = source.replace(after, before, 1)
    testcase.assertEqual(identity(restored.encode()), {'bytes': 52806, 'sha256': 'f96a348ceeb629edae2051fc24a18de3e29f627341f1a5ba1d257941c1d9c5e9'})
    return restored, restored_inputs


def inverse_format_history_author(source, testcase, reviewed_inputs):
    """Admit the entire source successor and recover the exact ed586 pair."""
    source, reviewed_inputs = inverse_scoped_history_author(source, testcase, reviewed_inputs)
    testcase.assertIs(type(source), str)
    testcase.assertIs(type(reviewed_inputs), bytes)
    identity = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    testcase.assertEqual(identity(source.encode()), {'bytes': 52806, 'sha256': 'f96a348ceeb629edae2051fc24a18de3e29f627341f1a5ba1d257941c1d9c5e9'})
    testcase.assertEqual(identity(reviewed_inputs), {'bytes': 151587, 'sha256': '5da8bcb6285a59085a5f9a09b6c82501504c4f9766bc7bbf57469f567fd9d9a4'})
    value = json.loads(reviewed_inputs)
    rows = {'authoring/public_process_list_page_native_v1/SOURCE_COMPOSITION.json': [{'bytes': 8152, 'git_blob': 'b47c3d74362e68f65141e2749704ce642a671e77', 'mode': 420, 'sha256': 'e18b6953198744ad68c14daa9bec7bc544851bb2b716fe723e2360d8d2d98716'}, {'bytes': 85884, 'sha256': '957af9b140b937a5e2d9c975a834afb51fc744bec41a27c0051d3065bf16685d', 'git_blob': 'ff7afb6f5aee2c476faeb115a596fd0ab72fd977', 'mode': 420}], 'authoring/public_process_list_page_native_v1/SOURCE_DOMAIN.json': [{'bytes': 11368, 'git_blob': '08c9dd7a5456eb6c7b2b8620fa81802714b65cf1', 'mode': 420, 'sha256': 'b71b3dfefa88727b5631f223f8a41b90b192c63551719a8e97424c594df7ebe0'}, {'bytes': 14587, 'sha256': '0dadd9da58bd3b843102146fa9380f49632a522070f5edbdc744bf0c76db6a57', 'git_blob': '84ef77a2cce69292628243489c8fc6b5fed8fc17', 'mode': 420}], 'authoring/public_process_list_page_native_v1/source_domain.py': [{'bytes': 10383, 'git_blob': '7dd90c60268cbf628535820388aea61da65025f3', 'mode': 420, 'sha256': '4301611044d95a305114759f9094e2c55c3ae7a86b4afbb6a1221281925c28a5'}, {'bytes': 20270, 'sha256': '6adcfffde6f60e0c0115fa0c226b621fc2d9785d085ad90615473b5dc3103676', 'git_blob': '57629fa9040272aa2446da552aa2016cee3556c1', 'mode': 420}], 'authoring/public_process_list_page_native_v1/source_domain_controls.py': [{'bytes': 8814, 'git_blob': 'e0631f10a71ddfe54a6926f4f4cdc37ec5d3dc80', 'mode': 420, 'sha256': '3d4dec2a36297950b54f9460be3dc7983e8167960f449233467b9bf341227455'}, {'bytes': 12684, 'sha256': '7056122924d0a4804fd5933188cf1ca0e80d0a5b602983ebef9ebbddf02f7d0f', 'git_blob': 'eabf370f4ae3c2d929413214126658bf84f10899', 'mode': 420}]}
    for name, (before, after) in rows.items():
        testcase.assertEqual(value["files"][name], after)
        value["files"][name] = before
    testcase.assertEqual(tuple(value[key] for key in
                               ("source_file_count", "added_source_count", "current_source_count")),
                         (534, 511, 3867))
    restored_inputs = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    testcase.assertEqual(identity(restored_inputs), {'bytes': 151585, 'sha256': 'cb65848f8eae1648826b2363ab989a3cd415a33ad0fe415148475e859d5ccde1'})
    before, after = ("INPUTS_PIN = {'bytes': 151585, 'sha256': 'cb65848f8eae1648826b2363ab989a3cd415a33ad0fe415148475e859d5ccde1'}", "INPUTS_PIN = {'bytes': 151587, 'sha256': '5da8bcb6285a59085a5f9a09b6c82501504c4f9766bc7bbf57469f567fd9d9a4'}")
    testcase.assertEqual(source.count(after), 1)
    restored = source.replace(after, before, 1)
    testcase.assertEqual(identity(restored.encode()), {'bytes': 52806, 'sha256': '8cb77dae0ba25a88483ba4190f3968319844c72934f2d9018fcd1e7ee3f33070'})
    return restored, restored_inputs


def inverse_pagination_author(source, testcase, reviewed_inputs):
    """Admit the entire new pair and restore the exact joint 666 source pair."""
    source, reviewed_inputs = inverse_format_history_author(source, testcase, reviewed_inputs)
    testcase.assertIs(type(source), str)
    testcase.assertIs(type(reviewed_inputs), bytes)
    identity = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    testcase.assertEqual(identity(source.encode()), {'bytes': 52806, 'sha256': '8cb77dae0ba25a88483ba4190f3968319844c72934f2d9018fcd1e7ee3f33070'})
    testcase.assertEqual(identity(reviewed_inputs), {'bytes': 151585, 'sha256': 'cb65848f8eae1648826b2363ab989a3cd415a33ad0fe415148475e859d5ccde1'})
    value = json.loads(reviewed_inputs)
    rows = {'authoring/public_process_list_page_native_v1/SOURCE_COMPOSITION.json': {'bytes': 8152, 'sha256': 'e18b6953198744ad68c14daa9bec7bc544851bb2b716fe723e2360d8d2d98716', 'git_blob': 'b47c3d74362e68f65141e2749704ce642a671e77', 'mode': 420}, 'authoring/public_process_list_page_native_v1/SOURCE_DOMAIN.json': {'bytes': 11368, 'sha256': 'b71b3dfefa88727b5631f223f8a41b90b192c63551719a8e97424c594df7ebe0', 'git_blob': '08c9dd7a5456eb6c7b2b8620fa81802714b65cf1', 'mode': 420}, 'authoring/public_process_list_page_native_v1/source_domain.py': {'bytes': 10383, 'sha256': '4301611044d95a305114759f9094e2c55c3ae7a86b4afbb6a1221281925c28a5', 'git_blob': '7dd90c60268cbf628535820388aea61da65025f3', 'mode': 420}, 'authoring/public_process_list_page_native_v1/source_domain_controls.py': {'bytes': 8814, 'sha256': '3d4dec2a36297950b54f9460be3dc7983e8167960f449233467b9bf341227455', 'git_blob': 'e0631f10a71ddfe54a6926f4f4cdc37ec5d3dc80', 'mode': 420}}
    for name, expected in rows.items():
        testcase.assertEqual(value["files"].pop(name), expected)
    testcase.assertEqual(tuple(value[key] for key in
                               ("source_file_count", "added_source_count", "current_source_count")),
                         (534, 511, 3867))
    value["source_file_count"], value["added_source_count"], value["current_source_count"] = (530, 507, 3863)
    restored_inputs = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    testcase.assertEqual(identity(restored_inputs), {'bytes': 150513, 'sha256': 'ea5070c6101649303c5f4b7b4f12e0f2c387865f7377c90e2ebcfaa7312ec791'})
    restored = source
    for before, after in reversed([("INPUTS_PIN = {'bytes': 150513, 'sha256': 'ea5070c6101649303c5f4b7b4f12e0f2c387865f7377c90e2ebcfaa7312ec791'}", "INPUTS_PIN = {'bytes': 151585, 'sha256': 'cb65848f8eae1648826b2363ab989a3cd415a33ad0fe415148475e859d5ccde1'}"), ('def generate(root, write=False):\n', 'def pagination_sources(root, api, capture):\n    name = "authoring/public_process_list_page_native_v1/source_domain.py"\n    helper = api.module(root, name, capture.take(name))\n    return helper.admit(root, api, capture.take(helper.DOMAIN),\n                        capture.take(helper.COMPOSITION))\n\n\ndef generate(root, write=False):\n'), ('    reviewed = inputs(root, api, capture, old)\n', '    reviewed = inputs(root, api, capture, old)\n    pagination = pagination_sources(root, api, capture)\n'), ('    capture.recheck()\n    return {"status": "SOURCE_SUCCESSOR_REPLAY_PASS",', '    capture.recheck()\n    pagination.recheck()\n    return {"status": "SOURCE_SUCCESSOR_REPLAY_PASS",')]):
        testcase.assertEqual(restored.count(after), 1)
        restored = restored.replace(after, before, 1)
    testcase.assertEqual(identity(restored.encode()), {'bytes': 52426, 'sha256': 'f32bdb4d60fcf118dca8d11309db424fe494e5374ed213df42038b773bc53aaa'})
    return restored, restored_inputs


def inverse_joint_compiler_author(source, testcase, reviewed_inputs):
    """Admit the entire joint pair, then restore the exact compiler source pair."""
    source, reviewed_inputs = inverse_pagination_author(source, testcase, reviewed_inputs)
    testcase.assertIs(type(source), str)
    testcase.assertIs(type(reviewed_inputs), bytes)
    identity = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    testcase.assertEqual(identity(source.encode()), {'bytes': 52426, 'sha256': 'f32bdb4d60fcf118dca8d11309db424fe494e5374ed213df42038b773bc53aaa'})
    testcase.assertEqual(identity(reviewed_inputs), {'bytes': 150513, 'sha256': 'ea5070c6101649303c5f4b7b4f12e0f2c387865f7377c90e2ebcfaa7312ec791'})
    current = json.loads(reviewed_inputs)
    previous = copy.deepcopy(current)
    rows = {'authoring/worker_terminal_failure_v1/failure_evidence.py': [{'bytes': 7593, 'git_blob': '215429f9e07008793c997e762272e7f099faae7d', 'mode': 420, 'sha256': '822471a70199e6bdd6b1e8dabf8f93a5ebc7ef05bcaa3715c23fd4659bb7ab5d'}, {'bytes': 20985, 'git_blob': 'f784f04b27d87e9dc5bfb6e0f58f2e0996510bae', 'mode': 420, 'sha256': '14661b8905264e4a975afa6a606183289de9bbcba2f827df10c63d9fb24feb5c'}], 'authoring/worker_terminal_failure_v1/kernel_audit_tests.py': [{'bytes': 42512, 'git_blob': '8a77bdf41fcffb6b3d90da8c810be1bafa8574a0', 'mode': 420, 'sha256': 'ace39b25375f80411572dd4de4c55997e96be4c011e46a610a46e1f7935e272e'}, {'bytes': 42610, 'git_blob': '0e3d12e098be984b574580e04d9b4157a15e7af2', 'mode': 420, 'sha256': '8f60655cbc25656becc459d06995f9ba696ca0766c909cf9405f331021c45b0e'}], 'authoring/worker_terminal_failure_v1/kernel_denial_index.py': [{'bytes': 12595, 'git_blob': '438b6ddefd8f6282785d90a74d5ea9fd8888963a', 'mode': 420, 'sha256': '41bf4ce72047b7cecf088c68d00e2daa5b19f8594cf9a55930f4b32faaacd407'}, {'bytes': 18163, 'git_blob': '676039e5ba4aa76f8a08be13a0a4a679be646a7e', 'mode': 420, 'sha256': '34e315c5b7fcbbab4806c7db8f18c7ad2330acabfcf9cb59c53985c71cfcbde7'}], 'authoring/worker_terminal_failure_v1/kernel_receive_time_exclusions_tests.py': [None, {'bytes': 39702, 'git_blob': '1e4e4ebda2818e3117b18e04c9cc4453da3ba21d', 'mode': 420, 'sha256': 'a95c6af0b5b034fb6d2de4e709b3a982fc58b0574bd2e14c7cfc4be9950a0150'}], 'native/request_usage_projection_v1.hepta': [None, {'bytes': 68037, 'git_blob': '78d9d928cea4a4c1f44ab4a2b6d7d1e9d0dd3639', 'mode': 420, 'sha256': 'cc441549010ea17d5cec123855a843dd869e113b3457f4cd768b81d13a64cf4e'}], 'scripts/generate_hia_request_usage_projection_v1.py': [None, {'bytes': 9908, 'git_blob': '9d4106fd5d87adf7f01694170571d474fc461195', 'mode': 420, 'sha256': '821ee38d946d2438b717699822bf3292f5fae8abe92d742dada25e815b2df068'}]}
    for name, (before, after) in rows.items():
        testcase.assertEqual(current["files"][name], after)
        if before is None:
            del previous["files"][name]
        else:
            previous["files"][name] = before
    testcase.assertEqual(tuple(current[key] for key in ('source_file_count', 'added_source_count', 'current_source_count')), (530, 507, 3863))
    previous["source_file_count"], previous["added_source_count"], previous["current_source_count"] = (527, 504, 3860)
    prior_inputs = (json.dumps(previous, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    testcase.assertEqual(identity(prior_inputs), {'bytes': 149737, 'sha256': 'ba33af3c91679ff3efbfe62fda638c31a2c8df9cde54b66d864825f33753b9f3'})
    restored = source
    for after, before in [("INPUTS_PIN = {'bytes': 150513, 'sha256': 'ea5070c6101649303c5f4b7b4f12e0f2c387865f7377c90e2ebcfaa7312ec791'}", "INPUTS_PIN = {'bytes': 149737, 'sha256': 'ba33af3c91679ff3efbfe62fda638c31a2c8df9cde54b66d864825f33753b9f3'}")]:
        testcase.assertEqual(restored.count(after), 1)
        restored = restored.replace(after, before, 1)
    testcase.assertEqual(identity(restored.encode()), {'bytes': 52426, 'sha256': '82f4c038369af8e2eb630a261f1e4814fb68bdcb93e686f03d8d8f327d940775'})
    return restored, prior_inputs


def inverse_joint_worker_author(source, testcase, reviewed_inputs):
    """Admit the entire joint pair, then restore the exact worker source pair."""
    source, reviewed_inputs = inverse_pagination_author(source, testcase, reviewed_inputs)
    testcase.assertIs(type(source), str)
    testcase.assertIs(type(reviewed_inputs), bytes)
    identity = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    testcase.assertEqual(identity(source.encode()), {'bytes': 52426, 'sha256': 'f32bdb4d60fcf118dca8d11309db424fe494e5374ed213df42038b773bc53aaa'})
    testcase.assertEqual(identity(reviewed_inputs), {'bytes': 150513, 'sha256': 'ea5070c6101649303c5f4b7b4f12e0f2c387865f7377c90e2ebcfaa7312ec791'})
    current = json.loads(reviewed_inputs)
    previous = copy.deepcopy(current)
    rows = {'authoring/current_g3_fresh_profile_v1/source_controls.py': [{'bytes': 31248, 'git_blob': '30aa222a030009433a0c7efc2a86ec3f09b58a37', 'mode': 420, 'sha256': 'f7d075cfd38f853049f5d99d42c55979147150120b3fffa28ddc94e3bd57b0dd'}, {'bytes': 32965, 'git_blob': 'c256cfc3e1df780738b54db39f6caffbd44cc8cf', 'mode': 420, 'sha256': 'f78dc725c7df9de8163d71209ca6e61e6dd7d438b68bda2f6041d042bbf340de'}], 'authoring/current_g3_session_v1/SOURCE_INVERSE.json': [{'bytes': 653849, 'git_blob': 'f18ea3baea21fe9fa8f9731c16cd854e4c3b9cd3', 'mode': 420, 'sha256': '3d362bc23af24d428453a51a8c53244423b2abe7466fa121dc40332d4669ed79'}, {'bytes': 951254, 'git_blob': '877fb5304b4751edef316c86ca79cf4349675ef4', 'mode': 420, 'sha256': '6815aeb5703f9f35aa99cf9cd8d6038c7be9a736d0f966c025b07cd98f82849c'}], 'authoring/current_g3_session_v1/runtime_source_reference/current_consumer_admission_runtime_predecessor.py': [None, {'bytes': 69756, 'git_blob': '1ddea4ece6711c42cb7e225518e957cb24e485a8', 'mode': 420, 'sha256': 'eda7915aafe35e3161cdd1b54f6b5ae23304f06cef1ddb8726fed33738a6f8e4'}], 'authoring/current_g3_session_v1/runtime_source_reference/public_current_member_compiler_106c.py': [None, {'bytes': 36528, 'git_blob': '62ad2a8664f1ff2fac5b1bcf999cb3b543da8fed', 'mode': 420, 'sha256': '17ec1f2a41cf84082b406bf93d4130a59a97c25e6eaed4b1c9b033d74ff7bc9f'}], 'authoring/current_g3_session_v1/source_controls.py': [{'bytes': 12906, 'git_blob': '8de771ba29e102b63a0360cf53e027b46a987836', 'mode': 420, 'sha256': '170441be8c5fa8d62b5b1e1afd54ba93ff8f9f61f0a3a298412b461c82c46f83'}, {'bytes': 15067, 'git_blob': '3c707d231334ef671ef3d66fe548c2557e22b9ab', 'mode': 420, 'sha256': '7435d4595511fea7fb4c2796ae85c85e676735597d7638ec385d1daabf03169f'}], 'authoring/current_g3_session_v1/test_absolute_member_index.py': [None, {'bytes': 7053, 'git_blob': '6c263e601e9d012398986ce59e8286fa7eea8ba1', 'mode': 420, 'sha256': '3db3f67c67242480d468caa98ef2c04b93c4e3452844d8082d5ca6dc1c68a652'}], 'authoring/current_g3_session_v1/test_complete_read_source_contract.py': [None, {'bytes': 15900, 'git_blob': '08127ee67f5d7e9f008f8b305921c840ab97eda0', 'mode': 420, 'sha256': '30ab3c4a820b6fd327ba0865ab999f4dffb708390ebbd584063ebf1d5380eda9'}], 'authoring/current_g3_session_v1/test_context_boundary_domain.py': [None, {'bytes': 1984, 'git_blob': 'e01bcc83d83bcfef4b75ec4572babf426fa60f1e', 'mode': 420, 'sha256': '75dc3d3c7ee0f6aadc04e76a79be981c99241dcbe526e4178f63c75002c35815'}], 'authoring/current_g3_session_v1/test_fine_grained_read_groups.py': [None, {'bytes': 11929, 'git_blob': '1ddc112214ecf498e1df5019f36469e4bd2ce37b', 'mode': 420, 'sha256': '9ed1ad8725f6afe634a664349f0a29585e7494e10271d699ac080c16f227d29b'}], 'authoring/current_g3_session_v1/test_fork_read_worker_policy.py': [{'bytes': 12156, 'git_blob': 'd154fb88a98ff19eeab8dc6ed9359c8ed51c32a1', 'mode': 420, 'sha256': '757dd4ea7cf252e139c13b09993c8571ba4b945a498e5d52682a06a241e370b1'}, {'bytes': 20280, 'git_blob': '39414b8368140dcab6af33a34c74987b17fe8c18', 'mode': 420, 'sha256': '9e8261079b72bed2483ece6b4692917974f14551d66431e444fab71ef56f1d85'}], 'authoring/current_g3_session_v1/test_ordered_context_boundary.py': [None, {'bytes': 12011, 'git_blob': 'c78995e6412265d33bc96e027d1ada1aa49216ec', 'mode': 420, 'sha256': '40d92705c6563f60e9b20b8b79b1412d67d645a9df4ebb2ba7dd63faf3b6f828'}], 'authoring/current_g3_session_v1/test_parallel_runtime_source_reads.py': [None, {'bytes': 29208, 'git_blob': '2ad57441544652966f2df88afe48e94b4361cace', 'mode': 420, 'sha256': '3d14ad43248e15e0d8bb697ed9cf6bd01513243163813d99c31f5ad3e57be1ff'}], 'authoring/current_g3_session_v1/test_retained_evidence_bytes.py': [{'bytes': 12424, 'git_blob': '2ae0a9a2b5631bccf0c162056bf91512b3373c66', 'mode': 420, 'sha256': '8297aa5d39e7745fd5d79df6a9d9fd4a2f01a1ee2136bd1e272bc357db5932e8'}, {'bytes': 12602, 'git_blob': 'ce9e72ba9015de050375e912132e1e479ee81450', 'mode': 420, 'sha256': '4cee6bcf2bf4abc49c1cc30584e6a79cf584b27ac5c89ca6b72575ec5afc11de'}], 'authoring/current_physical_byte_witnesses_v1/reproduce_capacity_race.py': [None, {'bytes': 4423, 'git_blob': '0bb0f3c8254cb9630b3eff9b7a148a820b785c4a', 'mode': 420, 'sha256': '6d66850956fa557da42d1d9feafde5140233940430441e31f3aa2b5d8e56d6c0'}], 'authoring/current_physical_byte_witnesses_v1/source_controls.py': [None, {'bytes': 11666, 'git_blob': 'de84947a9e167d0950383f65730a6b66ad47e68d', 'mode': 420, 'sha256': '5bd208b587205992ebf75612e0cb1278a371dc34b62bd907ab140d952dd0c4d0'}], 'authoring/current_physical_byte_witnesses_v1/test_concurrent_issuance.py': [None, {'bytes': 10357, 'git_blob': 'e0d884ca850802441033c5454479ab2bed87a94e', 'mode': 420, 'sha256': 'eb263e5de629494a7b23f6cfb847e1caef56c54fcfdb44a5ae89bb2ec8b98991'}], 'authoring/current_physical_byte_witnesses_v1/test_initial_issuance.py': [None, {'bytes': 2272, 'git_blob': 'd5f51ee02fa338b432eea4df8d3724990adf0387', 'mode': 420, 'sha256': 'cb73dc11c2d69413ef371b8b5f9dfd4adb2b98ce325f591eba33d3e85c284054'}], 'authoring/current_physical_byte_witnesses_v1/test_original_receipt_subset.py': [None, {'bytes': 2187, 'git_blob': 'c828901a41e23257f3636e47a85a2cead972430c', 'mode': 420, 'sha256': '064173a710d33b6dce1988711f1a3740cae371a1c87729414091f82e880708de'}], 'authoring/current_physical_byte_witnesses_v1/test_physical_byte_pins.py': [None, {'bytes': 27225, 'git_blob': 'e0339e575c3f954cb7a537188e125cbc203d401a', 'mode': 420, 'sha256': '112afb531d04c46b75a4d287ebb9cd1ae315064fd2ee4d5798d8ca2c1ccbe5e0'}], 'authoring/current_product_byte_witnesses_v1/source_controls.py': [None, {'bytes': 53103, 'git_blob': '92daf54b366120017ebfec78e063b6135aea41e4', 'mode': 420, 'sha256': '0da9e05a859817c5658b783f579ac6ad5adb25f744761366a68f2da81bcba2fd'}], 'authoring/current_service_1419_v1/SOURCE_ADAPTERS.json': [{'bytes': 83712, 'git_blob': '855124d4d6d88f51ee5821059c135fd177651ebb', 'mode': 420, 'sha256': '241e738fc2208a43c8e3f649eb46279a4e55e593d5b7c996c016bea834e32f60'}, {'bytes': 88774, 'git_blob': 'b24fb538308b5f40f1f16cfc072155ad9a5ad024', 'mode': 420, 'sha256': '2a0712cefb736cc5f9bdf84dd287c06027557b86a0618e7435fd160597c30a6b'}], 'authoring/current_source_digest_v1/source_controls.py': [None, {'bytes': 19983, 'git_blob': '5e8cca0b4aab9dbc7c4d6539b2f1d8df8b4425cf', 'mode': 420, 'sha256': '92d1f341732857ff4b485d97562e27f5e8fcd0aeaf4612c5a474b0cc0169c7dc'}], 'authoring/current_source_digest_v1/source_inverse.py': [None, {'bytes': 780069, 'git_blob': '02495e0c5a8d9485862aff39c69243b3bf9f70dc', 'mode': 420, 'sha256': 'cf9668f094123ac3063e4ed0e436f1e61051513cdd7841035eb771ebdbd774c4'}], 'authoring/current_source_digest_v1/source_inverse_controls.py': [None, {'bytes': 6067, 'git_blob': '35f3ea2a075616aea630c73257c3d63c2e869815', 'mode': 420, 'sha256': 'bc30b2f314a6ffa1a6b41975334ad748f8ef52f13d69c45c93436a1e200b8209'}], 'scripts/public_current_member_compiler.py': [None, {'bytes': 40056, 'git_blob': '23e4bf646c393feab412b8805948e611ee41b95b', 'mode': 420, 'sha256': 'af33c9452ff0887f565d19b2b48b6351e2e59640e7d101c435f0ce565d9ce292'}], 'scripts/public_hia_service_compiler.py': [{'bytes': 36864, 'git_blob': 'eedc53b12e26b7347d55937b7eaf3b096fd6351a', 'mode': 420, 'sha256': 'ff582dd9706cd901c57ee7694a82bf9684d29b8ee1a85a9005c05df35348f8e0'}, {'bytes': 38741, 'git_blob': '5bc185cd7945fca9fbd80c6149640ef6e5881679', 'mode': 420, 'sha256': '31f9df0a2f16f471070617b909f91793653dfa7d3512c5b5508088f0b84e3971'}], 'scripts/public_hia_service_g3.py': [{'bytes': 60375, 'git_blob': '204d2c91220d9b1d914caa1f1151cdf6a30d56a8', 'mode': 420, 'sha256': '41b11eb33ec6f1219425a2e48227b05cceed27b031f1a00262a031a0efdce411'}, {'bytes': 65086, 'git_blob': '14999c5e677827e23dd18741ecdaef90f5a0ec3c', 'mode': 420, 'sha256': 'fb8f6ec45fed15e2e46b66bfd140a65b881cd2b1d532f108153c28a91c536e4f'}], 'scripts/service_current_g3/current_consumer_admission.py': [{'bytes': 64379, 'git_blob': '918b0b9c2586872e85b19027e12eb9b365292b37', 'mode': 420, 'sha256': '6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd'}, {'bytes': 81608, 'git_blob': 'e1f268721c6a97b32d175b65c4dddf369af538ba', 'mode': 420, 'sha256': '2b80967736cf8f33433e36754840382d1b317d1a8fd09bdb9801475e8c948591'}]}
    for name, (before, after) in rows.items():
        testcase.assertEqual(current["files"][name], after)
        if before is None:
            del previous["files"][name]
        else:
            previous["files"][name] = before
    testcase.assertEqual(tuple(current[key] for key in ('source_file_count', 'added_source_count', 'current_source_count')), (530, 507, 3863))
    previous["source_file_count"], previous["added_source_count"], previous["current_source_count"] = (511, 489, 3844)
    testcase.assertEqual(current["changed_bound_paths"], ['authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_member_compiler.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'scripts/public_hia_service_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/public_nine_build.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py', 'tests/test_hia_current_service_helper_g3.py'])
    previous["changed_bound_paths"] = ['authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'scripts/public_hia_service_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/public_nine_build.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py', 'tests/test_hia_current_service_helper_g3.py']
    prior_inputs = (json.dumps(previous, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    testcase.assertEqual(identity(prior_inputs), {'bytes': 145330, 'sha256': '5788bdfcbfff8308616c08ca7401959a86d4e8d065723be082674193ea2dbc4f'})
    restored = source
    for after, before in [("INPUTS_PIN = {'bytes': 150513, 'sha256': 'ea5070c6101649303c5f4b7b4f12e0f2c387865f7377c90e2ebcfaa7312ec791'}", "INPUTS_PIN = {'bytes': 145330, 'sha256': '5788bdfcbfff8308616c08ca7401959a86d4e8d065723be082674193ea2dbc4f'}"), ("CHANGED = ('authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_member_compiler.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'scripts/public_hia_service_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/public_nine_build.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py', 'tests/test_hia_current_service_helper_g3.py')", "CHANGED = ('authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'scripts/public_hia_service_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/public_nine_build.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py', 'tests/test_hia_current_service_helper_g3.py')"), ("EXTRA_RETAINED = ('authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'scripts/public_current_member_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py')", "EXTRA_RETAINED = ('authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'scripts/public_hia_service_g3.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py')")]:
        testcase.assertEqual(restored.count(after), 1)
        restored = restored.replace(after, before, 1)
    testcase.assertEqual(identity(restored.encode()), {'bytes': 52336, 'sha256': '96a7545323bc578772b3ad341a09f595307889b3fc931c0016fc583c785ebbd1'})
    return restored, prior_inputs


def inverse_bound_sealed_stage_author(source, testcase, reviewed_inputs):
    """Restore complete be612 bytes before the sealed-stage diagnostic rows."""
    identity = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    testcase.assertIs(type(source), str)
    testcase.assertIs(type(reviewed_inputs), bytes)
    testcase.assertEqual(identity(source.encode()), {'bytes': 52336, 'sha256': '96a7545323bc578772b3ad341a09f595307889b3fc931c0016fc583c785ebbd1'})
    testcase.assertEqual(identity(reviewed_inputs), {'bytes': 145330, 'sha256': '5788bdfcbfff8308616c08ca7401959a86d4e8d065723be082674193ea2dbc4f'})
    current = json.loads(reviewed_inputs)
    new_rows = {'authoring/worker_terminal_failure_v1/failure_evidence.py': {'bytes': 20985, 'sha256': '14661b8905264e4a975afa6a606183289de9bbcba2f827df10c63d9fb24feb5c', 'git_blob': 'f784f04b27d87e9dc5bfb6e0f58f2e0996510bae', 'mode': 420}, 'authoring/worker_terminal_failure_v1/kernel_audit_tests.py': {'bytes': 42610, 'sha256': '8f60655cbc25656becc459d06995f9ba696ca0766c909cf9405f331021c45b0e', 'git_blob': '0e3d12e098be984b574580e04d9b4157a15e7af2', 'mode': 420}, 'authoring/worker_terminal_failure_v1/kernel_receive_time_exclusions_tests.py': {'bytes': 39702, 'sha256': 'a95c6af0b5b034fb6d2de4e709b3a982fc58b0574bd2e14c7cfc4be9950a0150', 'git_blob': '1e4e4ebda2818e3117b18e04c9cc4453da3ba21d', 'mode': 420}}
    old_rows = {'authoring/worker_terminal_failure_v1/failure_evidence.py': {'bytes': 8819, 'sha256': '3868d7633960bd62ba50daf6b56de84fd4265c01f8673cba7dcaf3570cddde68', 'git_blob': 'c4b48d601f196c23e653eecc477332ad149c3ddf', 'mode': 420}, 'authoring/worker_terminal_failure_v1/kernel_audit_tests.py': {'bytes': 42588, 'sha256': '406fd483f10720f5b73ba1583cb166515222027a43cb521667fae98e45acbaa5', 'git_blob': '6e43c6844682d84665a9db51fb095a07b9fa0ec9', 'mode': 420}, 'authoring/worker_terminal_failure_v1/kernel_receive_time_exclusions_tests.py': {'bytes': 16986, 'sha256': '4c6fa88e3d19200018b8ef9b764010f25bee3cae39684d8ba73c0d15860db901', 'git_blob': 'ba35205d7d686d04b939034103058b24598f1f05', 'mode': 420}}
    testcase.assertEqual((len(current['files']), current['source_file_count'],
                          current['added_source_count'], current['current_source_count']),
                         (511, 511, 489, 3844))
    for name, row in new_rows.items():
        testcase.assertEqual(current['files'][name], row)
    current['files'].update(old_rows)
    previous_inputs = (json.dumps(current, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    testcase.assertEqual(identity(previous_inputs), {'bytes': 145329, 'sha256': '103fc31968c44f7139bd01a896f4b7efdb0572e11a1fd22ae800093e6c215508'})
    after = "INPUTS_PIN = {'bytes': 145330, 'sha256': '5788bdfcbfff8308616c08ca7401959a86d4e8d065723be082674193ea2dbc4f'}"
    before = "INPUTS_PIN = {'bytes': 145329, 'sha256': '103fc31968c44f7139bd01a896f4b7efdb0572e11a1fd22ae800093e6c215508'}"
    testcase.assertEqual(source.count(after), 1)
    previous_source = source.replace(after, before, 1)
    testcase.assertEqual(identity(previous_source.encode()), {'bytes': 52336, 'sha256': '1e51e6c59998fdd9b7fa4dd510e8ed72c35c8ee1aa2f03f7882ec44edfbf731e'})
    return previous_source, previous_inputs

def inverse_bound_sealed_stage_sources(sources, testcase):
    """Verify four complete inputs before restoring all three exact preimages."""
    identity = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    current_pins = {'authoring/worker_terminal_failure_v1/failure_evidence.py': {'bytes': 20985, 'sha256': '14661b8905264e4a975afa6a606183289de9bbcba2f827df10c63d9fb24feb5c'}, 'authoring/worker_terminal_failure_v1/kernel_audit_tests.py': {'bytes': 42610, 'sha256': '8f60655cbc25656becc459d06995f9ba696ca0766c909cf9405f331021c45b0e'}, 'authoring/worker_terminal_failure_v1/kernel_receive_time_exclusions_tests.py': {'bytes': 39702, 'sha256': 'a95c6af0b5b034fb6d2de4e709b3a982fc58b0574bd2e14c7cfc4be9950a0150'}, 'authoring/worker_terminal_failure_v1/kernel_denial_index.py': {'bytes': 18163, 'sha256': '34e315c5b7fcbbab4806c7db8f18c7ad2330acabfcf9cb59c53985c71cfcbde7'}}
    previous_pins = {'authoring/worker_terminal_failure_v1/failure_evidence.py': {'bytes': 8819, 'sha256': '3868d7633960bd62ba50daf6b56de84fd4265c01f8673cba7dcaf3570cddde68'}, 'authoring/worker_terminal_failure_v1/kernel_audit_tests.py': {'bytes': 42588, 'sha256': '406fd483f10720f5b73ba1583cb166515222027a43cb521667fae98e45acbaa5'}, 'authoring/worker_terminal_failure_v1/kernel_receive_time_exclusions_tests.py': {'bytes': 16986, 'sha256': '4c6fa88e3d19200018b8ef9b764010f25bee3cae39684d8ba73c0d15860db901'}, 'authoring/worker_terminal_failure_v1/kernel_denial_index.py': {'bytes': 18163, 'sha256': '34e315c5b7fcbbab4806c7db8f18c7ad2330acabfcf9cb59c53985c71cfcbde7'}}
    changes = {'authoring/worker_terminal_failure_v1/failure_evidence.py': [(b'', b'\n\ndef sealed_stage_initial():\n    return {\n        "schema": "hepta.runtime.original-worker-sealed-exec-stage.v1",\n        "status": "UNAVAILABLE", "diagnostic_only": True,\n        "reported_classification_only": True,\n        "execution_proved": False, "execution_authorized": False,\n        "lease_release_authorized": False, "permission_cause_determined": False,\n        "platform_compatibility_proved": False, "lifecycle_qualified": False,\n        "original_matcher_result_changed": False, "original_window_widened": False,\n        "new_execution_observed": False, "retry_attempted": False,\n        "fallback_selected": False, "security_policy_changed": False,\n    }\n\n\ndef sealed_exec_stage(root, case, original_index):\n    """Index an existing classification after rechecking its retained bindings.\n\n    This is not a launch-admission API. The original complete CASE, six private\n    observations and unchanged kernel matcher must agree before and after the\n    read. The reported sealed-exec stage identifies neither a permission cause\n    nor a qualified lifecycle, even when its retained bindings are consistent.\n    """\n    result = sealed_stage_initial()\n    try:\n        root = Path(root)\n        verified = kernel_denial_index.index(root, case)\n        require(type(original_index) is dict\n                and p.canonical(verified) == p.canonical(original_index),\n                "original matcher result changed before sealed-stage indexing")\n        require(verified.get("status") in ("MATCHING_REPORTED_DENIAL", "NO_UNIQUE_MATCH")\n                and type(verified.get("matched_event_count")) is int,\n                "complete original observations are unavailable")\n        case_raw = p.capture(root / "CASE.json", LIMIT)\n        require(p.canonical(p.decode(case_raw)) == p.canonical(case)\n                and case.get("status") == "FAIL"\n                and hashlib.sha256(case_raw).hexdigest() == verified["original_case_sha256"],\n                "original failed CASE bytes differ")\n        values, originals, references = {}, {}, {}\n        files = case["failure_observations"]["files"]\n        for name in ("request.json", "worker-release-cgroup.json", "worker-release-entry.json",\n                     "worker-release-launch-diagnostic.json", "exit.json", "exit.witness.json"):\n            row = files[name]\n            require(row.get("status") == "retained", "original observation unavailable: " + name)\n            raw = kernel_denial_index.retained(root, row, "failed-original-" + name)\n            value = p.decode(raw)\n            require(type(value) is dict and p.canonical(value) == p.canonical(row.get("value")),\n                    "decoded original observation differs: " + name)\n            reference = {key: row[key] for key in ("path", "bytes", "sha256")}\n            require(p.canonical(reference) == p.canonical(verified["original_files"][name]),\n                    "original observation identity differs: " + name)\n            values[name], originals[name], references[name] = value, raw, reference\n        request, origin, entry = (values[name] for name in (\n            "request.json", "worker-release-cgroup.json", "worker-release-entry.json"))\n        diagnostic, terminal, witness = (values[name] for name in (\n            "worker-release-launch-diagnostic.json", "exit.json", "exit.witness.json"))\n        child, popen = diagnostic["child_preexec"], diagnostic["failed_popen"]\n        record, image = child["record"], child["record"]["image"]\n        binding = verified["original_bindings"]\n        require(diagnostic.get("schema") == "hepta.hia.worker-launch-diagnostic.v1"\n                and diagnostic.get("scope") == "supervisor_launch_failure_before_capture_close"\n                and diagnostic.get("diagnostic_only") is True\n                and diagnostic.get("execution_proved") is False\n                and diagnostic.get("permission_cause_determined") is False\n                and type(diagnostic.get("errno")) is int and diagnostic["errno"] == 13\n                and diagnostic.get("error_type") == "PermissionError",\n                "original launch refusal classification prerequisites differ")\n        require(popen.get("status") == child.get("status") == "observed"\n                and popen.get("source") == "original_cpython_popen_exception_traceback"\n                and popen.get("original_wait_observed") is True\n                and popen.get("constructor_returned") is False\n                and popen.get("execution_proved") is False\n                and child.get("child_birth_identity_observed") is True\n                and child.get("execution_proved") is False\n                and type(child.get("bytes")) is int and 0 < child["bytes"] <= 4096\n                and type(popen.get("child_pid")) is int\n                and type(record.get("pid")) is int and record["pid"] > 0\n                and popen["child_pid"] == record["pid"]\n                and type(diagnostic.get("pid")) is int\n                and type(record.get("parent_pid")) is int\n                and type(origin.get("supervisor_pid")) is int\n                and record["parent_pid"] == diagnostic["pid"] == origin["supervisor_pid"]\n                and record["pid"] != record["parent_pid"],\n                "original child birth or original Popen observation differs")\n        expected_child = {"pid": record["pid"], "start_ticks": record["start_ticks"],\n                          "boot_id": origin["boot_id"], "sha256": child["sha256"]}\n        require(p.canonical(expected_child) == p.canonical(verified["child_observation"]),\n                "original child observation binding differs")\n        require(all(type(image.get(key)) is int for key in\n                    ("device", "inode", "uid", "gid", "mode", "bytes"))\n                and image["inode"] > 0 and image["bytes"] > 0 and image["mode"] == 0o500\n                and p.canonical(record.get("image_path_stat"))\n                    == p.canonical({"status": "observed", "value": image})\n                and all(p.canonical(diagnostic.get(name)) == p.canonical(\n                    {"status": "observed", "value": {**image, "regular_file": True}})\n                    for name in ("image_before", "image_after")),\n                "original child and supervisor sealed image differ")\n        for owner in (record, diagnostic):\n            require(all(type(owner.get(key)) is int for key in ("uid", "euid", "gid", "egid"))\n                    and all(owner[key] == diagnostic[key] for key in ("uid", "euid", "gid", "egid"))\n                    and image["uid"] == owner["euid"]\n                    and p.canonical(owner.get("image_seals"))\n                        == p.canonical({"status": "observed", "value": 15})\n                    and p.canonical(owner.get("image_descriptor_flags"))\n                        == p.canonical({"status": "observed", "value": 1}),\n                    "original sealed image ownership, seals or descriptor flags differ")\n        selection = request["hia_worker_release"]\n        require(type(selection.get("subject_json")) is str, "original subject bytes are unavailable")\n        subject_raw = selection["subject_json"].encode("utf-8")\n        require(0 < len(subject_raw) <= LIMIT\n                and hashlib.sha256(subject_raw).hexdigest() == binding["subject_sha256"],\n                "original complete subject byte identity differs")\n        subject = p.decode(subject_raw)\n        require(p.canonical(subject) == subject_raw\n                and subject.get("schema") == "hepta.hia.worker-release-subject.v1"\n                and origin.get("schema") == "hepta.hia.worker-cgroup-origin.v1"\n                and entry.get("schema") == "hepta.hia.worker-release-entry-capture.v1",\n                "original subject, origin or image-capture schema differs")\n        selected_image = subject["worker"]["entry"]\n        require(type(selected_image) is dict\n                and type(selected_image.get("bytes")) is int\n                and type(selected_image.get("mode")) is int\n                and type(entry.get("image_bytes")) is int\n                and type(entry.get("image_mode")) is int\n                and selected_image["bytes"] == image["bytes"] == entry["image_bytes"]\n                and selected_image["mode"] == image["mode"] == entry["image_mode"]\n                and type(entry.get("entry_sha256")) is str\n                and len(entry["entry_sha256"]) == 64\n                and all(c in "0123456789abcdef" for c in entry["entry_sha256"])\n                and selected_image.get("sha256") == entry["entry_sha256"]\n                and type(entry.get("image_seals")) is int and entry["image_seals"] == 15,\n                "selected subject image and original capture receipt differ")\n        require(type(terminal.get("exit_code")) is int and terminal["exit_code"] == 127\n                and terminal.get("timed_out") is False and terminal.get("cancelled") is False\n                and terminal.get("output_complete") is True and terminal.get("output_durable") is True\n                and terminal.get("launch_error")\n                    == "[Errno 13] Permission denied: \'" + diagnostic["target"] + "\'"\n                and all(type(item.get("terminal_publication_protocol")) is int\n                        and item["terminal_publication_protocol"] == 1 for item in (terminal, witness)),\n                "original terminal does not report the bound complete exec refusal")\n        expected = {\n            "schema": "hepta.hia.sealed-entry-compatibility.v1",\n            "status": "BLOCKED_OBSERVED_SEALED_EXEC",\n            "scope": "one_original_sealed_launch_attempt",\n            "reason": "original_child_exec_returned_eacces_for_bound_sealed_image",\n            "diagnostic_only": True, "execution_proved": False, "execution_authorized": False,\n            "platform_compatibility_proved": False, "permission_cause_determined": False,\n            "retry_attempted": False, "fallback_selected": False, "policy_changed": False,\n            "original_errno": 13, "child_pid": record["pid"],\n            "child_start_ticks": record["start_ticks"], "child_record_sha256": child["sha256"],\n            "image_device": image["device"], "image_inode": image["inode"],\n            "next_action": "retain the failed job and review its bound child and kernel metadata",\n        }\n        require(p.canonical(diagnostic.get("sealed_compatibility")) == p.canonical(expected),\n                "reported sealed classification does not match its complete original bindings")\n        for name, raw in originals.items():\n            require(kernel_denial_index.retained(root, references[name], "failed-original-" + name) == raw,\n                    "original observation changed during sealed-stage indexing: " + name)\n        require(p.capture(root / "CASE.json", LIMIT) == case_raw\n                and p.canonical(kernel_denial_index.index(root, case)) == p.canonical(verified),\n                "original CASE or matcher changed during sealed-stage indexing")\n        result.update(status="RETAINED_BOUND_SEALED_EXEC_CLASSIFICATION",\n            reported_stage="original_child_sealed_image_exec_refusal",\n            reported_classification=expected, original_bindings=binding,\n            original_case_sha256=verified["original_case_sha256"], original_files=references,\n            child_observation=expected_child, image=image,\n            captured_entry_sha256=entry["entry_sha256"],\n            original_matcher_status=verified["status"],\n            original_matched_event_count=verified["matched_event_count"],\n            original_matcher_sha256=hashlib.sha256(p.canonical(verified)).hexdigest())\n    except Exception as error:\n        excerpt(result, "observation_error", type(error).__name__ + ": " + str(error))\n    return result\n'), (b'', b'        try:\n            result["sealed_exec_failure_stage"] = sealed_exec_stage(\n                Path(output) / case, value, result["kernel_exec_denial"])\n        except Exception as error:\n            unavailable = sealed_stage_initial()\n            excerpt(unavailable, "observation_error", type(error).__name__ + ": " + str(error))\n            result["sealed_exec_failure_stage"] = unavailable\n')], 'authoring/worker_terminal_failure_v1/kernel_audit_tests.py': [(b'from kernel_receive_time_exclusions_tests import ReceiveTimeExclusionsTests\n', b'from kernel_receive_time_exclusions_tests import ReceiveTimeExclusionsTests, SealedExecStageTests\n')], 'authoring/worker_terminal_failure_v1/kernel_receive_time_exclusions_tests.py': [(b'', b'class SealedExecStageTests(unittest.TestCase):\n    """Complete retained-data bindings, without launching a Worker or observer."""\n\n    def fixture(self, root):\n        case, event = originals.fixture(root)\n        files = case[\'failure_observations\'][\'files\']\n        values = {name: row[\'value\'] for name, row in files.items()}\n        diagnostic = values[\'worker-release-launch-diagnostic.json\']\n        child = diagnostic[\'child_preexec\']; record = child[\'record\']\n        diagnostic.update(scope=\'supervisor_launch_failure_before_capture_close\',\n            diagnostic_only=True, execution_proved=False, permission_cause_determined=False,\n            uid=1001, euid=1001, gid=1001, egid=1001,\n            image_seals={\'status\': \'observed\', \'value\': 15},\n            image_descriptor_flags={\'status\': \'observed\', \'value\': 1})\n        child.update(execution_proved=False)\n        diagnostic[\'failed_popen\'].update(execution_proved=False)\n        record.update(uid=1001, euid=1001, gid=1001, egid=1001,\n            image_path_stat={\'status\': \'observed\', \'value\': deepcopy(record[\'image\'])},\n            image_descriptor_flags={\'status\': \'observed\', \'value\': 1})\n        child_raw = p.canonical(record)[:-1]\n        child.update(bytes=len(child_raw), sha256=denial.digest(child_raw))\n        diagnostic[\'sealed_compatibility\'] = {\n            \'schema\': \'hepta.hia.sealed-entry-compatibility.v1\',\n            \'scope\': \'one_original_sealed_launch_attempt\',\n            \'status\': \'BLOCKED_OBSERVED_SEALED_EXEC\',\n            \'reason\': \'original_child_exec_returned_eacces_for_bound_sealed_image\',\n            \'diagnostic_only\': True, \'execution_authorized\': False, \'execution_proved\': False,\n            \'fallback_selected\': False, \'permission_cause_determined\': False,\n            \'platform_compatibility_proved\': False, \'policy_changed\': False,\n            \'retry_attempted\': False,\n            \'next_action\': \'retain the failed job and review its bound child and kernel metadata\',\n            \'child_pid\': 4242, \'child_start_ticks\': \'2100\',\n            \'child_record_sha256\': child[\'sha256\'], \'image_device\': 1, \'image_inode\': 19,\n            \'original_errno\': 13,\n        }\n        subject = {\'schema\': \'hepta.hia.worker-release-subject.v1\', \'worker\': {\'entry\': {\n            \'path\': \'hia-agent-worker\', \'bytes\': 976, \'mode\': 0o500, \'sha256\': \'d\' * 64}}}\n        subject_raw = p.canonical(subject); subject_sha = denial.digest(subject_raw)\n        values[\'request.json\'][\'hia_worker_release\'].update(\n            subject_json=subject_raw.decode(), subject_sha256=subject_sha)\n        values[\'worker-release-cgroup.json\'].update(\n            schema=\'hepta.hia.worker-cgroup-origin.v1\', subject_sha256=subject_sha)\n        values[\'worker-release-entry.json\'].update(\n            schema=\'hepta.hia.worker-release-entry-capture.v1\', subject_sha256=subject_sha,\n            entry_sha256=\'d\' * 64)\n        values[\'exit.json\'].update(timed_out=False, cancelled=False,\n            output_complete=True, output_durable=True, terminal_publication_protocol=1)\n        values[\'exit.witness.json\'].update(terminal_publication_protocol=1,\n            exit_sha256=denial.digest(p.canonical(values[\'exit.json\'])))\n        for name, value in values.items():\n            raw = p.canonical(value); row = files[name]\n            (root / row[\'path\']).write_bytes(raw)\n            row.update(bytes=len(raw), sha256=denial.digest(raw), value=value)\n        window = case[\'kernel_audit_window\']\n        window[\'original_bindings\'][\'subject_sha256\'] = subject_sha\n        anchor = p.decode((root / \'kernel-audit-before-start.json\').read_bytes())\n        anchor[\'original_bindings\'][\'subject_sha256\'] = subject_sha\n        raw = p.canonical(anchor); (root / \'kernel-audit-before-start.json\').write_bytes(raw)\n        window[\'anchor\'].update(bytes=len(raw), sha256=denial.digest(raw))\n        originals.save_case(root, case)\n        return case, event\n\n    def assert_no_authority(self, value):\n        self.assertIs(value[\'diagnostic_only\'], True)\n        self.assertIs(value[\'reported_classification_only\'], True)\n        for name in (\'execution_proved\', \'execution_authorized\', \'lease_release_authorized\',\n                     \'permission_cause_determined\', \'platform_compatibility_proved\',\n                     \'lifecycle_qualified\', \'original_matcher_result_changed\',\n                     \'original_window_widened\', \'new_execution_observed\', \'retry_attempted\',\n                     \'fallback_selected\', \'security_policy_changed\'):\n            self.assertIs(value[name], False)\n        self.assertNotIn(\'environment_prerequisite\', value)\n        self.assertNotIn(\'reported_denial\', value)\n\n    def examine(self, root, case, supplied=None):\n        original = denial.index(root, case); before_case = p.canonical(case)\n        before = {f.name: f.read_bytes() for f in root.iterdir() if f.is_file()}\n        with patch.object(p, \'publish\', side_effect=AssertionError(\'diagnostic write\')):\n            with patch.object(p.subprocess, \'Popen\', side_effect=AssertionError(\'diagnostic process\')):\n                value = failure_evidence.sealed_exec_stage(root, case, original if supplied is None else supplied)\n        self.assertEqual(p.canonical(case), before_case)\n        self.assertEqual(before, {f.name: f.read_bytes() for f in root.iterdir() if f.is_file()})\n        self.assertEqual(p.canonical(denial.index(root, case)), p.canonical(original))\n        self.assert_no_authority(value)\n        if value[\'status\'] == \'RETAINED_BOUND_SEALED_EXEC_CLASSIFICATION\':\n            self.assertEqual(value[\'original_matcher_status\'], original[\'status\'])\n            self.assertEqual(value[\'original_matched_event_count\'], original[\'matched_event_count\'])\n            self.assertEqual(value[\'original_matcher_sha256\'], denial.digest(p.canonical(original)))\n            self.assertLess(len(p.canonical(value)), 16 << 10)\n        else:\n            self.assertNotIn(\'reported_classification\', value)\n            self.assertNotIn(\'reported_stage\', value)\n            self.assertNotIn(\'original_files\', value)\n        return original, value\n\n    def test_complete_original_bindings_retain_only_the_reported_stage(self):\n        with tempfile.TemporaryDirectory() as temporary:\n            root = Path(temporary).resolve(); case, _ = self.fixture(root)\n            original, value = self.examine(root, case)\n            self.assertEqual(value[\'status\'], \'RETAINED_BOUND_SEALED_EXEC_CLASSIFICATION\')\n            self.assertEqual(value[\'reported_stage\'], \'original_child_sealed_image_exec_refusal\')\n            self.assertEqual(value[\'reported_classification\'], case[\'failure_observations\'][\'files\'][\n                \'worker-release-launch-diagnostic.json\'][\'value\'][\'sealed_compatibility\'])\n            self.assertEqual(value[\'child_observation\'], original[\'child_observation\'])\n            self.assertEqual(value[\'original_files\'], original[\'original_files\'])\n            self.assertEqual(value[\'captured_entry_sha256\'], \'d\' * 64)\n\n    def test_no_unique_kernel_match_does_not_become_a_permission_cause(self):\n        for count in (0, 2):\n            with self.subTest(count=count), tempfile.TemporaryDirectory() as temporary:\n                root = Path(temporary).resolve(); case, event = self.fixture(root)\n                if count == 0: event[\'__MONOTONIC_TIMESTAMP\'] = \'21001253\'\n                originals.stream(root, case, p.canonical(event) * (count or 1))\n                original, value = self.examine(root, case)\n                self.assertEqual((original[\'status\'], original[\'matched_event_count\']), (\'NO_UNIQUE_MATCH\', count))\n                self.assertEqual(value[\'status\'], \'RETAINED_BOUND_SEALED_EXEC_CLASSIFICATION\')\n\n    def test_reported_classification_alone_is_not_an_admission_api(self):\n        with tempfile.TemporaryDirectory() as temporary:\n            root = Path(temporary).resolve(); case, _ = originals.fixture(root)\n            original, value = self.examine(root, case)\n            self.assertEqual(original[\'status\'], \'MATCHING_REPORTED_DENIAL\')\n            self.assertEqual(value[\'status\'], \'UNAVAILABLE\')\n\n    def test_wrong_reported_pid_birth_record_or_image_is_unavailable(self):\n        for field, wrong in ((\'child_pid\', 4243), (\'child_start_ticks\', \'2101\'),\n                             (\'child_record_sha256\', \'e\' * 64), (\'image_device\', 2), (\'image_inode\', 20)):\n            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:\n                root = Path(temporary).resolve(); case, _ = self.fixture(root)\n                originals.observation(root, case, \'worker-release-launch-diagnostic.json\',\n                    lambda x: x[\'sealed_compatibility\'].update({field: wrong}))\n                original, value = self.examine(root, case)\n                self.assertEqual(original[\'status\'], \'MATCHING_REPORTED_DENIAL\')\n                self.assertEqual(value[\'status\'], \'UNAVAILABLE\')\n\n    def test_classification_schema_status_reason_and_extra_fields_are_exact(self):\n        changes = [(\'schema\', \'other\'), (\'scope\', \'another_attempt\'), (\'status\', \'UNKNOWN\'),\n                   (\'reason\', \'claimed_kernel_cause\'), (\'next_action\', \'retry\'),\n                   (\'original_errno\', 1), (\'extra_authority\', False)]\n        for field, wrong in changes:\n            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:\n                root = Path(temporary).resolve(); case, _ = self.fixture(root)\n                originals.observation(root, case, \'worker-release-launch-diagnostic.json\',\n                    lambda x: x[\'sealed_compatibility\'].update({field: wrong}))\n                _, value = self.examine(root, case); self.assertEqual(value[\'status\'], \'UNAVAILABLE\')\n\n    def test_all_classification_flags_preserve_boolean_types(self):\n        names = (\'execution_authorized\', \'execution_proved\', \'fallback_selected\',\n                 \'permission_cause_determined\', \'platform_compatibility_proved\',\n                 \'policy_changed\', \'retry_attempted\')\n        for name in names:\n            for wrong in (True, 0, 0.0, None):\n                with self.subTest(name=name, wrong=wrong), tempfile.TemporaryDirectory() as temporary:\n                    root = Path(temporary).resolve(); case, _ = self.fixture(root)\n                    originals.observation(root, case, \'worker-release-launch-diagnostic.json\',\n                        lambda x: x[\'sealed_compatibility\'].update({name: wrong}))\n                    _, value = self.examine(root, case); self.assertEqual(value[\'status\'], \'UNAVAILABLE\')\n        with tempfile.TemporaryDirectory() as temporary:\n            root = Path(temporary).resolve(); case, _ = self.fixture(root)\n            originals.observation(root, case, \'worker-release-launch-diagnostic.json\',\n                lambda x: x[\'sealed_compatibility\'].update(diagnostic_only=1))\n            _, value = self.examine(root, case); self.assertEqual(value[\'status\'], \'UNAVAILABLE\')\n\n    def test_complete_child_and_supervisor_classifier_inputs_are_required(self):\n        changes = [lambda x: x.update(scope=\'another_scope\'),\n                   lambda x: x.update(execution_proved=0),\n                   lambda x: x[\'failed_popen\'].update(execution_proved=0),\n                   lambda x: x[\'child_preexec\'].update(execution_proved=0),\n                   lambda x: x[\'child_preexec\'].update(child_birth_identity_observed=False),\n                   lambda x: x[\'child_preexec\'][\'record\'].update(parent_pid=4001),\n                   lambda x: x[\'child_preexec\'][\'record\'].update(start_ticks=\'2101\'),\n                   lambda x: x[\'child_preexec\'][\'record\'][\'image_path_stat\'][\'value\'].update(inode=20),\n                   lambda x: x[\'child_preexec\'][\'record\'][\'image_descriptor_flags\'].update(value=True),\n                   lambda x: x[\'image_descriptor_flags\'].update(value=True),\n                   lambda x: x[\'image_seals\'].update(value=7),\n                   lambda x: x[\'child_preexec\'][\'record\'].update(euid=0)]\n        for number, change in enumerate(changes):\n            with self.subTest(number=number), tempfile.TemporaryDirectory() as temporary:\n                root = Path(temporary).resolve(); case, _ = self.fixture(root)\n                originals.observation(root, case, \'worker-release-launch-diagnostic.json\', change)\n                _, value = self.examine(root, case); self.assertEqual(value[\'status\'], \'UNAVAILABLE\')\n\n    def test_original_request_subject_entry_nonce_and_witness_stay_bound(self):\n        changes = [(\'request.json\', lambda x: x.update(request_digest=\'e\' * 64)),\n                   (\'request.json\', lambda x: x[\'hia_worker_release\'].update(subject_sha256=\'e\' * 64)),\n                   (\'request.json\', lambda x: x[\'hia_worker_release\'].update(subject_json=\'{}\\n\')),\n                   (\'worker-release-cgroup.json\', lambda x: x.update(supervisor_pid=4001)),\n                   (\'worker-release-entry.json\', lambda x: x.update(entry_sha256=\'e\' * 64)),\n                   (\'worker-release-entry.json\', lambda x: x.update(subject_sha256=\'e\' * 64)),\n                   (\'exit.json\', lambda x: x.update(launch_nonce=\'e\' * 32)),\n                   (\'exit.witness.json\', lambda x: x.update(exit_sha256=\'e\' * 64))]\n        for name, change in changes:\n            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:\n                root = Path(temporary).resolve(); case, _ = self.fixture(root)\n                originals.observation(root, case, name, change)\n                _, value = self.examine(root, case); self.assertEqual(value[\'status\'], \'UNAVAILABLE\')\n\n    def test_inconsistent_terminal_status_is_rejected_even_after_witness_rebinding(self):\n        changes = [(\'exit_code\', 0), (\'timed_out\', True), (\'cancelled\', True),\n                   (\'output_complete\', False), (\'output_durable\', False),\n                   (\'terminal_publication_protocol\', True), (\'launch_error\', \'different failure\')]\n        for field, wrong in changes:\n            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:\n                root = Path(temporary).resolve(); case, _ = self.fixture(root)\n                originals.observation(root, case, \'exit.json\', lambda x: x.update({field: wrong}))\n                pin = case[\'failure_observations\'][\'files\'][\'exit.json\'][\'sha256\']\n                originals.observation(root, case, \'exit.witness.json\', lambda x: x.update(exit_sha256=pin))\n                original, value = self.examine(root, case)\n                self.assertEqual(original[\'status\'], \'MATCHING_REPORTED_DENIAL\')\n                self.assertEqual(value[\'status\'], \'UNAVAILABLE\')\n        with tempfile.TemporaryDirectory() as temporary:\n            root = Path(temporary).resolve(); case, _ = self.fixture(root)\n            originals.observation(root, case, \'exit.witness.json\', lambda x: x.update(terminal_publication_protocol=0))\n            _, value = self.examine(root, case); self.assertEqual(value[\'status\'], \'UNAVAILABLE\')\n\n    def test_missing_truncated_oversized_or_nonprivate_original_is_unavailable(self):\n        for kind in (\'missing\', \'truncated\', \'oversized\', \'mode\', \'hardlink\', \'symlink\', \'invalid_json\'):\n            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:\n                root = Path(temporary).resolve(); case, _ = self.fixture(root)\n                target = root / \'failed-original-worker-release-launch-diagnostic.json\'\n                if kind == \'missing\': target.unlink()\n                if kind == \'truncated\': target.write_bytes(target.read_bytes()[:-1])\n                if kind == \'oversized\': target.write_bytes(b\' \' * ((1 << 20) + 1))\n                if kind == \'mode\': target.chmod(0o644)\n                if kind == \'hardlink\': os.link(target, root / \'alias\')\n                if kind == \'symlink\': target.rename(root / \'moved\'); target.symlink_to(root / \'moved\')\n                if kind == \'invalid_json\':\n                    target.write_bytes(b\'{\'); row = case[\'failure_observations\'][\'files\'][\n                        \'worker-release-launch-diagnostic.json\']\n                    row.update(bytes=1, sha256=denial.digest(b\'{\')); originals.save_case(root, case)\n                _, value = self.examine(root, case); self.assertEqual(value[\'status\'], \'UNAVAILABLE\')\n\n    def test_missing_embedded_classification_cannot_be_invented_from_errno(self):\n        with tempfile.TemporaryDirectory() as temporary:\n            root = Path(temporary).resolve(); case, _ = self.fixture(root)\n            originals.observation(root, case, \'worker-release-launch-diagnostic.json\',\n                                  lambda x: x.pop(\'sealed_compatibility\'))\n            original, value = self.examine(root, case)\n            self.assertEqual(original[\'status\'], \'MATCHING_REPORTED_DENIAL\')\n            self.assertEqual(value[\'status\'], \'UNAVAILABLE\')\n\n    def test_changed_supplied_index_preserves_the_original_typed_result(self):\n        for name, wrong in ((\'permission_cause_determined\', 0), (\'matched_event_count\', True),\n                            (\'status\', \'NO_UNIQUE_MATCH\')):\n            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:\n                root = Path(temporary).resolve(); case, _ = self.fixture(root)\n                supplied = denial.index(root, case); supplied[name] = wrong\n                _, value = self.examine(root, case, supplied)\n                self.assertEqual(value[\'status\'], \'UNAVAILABLE\')\n\n    def test_readback_rechecks_all_six_complete_files_and_case(self):\n        names = (\'request.json\', \'worker-release-cgroup.json\', \'worker-release-entry.json\',\n                 \'worker-release-launch-diagnostic.json\', \'exit.json\', \'exit.witness.json\')\n        for name in (*names, \'CASE.json\'):\n            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:\n                root = Path(temporary).resolve(); case, _ = self.fixture(root)\n                original = denial.index(root, case); capture = p.capture; count = 0\n                target = name if name == \'CASE.json\' else \'failed-original-\' + name\n                def altered(path, limit=1 << 20):\n                    nonlocal count\n                    raw = capture(path, limit)\n                    if Path(path).name == target:\n                        count += 1\n                        if count == (4 if name == \'CASE.json\' else 3): return raw + b\' \'\n                    return raw\n                with patch.object(p, \'capture\', side_effect=altered):\n                    value = failure_evidence.sealed_exec_stage(root, case, original)\n                self.assertEqual(value[\'status\'], \'UNAVAILABLE\'); self.assert_no_authority(value)\n                self.assertNotIn(\'reported_classification\', value)\n                self.assertGreaterEqual(count, 4 if name == \'CASE.json\' else 3)\n\n    def test_final_matcher_recheck_cannot_publish_a_changed_result(self):\n        with tempfile.TemporaryDirectory() as temporary:\n            root = Path(temporary).resolve(); case, _ = self.fixture(root)\n            original = denial.index(root, case); index = denial.index; calls = 0\n            def changed(*args):\n                nonlocal calls\n                calls += 1; value = index(*args)\n                if calls == 2: value[\'permission_cause_determined\'] = 0\n                return value\n            with patch.object(denial, \'index\', side_effect=changed):\n                value = failure_evidence.sealed_exec_stage(root, case, original)\n            self.assertEqual(calls, 2); self.assertEqual(value[\'status\'], \'UNAVAILABLE\')\n            self.assertNotIn(\'reported_classification\', value); self.assert_no_authority(value)\n\n    def test_secondary_exception_keeps_every_old_case_index_field(self):\n        with tempfile.TemporaryDirectory() as temporary:\n            output = Path(temporary).resolve(); root = output / \'failed\'; root.mkdir()\n            case, _ = self.fixture(root); expected = failure_evidence.case_index(output, \'failed\')\n            expected.pop(\'sealed_exec_failure_stage\')\n            with patch.object(failure_evidence, \'sealed_exec_stage\', side_effect=RuntimeError(\'secondary-only\')):\n                value = failure_evidence.case_index(output, \'failed\')\n            extra = value.pop(\'sealed_exec_failure_stage\')\n            self.assertEqual(p.canonical(value), p.canonical(expected))\n            self.assertEqual(value[\'reported_error\'], case[\'error\'])\n            self.assertEqual(extra[\'status\'], \'UNAVAILABLE\'); self.assert_no_authority(extra)\n\n    def test_original_formal_index_propagates_only_a_fully_matched_case(self):\n        with tempfile.TemporaryDirectory() as temporary:\n            output = Path(temporary).resolve(); root = output / \'formal\' / \'failed\'\n            root.mkdir(parents=True); case, _ = self.fixture(root)\n            raw = (root / \'CASE.json\').read_bytes()\n            report = {\'schema\': \'hepta.runtime.worker-terminal-formal-development.v1\',\n                \'status\': \'FAIL\', \'error\': \'retained original formal failure\', \'failed_case\': {\n                    \'case\': \'failed\', \'status\': \'RETAINED\', \'path\': \'failed/CASE.json\',\n                    \'bytes\': len(raw), \'sha256\': denial.digest(raw)}}\n            p.publish(root.parent / \'REPORT.json\', p.canonical(report))\n            value = failure_evidence.formal_index(output)\n            self.assertEqual(value[\'failed_case\'][\'reported_error\'], case[\'error\'])\n            self.assertEqual(value[\'failed_case\'][\'sealed_exec_failure_stage\'][\'status\'],\n                             \'RETAINED_BOUND_SEALED_EXEC_CLASSIFICATION\')\n            report[\'failed_case\'][\'sha256\'] = \'f\' * 64\n            (root.parent / \'REPORT.json\').write_bytes(p.canonical(report))\n            value = failure_evidence.formal_index(output)\n            self.assertEqual(value[\'failed_case\'][\'status\'], \'UNAVAILABLE\')\n            self.assertNotIn(\'sealed_exec_failure_stage\', value[\'failed_case\'])\n\n    def test_nonfailure_or_missing_case_does_not_start_the_stage_index(self):\n        for kind in (\'missing\', \'PASS\'):\n            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:\n                output = Path(temporary).resolve()\n                if kind == \'PASS\':\n                    root = output / \'failed\'; root.mkdir(); case, _ = self.fixture(root)\n                    case[\'status\'] = \'PASS\'; originals.save_case(root, case)\n                with patch.object(failure_evidence, \'sealed_exec_stage\', side_effect=AssertionError(\'not reachable\')) as call:\n                    value = failure_evidence.case_index(output, \'failed\')\n                self.assertEqual(value[\'status\'], \'UNAVAILABLE\')\n                self.assertNotIn(\'sealed_exec_failure_stage\', value); call.assert_not_called()\n\n\n')]}
    testcase.assertIs(type(sources), dict)
    testcase.assertEqual(set(sources), set(current_pins))
    for name, raw in sources.items():
        testcase.assertIs(type(raw), bytes)
        testcase.assertEqual(identity(raw), current_pins[name])
    result = dict(sources)
    for name, edits in changes.items():
        raw = result[name]
        for before, after in reversed(edits):
            testcase.assertTrue(after)
            testcase.assertEqual(raw.count(after), 1)
            raw = raw.replace(after, before, 1)
        testcase.assertEqual(identity(raw), previous_pins[name])
        result[name] = raw
    for name, raw in result.items():
        testcase.assertEqual(identity(raw), previous_pins[name])
    return result

def inverse_receive_time_diagnostic_author(source, testcase, reviewed_inputs):
    """Restore the complete 9873 domain before this additive diagnostic."""
    source, reviewed_inputs = inverse_bound_sealed_stage_author(source, testcase, reviewed_inputs)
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
    sources = inverse_bound_sealed_stage_sources(sources, testcase)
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

def inverse_worker_frozen_read_author(source, testcase, reviewed_inputs):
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
        pagination = cls.api.module(ROOT, "authoring/public_process_list_page_native_v1/source_domain.py")
        pagination.copy_runtime_fixture(ROOT, cls.source, cls.api)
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
        current, reviewed_inputs = inverse_joint_compiler_author(current, self, reviewed_inputs)
        current, reviewed_inputs = inverse_source_byte_author(current, self, reviewed_inputs)
        current, reviewed_inputs = inverse_complete_read_author(current, self, reviewed_inputs)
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

    def test_each_added_component_input_retains_its_complete_reviewed_bytes(self):
        for name in self.reviewed["files"]:
            with self.subTest(path=name), self.changed(name, (self.source / name).read_bytes() + b"\n"):
                self.rejects()


    def test_usage_projection_source_extension_is_exact_and_reversible(self):
        current = (self.source / self.author.SELF).read_text()
        raw = (self.source / self.author.INPUTS).read_bytes()
        current, raw = inverse_joint_worker_author(current, self, raw)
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
        source, raw = inverse_joint_worker_author(source, self, raw)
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

    def test_bound_sealed_stage_registration_restores_exact_be612_domain(self):
        source = (self.source / HERE / 'integrate_source.py').read_text()
        raw = (self.source / HERE / 'INPUTS.json').read_bytes()
        source, raw = inverse_joint_worker_author(source, self, raw)
        previous, previous_raw = inverse_bound_sealed_stage_author(source, self, raw)
        current, old = json.loads(raw), json.loads(previous_raw)
        names = ('authoring/worker_terminal_failure_v1/failure_evidence.py', 'authoring/worker_terminal_failure_v1/kernel_audit_tests.py', 'authoring/worker_terminal_failure_v1/kernel_receive_time_exclusions_tests.py')
        self.assertEqual(set(current['files']), set(old['files']))
        self.assertEqual({name for name in current['files'] if current['files'][name] != old['files'][name]}, set(names))
        self.assertEqual((current['source_file_count'], current['added_source_count'], current['current_source_count']), (511, 489, 3844))
        for name in names:
            for kind in ('missing', 'sha', 'mode'):
                changed = copy.deepcopy(current)
                if kind == 'missing': del changed['files'][name]
                elif kind == 'sha': changed['files'][name]['sha256'] = '0' * 64
                else: changed['files'][name]['mode'] = 0o755
                with self.subTest(path=name, mutation=kind), self.assertRaises(AssertionError):
                    inverse_bound_sealed_stage_author(source, self, (json.dumps(changed, sort_keys=True, indent=2) + '\n').encode())
        for key in ('source_file_count', 'added_source_count', 'current_source_count'):
            changed = copy.deepcopy(current); changed[key] += 1
            with self.subTest(count=key), self.assertRaises(AssertionError):
                inverse_bound_sealed_stage_author(source, self, (json.dumps(changed, sort_keys=True, indent=2) + '\n').encode())
        for wrong in (True, 0, 0.0, None):
            changed = copy.deepcopy(current); changed['historical_qualification_transferred'] = wrong
            with self.subTest(authority=wrong), self.assertRaises(AssertionError):
                inverse_bound_sealed_stage_author(source, self, (json.dumps(changed, sort_keys=True, indent=2) + '\n').encode())
        with self.assertRaises(AssertionError): inverse_bound_sealed_stage_author(source + '\n', self, raw)
        with self.assertRaises(AssertionError): inverse_bound_sealed_stage_author(source, self, raw + b'\n')
        # The existing inverse still proceeds through the full receive-time and
        # usage layers. Their original assertions and complete pins are retained.
        historical, historical_inputs = inverse_usage_projection_author(source, self, raw)
        self.assertEqual(len(json.loads(historical_inputs)['files']), 508)

    def test_bound_sealed_stage_complete_source_inverses_preserve_old_methods(self):
        names = ('authoring/worker_terminal_failure_v1/failure_evidence.py', 'authoring/worker_terminal_failure_v1/kernel_audit_tests.py', 'authoring/worker_terminal_failure_v1/kernel_receive_time_exclusions_tests.py', 'authoring/worker_terminal_failure_v1/kernel_denial_index.py')
        sources = {name: (self.source / name).read_bytes() for name in names}
        previous = inverse_bound_sealed_stage_sources(sources, self)
        original = inverse_receive_time_diagnostic_sources(sources, self)
        self.assertEqual(len(previous), 4)
        self.assertEqual(set(original), set(names) - {'authoring/worker_terminal_failure_v1/kernel_receive_time_exclusions_tests.py'})
        for name in names:
            changed = dict(sources); changed[name] += b'\n'
            with self.subTest(path=name), self.assertRaises(AssertionError):
                inverse_bound_sealed_stage_sources(changed, self)
        with self.assertRaises(AssertionError): inverse_bound_sealed_stage_sources({}, self)
        a = ast.parse(sources['authoring/worker_terminal_failure_v1/kernel_receive_time_exclusions_tests.py'])
        b = ast.parse(previous['authoring/worker_terminal_failure_v1/kernel_receive_time_exclusions_tests.py'])
        additions = [node for node in a.body if isinstance(node, ast.ClassDef) and node.name == 'SealedExecStageTests']
        self.assertEqual(len(additions), 1)
        self.assertEqual(len([node for node in additions[0].body if isinstance(node, ast.FunctionDef) and node.name.startswith('test_')]), 17)
        a.body.remove(additions[0]); self.assertEqual(ast.dump(a), ast.dump(b))

    def test_joint_registration_projects_both_complete_parents(self):
        source = (self.source / self.author.SELF).read_text()
        raw = (self.source / self.author.INPUTS).read_bytes()
        compiler, compiler_raw = inverse_joint_compiler_author(source, self, raw)
        worker, worker_raw = inverse_joint_worker_author(source, self, raw)
        self.assertEqual(tuple(json.loads(inverse_pagination_author(source, self, raw)[1])[key] for key in
                               ("source_file_count", "added_source_count", "current_source_count")),
                         (530, 507, 3863))
        self.assertEqual(len(json.loads(compiler_raw)["files"]), 527)
        self.assertEqual(len(json.loads(worker_raw)["files"]), 511)
        compiler_base, compiler_base_raw = inverse_source_byte_author(compiler, self, compiler_raw)
        compiler_base, compiler_base_raw = inverse_complete_read_author(
            compiler_base, self, compiler_base_raw)
        worker_base, worker_base_raw = inverse_usage_projection_author(worker, self, worker_raw)
        self.assertEqual((compiler_base, compiler_base_raw), (worker_base, worker_base_raw))
        self.assertEqual(inverse_frozen_read_author(compiler_base, self, compiler_base_raw),
                         inverse_worker_frozen_read_author(worker, self, worker_raw))
        self.assertEqual(raw, (self.source / self.author.INPUTS).read_bytes())
        self.assertEqual(source, (self.source / self.author.SELF).read_text())

    def test_joint_registration_rejects_row_and_domain_mutations(self):
        source = (self.source / self.author.SELF).read_text()
        raw = (self.source / self.author.INPUTS).read_bytes()
        current = json.loads(raw)
        projections = (inverse_joint_compiler_author, inverse_joint_worker_author)
        parents = [json.loads(project(source, self, raw)[1]) for project in projections]
        joint = json.loads(inverse_pagination_author(source, self, raw)[1])
        affected = sorted({name for parent in parents for name in joint["files"]
                           if parent["files"].get(name) != joint["files"][name]})
        self.assertEqual(len(affected), 34)
        pagination = sorted(set(json.loads(inverse_scoped_history_author(source, self, raw)[1])["files"]) - set(joint["files"]))
        self.assertEqual(pagination, ['authoring/public_process_list_page_native_v1/SOURCE_COMPOSITION.json', 'authoring/public_process_list_page_native_v1/SOURCE_DOMAIN.json', 'authoring/public_process_list_page_native_v1/source_domain.py', 'authoring/public_process_list_page_native_v1/source_domain_controls.py'])
        self.assertEqual(self.api.encode({name: current["files"][name] for name in joint["files"]}),
                         self.api.encode(joint["files"]))
        affected += pagination
        for name in affected:
            for kind in ("missing", "body", "mode", "type"):
                changed = copy.deepcopy(current)
                if kind == "missing":
                    del changed["files"][name]
                elif kind == "body":
                    changed["files"][name]["sha256"] = "0" * 64
                elif kind == "mode":
                    changed["files"][name]["mode"] = 0o755
                else:
                    changed["files"][name]["bytes"] = float(changed["files"][name]["bytes"])
                for project in projections:
                    with self.subTest(projection=project.__name__, path=name, mutation=kind):
                        with self.assertRaises(AssertionError):
                            project(source, self, self.api.encode(changed))
        for key in ("source_file_count", "added_source_count", "current_source_count"):
            changed = copy.deepcopy(current)
            changed[key] += 1
            for project in projections:
                with self.subTest(projection=project.__name__, count=key):
                    with self.assertRaises(AssertionError):
                        project(source, self, self.api.encode(changed))
        changed = copy.deepcopy(current)
        changed["files"]["unreviewed-extra.py"] = dict(next(iter(current["files"].values())))
        for project in projections:
            with self.assertRaises(AssertionError):
                project(source, self, self.api.encode(changed))
        changed = copy.deepcopy(current)
        changed["changed_bound_paths"].append(changed["changed_bound_paths"][0])
        for project in projections:
            with self.assertRaises(AssertionError):
                project(source, self, self.api.encode(changed))

    def test_joint_registration_rejects_authority_and_outside_source_changes(self):
        source = (self.source / self.author.SELF).read_text()
        raw = (self.source / self.author.INPUTS).read_bytes()
        current = json.loads(raw)
        projections = (inverse_joint_compiler_author, inverse_joint_worker_author)
        for key, value in current.items():
            if value is False:
                for wrong in (True, 0, 0.0, None):
                    changed = copy.deepcopy(current)
                    changed[key] = wrong
                    for project in projections:
                        with self.subTest(projection=project.__name__, flag=key, value=wrong):
                            with self.assertRaises(AssertionError):
                                project(source, self, self.api.encode(changed))
        for key in ("hepta_source", "integration_base", "retained_baseline"):
            changed = copy.deepcopy(current)
            changed[key]["unreviewed"] = False
            for project in projections:
                with self.subTest(projection=project.__name__, metadata=key):
                    with self.assertRaises(AssertionError):
                        project(source, self, self.api.encode(changed))
        changed_inputs = (
            raw + b"\n",
            raw.replace(b"{", b'{"schema":"duplicate",', 1),
            json.dumps(current, sort_keys=True, separators=(",", ":")).encode(),
        )
        changed_sources = [source + "\n", source.replace("def inputs(", "def other_inputs(", 1)]
        for name in ("INPUTS_PIN", "CHANGED", "EXTRA_RETAINED"):
            declaration, = [line for line in source.splitlines() if line.startswith(name + " = ")]
            changed_sources.append(source.replace(declaration, declaration + "\n" + declaration, 1))
        for project in projections:
            for changed in changed_inputs:
                with self.assertRaises(AssertionError):
                    project(source, self, changed)
            for changed in changed_sources:
                self.assertNotEqual(source, changed)
                with self.assertRaises(AssertionError):
                    project(changed, self, raw)
            with self.assertRaises(AssertionError):
                project(source.encode(), self, raw)
            with self.assertRaises(AssertionError):
                project(source, self, bytearray(raw))


    def test_scoped_history_registration_restores_the_complete_prior_source_domain(self):
        source = (self.source / self.author.SELF).read_text()
        raw = (self.source / self.author.INPUTS).read_bytes()
        current = json.loads(raw)
        previous_source, previous_raw = inverse_scoped_history_author(source, self, raw)
        previous = json.loads(previous_raw)
        self.assertEqual(tuple(current[key] for key in
                               ("source_file_count", "added_source_count", "current_source_count")),
                         (536, 513, 3869))
        self.assertEqual(tuple(previous[key] for key in
                               ("source_file_count", "added_source_count", "current_source_count")),
                         (534, 511, 3867))
        new = sorted(set(current["files"]) - set(previous["files"]))
        self.assertEqual(new, ["native/request_history_page_v2.hepta", "scripts/generate_hia_request_history_page_v2.py"])
        for name in new:
            for mutation in ("missing", "body", "mode", "type"):
                changed = copy.deepcopy(current)
                if mutation == "missing":
                    del changed["files"][name]
                elif mutation == "body":
                    changed["files"][name]["sha256"] = "0" * 64
                elif mutation == "mode":
                    changed["files"][name]["mode"] = 0o755
                else:
                    changed["files"][name]["bytes"] = float(changed["files"][name]["bytes"])
                with self.subTest(path=name, mutation=mutation), self.assertRaises(AssertionError):
                    inverse_scoped_history_author(source, self, self.api.encode(changed))
        for key in ("source_file_count", "added_source_count", "current_source_count"):
            changed = copy.deepcopy(current); changed[key] += 1
            with self.subTest(count=key), self.assertRaises(AssertionError):
                inverse_scoped_history_author(source, self, self.api.encode(changed))
        for changed_source, changed_raw in ((source + "\n", raw), (source, raw + b"\n")):
            with self.assertRaises(AssertionError):
                inverse_scoped_history_author(changed_source, self, changed_raw)
        self.assertEqual(raw, (self.source / self.author.INPUTS).read_bytes())
        self.assertEqual(source, (self.source / self.author.SELF).read_text())



if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--historical-fixture", required=True, type=Path,
                        help="explicit task-private MANIFEST.json from the fixed 8dadd Git source")
    HISTORICAL_FIXTURE = parser.parse_args().historical_fixture
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CurrentServiceSourceControls)
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    complete = expected == 27 and result.testsRun == expected
    clean = not (result.errors or result.failures or result.skipped
                 or result.expectedFailures or result.unexpectedSuccesses)
    raise SystemExit(0 if complete and clean and result.wasSuccessful() else 1)
