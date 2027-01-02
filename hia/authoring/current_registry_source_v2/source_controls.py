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


def inverse_main_0625_author(source, testcase, reviewed_inputs, profile_source):
    """Check both complete source lineages before restoring the b5ef view."""
    testcase.assertIs(type(source), str)
    testcase.assertIs(type(reviewed_inputs), bytes)
    testcase.assertIs(type(profile_source), bytes)
    identity = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    encode = lambda value: (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()

    def declaration(text, name, current, previous):
        nodes = []
        for node in ast.parse(text).body:
            targets = node.targets if isinstance(node, ast.Assign) else (
                [node.target] if isinstance(node, (ast.AnnAssign, ast.AugAssign)) else [])
            if any(isinstance(target, ast.Name) and target.id == name for target in targets):
                nodes.append(node)
        testcase.assertEqual(len(nodes), 1)
        node = nodes[0]
        testcase.assertIsInstance(node, ast.Assign)
        testcase.assertEqual(len(node.targets), 1)
        testcase.assertEqual(ast.get_source_segment(text, node), current)
        testcase.assertEqual(text.count(current), 1)
        return text.replace(current, previous, 1)

    current = json.loads(reviewed_inputs)
    testcase.assertIs(type(current), dict)
    testcase.assertEqual(encode(current), reviewed_inputs)
    testcase.assertIs(type(current.get("files")), dict)
    testcase.assertEqual((current["source_file_count"], current["added_source_count"],
                          current["current_source_count"]), (527, 504, 3860))
    changes = {'authoring/current_g3_fresh_profile_v1/source_controls.py': ({'bytes': 31248, 'git_blob': '30aa222a030009433a0c7efc2a86ec3f09b58a37', 'mode': 420, 'sha256': 'f7d075cfd38f853049f5d99d42c55979147150120b3fffa28ddc94e3bd57b0dd'}, {'bytes': 32965, 'git_blob': 'c256cfc3e1df780738b54db39f6caffbd44cc8cf', 'mode': 420, 'sha256': 'f78dc725c7df9de8163d71209ca6e61e6dd7d438b68bda2f6041d042bbf340de'}), 'authoring/current_g3_session_v1/SOURCE_INVERSE.json': ({'bytes': 653849, 'git_blob': 'f18ea3baea21fe9fa8f9731c16cd854e4c3b9cd3', 'mode': 420, 'sha256': '3d362bc23af24d428453a51a8c53244423b2abe7466fa121dc40332d4669ed79'}, {'bytes': 951254, 'git_blob': '877fb5304b4751edef316c86ca79cf4349675ef4', 'mode': 420, 'sha256': '6815aeb5703f9f35aa99cf9cd8d6038c7be9a736d0f966c025b07cd98f82849c'}), 'authoring/current_g3_session_v1/runtime_source_reference/current_consumer_admission_runtime_predecessor.py': (None, {'bytes': 69756, 'git_blob': '1ddea4ece6711c42cb7e225518e957cb24e485a8', 'mode': 420, 'sha256': 'eda7915aafe35e3161cdd1b54f6b5ae23304f06cef1ddb8726fed33738a6f8e4'}), 'authoring/current_g3_session_v1/runtime_source_reference/public_current_member_compiler_106c.py': (None, {'bytes': 36528, 'git_blob': '62ad2a8664f1ff2fac5b1bcf999cb3b543da8fed', 'mode': 420, 'sha256': '17ec1f2a41cf84082b406bf93d4130a59a97c25e6eaed4b1c9b033d74ff7bc9f'}), 'authoring/current_g3_session_v1/source_controls.py': ({'bytes': 12906, 'git_blob': '8de771ba29e102b63a0360cf53e027b46a987836', 'mode': 420, 'sha256': '170441be8c5fa8d62b5b1e1afd54ba93ff8f9f61f0a3a298412b461c82c46f83'}, {'bytes': 15067, 'git_blob': '3c707d231334ef671ef3d66fe548c2557e22b9ab', 'mode': 420, 'sha256': '7435d4595511fea7fb4c2796ae85c85e676735597d7638ec385d1daabf03169f'}), 'authoring/current_g3_session_v1/test_absolute_member_index.py': (None, {'bytes': 7053, 'git_blob': '6c263e601e9d012398986ce59e8286fa7eea8ba1', 'mode': 420, 'sha256': '3db3f67c67242480d468caa98ef2c04b93c4e3452844d8082d5ca6dc1c68a652'}), 'authoring/current_g3_session_v1/test_complete_read_source_contract.py': (None, {'bytes': 15900, 'git_blob': '08127ee67f5d7e9f008f8b305921c840ab97eda0', 'mode': 420, 'sha256': '30ab3c4a820b6fd327ba0865ab999f4dffb708390ebbd584063ebf1d5380eda9'}), 'authoring/current_g3_session_v1/test_context_boundary_domain.py': (None, {'bytes': 1984, 'git_blob': 'e01bcc83d83bcfef4b75ec4572babf426fa60f1e', 'mode': 420, 'sha256': '75dc3d3c7ee0f6aadc04e76a79be981c99241dcbe526e4178f63c75002c35815'}), 'authoring/current_g3_session_v1/test_fine_grained_read_groups.py': (None, {'bytes': 11929, 'git_blob': '1ddc112214ecf498e1df5019f36469e4bd2ce37b', 'mode': 420, 'sha256': '9ed1ad8725f6afe634a664349f0a29585e7494e10271d699ac080c16f227d29b'}), 'authoring/current_g3_session_v1/test_fork_read_worker_policy.py': ({'bytes': 12156, 'git_blob': 'd154fb88a98ff19eeab8dc6ed9359c8ed51c32a1', 'mode': 420, 'sha256': '757dd4ea7cf252e139c13b09993c8571ba4b945a498e5d52682a06a241e370b1'}, {'bytes': 20280, 'git_blob': '39414b8368140dcab6af33a34c74987b17fe8c18', 'mode': 420, 'sha256': '9e8261079b72bed2483ece6b4692917974f14551d66431e444fab71ef56f1d85'}), 'authoring/current_g3_session_v1/test_ordered_context_boundary.py': (None, {'bytes': 12011, 'git_blob': 'c78995e6412265d33bc96e027d1ada1aa49216ec', 'mode': 420, 'sha256': '40d92705c6563f60e9b20b8b79b1412d67d645a9df4ebb2ba7dd63faf3b6f828'}), 'authoring/current_g3_session_v1/test_parallel_runtime_source_reads.py': (None, {'bytes': 29208, 'git_blob': '2ad57441544652966f2df88afe48e94b4361cace', 'mode': 420, 'sha256': '3d14ad43248e15e0d8bb697ed9cf6bd01513243163813d99c31f5ad3e57be1ff'}), 'authoring/current_g3_session_v1/test_retained_evidence_bytes.py': ({'bytes': 12424, 'git_blob': '2ae0a9a2b5631bccf0c162056bf91512b3373c66', 'mode': 420, 'sha256': '8297aa5d39e7745fd5d79df6a9d9fd4a2f01a1ee2136bd1e272bc357db5932e8'}, {'bytes': 12602, 'git_blob': 'ce9e72ba9015de050375e912132e1e479ee81450', 'mode': 420, 'sha256': '4cee6bcf2bf4abc49c1cc30584e6a79cf584b27ac5c89ca6b72575ec5afc11de'}), 'authoring/current_physical_byte_witnesses_v1/reproduce_capacity_race.py': (None, {'bytes': 4423, 'git_blob': '0bb0f3c8254cb9630b3eff9b7a148a820b785c4a', 'mode': 420, 'sha256': '6d66850956fa557da42d1d9feafde5140233940430441e31f3aa2b5d8e56d6c0'}), 'authoring/current_physical_byte_witnesses_v1/source_controls.py': (None, {'bytes': 11666, 'git_blob': 'de84947a9e167d0950383f65730a6b66ad47e68d', 'mode': 420, 'sha256': '5bd208b587205992ebf75612e0cb1278a371dc34b62bd907ab140d952dd0c4d0'}), 'authoring/current_physical_byte_witnesses_v1/test_concurrent_issuance.py': (None, {'bytes': 10357, 'git_blob': 'e0d884ca850802441033c5454479ab2bed87a94e', 'mode': 420, 'sha256': 'eb263e5de629494a7b23f6cfb847e1caef56c54fcfdb44a5ae89bb2ec8b98991'}), 'authoring/current_physical_byte_witnesses_v1/test_initial_issuance.py': (None, {'bytes': 2272, 'git_blob': 'd5f51ee02fa338b432eea4df8d3724990adf0387', 'mode': 420, 'sha256': 'cb73dc11c2d69413ef371b8b5f9dfd4adb2b98ce325f591eba33d3e85c284054'}), 'authoring/current_physical_byte_witnesses_v1/test_original_receipt_subset.py': (None, {'bytes': 2187, 'git_blob': 'c828901a41e23257f3636e47a85a2cead972430c', 'mode': 420, 'sha256': '064173a710d33b6dce1988711f1a3740cae371a1c87729414091f82e880708de'}), 'authoring/current_physical_byte_witnesses_v1/test_physical_byte_pins.py': (None, {'bytes': 27225, 'git_blob': 'e0339e575c3f954cb7a537188e125cbc203d401a', 'mode': 420, 'sha256': '112afb531d04c46b75a4d287ebb9cd1ae315064fd2ee4d5798d8ca2c1ccbe5e0'}), 'authoring/current_product_byte_witnesses_v1/source_controls.py': (None, {'bytes': 53103, 'git_blob': '92daf54b366120017ebfec78e063b6135aea41e4', 'mode': 420, 'sha256': '0da9e05a859817c5658b783f579ac6ad5adb25f744761366a68f2da81bcba2fd'}), 'authoring/current_service_1419_v1/SOURCE_ADAPTERS.json': ({'bytes': 83712, 'git_blob': '855124d4d6d88f51ee5821059c135fd177651ebb', 'mode': 420, 'sha256': '241e738fc2208a43c8e3f649eb46279a4e55e593d5b7c996c016bea834e32f60'}, {'bytes': 88774, 'git_blob': 'b24fb538308b5f40f1f16cfc072155ad9a5ad024', 'mode': 420, 'sha256': '2a0712cefb736cc5f9bdf84dd287c06027557b86a0618e7435fd160597c30a6b'}), 'authoring/current_source_digest_v1/source_controls.py': (None, {'bytes': 19983, 'git_blob': '5e8cca0b4aab9dbc7c4d6539b2f1d8df8b4425cf', 'mode': 420, 'sha256': '92d1f341732857ff4b485d97562e27f5e8fcd0aeaf4612c5a474b0cc0169c7dc'}), 'authoring/current_source_digest_v1/source_inverse.py': (None, {'bytes': 780069, 'git_blob': '02495e0c5a8d9485862aff39c69243b3bf9f70dc', 'mode': 420, 'sha256': 'cf9668f094123ac3063e4ed0e436f1e61051513cdd7841035eb771ebdbd774c4'}), 'authoring/current_source_digest_v1/source_inverse_controls.py': (None, {'bytes': 6067, 'git_blob': '35f3ea2a075616aea630c73257c3d63c2e869815', 'mode': 420, 'sha256': 'bc30b2f314a6ffa1a6b41975334ad748f8ef52f13d69c45c93436a1e200b8209'}), 'scripts/public_current_member_compiler.py': (None, {'bytes': 40056, 'git_blob': '23e4bf646c393feab412b8805948e611ee41b95b', 'mode': 420, 'sha256': 'af33c9452ff0887f565d19b2b48b6351e2e59640e7d101c435f0ce565d9ce292'}), 'scripts/public_hia_service_compiler.py': ({'bytes': 36864, 'git_blob': 'eedc53b12e26b7347d55937b7eaf3b096fd6351a', 'mode': 420, 'sha256': 'ff582dd9706cd901c57ee7694a82bf9684d29b8ee1a85a9005c05df35348f8e0'}, {'bytes': 38741, 'git_blob': '5bc185cd7945fca9fbd80c6149640ef6e5881679', 'mode': 420, 'sha256': '31f9df0a2f16f471070617b909f91793653dfa7d3512c5b5508088f0b84e3971'}), 'scripts/public_hia_service_g3.py': ({'bytes': 60375, 'git_blob': '204d2c91220d9b1d914caa1f1151cdf6a30d56a8', 'mode': 420, 'sha256': '41b11eb33ec6f1219425a2e48227b05cceed27b031f1a00262a031a0efdce411'}, {'bytes': 65086, 'git_blob': '14999c5e677827e23dd18741ecdaef90f5a0ec3c', 'mode': 420, 'sha256': 'fb8f6ec45fed15e2e46b66bfd140a65b881cd2b1d532f108153c28a91c536e4f'}), 'scripts/service_current_g3/current_consumer_admission.py': ({'bytes': 64379, 'git_blob': '918b0b9c2586872e85b19027e12eb9b365292b37', 'mode': 420, 'sha256': '6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd'}, {'bytes': 81608, 'git_blob': 'e1f268721c6a97b32d175b65c4dddf369af538ba', 'mode': 420, 'sha256': '2b80967736cf8f33433e36754840382d1b317d1a8fd09bdb9801475e8c948591'})}
    field_changes = {'added_source_count': (486, 504), 'changed_bound_paths': (['authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'scripts/public_hia_service_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/public_nine_build.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py', 'tests/test_hia_current_service_helper_g3.py'], ['authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_member_compiler.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'scripts/public_hia_service_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/public_nine_build.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py', 'tests/test_hia_current_service_helper_g3.py']), 'current_source_count': (3841, 3860), 'source_file_count': (508, 527)}
    predecessor = copy.deepcopy(current)
    for name, (before, after) in changes.items():
        testcase.assertIn(name, current["files"])
        testcase.assertEqual(current["files"][name], after)
        if before is None:
            del predecessor["files"][name]
        else:
            predecessor["files"][name] = before
    for name, (before, after) in field_changes.items():
        testcase.assertEqual(current[name], after)
        predecessor[name] = before
    predecessor_raw = encode(predecessor)
    predecessor_source = declaration(source, "INPUTS_PIN",
        "INPUTS_PIN = " + repr(identity(reviewed_inputs)),
        "INPUTS_PIN = " + repr(identity(predecessor_raw)))
    declarations = {'CHANGED': ("CHANGED = ('authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'scripts/public_hia_service_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/public_nine_build.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py', 'tests/test_hia_current_service_helper_g3.py')", "CHANGED = ('authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_member_compiler.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'scripts/public_hia_service_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/public_nine_build.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py', 'tests/test_hia_current_service_helper_g3.py')"), 'EXTRA_RETAINED': ("EXTRA_RETAINED = ('authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'scripts/public_hia_service_g3.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py')", "EXTRA_RETAINED = ('authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'scripts/public_current_member_compiler.py', 'scripts/public_hia_service_g3.py', 'scripts/service_current_g3/current_consumer_admission.py', 'scripts/service_current_g3/run_current_consumer.py', 'scripts/service_current_g3/run_current_source_slot_bridge.py')")}
    for name, (before, after) in declarations.items():
        predecessor_source = declaration(predecessor_source, name, after, before)

    # The original b5ef validators check the actual selected profile bytes,
    # its sole Core literal, all three diagnostics records, and the full
    # canonical input document. Neither lineage is accepted from a new hash.
    normalized_source, normalized_inputs = inverse_active_core_selection(
        predecessor_source, testcase, predecessor_raw, profile_source)
    normalized_source, normalized_inputs = inverse_worker_diagnostics_merge(
        normalized_source, testcase, normalized_inputs)
    testcase.assertEqual(identity(normalized_source.encode()), {'bytes': 52336, 'sha256': '0e207cb2f4a249a0882473150601e098e3da8ce6bd6d20b985af8dc609eabedc'})
    testcase.assertEqual(identity(normalized_inputs), {'bytes': 144554, 'sha256': 'f96c4412046daf5c5754672cacf5e6f85368ef06ee5147a73270eb13e70b1f98'})

    # Restore the other complete preimage, then run all five unchanged main
    # inverse helpers through their original intermediate byte pins.
    main_view = copy.deepcopy(current)
    original_worker_rows = {'authoring/worker_terminal_failure_v1/kernel_denial_index.py': {'bytes': 12595, 'git_blob': '438b6ddefd8f6282785d90a74d5ea9fd8888963a', 'mode': 420, 'sha256': '41bf4ce72047b7cecf088c68d00e2daa5b19f8594cf9a55930f4b32faaacd407'}, 'authoring/worker_terminal_failure_v1/kernel_denial_index_tests.py': {'bytes': 16634, 'git_blob': '3ae778ba951170ac3d6b4bd5d8a591ac23433aab', 'mode': 420, 'sha256': '28ac223bb9b76d54f7f4a7cf4239c41a23b49c9bd7a2502e8f73d49498422566'}, 'authoring/worker_terminal_failure_v1/source_profiles.py': {'bytes': 3411, 'git_blob': '5729a28d9ff32508ba0acf83d061c288fa379d67', 'mode': 420, 'sha256': 'd318d7ff469184b49584e86a48e54b0c640d9e033c3f6c20ab8b3e65ece21f68'}}
    for name, value in original_worker_rows.items():
        main_view["files"][name] = value
    main_raw = encode(main_view)
    testcase.assertEqual(identity(main_raw), {'bytes': 149737, 'sha256': 'ba33af3c91679ff3efbfe62fda638c31a2c8df9cde54b66d864825f33753b9f3'})
    main_source = declaration(source, "INPUTS_PIN",
        "INPUTS_PIN = " + repr(identity(reviewed_inputs)),
        "INPUTS_PIN = " + repr(identity(main_raw)))
    testcase.assertEqual(identity(main_source.encode()), {'bytes': 52426, 'sha256': '82f4c038369af8e2eb630a261f1e4814fb68bdcb93e686f03d8d8f327d940775'})
    restored_source, restored_inputs = inverse_source_byte_author(main_source, testcase, main_raw)
    restored_source, restored_inputs = inverse_complete_read_author(restored_source, testcase, restored_inputs)
    testcase.assertEqual((restored_source, restored_inputs), (normalized_source, normalized_inputs))
    return predecessor_source, predecessor_raw


def inverse_active_core_selection(source, testcase, reviewed_inputs, profile_source):
    """Restore the exact C7 inputs before replaying the retained author inverses."""
    testcase.assertIs(type(reviewed_inputs), bytes)
    testcase.assertIs(type(profile_source), bytes)
    identity = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    encode = lambda document: (json.dumps(document, sort_keys=True, indent=2) + "\n").encode()
    original_inputs_pin = {'bytes': 144554, 'sha256': '4a366d915bf111d983be0a61a9322d84be7fbaa1d8def061679bd15fa89f31bf'}
    original_profile = {'bytes': 3411, 'git_blob': '613428cdbb22db0d22484905e0ec28a7ed733ade', 'mode': 420, 'sha256': '91f60d15e74e7607ecddce58d530ce8de5d7186a6bade0461625406122d3a7f6'}
    value = json.loads(reviewed_inputs)
    testcase.assertEqual(encode(value), reviewed_inputs)
    profile = profile_source.decode("ascii")
    declarations = [node for node in ast.parse(profile).body if isinstance(node, ast.Assign)
                    and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                    and node.targets[0].id == "SOURCE_PROFILES"]
    testcase.assertEqual(len(declarations), 1)
    testcase.assertIsInstance(declarations[0].value, ast.Dict)
    selections = [entry for key, entry in zip(declarations[0].value.keys, declarations[0].value.values)
                  if isinstance(key, ast.Name) and key.id == "CURRENT"]
    testcase.assertEqual(len(selections), 1)
    testcase.assertIsInstance(selections[0], ast.Dict)
    cores = [entry for key, entry in zip(selections[0].keys, selections[0].values)
             if isinstance(key, ast.Constant) and key.value == "core"]
    testcase.assertEqual(len(cores), 1)
    selected = cores[0]
    testcase.assertIsInstance(selected, ast.Constant)
    testcase.assertIs(type(selected.value), str)
    testcase.assertEqual(len(selected.value), 40)
    testcase.assertTrue(all(char in "0123456789abcdef" for char in selected.value))
    testcase.assertEqual(selected.lineno, selected.end_lineno)
    testcase.assertEqual(ast.get_source_segment(profile, selected), '"' + selected.value + '"')
    lines = profile.splitlines(keepends=True)
    offset = sum(len(line) for line in lines[:selected.lineno - 1]) + selected.col_offset
    end = offset + selected.end_col_offset - selected.col_offset
    restored_profile = (profile[:offset] + '"0605017aae16820ec4dbb1a948b3d87914a5bd5f"' + profile[end:]).encode()
    testcase.assertEqual(identity(restored_profile), {key: original_profile[key] for key in ("bytes", "sha256")})
    git_blob = lambda raw: hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    testcase.assertEqual(git_blob(restored_profile), original_profile["git_blob"])
    name = "authoring/worker_terminal_failure_v1/source_profiles.py"
    testcase.assertEqual(value["files"][name], {**identity(profile_source), "git_blob": git_blob(profile_source), "mode": 0o644})
    value["files"][name] = original_profile
    restored_inputs = encode(value)
    testcase.assertEqual(identity(restored_inputs), original_inputs_pin)
    declarations = []
    for node in ast.parse(source).body:
        targets = node.targets if isinstance(node, ast.Assign) else (
            [node.target] if isinstance(node, (ast.AnnAssign, ast.AugAssign)) else [])
        if any(isinstance(target, ast.Name) and target.id == "INPUTS_PIN" for target in targets):
            declarations.append(node)
    testcase.assertEqual(len(declarations), 1)
    testcase.assertIsInstance(declarations[0], ast.Assign)
    current = "INPUTS_PIN = " + repr(identity(reviewed_inputs))
    testcase.assertEqual(ast.get_source_segment(source, declarations[0]), current)
    testcase.assertEqual(source.count(current), 1)
    return source.replace(current, "INPUTS_PIN = " + repr(original_inputs_pin), 1), restored_inputs


def inverse_worker_diagnostics_merge(source, testcase, reviewed_inputs):
    """Reverse only the three exact retained R4 worker-diagnostic inputs."""
    testcase.assertIs(type(reviewed_inputs), bytes)
    identity = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    current_pin = {'bytes': 144554, 'sha256': '4a366d915bf111d983be0a61a9322d84be7fbaa1d8def061679bd15fa89f31bf'}
    prior_pin = {'bytes': 144554, 'sha256': 'f96c4412046daf5c5754672cacf5e6f85368ef06ee5147a73270eb13e70b1f98'}
    testcase.assertEqual(identity(reviewed_inputs), current_pin)
    value = json.loads(reviewed_inputs)
    encode = lambda document: (json.dumps(document, sort_keys=True, indent=2) + "\n").encode()
    testcase.assertEqual(encode(value), reviewed_inputs)
    changes = {'authoring/worker_terminal_failure_v1/kernel_denial_index.py': ({'bytes': 12595, 'git_blob': '438b6ddefd8f6282785d90a74d5ea9fd8888963a', 'mode': 420, 'sha256': '41bf4ce72047b7cecf088c68d00e2daa5b19f8594cf9a55930f4b32faaacd407'}, {'bytes': 13636, 'git_blob': 'fe6480d1ff6f1bb935338a6f2384f20df0bcace7', 'mode': 420, 'sha256': '01c443397f8faf7599e4382e77bab98b5ab9cee6319c6f2403a6553f114a31bb'}), 'authoring/worker_terminal_failure_v1/kernel_denial_index_tests.py': ({'bytes': 16634, 'git_blob': '3ae778ba951170ac3d6b4bd5d8a591ac23433aab', 'mode': 420, 'sha256': '28ac223bb9b76d54f7f4a7cf4239c41a23b49c9bd7a2502e8f73d49498422566'}, {'bytes': 19348, 'git_blob': '06e2e050524e5a3a8b35a8f18bcdd1a7e6c08cbe', 'mode': 420, 'sha256': '65739f73a0a84a390e554b33d5972188b0efdfaf8737e16d97d9becbc4b66c25'}), 'authoring/worker_terminal_failure_v1/source_profiles.py': ({'bytes': 3411, 'git_blob': '5729a28d9ff32508ba0acf83d061c288fa379d67', 'mode': 420, 'sha256': 'd318d7ff469184b49584e86a48e54b0c640d9e033c3f6c20ab8b3e65ece21f68'}, {'bytes': 3411, 'git_blob': '613428cdbb22db0d22484905e0ec28a7ed733ade', 'mode': 420, 'sha256': '91f60d15e74e7607ecddce58d530ce8de5d7186a6bade0461625406122d3a7f6'})}
    for name, (before, after) in changes.items():
        testcase.assertEqual(value["files"][name], after)
        value["files"][name] = before
    restored_inputs = encode(value)
    testcase.assertEqual(identity(restored_inputs), prior_pin)
    declarations = []
    for node in ast.parse(source).body:
        targets = node.targets if isinstance(node, ast.Assign) else (
            [node.target] if isinstance(node, (ast.AnnAssign, ast.AugAssign)) else [])
        if any(isinstance(target, ast.Name) and target.id == "INPUTS_PIN" for target in targets):
            declarations.append(node)
    testcase.assertEqual(len(declarations), 1)
    testcase.assertIsInstance(declarations[0], ast.Assign)
    current = "INPUTS_PIN = " + repr(current_pin)
    testcase.assertEqual(ast.get_source_segment(source, declarations[0]), current)
    testcase.assertEqual(source.count(current), 1)
    return source.replace(current, "INPUTS_PIN = " + repr(prior_pin), 1), restored_inputs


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


# The reviewed current README scope is an exact, reversible source extension.
README_AUTHOR_EDITS = (('README = "native/README.md"\n', 'README = "native/README.md"\n\n# Retain the reviewed main documentation when the registry writer replays its frozen input.\nREADME_CURRENT_SCOPE_CHANGES = (\n    ("This directory holds the current HIA implementations, ABI contracts and\\nreproducible qualification inputs. The production target has **136 MCP\\nhandlers**; no production handler is declared replaced. `whole_runtime_replaced`,\\n`production_activated` and `old_stack_removal_qualified` remain **false**.",\n     "This directory holds the current HIA implementations, ABI contracts and\\nreproducible qualification inputs. The retained migration target has **136 MCP\\nhandlers**; this is not today\'s production declaration count. No production\\nhandler is declared replaced. `whole_runtime_replaced`, `production_activated`\\nand `old_stack_removal_qualified` remain **false**."),\n    ("| Production target (`main` snapshot) | `d3d75c30719db966b004756f610007a7c723729e` |",\n     "| Retained migration target (`migration_target.json`) | `0d6496483b0119bc8a55ee08779ac4e4d4ec0366` |"),\n    ("<!-- BEGIN CURRENT HIA SOURCE REGISTRATION -->",\n     "### Frozen registration and current production declarations\\n\\nThe generated block below describes the retained 136-name declaration input\\nin `hia/tests/hia_native/catalog_policy_ci/source/catalog-input.json`, which matches\\nthe tool inventory in `hia/native/migration_target.json`. Its 39 registered and 97\\nunregistered routes are snapshot counts, not today\'s production denominator.\\nAt Runtime `89d4996c01cbdeabc8ba0b9fc84b53517b792712`, `src/mcp/server.rs`\\ndeclares 138 handlers: 39 are registered by that native subset and 99 are\\nunregistered. `hia_slot_status` and `process_retire_unobserved` are outside the\\nretained declaration input. These are source counts, not an installed tool\\nlisting or a production replacement qualification.\\n\\nFor the current checkout, run from the repository root:\\n\\n```sh\\npython3 -B scripts/check_hia_rewrite_coverage.py\\npython3 -B scripts/check_hia_rewrite_coverage.py --require-source-complete\\n```\\n\\nThe second command returns 2 while current source registration is incomplete.\\nThe compact registration gate below still checks its original frozen domain;\\nits recorded declarations, qualification flags and evidence remain unchanged.\\n\\n<!-- BEGIN CURRENT HIA SOURCE REGISTRATION -->"),\n)\n'), ('    documentation = documentation_publication(api, capture, old[README]).decode()\n', '    documentation, _ = replace(old[README], README_CURRENT_SCOPE_CHANGES)\n    require(documentation == documentation_publication(api, capture, old[README]),\n            "current and main documentation publications differ")\n    documentation = documentation.decode("utf-8")\n'))


def inverse_readme_author(source, testcase):
    tree = ast.parse(source)
    references = [node for node in ast.walk(tree)
                  if isinstance(node, ast.Name)
                  and node.id == "README_CURRENT_SCOPE_CHANGES"]
    testcase.assertEqual(len(references), 2)
    testcase.assertEqual(sum(isinstance(node.ctx, ast.Store) for node in references), 1)
    testcase.assertEqual(sum(isinstance(node.ctx, ast.Load) for node in references), 1)
    declaration = README_AUTHOR_EDITS[0][1]
    assignment = declaration[declaration.index("README_CURRENT_SCOPE_CHANGES = "):]
    expected, = ast.parse(assignment).body
    definitions = [node for node in tree.body if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name)
                           and target.id == "README_CURRENT_SCOPE_CHANGES"
                           for target in node.targets)]
    testcase.assertEqual(len(definitions), 1)
    testcase.assertEqual(ast.dump(definitions[0], include_attributes=False),
                         ast.dump(expected, include_attributes=False))
    for before, after in reversed(README_AUTHOR_EDITS):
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
        admitted_documentation = current
        current = inverse_readme_author(current, self)
        declaration = README_AUTHOR_EDITS[0][1]
        original_declaration = README_AUTHOR_EDITS[0][0]
        original_assignment = README_AUTHOR_EDITS[1][0]
        assignment = README_AUTHOR_EDITS[1][1]
        changes = ast.literal_eval(ast.parse(
            declaration[declaration.index("README_CURRENT_SCOPE_CHANGES = "):]).body[0].value)
        self.assertEqual(len(changes), 3)
        for index, (old_text, new_text) in enumerate(changes):
            for side, original_text in (("predecessor", old_text), ("current", new_text)):
                literal = json.dumps(original_text)
                self.assertEqual(declaration.count(literal), 1)
                altered_declaration = declaration.replace(
                    literal, json.dumps(original_text + " unreviewed drift"), 1)
                mutated = admitted_documentation.replace(declaration, altered_declaration, 1)
                with self.subTest(readme_pair=index, side=side):
                    with self.assertRaises((AssertionError, ValueError, SyntaxError)):
                        inverse_readme_author(mutated, self)
        mutations = {
            "missing declaration": admitted_documentation.replace(
                declaration, original_declaration, 1),
            "duplicate declaration": admitted_documentation.replace(
                declaration, declaration + declaration, 1),
            "reordered replacements": admitted_documentation.replace(
                declaration, original_declaration
                + "README_CURRENT_SCOPE_CHANGES = " + repr(tuple(reversed(changes))) + "\n", 1),
            "missing replacement": admitted_documentation.replace(
                declaration, original_declaration
                + "README_CURRENT_SCOPE_CHANGES = " + repr(changes[:-1]) + "\n", 1),
            "duplicate replacement": admitted_documentation.replace(
                declaration, original_declaration
                + "README_CURRENT_SCOPE_CHANGES = " + repr(changes + changes[-1:]) + "\n", 1),
            "unreviewed reference": admitted_documentation.replace(
                declaration, declaration + "_unreviewed = README_CURRENT_SCOPE_CHANGES\n", 1),
            "skipped complete replacement": admitted_documentation.replace(
                assignment, original_assignment, 1),
            "different decode": admitted_documentation.replace(
                assignment, assignment.replace('decode("utf-8")', 'decode("ascii")'), 1),
        }
        for name, mutated in mutations.items():
            with self.subTest(readme_author_mutation=name):
                self.assertNotEqual(mutated, admitted_documentation)
                with self.assertRaises((AssertionError, ValueError, SyntaxError)):
                    inverse_readme_author(mutated, self)
        selected_inputs = (self.source / self.author.INPUTS).read_bytes()
        selected_profile = (self.source / "authoring/worker_terminal_failure_v1/source_profiles.py").read_bytes()
        admitted_main_author, admitted_main_inputs = current, selected_inputs
        current, selected_inputs = inverse_main_0625_author(
            current, self, selected_inputs, selected_profile)
        self.assertEqual((current, selected_inputs), inverse_main_0625_author(
            admitted_main_author, self, admitted_main_inputs, selected_profile))
        for altered in (admitted_main_author + "\nINPUTS_PIN = {}\n",
                        admitted_main_author.replace("def inputs(", "def unreviewed_inputs(", 1)):
            with self.subTest(main_author_inverse=hashlib.sha256(altered.encode()).hexdigest()):
                with self.assertRaises((AssertionError, ValueError, SyntaxError)):
                    inverse_main_0625_author(altered, self, admitted_main_inputs, selected_profile)
        for altered in (admitted_main_inputs + b"\n", selected_inputs):
            with self.subTest(main_input_inverse=hashlib.sha256(altered).hexdigest()):
                with self.assertRaises((AssertionError, ValueError, SyntaxError)):
                    inverse_main_0625_author(admitted_main_author, self, altered, selected_profile)
        selected_author = current
        current, merged_inputs = inverse_active_core_selection(
            selected_author, self, selected_inputs, selected_profile)
        self.assertEqual((current, merged_inputs), inverse_active_core_selection(
            selected_author, self, selected_inputs, selected_profile))
        for profile in (selected_profile + b"\n", selected_profile.replace(
                b'"terminal_profile": "same-boot-native-terminal-development-v2"',
                b'"terminal_profile": "unreviewed-profile"', 1)):
            with self.subTest(core_profile=hashlib.sha256(profile).hexdigest()):
                with self.assertRaises((AssertionError, ValueError, SyntaxError)):
                    inverse_active_core_selection(selected_author, self, selected_inputs, profile)
        for altered in (selected_author.replace("INPUTS_PIN = ", "INPUTS_PIN = {} # ", 1),
                        selected_author + "\nINPUTS_PIN = {}\n"):
            with self.subTest(core_author_inverse=altered[-120:]):
                with self.assertRaises((AssertionError, ValueError, SyntaxError)):
                    inverse_active_core_selection(altered, self, selected_inputs, selected_profile)
        altered_inputs = json.loads(selected_inputs)
        mutations = [selected_inputs + b"\n"]
        profile_name = "authoring/worker_terminal_failure_v1/source_profiles.py"
        for key in ("bytes", "git_blob", "mode", "sha256"):
            changed = copy.deepcopy(altered_inputs)
            changed["files"][profile_name][key] = None
            mutations.append((json.dumps(changed, sort_keys=True, indent=2) + "\n").encode())
        changed = copy.deepcopy(altered_inputs)
        changed["files"]["unreviewed/core-projection.py"] = dict(changed["files"][profile_name])
        mutations.append((json.dumps(changed, sort_keys=True, indent=2) + "\n").encode())
        for changed in mutations:
            with self.subTest(core_input_inverse=hashlib.sha256(changed).hexdigest()):
                with self.assertRaises((AssertionError, ValueError, SyntaxError)):
                    inverse_active_core_selection(selected_author, self, changed, selected_profile)
        admitted_merge = current
        current, reviewed_inputs = inverse_worker_diagnostics_merge(current, self, merged_inputs)
        self.assertEqual((current, reviewed_inputs),
                         inverse_worker_diagnostics_merge(admitted_merge, self, merged_inputs))
        for changed in (admitted_merge.replace("INPUTS_PIN = ", "INPUTS_PIN = {} # ", 1),
                        admitted_merge + "\nINPUTS_PIN = {}\n"):
            with self.subTest(worker_source_inverse=changed[-120:]):
                with self.assertRaises((AssertionError, ValueError, SyntaxError)):
                    inverse_worker_diagnostics_merge(changed, self, merged_inputs)
        changed_inputs = json.loads(merged_inputs)
        mutations = [merged_inputs + b"\n", reviewed_inputs]
        for name in ('authoring/worker_terminal_failure_v1/kernel_denial_index.py', 'authoring/worker_terminal_failure_v1/kernel_denial_index_tests.py', 'authoring/worker_terminal_failure_v1/source_profiles.py'):
            for key in ("bytes", "git_blob", "mode", "sha256"):
                changed = copy.deepcopy(changed_inputs)
                changed["files"][name][key] = None
                mutations.append((json.dumps(changed, sort_keys=True, indent=2) + "\n").encode())
            changed = copy.deepcopy(changed_inputs)
            del changed["files"][name]
            mutations.append((json.dumps(changed, sort_keys=True, indent=2) + "\n").encode())
        changed = copy.deepcopy(changed_inputs)
        changed["files"]["unreviewed/worker.py"] = dict(next(iter(changed["files"].values())))
        mutations.append((json.dumps(changed, sort_keys=True, indent=2) + "\n").encode())
        for changed in mutations:
            with self.subTest(worker_input_inverse=hashlib.sha256(changed).hexdigest()):
                with self.assertRaises((AssertionError, ValueError, SyntaxError)):
                    inverse_worker_diagnostics_merge(admitted_merge, self, changed)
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--historical-fixture", required=True, type=Path,
                        help="explicit task-private MANIFEST.json from the fixed 8dadd Git source")
    HISTORICAL_FIXTURE = parser.parse_args().historical_fixture
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CurrentServiceSourceControls)
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    complete = expected == 18 and result.testsRun == expected
    clean = not (result.errors or result.failures or result.skipped
                 or result.expectedFailures or result.unexpectedSuccesses)
    raise SystemExit(0 if complete and clean and result.wasSuccessful() else 1)
