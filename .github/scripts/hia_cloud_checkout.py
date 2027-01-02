#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read the exact Git inputs acquired before the original three source owners.

The workflow performs normal Git transport. This reader never fetches, writes
objects, edits shallow markers, or changes refs. The unchanged owners still do
their complete source bookends and run the original ancestry author.
"""
from __future__ import annotations
import argparse, ast, base64, hashlib, json, os, re, stat, subprocess, time
from pathlib import Path

PROFILE = "runtime-five-parent-three-historical-commits.v1"
CONFIG = json.loads("{\"factory\":{\"CORE\":\"43f93b153cf2342e11b0e041eac1078a9b9d2107\",\"CORE_TREE\":\"54ff8596c8e6d1920bb710c76d644c3f48133bd4\",\"OLD_CORE\":\"bc2d5b987a10075e98cf156ad229f16d6574cf72\",\"BRANCH\":\"codex/hia-runtime-exact-checkout-core43-a79e-r1\"},\"prefix_order\":[\"bcb9aa7b5aacc21d4a14269ec0b72527fb33fa09\",\"f45f143ea017cc436d45888057a849bf53693c0d\",\"aa7c519d3c6e2b74710ce871e026a0b2047abda1\"],\"historical_order\":[\"db57d18fba2ea3b3cee3cc5a97ab5467a6d32d2f\",\"cfc3efb85d459b3f10464d5a12ea23b17c3f4140\",\"aee6d010728ff90bca162b042bac357a3e1e6d80\"],\"fixed_commits\":{\"bcb9aa7b5aacc21d4a14269ec0b72527fb33fa09\":{\"oid\":\"bcb9aa7b5aacc21d4a14269ec0b72527fb33fa09\",\"bytes\":985,\"sha256\":\"38c30298b7e7500ee272f874b3c8961524998a5248326e545937658400b4dcfd\",\"tree\":\"44bf58cebda544067057f2fdb5006edbc71f3eca\",\"parents\":[\"f45f143ea017cc436d45888057a849bf53693c0d\"]},\"f45f143ea017cc436d45888057a849bf53693c0d\":{\"oid\":\"f45f143ea017cc436d45888057a849bf53693c0d\",\"bytes\":793,\"sha256\":\"96e0f4b336685c68c0d2de6741ceca59c7f18f1398798a58ca405eb98b8a871c\",\"tree\":\"9606016c8bb464dc64289a3a656adc4261de0f32\",\"parents\":[\"aa7c519d3c6e2b74710ce871e026a0b2047abda1\"]},\"aa7c519d3c6e2b74710ce871e026a0b2047abda1\":{\"oid\":\"aa7c519d3c6e2b74710ce871e026a0b2047abda1\",\"bytes\":776,\"sha256\":\"8e4b83b191ce56dcf944247cc96acdab9a70485eb49a531183aed4e2caba56ff\",\"tree\":\"c64b6ba608d7fafd2bf88f9bec7d089887576049\",\"parents\":[\"1a4042f96738e68e81dc5660375148b85f10771d\"]},\"db57d18fba2ea3b3cee3cc5a97ab5467a6d32d2f\":{\"oid\":\"db57d18fba2ea3b3cee3cc5a97ab5467a6d32d2f\",\"bytes\":1148,\"sha256\":\"5f9b4b6a80697d58df8047428ec57ae72038b9a15eb46d075bc43a531296dfd8\",\"tree\":\"824f47f15aaee9ebba5dbaea51cb1bfe33318734\",\"parents\":[\"910d94e0dadfadb4b00a41984e6a3345dd9a9c97\"]},\"cfc3efb85d459b3f10464d5a12ea23b17c3f4140\":{\"oid\":\"cfc3efb85d459b3f10464d5a12ea23b17c3f4140\",\"bytes\":1360,\"sha256\":\"4836ee26326aee5b0236696a1a83eaa570e979a1239ddcdcf868b4adab7abd25\",\"tree\":\"ed8d15ddf808c97881d30df0562e6d0a72da5f67\",\"parents\":[\"4f641fc4a317081895c79adb6d0e6afcddb9ea0a\"]},\"aee6d010728ff90bca162b042bac357a3e1e6d80\":{\"oid\":\"aee6d010728ff90bca162b042bac357a3e1e6d80\",\"bytes\":567,\"sha256\":\"317f051f3bd971bc37e6c89da97fef853f3671a8d1fd72a98ebbd81581c04277\",\"tree\":\"04642f979549af3774a5a411c04cbe136b3d3ebe\",\"parents\":[\"3befa882ddebc073920c183618e24e3dcc415e97\"]}},\"files\":[{\"commit\":\"db57d18fba2ea3b3cee3cc5a97ab5467a6d32d2f\",\"path\":\".github/scripts/hia_cloud_source_pair.py\",\"bytes\":54438,\"sha256\":\"88865fe02507d765b66f1e8076f9edef758b5ce5eb2261bd5349ad644820a1cf\",\"git_blob\":\"b424929c1b3064c1813dd1ec1193807a76a15d97\"},{\"commit\":\"cfc3efb85d459b3f10464d5a12ea23b17c3f4140\",\"path\":\"tests/hia_arm64_subject_export.py\",\"bytes\":114422,\"sha256\":\"84679ee86355d1d0706c9eede3f8be49dfc5b7d42c741900fd907222c42f1a2e\",\"git_blob\":\"7ac1cf4b0d2a9118ade8cf45f39931422ae0cac6\"},{\"commit\":\"aee6d010728ff90bca162b042bac357a3e1e6d80\",\"path\":\".github/scripts/hia_cloud_source_pair.py\",\"bytes\":54411,\"sha256\":\"da3d99f6ea2704dda18b1846266c85fdec74de451cdbe0c7718f2783d87564be\",\"git_blob\":\"df9523977bd82d6e90cca13b58ffcf8d1029464d\"},{\"commit\":\"aee6d010728ff90bca162b042bac357a3e1e6d80\",\"path\":\"tests/hia_arm64_subject_export.py\",\"bytes\":116664,\"sha256\":\"ee6370cfa82c8394b62bf7a620c6fb2ed946d94722b2155c2fd78575b1bed384\",\"git_blob\":\"d57b2634fccb554db35361461cc5d3d35c075cb3\"},{\"commit\":\"aee6d010728ff90bca162b042bac357a3e1e6d80\",\"path\":\"tests/hia_arm64_github_qualification.py\",\"bytes\":51976,\"sha256\":\"361fa364690fc82354a2160f1a12eef2f618346b822843ac1f07778a6335488d\",\"git_blob\":\"4522d105cde3c32794a908f43f87ec5825dc7b9a\"}],\"capsule_anchor\":\"1a4042f96738e68e81dc5660375148b85f10771d\",\"capsule_pin\":{\"bytes\":226331,\"sha256\":\"e44fd229b11baf87398fc372833cb13f3bf54ab6572c9b28ef2a9a58eb124398\",\"git_blob\":\"27efe30ffd20f8bb150db7d8a753dd417e276f8b\"},\"workflow_pin\":{\"bytes\":8304,\"sha256\":\"bd860a158986c1c6c930eeaec7e1b2fe12f803aa5ab1d8d2a5072c77a4e3367f\",\"git_blob\":\"e1a77389e8706928e14b55d6d7d57461f3527b24\"}}")

LEGACY_PROFILE = PROFILE
LEGACY_CONFIG = CONFIG
MERGE_PROFILE = "runtime-merge-ten-prefix-three-historical-commits.v1"
PROFILE = MERGE_PROFILE
CONFIG = json.loads('{"factory":{"CORE":"2135f4db66a556ada97772935cb3075f4bfb8227","CORE_TREE":"e1f7449b8b458d88412c97a2b0d1f4129397ff42","OLD_CORE":"43f93b153cf2342e11b0e041eac1078a9b9d2107","BRANCH":"codex/hia-runtime-main0445-scheduler-a79e-r1"},"prefix_order":["b5ef09d2ce8d73d14fdb6d1fb3fc1bcd8424293b","ffcb70b875efc203fd1bbcb6e7b18950c98583c7","4875b2c97140f4762d3c02b24c19e52dfd374ef3","0445f8a66ccfb0612674092d86076587739156a1","36c55cb9092473eef5ebecd9b2eca7b02cceea27","0625f5ce50d15d9442e49bd4a8ef78227c1c9793","b718ae768519f9e02fa16c65e9174d4e3141a8e6","56bb94b318e343605c54b333685af245fb81ef29"],"historical_order":["db57d18fba2ea3b3cee3cc5a97ab5467a6d32d2f","cfc3efb85d459b3f10464d5a12ea23b17c3f4140","aee6d010728ff90bca162b042bac357a3e1e6d80"],"fixed_commits":{"b5ef09d2ce8d73d14fdb6d1fb3fc1bcd8424293b":{"oid":"b5ef09d2ce8d73d14fdb6d1fb3fc1bcd8424293b","tree":"4bb55b6fd915395247ab14ab4fb01ada6c7f32cf","parents":["ffcb70b875efc203fd1bbcb6e7b18950c98583c7"],"bytes":334,"sha256":"2b19365771a4dcaf01168febf47ff0dec491d41e721b4cf0788d7c32d316c6d0"},"ffcb70b875efc203fd1bbcb6e7b18950c98583c7":{"oid":"ffcb70b875efc203fd1bbcb6e7b18950c98583c7","tree":"bd327425c37117b5d82499d33693509d0002e745","parents":["4875b2c97140f4762d3c02b24c19e52dfd374ef3"],"bytes":1125,"sha256":"3ae9bfdeb06db4464dfbde27b089556795fb8a04826f5d13b21cff2146350d85"},"4875b2c97140f4762d3c02b24c19e52dfd374ef3":{"oid":"4875b2c97140f4762d3c02b24c19e52dfd374ef3","tree":"122538076f6fe60e7dfe73e1362324025b29792d","parents":["bcb9aa7b5aacc21d4a14269ec0b72527fb33fa09"],"bytes":1204,"sha256":"aa38eb52111770b4fd4354a435740b2b396f236566a0faf53fe86603e394d486"},"0445f8a66ccfb0612674092d86076587739156a1":{"oid":"0445f8a66ccfb0612674092d86076587739156a1","tree":"de363cab580d6115b9029d2b867228d62da032f5","parents":["36c55cb9092473eef5ebecd9b2eca7b02cceea27","0625f5ce50d15d9442e49bd4a8ef78227c1c9793"],"bytes":945,"sha256":"a8d6c0fed7c5f2f619749d71aa4bd48713079857c2465e5d4dbdb6c1162cc5b5"},"36c55cb9092473eef5ebecd9b2eca7b02cceea27":{"oid":"36c55cb9092473eef5ebecd9b2eca7b02cceea27","tree":"07201dd081a8466a7f99a0bc2f99ddfaf4124096","parents":["b718ae768519f9e02fa16c65e9174d4e3141a8e6"],"bytes":1267,"sha256":"ae56d2bcf015a591d442a10516152c3d6e081a972fffd8ce0a8de71de9cf4819"},"0625f5ce50d15d9442e49bd4a8ef78227c1c9793":{"oid":"0625f5ce50d15d9442e49bd4a8ef78227c1c9793","tree":"aca92add3f56338b8a534320d739b32fe50e0720","parents":["56bb94b318e343605c54b333685af245fb81ef29"],"bytes":322,"sha256":"3063e59d2e9f4f978c77018e7ad7f0d87a9164c3a0849d0aadfc10ccd50a45d8"},"b718ae768519f9e02fa16c65e9174d4e3141a8e6":{"oid":"b718ae768519f9e02fa16c65e9174d4e3141a8e6","tree":"bfce2d2d18ab20573bab8f46d6059b1333685ce1","parents":["07017c8578e863e016431debe4cc2fb9c3916233"],"bytes":821,"sha256":"7539eeea9630fbe545e4726fee36203d02d5e5ca14c5e79f85de506ad7f9f446"},"56bb94b318e343605c54b333685af245fb81ef29":{"oid":"56bb94b318e343605c54b333685af245fb81ef29","tree":"75bc594695c0483c9e0d46ca8f4cddb2a26b5ca7","parents":["0210d0ffc174b9ac095d0b30fc78a9a78ac5d8c1"],"bytes":320,"sha256":"6eef5390883766175e9b0ad8769fda6d1eac9ef0733e0094f02cf495fbb4264e"},"db57d18fba2ea3b3cee3cc5a97ab5467a6d32d2f":{"oid":"db57d18fba2ea3b3cee3cc5a97ab5467a6d32d2f","bytes":1148,"sha256":"5f9b4b6a80697d58df8047428ec57ae72038b9a15eb46d075bc43a531296dfd8","tree":"824f47f15aaee9ebba5dbaea51cb1bfe33318734","parents":["910d94e0dadfadb4b00a41984e6a3345dd9a9c97"]},"cfc3efb85d459b3f10464d5a12ea23b17c3f4140":{"oid":"cfc3efb85d459b3f10464d5a12ea23b17c3f4140","bytes":1360,"sha256":"4836ee26326aee5b0236696a1a83eaa570e979a1239ddcdcf868b4adab7abd25","tree":"ed8d15ddf808c97881d30df0562e6d0a72da5f67","parents":["4f641fc4a317081895c79adb6d0e6afcddb9ea0a"]},"aee6d010728ff90bca162b042bac357a3e1e6d80":{"oid":"aee6d010728ff90bca162b042bac357a3e1e6d80","bytes":567,"sha256":"317f051f3bd971bc37e6c89da97fef853f3671a8d1fd72a98ebbd81581c04277","tree":"04642f979549af3774a5a411c04cbe136b3d3ebe","parents":["3befa882ddebc073920c183618e24e3dcc415e97"]}},"files":[{"commit":"db57d18fba2ea3b3cee3cc5a97ab5467a6d32d2f","path":".github/scripts/hia_cloud_source_pair.py","bytes":54438,"sha256":"88865fe02507d765b66f1e8076f9edef758b5ce5eb2261bd5349ad644820a1cf","git_blob":"b424929c1b3064c1813dd1ec1193807a76a15d97"},{"commit":"cfc3efb85d459b3f10464d5a12ea23b17c3f4140","path":"tests/hia_arm64_subject_export.py","bytes":114422,"sha256":"84679ee86355d1d0706c9eede3f8be49dfc5b7d42c741900fd907222c42f1a2e","git_blob":"7ac1cf4b0d2a9118ade8cf45f39931422ae0cac6"},{"commit":"aee6d010728ff90bca162b042bac357a3e1e6d80","path":".github/scripts/hia_cloud_source_pair.py","bytes":54411,"sha256":"da3d99f6ea2704dda18b1846266c85fdec74de451cdbe0c7718f2783d87564be","git_blob":"df9523977bd82d6e90cca13b58ffcf8d1029464d"},{"commit":"aee6d010728ff90bca162b042bac357a3e1e6d80","path":"tests/hia_arm64_subject_export.py","bytes":116664,"sha256":"ee6370cfa82c8394b62bf7a620c6fb2ed946d94722b2155c2fd78575b1bed384","git_blob":"d57b2634fccb554db35361461cc5d3d35c075cb3"},{"commit":"aee6d010728ff90bca162b042bac357a3e1e6d80","path":"tests/hia_arm64_github_qualification.py","bytes":51976,"sha256":"361fa364690fc82354a2160f1a12eef2f618346b822843ac1f07778a6335488d","git_blob":"4522d105cde3c32794a908f43f87ec5825dc7b9a"}],"capsule_anchor":"bcb9aa7b5aacc21d4a14269ec0b72527fb33fa09","capsule_pin":{"bytes":233873,"sha256":"26735970afeaac14f0baf824851a6a3c124a43bb59241c38d6096debc6826aae","git_blob":"3291afb5e0f2fd7cce54ea0bf204c5f0908a7746"},"workflow_pin":{"bytes":8989,"sha256":"ea6bdb5ece7aba812ad6337fa695137cfc3067d5de7d3cb71bc1296d6567a5c1","git_blob":"4e43ac2025e4534d9fc162f15b00c1780fe64c0e"},"merge_graph":{"extra_parent":"0445f8a66ccfb0612674092d86076587739156a1","parents":{"b5ef09d2ce8d73d14fdb6d1fb3fc1bcd8424293b":["ffcb70b875efc203fd1bbcb6e7b18950c98583c7"],"ffcb70b875efc203fd1bbcb6e7b18950c98583c7":["4875b2c97140f4762d3c02b24c19e52dfd374ef3"],"4875b2c97140f4762d3c02b24c19e52dfd374ef3":["bcb9aa7b5aacc21d4a14269ec0b72527fb33fa09"],"0445f8a66ccfb0612674092d86076587739156a1":["36c55cb9092473eef5ebecd9b2eca7b02cceea27","0625f5ce50d15d9442e49bd4a8ef78227c1c9793"],"36c55cb9092473eef5ebecd9b2eca7b02cceea27":["b718ae768519f9e02fa16c65e9174d4e3141a8e6"],"0625f5ce50d15d9442e49bd4a8ef78227c1c9793":["56bb94b318e343605c54b333685af245fb81ef29"],"b718ae768519f9e02fa16c65e9174d4e3141a8e6":["07017c8578e863e016431debe4cc2fb9c3916233"],"56bb94b318e343605c54b333685af245fb81ef29":["0210d0ffc174b9ac095d0b30fc78a9a78ac5d8c1"]},"shallow_prefix":["4875b2c97140f4762d3c02b24c19e52dfd374ef3","b718ae768519f9e02fa16c65e9174d4e3141a8e6","56bb94b318e343605c54b333685af245fb81ef29"]}}')
FIELDS = ("st_dev","st_ino","st_mode","st_nlink","st_uid","st_gid","st_size","st_mtime_ns","st_ctime_ns")



MERGE_CONFIG = json.loads(json.dumps(CONFIG))
REFRESH_PROFILE = 'runtime-same-core-thirteen-prefix-three-historical-commits.v1'
REFRESH_GRAPH = {'source': '9e435ebd6971759a70a109badce109fcdc6f5354', 'source_tree': '9093b89b8f50ef48fa6f57d16f24d85a0edb6522', 'source_parent': 'f8b7560efb55f11e7c12def96fc5c1722318bb7e', 'source_parent_tree': '8b5e30454d88d9cc936ffe86bca7cebf5800c809', 'retained_seed': '7f910f914b705ecca59c06ba6754e370ca280ecb', 'retained_merge': 'f17893246c05b0f85da4a2e62b7050f2213e6f9d', 'fetch_depth': 8}
REFRESH_RETAINED_COMMITS = {'7f910f914b705ecca59c06ba6754e370ca280ecb': {'oid': '7f910f914b705ecca59c06ba6754e370ca280ecb', 'tree': '4ebd43687cf5077b10d5c2f9dd1fc34252015464', 'parents': ['f17893246c05b0f85da4a2e62b7050f2213e6f9d'], 'bytes': 549, 'sha256': '9fb6f8e1450c1f060f9e005490322143de2870dda9c1d1aa2c944371060eafab'}, 'f17893246c05b0f85da4a2e62b7050f2213e6f9d': {'oid': 'f17893246c05b0f85da4a2e62b7050f2213e6f9d', 'tree': '8dec93f37166356f36c3022cf040ff3830930f15', 'parents': ['b5ef09d2ce8d73d14fdb6d1fb3fc1bcd8424293b', '0445f8a66ccfb0612674092d86076587739156a1'], 'bytes': 601, 'sha256': 'c5d37c8c30a91755f05f8aae8db290eb0ca79716c1c87da098c1a325b6f300f3'}}
REFRESH_CAPSULE_PIN = {'bytes': 236469, 'sha256': '4f300fdf40ff13d64679aeedd4e9fa1837991878da3d2077bd7e3ee458e94e47', 'git_blob': '4bc36e400e3f0259fc18faeb55afb62d0c0d8da3'}
CONFIG = json.loads('{"factory":{"CORE":"2135f4db66a556ada97772935cb3075f4bfb8227","CORE_TREE":"e1f7449b8b458d88412c97a2b0d1f4129397ff42","OLD_CORE":"43f93b153cf2342e11b0e041eac1078a9b9d2107","BRANCH":"codex/hia-runtime9e435-repair-same-core-a79e-r2"},"prefix_order":["9e435ebd6971759a70a109badce109fcdc6f5354","7f910f914b705ecca59c06ba6754e370ca280ecb","f17893246c05b0f85da4a2e62b7050f2213e6f9d","b5ef09d2ce8d73d14fdb6d1fb3fc1bcd8424293b","ffcb70b875efc203fd1bbcb6e7b18950c98583c7","4875b2c97140f4762d3c02b24c19e52dfd374ef3","0445f8a66ccfb0612674092d86076587739156a1","36c55cb9092473eef5ebecd9b2eca7b02cceea27","0625f5ce50d15d9442e49bd4a8ef78227c1c9793","b718ae768519f9e02fa16c65e9174d4e3141a8e6","56bb94b318e343605c54b333685af245fb81ef29"],"historical_order":["db57d18fba2ea3b3cee3cc5a97ab5467a6d32d2f","cfc3efb85d459b3f10464d5a12ea23b17c3f4140","aee6d010728ff90bca162b042bac357a3e1e6d80"],"fixed_commits":{"b5ef09d2ce8d73d14fdb6d1fb3fc1bcd8424293b":{"oid":"b5ef09d2ce8d73d14fdb6d1fb3fc1bcd8424293b","tree":"4bb55b6fd915395247ab14ab4fb01ada6c7f32cf","parents":["ffcb70b875efc203fd1bbcb6e7b18950c98583c7"],"bytes":334,"sha256":"2b19365771a4dcaf01168febf47ff0dec491d41e721b4cf0788d7c32d316c6d0"},"ffcb70b875efc203fd1bbcb6e7b18950c98583c7":{"oid":"ffcb70b875efc203fd1bbcb6e7b18950c98583c7","tree":"bd327425c37117b5d82499d33693509d0002e745","parents":["4875b2c97140f4762d3c02b24c19e52dfd374ef3"],"bytes":1125,"sha256":"3ae9bfdeb06db4464dfbde27b089556795fb8a04826f5d13b21cff2146350d85"},"4875b2c97140f4762d3c02b24c19e52dfd374ef3":{"oid":"4875b2c97140f4762d3c02b24c19e52dfd374ef3","tree":"122538076f6fe60e7dfe73e1362324025b29792d","parents":["bcb9aa7b5aacc21d4a14269ec0b72527fb33fa09"],"bytes":1204,"sha256":"aa38eb52111770b4fd4354a435740b2b396f236566a0faf53fe86603e394d486"},"0445f8a66ccfb0612674092d86076587739156a1":{"oid":"0445f8a66ccfb0612674092d86076587739156a1","tree":"de363cab580d6115b9029d2b867228d62da032f5","parents":["36c55cb9092473eef5ebecd9b2eca7b02cceea27","0625f5ce50d15d9442e49bd4a8ef78227c1c9793"],"bytes":945,"sha256":"a8d6c0fed7c5f2f619749d71aa4bd48713079857c2465e5d4dbdb6c1162cc5b5"},"36c55cb9092473eef5ebecd9b2eca7b02cceea27":{"oid":"36c55cb9092473eef5ebecd9b2eca7b02cceea27","tree":"07201dd081a8466a7f99a0bc2f99ddfaf4124096","parents":["b718ae768519f9e02fa16c65e9174d4e3141a8e6"],"bytes":1267,"sha256":"ae56d2bcf015a591d442a10516152c3d6e081a972fffd8ce0a8de71de9cf4819"},"0625f5ce50d15d9442e49bd4a8ef78227c1c9793":{"oid":"0625f5ce50d15d9442e49bd4a8ef78227c1c9793","tree":"aca92add3f56338b8a534320d739b32fe50e0720","parents":["56bb94b318e343605c54b333685af245fb81ef29"],"bytes":322,"sha256":"3063e59d2e9f4f978c77018e7ad7f0d87a9164c3a0849d0aadfc10ccd50a45d8"},"b718ae768519f9e02fa16c65e9174d4e3141a8e6":{"oid":"b718ae768519f9e02fa16c65e9174d4e3141a8e6","tree":"bfce2d2d18ab20573bab8f46d6059b1333685ce1","parents":["07017c8578e863e016431debe4cc2fb9c3916233"],"bytes":821,"sha256":"7539eeea9630fbe545e4726fee36203d02d5e5ca14c5e79f85de506ad7f9f446"},"56bb94b318e343605c54b333685af245fb81ef29":{"oid":"56bb94b318e343605c54b333685af245fb81ef29","tree":"75bc594695c0483c9e0d46ca8f4cddb2a26b5ca7","parents":["0210d0ffc174b9ac095d0b30fc78a9a78ac5d8c1"],"bytes":320,"sha256":"6eef5390883766175e9b0ad8769fda6d1eac9ef0733e0094f02cf495fbb4264e"},"db57d18fba2ea3b3cee3cc5a97ab5467a6d32d2f":{"oid":"db57d18fba2ea3b3cee3cc5a97ab5467a6d32d2f","bytes":1148,"sha256":"5f9b4b6a80697d58df8047428ec57ae72038b9a15eb46d075bc43a531296dfd8","tree":"824f47f15aaee9ebba5dbaea51cb1bfe33318734","parents":["910d94e0dadfadb4b00a41984e6a3345dd9a9c97"]},"cfc3efb85d459b3f10464d5a12ea23b17c3f4140":{"oid":"cfc3efb85d459b3f10464d5a12ea23b17c3f4140","bytes":1360,"sha256":"4836ee26326aee5b0236696a1a83eaa570e979a1239ddcdcf868b4adab7abd25","tree":"ed8d15ddf808c97881d30df0562e6d0a72da5f67","parents":["4f641fc4a317081895c79adb6d0e6afcddb9ea0a"]},"aee6d010728ff90bca162b042bac357a3e1e6d80":{"oid":"aee6d010728ff90bca162b042bac357a3e1e6d80","bytes":567,"sha256":"317f051f3bd971bc37e6c89da97fef853f3671a8d1fd72a98ebbd81581c04277","tree":"04642f979549af3774a5a411c04cbe136b3d3ebe","parents":["3befa882ddebc073920c183618e24e3dcc415e97"]},"7f910f914b705ecca59c06ba6754e370ca280ecb":{"oid":"7f910f914b705ecca59c06ba6754e370ca280ecb","tree":"4ebd43687cf5077b10d5c2f9dd1fc34252015464","parents":["f17893246c05b0f85da4a2e62b7050f2213e6f9d"],"bytes":549,"sha256":"9fb6f8e1450c1f060f9e005490322143de2870dda9c1d1aa2c944371060eafab"},"f17893246c05b0f85da4a2e62b7050f2213e6f9d":{"oid":"f17893246c05b0f85da4a2e62b7050f2213e6f9d","tree":"8dec93f37166356f36c3022cf040ff3830930f15","parents":["b5ef09d2ce8d73d14fdb6d1fb3fc1bcd8424293b","0445f8a66ccfb0612674092d86076587739156a1"],"bytes":601,"sha256":"c5d37c8c30a91755f05f8aae8db290eb0ca79716c1c87da098c1a325b6f300f3"}},"files":[{"commit":"db57d18fba2ea3b3cee3cc5a97ab5467a6d32d2f","path":".github/scripts/hia_cloud_source_pair.py","bytes":54438,"sha256":"88865fe02507d765b66f1e8076f9edef758b5ce5eb2261bd5349ad644820a1cf","git_blob":"b424929c1b3064c1813dd1ec1193807a76a15d97"},{"commit":"cfc3efb85d459b3f10464d5a12ea23b17c3f4140","path":"tests/hia_arm64_subject_export.py","bytes":114422,"sha256":"84679ee86355d1d0706c9eede3f8be49dfc5b7d42c741900fd907222c42f1a2e","git_blob":"7ac1cf4b0d2a9118ade8cf45f39931422ae0cac6"},{"commit":"aee6d010728ff90bca162b042bac357a3e1e6d80","path":".github/scripts/hia_cloud_source_pair.py","bytes":54411,"sha256":"da3d99f6ea2704dda18b1846266c85fdec74de451cdbe0c7718f2783d87564be","git_blob":"df9523977bd82d6e90cca13b58ffcf8d1029464d"},{"commit":"aee6d010728ff90bca162b042bac357a3e1e6d80","path":"tests/hia_arm64_subject_export.py","bytes":116664,"sha256":"ee6370cfa82c8394b62bf7a620c6fb2ed946d94722b2155c2fd78575b1bed384","git_blob":"d57b2634fccb554db35361461cc5d3d35c075cb3"},{"commit":"aee6d010728ff90bca162b042bac357a3e1e6d80","path":"tests/hia_arm64_github_qualification.py","bytes":51976,"sha256":"361fa364690fc82354a2160f1a12eef2f618346b822843ac1f07778a6335488d","git_blob":"4522d105cde3c32794a908f43f87ec5825dc7b9a"}],"capsule_anchor":"bcb9aa7b5aacc21d4a14269ec0b72527fb33fa09","capsule_pin":{"bytes":236469,"sha256":"4f300fdf40ff13d64679aeedd4e9fa1837991878da3d2077bd7e3ee458e94e47","git_blob":"4bc36e400e3f0259fc18faeb55afb62d0c0d8da3"},"workflow_pin":{"bytes":9411,"sha256":"c37f984ffa2c41fff11da1b7228eae8f06dd40c8cdb37feb1335d4a30c049046","git_blob":"51fe70c0cfbd8a2fd204ce472498f50fc85c517e"},"merge_graph":{"extra_parent":"0445f8a66ccfb0612674092d86076587739156a1","parents":{"b5ef09d2ce8d73d14fdb6d1fb3fc1bcd8424293b":["ffcb70b875efc203fd1bbcb6e7b18950c98583c7"],"ffcb70b875efc203fd1bbcb6e7b18950c98583c7":["4875b2c97140f4762d3c02b24c19e52dfd374ef3"],"4875b2c97140f4762d3c02b24c19e52dfd374ef3":["bcb9aa7b5aacc21d4a14269ec0b72527fb33fa09"],"0445f8a66ccfb0612674092d86076587739156a1":["36c55cb9092473eef5ebecd9b2eca7b02cceea27","0625f5ce50d15d9442e49bd4a8ef78227c1c9793"],"36c55cb9092473eef5ebecd9b2eca7b02cceea27":["b718ae768519f9e02fa16c65e9174d4e3141a8e6"],"0625f5ce50d15d9442e49bd4a8ef78227c1c9793":["56bb94b318e343605c54b333685af245fb81ef29"],"b718ae768519f9e02fa16c65e9174d4e3141a8e6":["07017c8578e863e016431debe4cc2fb9c3916233"],"56bb94b318e343605c54b333685af245fb81ef29":["0210d0ffc174b9ac095d0b30fc78a9a78ac5d8c1"]},"shallow_prefix":["4875b2c97140f4762d3c02b24c19e52dfd374ef3","b718ae768519f9e02fa16c65e9174d4e3141a8e6","56bb94b318e343605c54b333685af245fb81ef29"]},"refresh_graph":{"source":"9e435ebd6971759a70a109badce109fcdc6f5354","source_tree":"9093b89b8f50ef48fa6f57d16f24d85a0edb6522","source_parent":"f8b7560efb55f11e7c12def96fc5c1722318bb7e","source_parent_tree":"8b5e30454d88d9cc936ffe86bca7cebf5800c809","retained_seed":"7f910f914b705ecca59c06ba6754e370ca280ecb","retained_merge":"f17893246c05b0f85da4a2e62b7050f2213e6f9d","fetch_depth":8}}')
PROFILE = REFRESH_PROFILE

def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def pin(raw, kind="blob"):
    return {"bytes":len(raw), "sha256":hashlib.sha256(raw).hexdigest(),
            "git_"+kind:hashlib.sha1(kind.encode()+b" "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}


def remaining(deadline):
    value = deadline-time.monotonic()
    require(value > 0, "checkout metadata deadline expired")
    return min(30, value)


def read_source(path, deadline, limit=2 << 20):
    remaining(deadline)
    info = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
            and info.st_nlink == 1 and info.st_uid == os.geteuid()
            and not info.st_mode & 0o022 and 0 <= info.st_size <= limit,
            "bounded canonical owned metadata source required")
    identity = tuple(getattr(info,k) for k in FIELDS)
    fd = os.open(path, os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
    try:
        require(tuple(getattr(os.fstat(fd),k) for k in FIELDS) == identity, "metadata source changed before read")
        chunks, size = [], 0
        while True:
            remaining(deadline)
            part = os.read(fd, 65536)
            if not part: break
            size += len(part)
            require(size <= info.st_size, "metadata source grew during read")
            chunks.append(part)
        require(size == info.st_size
                and tuple(getattr(os.fstat(fd),k) for k in FIELDS) == identity
                and tuple(getattr(path.lstat(),k) for k in FIELDS) == identity,
                "metadata source changed during read")
    finally:
        os.close(fd)
    return b"".join(chunks), identity


def factory_constants(raw):
    names = {"BASE","SEED_PARENT","CORE","CORE_TREE","OLD_CORE","BRANCH"}
    values = {}
    for item in ast.parse(raw).body:
        if isinstance(item,ast.Assign) and len(item.targets)==1 and isinstance(item.targets[0],ast.Name) and item.targets[0].id in names:
            key = item.targets[0].id
            require(key not in values, "duplicate factory constant")
            values[key] = ast.literal_eval(item.value)
    require(set(values)==names and values["BASE"]==values["SEED_PARENT"]
            and re.fullmatch("[0-9a-f]{40}",values["BASE"]) is not None, "exact selected predecessor required")
    for key in ("CORE","CORE_TREE","OLD_CORE","BRANCH"):
        require(values[key]==CONFIG["factory"][key], "selected factory identity differs: "+key)
    return values


def parse_commit(raw, oid, expected=None):
    require(type(raw) is bytes and 0 < len(raw) <= 65536, "bounded raw commit required")
    actual = pin(raw,"commit")
    require(re.fullmatch("[0-9a-f]{40}",oid) is not None and actual["git_commit"]==oid, "raw commit identity differs")
    header, boundary, _ = raw.partition(b"\n\n")
    lines = header.split(b"\n")
    require(boundary and re.fullmatch(b"tree [0-9a-f]{40}",lines[0]) is not None, "raw commit tree required")
    trees = [line[5:].decode("ascii") for line in lines if line.startswith(b"tree ")]
    parents = [line[7:].decode("ascii") for line in lines if line.startswith(b"parent ")]
    require(len(trees)==1 and all(re.fullmatch("[0-9a-f]{40}",p) for p in parents)
            and len(parents)==len(set(parents)), "raw commit edge shape differs")
    result = {"oid":oid,"tree":trees[0],"parents":parents,"bytes":len(raw),"sha256":actual["sha256"]}
    if expected is not None:
        require(result==expected, "fixed original commit/tree/parent bytes differ: "+oid)
    return result


def verify_prefix(raws, head, base):
    expected = [head,base,*CONFIG["prefix_order"]]
    require(len(expected)==len(set(expected))==5 and set(raws)==set(expected), "five exact local prefix commits required")
    result = []
    for index,oid in enumerate(expected):
        row = parse_commit(raws[oid],oid,CONFIG["fixed_commits"].get(oid))
        parent = expected[index+1] if index+1<len(expected) else CONFIG["capsule_anchor"]
        require(row["parents"]==[parent], "exact original prefix parent edge differs")
        result.append(row)
    return result


def verify_shallow(raw):
    require(type(raw) is bytes and raw.endswith(b"\n"), "original shallow bytes required")
    rows = raw[:-1].split(b"\n")
    require(len(rows)==len(set(rows))==4 and all(re.fullmatch(b"[0-9a-f]{40}",r) for r in rows),
            "four unique original shallow boundaries required")
    require({r.decode("ascii") for r in rows}=={CONFIG["prefix_order"][-1],*CONFIG["historical_order"]},
            "normal fetched shallow boundary set differs")
    return [r.decode("ascii") for r in rows]


def verify_merge_configuration():
    expected_order = ['b5ef09d2ce8d73d14fdb6d1fb3fc1bcd8424293b', 'ffcb70b875efc203fd1bbcb6e7b18950c98583c7', '4875b2c97140f4762d3c02b24c19e52dfd374ef3', '0445f8a66ccfb0612674092d86076587739156a1', '36c55cb9092473eef5ebecd9b2eca7b02cceea27', '0625f5ce50d15d9442e49bd4a8ef78227c1c9793', 'b718ae768519f9e02fa16c65e9174d4e3141a8e6', '56bb94b318e343605c54b333685af245fb81ef29']
    expected_graph = {'extra_parent': '0445f8a66ccfb0612674092d86076587739156a1', 'parents': {'b5ef09d2ce8d73d14fdb6d1fb3fc1bcd8424293b': ['ffcb70b875efc203fd1bbcb6e7b18950c98583c7'], 'ffcb70b875efc203fd1bbcb6e7b18950c98583c7': ['4875b2c97140f4762d3c02b24c19e52dfd374ef3'], '4875b2c97140f4762d3c02b24c19e52dfd374ef3': ['bcb9aa7b5aacc21d4a14269ec0b72527fb33fa09'], '0445f8a66ccfb0612674092d86076587739156a1': ['36c55cb9092473eef5ebecd9b2eca7b02cceea27', '0625f5ce50d15d9442e49bd4a8ef78227c1c9793'], '36c55cb9092473eef5ebecd9b2eca7b02cceea27': ['b718ae768519f9e02fa16c65e9174d4e3141a8e6'], '0625f5ce50d15d9442e49bd4a8ef78227c1c9793': ['56bb94b318e343605c54b333685af245fb81ef29'], 'b718ae768519f9e02fa16c65e9174d4e3141a8e6': ['07017c8578e863e016431debe4cc2fb9c3916233'], '56bb94b318e343605c54b333685af245fb81ef29': ['0210d0ffc174b9ac095d0b30fc78a9a78ac5d8c1']}, 'shallow_prefix': ['4875b2c97140f4762d3c02b24c19e52dfd374ef3', 'b718ae768519f9e02fa16c65e9174d4e3141a8e6', '56bb94b318e343605c54b333685af245fb81ef29']}
    require(type(CONFIG) is dict and set(CONFIG) == set(LEGACY_CONFIG) | {"merge_graph"},
            "closed reviewed merge configuration required")
    require(CONFIG["historical_order"] == LEGACY_CONFIG["historical_order"]
            and CONFIG["files"] == LEGACY_CONFIG["files"]
            and all(CONFIG["fixed_commits"].get(oid) == LEGACY_CONFIG["fixed_commits"][oid]
                    for oid in LEGACY_CONFIG["historical_order"]),
            "unchanged three historical commits and five source blobs required")
    require(CONFIG["prefix_order"] == expected_order and CONFIG.get("merge_graph") == expected_graph,
            "exact reviewed ten-commit merge topology required")
    require(len(CONFIG["historical_order"]) == len(set(CONFIG["historical_order"])) == 3
            and set(CONFIG["fixed_commits"]) == set(expected_order + CONFIG["historical_order"]),
            "fixed merge and historical object domains differ")
    require(not set(expected_order) & set(CONFIG["historical_order"]),
            "merge prefix and historical domains overlap")
    require(CONFIG["capsule_anchor"] == expected_graph["parents"][expected_order[2]][0],
            "retained first-parent boundary differs")
    return expected_order, expected_graph


def verify_merge_prefix(raws, head, base):
    order, graph = verify_merge_configuration()
    expected = [head, base, *order]
    require(len(expected) == len(set(expected)) == 10 and set(raws) == set(expected),
            "ten exact local merge prefix commits required")
    edges = {head: [base], base: [order[0], graph["extra_parent"]], **graph["parents"]}
    require(set(edges) == set(expected), "merge parent map is not closed")
    result = []
    for oid in expected:
        row = parse_commit(raws[oid], oid, CONFIG["fixed_commits"].get(oid))
        require(row["parents"] == edges[oid], "exact ordered merge parent edge differs")
        result.append(row)
    frontier, seen = [head], {head}
    for _ in range(4):
        frontier = [parent for oid in frontier for parent in edges[oid] if parent not in seen]
        require(len(frontier) == len(set(frontier)), "duplicate merge frontier refused")
        seen.update(frontier)
    require(seen == set(expected) and set(frontier) == set(graph["shallow_prefix"]),
            "actual depth-five merge reachability differs")
    return result


def verify_merge_shallow(raw):
    _, graph = verify_merge_configuration()
    require(type(raw) is bytes and raw.endswith(b"\n"), "original merge shallow bytes required")
    rows = raw[:-1].split(b"\n")
    require(len(rows) == len(set(rows)) == 6 and all(re.fullmatch(b"[0-9a-f]{40}", r) for r in rows),
            "six unique original merge shallow boundaries required")
    require({r.decode("ascii") for r in rows} == set(graph["shallow_prefix"] + CONFIG["historical_order"]),
            "normal merge shallow boundary set differs")
    return [r.decode("ascii") for r in rows]


REFRESH_BRANCH = 'codex/hia-runtime9e435-repair-same-core-a79e-r2'

def verify_refresh_configuration():
    graph = REFRESH_GRAPH
    order = [graph["source"], graph["retained_seed"], graph["retained_merge"], *MERGE_CONFIG["prefix_order"]]
    require(type(CONFIG) is dict and set(CONFIG) == set(MERGE_CONFIG) | {"refresh_graph"},
            "closed same-Core refresh configuration required")
    require(CONFIG["refresh_graph"] == graph and CONFIG["prefix_order"] == order
            and graph["fetch_depth"] == 8 and CONFIG["capsule_pin"] == REFRESH_CAPSULE_PIN,
            "exact same-Core source, capsule and depth required")
    require(CONFIG["merge_graph"] == MERGE_CONFIG["merge_graph"]
            and CONFIG["historical_order"] == MERGE_CONFIG["historical_order"]
            and CONFIG["files"] == MERGE_CONFIG["files"]
            and CONFIG["capsule_anchor"] == MERGE_CONFIG["capsule_anchor"],
            "original merge and historical source domains changed")
    expected_fixed = {**MERGE_CONFIG["fixed_commits"], **REFRESH_RETAINED_COMMITS}
    require(CONFIG["fixed_commits"] == expected_fixed
            and set(expected_fixed) == set(order[1:] + CONFIG["historical_order"]),
            "exact retained raw source domain changed")
    require(CONFIG["factory"] == {**MERGE_CONFIG["factory"], "BRANCH": REFRESH_BRANCH},
            "selected same-Core branch or Core changed")
    return order, graph

def verify_refresh_rows(result, head, base):
    order, graph = verify_refresh_configuration()
    expected = [head, base, *order]
    require(base == graph["source_parent"] and len(expected) == len(set(expected)) == 13,
            "actual same-Core source parent and thirteen commits required")
    require([row["oid"] for row in result] == expected, "complete ordered refresh commit domain required")
    edges = {head: [base], base: [graph["source"]], graph["source"]: [graph["retained_seed"]],
             graph["retained_seed"]: [graph["retained_merge"]],
             graph["retained_merge"]: [MERGE_CONFIG["prefix_order"][0], MERGE_CONFIG["merge_graph"]["extra_parent"]],
             **MERGE_CONFIG["merge_graph"]["parents"]}
    require(set(edges) == set(expected), "refresh parent map is not closed")
    for row in result:
        require(row["parents"] == edges[row["oid"]], "exact ordered refresh parent edge differs")
    by_oid = {row["oid"]: row for row in result}
    require(by_oid[base]["tree"] == graph["source_parent_tree"]
            and by_oid[graph["source"]]["tree"] == graph["source_tree"],
            "actual repaired source or published source tree differs")
    frontier, seen = [head], {head}
    for _ in range(graph["fetch_depth"] - 1):
        frontier = [parent for oid in frontier for parent in edges[oid] if parent not in seen]
        require(len(frontier) == len(set(frontier)), "duplicate refresh frontier refused")
        seen.update(frontier)
    require(seen == set(expected) and set(frontier) == set(MERGE_CONFIG["merge_graph"]["shallow_prefix"]),
            "actual depth-eight refresh reachability differs")
    return result

def verify_refresh_prefix(raws, head, base):
    order, _ = verify_refresh_configuration()
    expected = [head, base, *order]
    require(set(raws) == set(expected) and len(raws) == 13,
            "thirteen exact local refresh commit bodies required")
    return verify_refresh_rows([parse_commit(raws[oid], oid, CONFIG["fixed_commits"].get(oid))
                                for oid in expected], head, base)

def verify_refresh_shallow(raw):
    verify_refresh_configuration()
    require(type(raw) is bytes and raw.endswith(b"\n"), "original refresh shallow bytes required")
    rows = raw[:-1].split(b"\n")
    require(len(rows) == len(set(rows)) == 6 and all(re.fullmatch(b"[0-9a-f]{40}", r) for r in rows),
            "six unique original refresh shallow boundaries required")
    require({r.decode("ascii") for r in rows} == set(MERGE_CONFIG["merge_graph"]["shallow_prefix"] + CONFIG["historical_order"]),
            "normal refresh shallow boundary set differs")
    return [r.decode("ascii") for r in rows]

def selected_prefix(raws, head, base):
    if PROFILE == REFRESH_PROFILE:
        return verify_refresh_prefix(raws, head, base)
    if PROFILE == LEGACY_PROFILE:
        return verify_prefix(raws, head, base)
    require(PROFILE == MERGE_PROFILE, "unknown checkout profile refused")
    return verify_merge_prefix(raws, head, base)


def selected_shallow(raw):
    if PROFILE == REFRESH_PROFILE:
        return verify_refresh_shallow(raw)
    if PROFILE == LEGACY_PROFILE:
        return verify_shallow(raw)
    require(PROFILE == MERGE_PROFILE, "unknown checkout profile refused")
    return verify_merge_shallow(raw)


def verify_history(raw_commits, files):
    require(set(raw_commits)==set(CONFIG["historical_order"]) and set(files)=={r["git_blob"] for r in CONFIG["files"]},
            "complete historical source object set required")
    commits = [parse_commit(raw_commits[oid],oid,CONFIG["fixed_commits"][oid]) for oid in CONFIG["historical_order"]]
    for row in CONFIG["files"]:
        require(pin(files[row["git_blob"]])=={k:row[k] for k in ("bytes","sha256","git_blob")},
                "fixed historical blob bytes differ: "+row["path"])
    return commits


def verify_path_rows(rows):
    require(len(rows)==len(CONFIG["files"]), "all historical tree paths required")
    for row,raw in zip(CONFIG["files"],rows):
        require(raw==("100644 blob "+row["git_blob"]+"\t"+row["path"]+"\0").encode(),
                "historical commit/tree/path/blob mapping differs")



def refuse_overlays(directory):
    require(not os.path.lexists(directory/"objects/info/alternates")
            and not os.path.lexists(directory/"info/grafts"),
            "alternate or grafted history refused")


def main(argv=None):
    started = time.monotonic()
    deadline = started+60
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime",type=Path,required=True)
    parser.add_argument("--expected-runtime",required=True)
    parser.add_argument("--output",type=Path,required=True)
    args = parser.parse_args(argv)
    root = args.runtime
    require(root.is_absolute() and root.resolve(strict=True)==root and root.is_dir(), "canonical ordinary Runtime root required")
    require(re.fullmatch("[0-9a-f]{40}",args.expected_runtime) is not None, "actual provider Runtime identity required")
    env = {"PATH":os.defpath,"LANG":"C.UTF-8","LC_ALL":"C.UTF-8","GIT_CONFIG_GLOBAL":os.devnull,
           "GIT_CONFIG_NOSYSTEM":"1","GIT_OPTIONAL_LOCKS":"0","GIT_NO_LAZY_FETCH":"1",
           "GIT_NO_REPLACE_OBJECTS":"1","GIT_TERMINAL_PROMPT":"0"}
    commands = []
    def git(*arguments):
        result = subprocess.run(["git","--no-replace-objects","-C",str(root),*arguments],
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=remaining(deadline))
        commands.append({"argv":["git","--no-replace-objects","-C",str(root),*arguments],
                         "returncode":result.returncode,"stdout":pin(result.stdout),"stderr":pin(result.stderr)})
        require(result.returncode==0, "local checkout metadata Git read failed: "+arguments[0])
        remaining(deadline)
        return result.stdout
    directory = root/".git"
    require(directory.is_dir() and directory.resolve(strict=True)==directory, "ordinary private Git directory required")
    refuse_overlays(directory)
    config = git("config","--null","--list")
    keys = [r.partition(b"\n")[0].lower() for r in config.split(b"\0") if r]
    require(not any(b"promisor" in k or b"partialclone" in k or k==b"extensions.objectformat" for k in keys),
            "partial or alternate object profile refused")
    require(git("for-each-ref","refs/replace")==b"", "replacement Git objects refused")
    head = git("rev-parse","HEAD").decode().strip()
    require(head==args.expected_runtime, "actual checked-out Runtime identity differs")
    require(git("rev-parse","--is-shallow-repository")==b"true\n", "explicit normal shallow profile required")
    paths = [".github/scripts/hia_cloud_source_pair.py",".github/workflows/hia-cloud-source-pair.yml",
             ".github/scripts/hia_cloud_checkout.py",".github/scripts/test_hia_cloud_source_pair_ancestry.py",
             "config/hia-product-ancestry.json"]
    sources = {name:read_source(root/name,deadline) for name in paths}
    for name,(raw,_) in sources.items():
        require(git("ls-tree","-z","HEAD","--",name)==("100644 blob "+pin(raw)["git_blob"]+"\t"+name+"\0").encode(),
                "tracked checkout metadata source differs: "+name)
    require(pin(sources["config/hia-product-ancestry.json"][0])==CONFIG["capsule_pin"], "original retained capsule bytes differ")
    require(pin(sources[".github/workflows/hia-cloud-source-pair.yml"][0])==CONFIG["workflow_pin"], "exact acquisition workflow differs")
    values = factory_constants(sources[".github/scripts/hia_cloud_source_pair.py"][0])
    index = read_source(directory/"index",deadline,8<<20)
    shallow = read_source(directory/"shallow",deadline)
    boundaries = selected_shallow(shallow[0])
    refs = git("for-each-ref","--format=%(refname) %(objectname)")
    prefix_raw = {oid:git("cat-file","commit",oid) for oid in [head,values["BASE"],*CONFIG["prefix_order"]]}
    prefix = selected_prefix(prefix_raw,head,values["BASE"])
    history_raw = {oid:git("cat-file","commit",oid) for oid in CONFIG["historical_order"]}
    files = {r["git_blob"]:git("cat-file","blob",r["git_blob"]) for r in CONFIG["files"]}
    history = verify_history(history_raw,files)
    verify_path_rows([git("ls-tree","-z",r["commit"],"--",r["path"]) for r in CONFIG["files"]])
    require(git("merge-base","--is-ancestor",values["BASE"],head)==b"", "actual source parent ancestry differs")
    for oid,raw in {**prefix_raw,**history_raw}.items():
        require(git("cat-file","commit",oid)==raw, "raw original commit changed")
    for oid,raw in files.items():
        require(git("cat-file","blob",oid)==raw, "historical original blob changed")
    verify_path_rows([git("ls-tree","-z",r["commit"],"--",r["path"]) for r in CONFIG["files"]])
    def bookend():
        require(git("rev-parse","HEAD").decode().strip()==head and git("config","--null","--list")==config
                and git("for-each-ref","--format=%(refname) %(objectname)")==refs, "HEAD/configuration/refs changed")
        require(read_source(directory/"index",deadline,8<<20)==index and read_source(directory/"shallow",deadline)==shallow,
                "index or actual shallow bytes/identity changed")
        for name,expected in sources.items():
            require(read_source(root/name,deadline)==expected, "metadata source bookend differs")
        refuse_overlays(directory)
    bookend()
    report = {"schema":"hepta.runtime.exact-checkout-admission.v1","profile":PROFILE,"status":"PASS_METADATA_OBJECT_INPUTS",
        "head":head,"source_parent":values["BASE"],"core":values["CORE"],"prefix_commits":prefix,"historical_commits":history,
        "historical_files":CONFIG["files"],"raw_commits":[{"oid":oid,**pin(raw,"commit"),"base64":base64.b64encode(raw).decode()}
                                                       for oid,raw in {**prefix_raw,**history_raw}.items()],
        "shallow":{**pin(shallow[0]),"base64":base64.b64encode(shallow[0]).decode(),"actual_order":boundaries,"native9":shallow[1]},
        "metadata_sources":{name:{**pin(raw),"native9":identity} for name,(raw,identity) in sources.items()},
        "commands":commands,"elapsed_seconds":time.monotonic()-started,"metadata_seconds":60,"provider_job_minutes":15,
        "original_source_owners":3,"owner_seconds":180,"cleanup_seconds":3,"whole_seconds":570,
        "complete_git_history_claimed":False,"git_objects_written":False,"shallow_written":False,"refs_written":False,
        "network_fetches_by_reader":False,"source_generation_passed":False,"product_qualified":False}
    report_command_count = len(commands)
    raw = (json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
    destination = args.output
    require(destination.is_absolute() and destination.parent.resolve(strict=True)==destination.parent
            and root not in destination.parents, "new external evidence path required")
    parent = destination.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid==os.geteuid() and not parent.st_mode & 0o022, "owned evidence parent required")
    remaining(deadline)
    fd = os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    require(read_source(destination,deadline)[0]==raw, "checkout report readback differs")
    bookend()
    remaining(deadline)
    print(json.dumps({"status":report["status"],"profile":PROFILE,"head":head,"report":pin(raw),"post_publication_git_commands":commands[report_command_count:],
                      "publication_bookends_verified":True,"source_generation_passed":False},sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
