#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read original cold evidence for one independently selected private tracer run.

This file does not launch a native image, grant capabilities, or modify a native
source, loader, plan, budget or result. It imports only pinned existing evidence
readers. The independent QAZ decoder below reads data; its QAZ01/02 body is
copied verbatim from the frozen Hepta specification reader. Six original fault
QRRs are retained as data controls, never as executable inputs.

The private tracer image is inferred from its complete pinned private copy and
the trusted stock strace launch chain, not read through /proc/<tracer>/exe.
Only explicit external observation scope is granted. No absolute proof, release,
installation, MCP, Rust, or whole-runtime qualification is inferred here.
"""
from __future__ import annotations

import argparse
from hashlib import sha1, sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import time

PARENT = "847c75c1343d99a6d24890ab8a34df1973c3431a"
F = "8b284fb584bf9c414b509a1511430e924aed9137"
F_TREE = "cbb035d88910457f1ad2f663ae0efc75ef462cf1"
D = "8b488d3330972ddd950abfa4eea0c8e38b08bbcd"
D_TREE = "9f44835204d76c9463c6989204c29cad3c7089c0"
SCHEMA = "hepta.runtime.private-observer-original-cold.v1"
SCOPE = "EXTERNAL_EXECUTION_OBSERVATION_USING_PINNED_STRACE_TCB"
IDENTITY_METHOD = "not_direct_procfs_image_readback"
WORKFLOW = ".github/workflows/hia-private-observer-original-cold.yml"
READER = "tests/fixtures/hia_private_observer_original_cold.py"
MIB = 1024 * 1024
MAX_LOGICAL = 128 * MIB
OLD, NEW = b"HIAQAZ01", b"HIAQAZ02"
MAX_RAW, MAX_ENCODED = 65504, 65536
FAULT = {"bytes": 23389, "sha256": "53e8f5147f79ae8b62c1ea902c2098e3653d67ac99b08ef1e9c5a38cedf996a5"}
INDEPENDENT_OBSERVER = {"bytes": 1107, "sha256": "830b80e8b1acf852cb7cb103abe453cfdd800b34d6f992e5396769cb6c7f8e30"}
CLI = {
    "modified-cli": {"nodes": 836, "bytes": 4231970,
        "sha256": "72440ee88e7c26cbc308cca0deee63afe70b7f9af4b9738d8b00f65ec006b4a2",
        "cases": [(567, 584, 594), (600, 617, 627), (633, 650, 660)]},
    "original-cli": {"nodes": 988, "bytes": 4240304,
        "sha256": "6836d2405555723eff819ca56e6ecdd669ca82dad562845f7de93127b1428b3b",
        "cases": [(719, 736, 746), (752, 769, 779), (785, 802, 812)]},
}


RUNTIME_PINS = {
    "tests/hia_native_execution_trace.py": {
        "bytes": 24884,
        "sha256": "0860802c5b7635e2a93d2b7531868b2709ab2dea7605d16ffdcb8c5572b1cb18",
        "git_blob": "c6309ebce22b85a1d2cb736a41b1d88ff3ebc64c",
        "mode": 420
    },
    "tests/fixtures/hia_native_trace_privileges.py": {
        "bytes": 21279,
        "sha256": "6d8d73ea5502d15abd39d33e3f227ea649621995381ae523a56b677af8c12ba0",
        "git_blob": "fa65b2ec69ddf234df4ba5fc39a1422eed784308",
        "mode": 420
    },
    "tests/hia_native_execution_chain.py": {
        "bytes": 13670,
        "sha256": "31aefa3a8c55ed828f669607d5c5c2efcc1a8abbb18f97bfccc0d93bea66860f",
        "git_blob": "190d2a3a64c6c7ea2c9460b9b337a7aaba2b28b1",
        "mode": 420
    },
    "tests/hia_native_bootstrap_distribution.py": {
        "bytes": 33277,
        "sha256": "4f7a167ce08ea84af5894380d4869392c8856326aa1fdae6b88092f47d2f2582",
        "git_blob": "1079dde0a5eb90b66966c33cf9caada6fccd6acb",
        "mode": 420
    },
    "tests/hia_native_language_coverage.py": {
        "bytes": 18696,
        "sha256": "285ba568ec938f2622c1b4722101a8e9d1eb6f157b66d3162241a52b0cf675a2",
        "git_blob": "9402e6e8e259c0d022ec1543cefe56faf0d6c754",
        "mode": 420
    },
    "tests/hia_native_helper_mcp_integration.py": {
        "bytes": 70715,
        "sha256": "776672041617fc64198997cad7ff0d269a3cbd694051afc4be31025acdf13dc7",
        "git_blob": "2620cd95b456420af1fc532733b0a12763741351",
        "mode": 420
    },
    ".github/scripts/hia_common_candidate.py": {
        "bytes": 10854,
        "sha256": "a218b784c4769cfea4c96f92ba08fe3d05ec5adfa8546950ea2a2425a88da147",
        "git_blob": "b41cbf3c1d07e48d60870041317a577a43a86ec5",
        "mode": 420
    },
    "tests/test_hia_native_execution_trace.py": {
        "bytes": 48967,
        "sha256": "02f522115f6834491313771769741a84654af3239e98d76c37e7ed268445dd53",
        "git_blob": "1cde76abc52295f5d62f9ae5206734f8bc6ed655",
        "mode": 420
    }
}
HEPTA_PINS = {
    "tools/hia_native_cold_admission.py": {
        "bytes": 8026,
        "sha256": "4e9107350c283f566e7e9f15f747444b2194d001389b005e19d90739839c2994",
        "git_blob": "6fe69fd3b4e030c5bcf67eb77fb1f27d6de1a4f3",
        "mode": 420
    },
    "tools/generate_hia_cold_master_archive.py": {
        "bytes": 21211,
        "sha256": "0e1c7d4becd82716689417959aea0e9e0c5795035c8bb20e569598a765f8c333",
        "git_blob": "991a617a949744a648a3f1def9033f0aaf2f55ea",
        "mode": 420
    },
    "tools/generate_hia_cold_qualification_driver.py": {
        "bytes": 46062,
        "sha256": "a0da5ff93b263e5d1de33954748aa621719f2a8df6b90e016bc177dbb0484c49",
        "git_blob": "eda61b122aff1cfc5423c4971a4e6340ebc5f55f",
        "mode": 420
    },
    "tools/qualify_hia_cold_qualification_codec_lz.py": {
        "bytes": 15956,
        "sha256": "d5efd66650d918b44b3592f060aa3bca553a86be9c5ac9b0d738ae88eecbc273",
        "git_blob": "5ee1ef7bf39559a083ce61c1777e4104442356b9",
        "mode": 420
    },
    "tools/generate_hia_cold_replay_owner.py": {
        "bytes": 27799,
        "sha256": "15cc60850ab6514f7123c0e3fda7fe762ca46415a0da3f026d0b8f1b00152954",
        "git_blob": "37283df71cac4ed842bd8545f56c7ee159452094",
        "mode": 420
    }
}
ORIGINAL_FAULT_DATA = [
    {
        "phase": "modified-cli",
        "mode": 1,
        "input_hex": "4849415143463031010000000000000019000000000000000300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "qrr_hex": "484941515252303100000000000000000000000000000000d00100000000000000000000000000000100000000000000e7000000000000000000000000000000484941434f5230310100000000000000ffe600000000000094e400000000000034ce6af87000000034a47c76740000000f00000000000000005ed0b20000000000e700000000000004000000000000000000000000000000010000000000000001000000000000000100000000000000000000000000000000000000000000000400000000000000000000000000000001000000000000005fef2af9700000005f4dfbab7100000000000000000000000100000000000000066767f9700000000000000000000000001000000000000000400000000000000000010000000000010000000000000000000000000000000000000000000000000000000000000000e700000000000088bd0000000000009e500000000000009e50000000000000ffe600000000000002000000000000000100000000000000693f90f87000000000e7000000000000000000000000000000000000000000000300000000000000ffe82af97000000000e7000000000000010000000000000004000000000000000200000000000000dff32af97000000000e700000000000088bd0000000000009e500000000000000500000000000000dff32af97000000000e700000000000088bd0000000000000400000000000000484941434f57303194e400000000000034ce6af87000000034a47c76740000000f0000000000000038000000000000000c000000000000000f000000000000001000000000000000110000000000000058000000000000000100000000000000040000000000000002000000000000000000000000000000000000000000000005000000000000006368696c64000500000000000000504154483d000c000000000000004c414e473d432e5554462d38000e000000000000004c435f414c4c3d432e5554462d38000600000000000000545a3d5554430019000000000000000300000000000000",
        "validator_qrr_hex": "484941515252303108000000000000000000000000000000800000000000000000000000000000000000000000000000d7000000000000000000000000000000484941534252303100000000000000000000000000000000000000000000000002e7000000000000080000000000000008000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000100000000000000ba630b00000000000100000000000000484941514f4b3031484941535542303194e4000000000000c39389a1750000000d00000000000000240000000000000025000000000000002600000000000000580000000000000027000000000000000100000000000000040000000000000000000001000000000000000100000000005ed0b2000000000000000000000000000000000000000005000000000000006368696c64000500000000000000504154483d000c000000000000004c414e473d432e5554462d38000e000000000000004c435f414c4c3d432e5554462d38000600000000000000545a3d55544300",
        "expected_pid": 59136,
        "expected_exec_fd": 25,
        "owner_fields": [
            1,
            59135,
            58516,
            485204086324,
            500204086324,
            15,
            3000000000,
            59136,
            4,
            0,
            1,
            1,
            1,
            0,
            0,
            4,
            0,
            1,
            485216677727,
            488216677727,
            0,
            1,
            485220640518,
            0,
            4096,
            16384,
            65536,
            1,
            0,
            0,
            0
        ]
    },
    {
        "phase": "modified-cli",
        "mode": 2,
        "input_hex": "4849415143463031020000000000000019000000000000000300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "qrr_hex": "484941515252303100000000000000000000000000000000d00100000000000000000000000000000100000000000000e7000000000000000000000000000000484941434f523031010000000000000003e700000000000094e400000000000039d28df97000000039a89f77740000000f00000000000000005ed0b20000000004e70000000000000400000000000000000000000000000001000000000000000100000000000000010000000000000000000000000000000000000000000000040000000000000000000000000000000100000000000000c1784efa70000000c1d61ead71000000000000000000000001000000000000006c7c8bfa700000000000000000000000001000000000000000400000000000000000010000000000010000000000000000000000000000000000000000000000000000000000000004e70000000000008abd0000000000009e500000000000009e5000000000000003e70000000000000200000000000000010000000000000034d1b3f97000000004e7000000000000000000000000000000000000000000000300000000000000d5714efa7000000004e70000000000000100000000000000040000000000000002000000000000005f7d4efa7000000004e70000000000008abd0000000000009e5000000000000005000000000000005f7d4efa7000000004e70000000000008abd0000000000000400000000000000484941434f57303194e400000000000039d28df97000000039a89f77740000000f0000000000000038000000000000000c000000000000000f000000000000001000000000000000110000000000000058000000000000000100000000000000040000000000000002000000000000000000000000000000000000000000000005000000000000006368696c64000500000000000000504154483d000c000000000000004c414e473d432e5554462d38000e000000000000004c435f414c4c3d432e5554462d38000600000000000000545a3d5554430019000000000000000300000000000000",
        "validator_qrr_hex": "484941515252303108000000000000000000000000000000800000000000000000000000000000000000000000000000d7000000000000000000000000000000484941534252303100000000000000000000000000000000000000000000000006e7000000000000080000000000000008000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000100000000000000ced70b00000000000100000000000000484941514f4b3031484941535542303194e4000000000000fb40ada2750000000d00000000000000240000000000000025000000000000002600000000000000580000000000000027000000000000000100000000000000040000000000000000000001000000000000000100000000005ed0b2000000000000000000000000000000000000000005000000000000006368696c64000500000000000000504154483d000c000000000000004c414e473d432e5554462d38000e000000000000004c435f414c4c3d432e5554462d38000600000000000000545a3d55544300",
        "expected_pid": 59140,
        "expected_exec_fd": 25,
        "owner_fields": [
            1,
            59139,
            58516,
            485223158329,
            500223158329,
            15,
            3000000000,
            59140,
            4,
            0,
            1,
            1,
            1,
            0,
            0,
            4,
            0,
            1,
            485235783873,
            488235783873,
            0,
            1,
            485239782508,
            0,
            4096,
            16384,
            65536,
            1,
            0,
            0,
            0
        ]
    },
    {
        "phase": "modified-cli",
        "mode": 3,
        "input_hex": "4849415143463031030000000000000019000000000000000300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "qrr_hex": "484941515252303100000000000000000000000000000000d00100000000000000000000000000000100000000000000e7000000000000000000000000000000484941434f523031010000000000000007e700000000000094e4000000000000a2e3b1fa70000000a2b9c378740000000f00000000000000005ed0b20000000008e70000000000000400000000000000000000000000000001000000000000000100000000000000010000000000000000000000000000000000000000000000040000000000000000000000000000000100000000000000d04772fb70000000d0a542ae7100000000000000000000000100000000000000a29faffb700000000000000000000000001000000000000000400000000000000000010000000000010000000000000000000000000000000000000000000000000000000000000008e70000000000008cbd0000000000009e500000000000009e5000000000000007e700000000000002000000000000000100000000000000eca2d7fa7000000008e70000000000000000000000000000000000000000000003000000000000003e4172fb7000000008e70000000000000100000000000000040000000000000002000000000000008c4c72fb7000000008e70000000000008cbd0000000000009e5000000000000005000000000000008c4c72fb7000000008e70000000000008cbd0000000000000400000000000000484941434f57303194e4000000000000a2e3b1fa70000000a2b9c378740000000f0000000000000038000000000000000c000000000000000f000000000000001000000000000000110000000000000058000000000000000100000000000000040000000000000002000000000000000000000000000000000000000000000005000000000000006368696c64000500000000000000504154483d000c000000000000004c414e473d432e5554462d38000e000000000000004c435f414c4c3d432e5554462d38000600000000000000545a3d5554430019000000000000000300000000000000",
        "validator_qrr_hex": "484941515252303108000000000000000000000000000000800000000000000000000000000000000000000000000000d700000000000000000000000000000048494153425230310000000000000000000000000000000000000000000000000ae7000000000000080000000000000008000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000100000000000000a74a0b00000000000100000000000000484941514f4b3031484941535542303194e4000000000000a433d1a3750000000d00000000000000240000000000000025000000000000002600000000000000580000000000000027000000000000000100000000000000040000000000000000000001000000000000000100000000005ed0b2000000000000000000000000000000000000000005000000000000006368696c64000500000000000000504154483d000c000000000000004c414e473d432e5554462d38000e000000000000004c435f414c4c3d432e5554462d38000600000000000000545a3d55544300",
        "expected_pid": 59144,
        "expected_exec_fd": 25,
        "owner_fields": [
            1,
            59143,
            58516,
            485242299298,
            500242299298,
            15,
            3000000000,
            59144,
            4,
            0,
            1,
            1,
            1,
            0,
            0,
            4,
            0,
            1,
            485254907856,
            488254907856,
            0,
            1,
            485258928034,
            0,
            4096,
            16384,
            65536,
            1,
            0,
            0,
            0
        ]
    },
    {
        "phase": "original-cli",
        "mode": 1,
        "input_hex": "484941514346303101000000000000001a000000000000000300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "qrr_hex": "484941515252303100000000000000000000000000000000d00100000000000000000000000000000100000000000000e7000000000000000000000000000000484941434f5230310100000000000000b7e90000000000000ee7000000000000ed7226fa71000000ed483878750000000f00000000000000005ed0b200000000bae90000000000000400000000000000000000000000000001000000000000000100000000000000010000000000000000000000000000000000000000000000040000000000000000000000000000000100000000000000be30ebfa71000000be8ebbad72000000000000000000000001000000000000007dd22bfb7100000000000000000000000010000000000000004000000000000000000100000000000100000000000000000000000000000000000000000000000000000000000000bae900000000000039bf0000000000009e500000000000009e50000000000000b7e900000000000002000000000000000100000000000000458450fa71000000bae90000000000000000000000000000000000000000000003000000000000008628ebfa71000000bae90000000000000100000000000000040000000000000002000000000000003836ebfa71000000bae900000000000039bf0000000000009e5000000000000005000000000000003836ebfa71000000bae900000000000039bf0000000000000400000000000000484941434f5730310ee7000000000000ed7226fa71000000ed483878750000000f0000000000000038000000000000000c000000000000000f00000000000000100000000000000011000000000000004b000000000000000100000000000000040000000000000002000000000000000000000000000000000000000000000005000000000000006368696c64000500000000000000504154483d000c000000000000004c414e473d432e5554462d38000e000000000000004c435f414c4c3d432e5554462d38000600000000000000545a3d555443001a000000000000000300000000000000",
        "validator_qrr_hex": "484941515252303108000000000000000000000000000000800000000000000000000000000000000000000000000000d70000000000000000000000000000004849415342523031000000000000000000000000000000000000000000000000c0e900000000000008000000000000000800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000010000000000000046210c00000000000100000000000000484941514f4b303148494153554230310ee7000000000000f44b4fa3760000000d000000000000002500000000000000260000000000000027000000000000004b0000000000000028000000000000000100000000000000040000000000000000000001000000000000000100000000005ed0b2000000000000000000000000000000000000000005000000000000006368696c64000500000000000000504154483d000c000000000000004c414e473d432e5554462d38000e000000000000004c435f414c4c3d432e5554462d38000600000000000000545a3d55544300",
        "expected_pid": 59834,
        "expected_exec_fd": 26,
        "owner_fields": [
            1,
            59831,
            59150,
            489528128237,
            504528128237,
            15,
            3000000000,
            59834,
            4,
            0,
            1,
            1,
            1,
            0,
            0,
            4,
            0,
            1,
            489541021886,
            492541021886,
            0,
            1,
            489545257597,
            0,
            4096,
            16384,
            65536,
            1,
            0,
            0,
            0
        ]
    },
    {
        "phase": "original-cli",
        "mode": 2,
        "input_hex": "484941514346303102000000000000001a000000000000000300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "qrr_hex": "484941515252303100000000000000000000000000000000d00100000000000000000000000000000100000000000000e7000000000000000000000000000000484941434f5230310100000000000000c1e90000000000000ee7000000000000db3657fb71000000db0c6979750000000f00000000000000005ed0b200000000c4e9000000000000040000000000000000000000000000000100000000000000010000000000000001000000000000000000000000000000000000000000000004000000000000000000000000000000010000000000000043b81bfc710000004316ecae7200000000000000000000000100000000000000f3f85bfc7100000000000000000000000010000000000000004000000000000000000100000000000100000000000000000000000000000000000000000000000000000000000000c4e90000000000003bbf0000000000009e500000000000009e50000000000000c1e900000000000002000000000000000100000000000000c69680fb71000000c4e900000000000000000000000000000000000000000000030000000000000011af1bfc71000000c4e90000000000000100000000000000040000000000000002000000000000006bc11bfc71000000c4e90000000000003bbf0000000000009e5000000000000005000000000000006bc11bfc71000000c4e90000000000003bbf0000000000000400000000000000484941434f5730310ee7000000000000db3657fb71000000db0c6979750000000f0000000000000038000000000000000c000000000000000f00000000000000100000000000000011000000000000004b000000000000000100000000000000040000000000000002000000000000000000000000000000000000000000000005000000000000006368696c64000500000000000000504154483d000c000000000000004c414e473d432e5554462d38000e000000000000004c435f414c4c3d432e5554462d38000600000000000000545a3d555443001a000000000000000300000000000000",
        "validator_qrr_hex": "484941515252303108000000000000000000000000000000800000000000000000000000000000000000000000000000d70000000000000000000000000000004849415342523031000000000000000000000000000000000000000000000000cae9000000000000080000000000000008000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000100000000000000579c0b00000000000100000000000000484941514f4b303148494153554230310ee7000000000000d0357fa4760000000d000000000000002500000000000000260000000000000027000000000000004b0000000000000028000000000000000100000000000000040000000000000000000001000000000000000100000000005ed0b2000000000000000000000000000000000000000005000000000000006368696c64000500000000000000504154483d000c000000000000004c414e473d432e5554462d38000e000000000000004c435f414c4c3d432e5554462d38000600000000000000545a3d55544300",
        "expected_pid": 59844,
        "expected_exec_fd": 26,
        "owner_fields": [
            1,
            59841,
            59150,
            489548101339,
            504548101339,
            15,
            3000000000,
            59844,
            4,
            0,
            1,
            1,
            1,
            0,
            0,
            4,
            0,
            1,
            489560979523,
            492560979523,
            0,
            1,
            489565190387,
            0,
            4096,
            16384,
            65536,
            1,
            0,
            0,
            0
        ]
    },
    {
        "phase": "original-cli",
        "mode": 3,
        "input_hex": "484941514346303103000000000000001a000000000000000300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "qrr_hex": "484941515252303100000000000000000000000000000000d00100000000000000000000000000000100000000000000e7000000000000000000000000000000484941434f5230310100000000000000cce90000000000000ee7000000000000eed584fc71000000eeab967a750000000f00000000000000005ed0b200000000cee90000000000000400000000000000000000000000000001000000000000000100000000000000010000000000000000000000000000000000000000000000040000000000000000000000000000000100000000000000764648fd7100000076a418b07200000000000000000000000100000000000000919c86fd7100000000000000000000000010000000000000004000000000000000000100000000000100000000000000000000000000000000000000000000000000000000000000cee90000000000003dbf0000000000009e500000000000009e50000000000000cce9000000000000020000000000000001000000000000000a5dadfc71000000cee9000000000000000000000000000000000000000000000300000000000000e93e48fd71000000cee9000000000000010000000000000004000000000000000200000000000000504b48fd71000000cee90000000000003dbf0000000000009e500000000000000500000000000000504b48fd71000000cee90000000000003dbf0000000000000400000000000000484941434f5730310ee7000000000000eed584fc71000000eeab967a750000000f0000000000000038000000000000000c000000000000000f00000000000000100000000000000011000000000000004b000000000000000100000000000000040000000000000002000000000000000000000000000000000000000000000005000000000000006368696c64000500000000000000504154483d000c000000000000004c414e473d432e5554462d38000e000000000000004c435f414c4c3d432e5554462d38000600000000000000545a3d555443001a000000000000000300000000000000",
        "validator_qrr_hex": "484941515252303108000000000000000000000000000000800000000000000000000000000000000000000000000000d70000000000000000000000000000004849415342523031000000000000000000000000000000000000000000000000d6e90000000000000800000000000000080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000001000000000000005e440c00000000000100000000000000484941514f4b303148494153554230310ee70000000000007436a9a5760000000d000000000000002500000000000000260000000000000027000000000000004b0000000000000028000000000000000100000000000000040000000000000000000001000000000000000100000000005ed0b2000000000000000000000000000000000000000005000000000000006368696c64000500000000000000504154483d000c000000000000004c414e473d432e5554462d38000e000000000000004c435f414c4c3d432e5554462d38000600000000000000545a3d55544300",
        "expected_pid": 59854,
        "expected_exec_fd": 26,
        "owner_fields": [
            1,
            59852,
            59150,
            489567868398,
            504567868398,
            15,
            3000000000,
            59854,
            4,
            0,
            1,
            1,
            1,
            0,
            0,
            4,
            0,
            1,
            489580676726,
            492580676726,
            0,
            1,
            489584762001,
            0,
            4096,
            16384,
            65536,
            1,
            0,
            0,
            0
        ]
    }
]



def require(condition, message):
    if not condition:
        raise ValueError(message)


def content(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def physical(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_uid, info.st_gid, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def ordinary(path, maximum, *, empty=False):
    path = Path(path).absolute()
    require(not any(parent.is_symlink() for parent in (path, *path.parents)),
            "evidence path contains a symbolic link")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and (empty or before.st_size > 0) and before.st_size <= maximum,
            "evidence is not an ordinary complete bounded file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        require(physical(os.fstat(stream.fileno())) == physical(before), "evidence changed on open")
        raw = stream.read(maximum + 1)
        require(len(raw) == before.st_size and len(raw) <= maximum
                and physical(os.fstat(stream.fileno())) == physical(before),
                "evidence changed while reading")
    require(physical(path.lstat()) == physical(before), "evidence path changed after reading")
    return raw


def object_json(raw):
    def pairs(rows):
        result = {}
        for key, value in rows:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("non-finite JSON")))


def write_json(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    with Path(path).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    require(ordinary(path, 16 * MIB) == raw, "report readback differs")
    return content(raw)


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args],
                                   stdin=subprocess.DEVNULL, timeout=30)


def source_pin(root, name, expected):
    raw = ordinary(root / name, 64 * MIB)
    require(content(raw) == {key: expected[key] for key in ("bytes", "sha256")},
            "fixed complete source differs: " + name)
    require(sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == expected["git_blob"]
            and stat.S_IMODE((root / name).lstat().st_mode) == expected["mode"],
            "fixed source Git blob or mode differs: " + name)
    return content(raw)


def load_source(name, path, expected):
    source_pin(path.parent, path.name, expected)
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    # Bind the actual second-read buffer compiled here, without consuming a cached pyc.
    raw = ordinary(path, 64 * MIB)
    require(content(raw) == {key: expected[key] for key in ("bytes", "sha256")}
            and sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == expected["git_blob"],
            "reader source changed between full pin admission and compilation")
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def verify_sources(runtime, hepta, distribution, expected_runtime):
    require(re.fullmatch(r"[0-9a-f]{40}", expected_runtime) is not None,
            "actual Runtime commit is required")
    require(git(runtime, "rev-parse", "HEAD").decode().strip() == expected_runtime,
            "Runtime checkout differs from this run")
    require(git(runtime, "rev-list", "--parents", "-n", "1", "HEAD").decode().split()
            == [expected_runtime, PARENT], "observer candidate must be the direct retained-controls child")
    require(git(runtime, "diff", "--name-status", PARENT, "HEAD").decode().splitlines()
            == ["A\t" + WORKFLOW, "A\t" + READER],
            "observer qualification changes unrelated source")
    require(not git(runtime, "status", "--porcelain", "--untracked-files=no"),
            "Runtime tracked source is modified")
    runtime_pins = {name: source_pin(runtime, name, row) for name, row in RUNTIME_PINS.items()}
    for name in (WORKFLOW, READER):
        raw = ordinary(runtime / name, MIB)
        require(git(runtime, "show", "HEAD:" + name) == raw
                and stat.S_IMODE((runtime / name).lstat().st_mode) == 0o644,
                "qualification source differs from its real Git object")
        runtime_pins[name] = content(raw)
    for root, commit, tree in ((hepta, F, F_TREE), (distribution, D, D_TREE)):
        require(git(root, "rev-parse", "HEAD").decode().strip() == commit
                and git(root, "rev-parse", "HEAD^{tree}").decode().strip() == tree
                and not git(root, "status", "--porcelain", "--untracked-files=no"),
                "fixed Hepta source/distribution identity differs")
    require(git(distribution, "rev-list", "--parents", "-n", "1", "HEAD").decode().split() == [D, F],
            "distribution is not the real sole child of fixed F")
    hepta_pins = {name: source_pin(hepta, name, row) for name, row in HEPTA_PINS.items()}
    return {"runtime_commit": expected_runtime, "runtime_parent": PARENT,
            "runtime_tree": git(runtime, "rev-parse", "HEAD^{tree}").decode().strip(),
            "frontend": F, "frontend_tree": F_TREE, "distribution": D, "distribution_tree": D_TREE,
            "runtime_files": runtime_pins, "hepta_reader_sources": hepta_pins}



def decode(raw: bytes):
    """Independent specification decoder, with no encoder dictionary or state."""
    if not 33 <= len(raw) <= MAX_ENCODED:
        raise ValueError('encoded extent')
    magic, size, payload, mode = struct.unpack('<8s3Q', raw[:32])
    if magic not in (OLD, NEW) or not 1 <= size <= MAX_RAW or payload != len(raw) - 32:
        raise ValueError('header')
    if mode > (1 if magic == OLD else 2):
        raise ValueError('mode')
    if mode == 0:
        if payload != size:
            raise ValueError('raw extent')
        return raw[32:]
    pos = 32
    out = bytearray()
    while pos < len(raw):
        if mode == 1:
            if len(raw) - pos < 8:
                raise ValueError('RLE token')
            token, = struct.unpack_from('<Q', raw, pos)
            pos += 8
            amount = token >> 1
            if not amount:
                raise ValueError('zero token')
            if token & 1:
                if len(raw)-pos < 8 or amount > (size-len(out)) >> 3:
                    raise ValueError('RLE repeat')
                out.extend(raw[pos:pos+8] * amount)
                pos += 8
            else:
                if amount > len(raw)-pos or amount > size-len(out):
                    raise ValueError('RLE literal')
                out.extend(raw[pos:pos+amount])
                pos += amount
        else:
            if len(raw)-pos < 3:
                raise ValueError('LZ token')
            token, amount = struct.unpack_from('<BH', raw, pos)
            pos += 3
            if not amount:
                raise ValueError('zero token')
            if token == 0:
                if amount > len(raw)-pos or amount > size-len(out):
                    raise ValueError('LZ literal')
                out.extend(raw[pos:pos+amount])
                pos += amount
            else:
                if token != 1 or amount < 8 or len(raw)-pos < 2:
                    raise ValueError('LZ match')
                distance, = struct.unpack_from('<H', raw, pos)
                pos += 2
                if distance == 0 or distance > len(out) or amount > size-len(out):
                    raise ValueError('LZ distance/extent')
                for _ in range(amount):
                    out.append(out[-distance])
    if pos != len(raw) or len(out) != size:
        raise ValueError('decoded extent')
    return bytes(out)


def decode_journal(raw):
    """Expand bounded QAZ01/02 chunks and backward-only QAZ03 references."""
    require(0 < len(raw) <= MAX_LOGICAL, "compressed journal extent")
    at, logical = 0, bytearray()
    normal = {}
    counts = {"HIAQAZ01": 0, "HIAQAZ02": 0, "HIAQAZ03": 0}
    while at < len(raw):
        require(len(raw) - at >= 32, "truncated journal chunk header")
        magic, size, payload, mode = struct.unpack_from("<8s3Q", raw, at)
        require(1 <= size <= MAX_RAW and 0 < payload <= 65504
                and at + 32 + payload <= len(raw), "journal chunk extent")
        if magic == b"HIAQAZ03":
            require(payload == 8 and mode == 3, "reference chunk profile")
            prior, = struct.unpack_from("<Q", raw, at + 32)
            require(prior in normal and prior < at and at - prior >= 64,
                    "reference must select an earlier complete non-reference chunk")
            prior_size, encoded_end = normal[prior]
            require(prior_size == size and encoded_end <= at
                    and encoded_end - prior >= 64,
                    "reference extent or original chunk boundary differs")
            decoded = decode(raw[prior:encoded_end])
        else:
            require(magic in (OLD, NEW), "unknown journal chunk format")
            end = at + 32 + payload
            decoded = decode(raw[at:end])
            normal[at] = (size, end)
        require(len(decoded) == size and len(logical) + size <= MAX_LOGICAL,
                "journal logical expansion exceeds its fixed data bound")
        logical.extend(decoded)
        counts[magic.decode("ascii")] += 1
        at += 32 + payload
    require(at == len(raw), "journal trailing bytes")
    return bytes(logical), counts


def qrr(raw):
    require(len(raw) >= 64 and raw[:8] == b"HIAQRR01", "QRR result header")
    fields = struct.unpack_from("<7Q", raw, 8)
    stdout_size, stderr_size, owner_size, shared_size, mode, request_size, reserved = fields
    require(mode in (0, 1) and reserved == 0 and owner_size <= MIB
            and 64 + sum((stdout_size, stderr_size, owner_size, shared_size, request_size)) == len(raw),
            "QRR complete extent or mode")
    at = 64
    values = {}
    for name, size in (("owner", owner_size), ("stdout", stdout_size),
                       ("stderr", stderr_size), ("shared", shared_size), ("request", request_size)):
        values[name], at = raw[at:at + size], at + size
    return mode, values


def owner_request(raw, seconds):
    require(len(raw) >= 128 and raw[:8] == b"HIACOW01", "original cold-owner request header")
    words = struct.unpack_from("<16Q", raw)
    require(words[4] == seconds and words[3] == words[2] + seconds * 1_000_000_000
            and words[11:16] == (1, 4, 2, 0, 0),
            "original fault owner request limits or vector extents differ")
    at, strings = 128, []
    for _ in range(5):
        require(len(raw) - at >= 8, "truncated owner string length")
        length, = struct.unpack_from("<Q", raw, at)
        at += 8
        require(length <= 4095 and at + length < len(raw)
                and raw[at + length] == 0 and b"\0" not in raw[at:at + length],
                "owner string extent or terminator")
        strings.append(raw[at:at + length])
        at += length + 1
    require(strings == [b"child", b"PATH=", b"LANG=C.UTF-8", b"LC_ALL=C.UTF-8", b"TZ=UTC"]
            and len(raw) - at == 16, "original fault argv/environment/pass domain differs")
    passed = struct.unpack_from("<2Q", raw, at)
    require(all(2 <= descriptor <= 0x7fffffff for descriptor in passed)
            and passed[0] != passed[1], "original fault passed descriptors differ")
    return words, passed


def fault_result(raw, frame, mode):
    require(len(frame) == 128 and frame[:8] == b"HIAQCF01", "actual fault input frame extent")
    inputs = struct.unpack_from("<15Q", frame, 8)
    require(inputs[0] == mode and mode in (1, 2, 3) and all(value == 0 for value in inputs[3:]),
            "original fault mode or reserved input bytes differ")
    qmode, parts = qrr(raw)
    require(qmode == 1 and parts["stdout"] == parts["stderr"] == parts["shared"] == b"",
            "original fault result streams or owner mode differ")
    request, passed = owner_request(parts["request"], 15)
    require(inputs[1:3] == passed, "actual fault input does not select its passed target/input descriptors")
    owner = parts["owner"]
    require(len(owner) >= 256 and owner[:8] == b"HIACOR01", "fault complete owner receipt header")
    w = struct.unpack_from("<32Q", owner)
    require(w[1] == 1 and w[2] > 1 and w[3] == request[1]
            and len({w[2], w[3], w[8]}) == 3 and w[8] > 1
            and w[4:7] == request[2:5] and w[7] == 3_000_000_000
            and w[9] == 4 and w[10] == 0 and w[11:14] == (1, 1, 1)
            and w[14:19] == (0, 0, 4, 0, 1)
            and w[21] == 0 and w[22] == 1 and w[24] == 0
            and w[25:32] == (4096, 16384, 65536, 1, 0, 0, 0)
            and w[4] <= w[19] <= w[5] and w[20] == w[19] + 3_000_000_000
            and w[19] <= w[23] <= w[20]
            and len(owner) == 256 + w[16] * 40 + w[18] * 48,
            "fault owner must retain the complete original exit4/cleanup/ECHILD result")
    owned = struct.unpack_from("<6Q", owner, 256)
    events = [struct.unpack_from("<5Q", owner, 256 + w[18] * 48 + index * 40) for index in range(w[16])]
    require([row[0] for row in events] == [1, 3, 2, 5]
            and all(row[2] == w[8] for row in events)
            and events[1][3:] == (1, 4) and events[3][4] == 4
            and owned[0] == w[8] and owned[4] == w[2] and owned[5] == 2,
            "fault event/owned identity or terminal result differs")
    return {"mode": mode, "pid": w[8], "owner_pid": w[2], "phase_parent_pid": w[3],
            "exec_elf_fd": passed[0], "input_fd": passed[1], "child_exit_code": 4,
            "timeout_flag": 0, "cleanup_complete": True, "final_echild": True,
            "owner_elapsed_ns": w[19] - w[4], "cleanup_ns": w[23] - w[19],
            "actual_input": content(frame), "actual_input_hex": frame.hex(),
            "complete_qrr": content(raw), "complete_qrr_hex": raw.hex(),
            "complete_owner": content(owner), "owner_words": list(w),
            "events": [list(row) for row in events], "owned": [list(owned)]}


def validator_result(raw):
    mode, parts = qrr(raw)
    owner = parts["owner"]
    require(mode == 0 and parts["stdout"] == b"HIAQOK01"
            and parts["stderr"] == parts["shared"] == b""
            and len(owner) == 128 and owner[:8] == b"HIASBR01",
            "original fault validator result is not the original successful observation")
    w = struct.unpack_from("<15Q", owner, 8)
    require(w[0:3] == (0, 0, 0) and w[3] > 1 and w[4:6] == (8, 8)
            and w[6:11] == (0, 0, 0, 0, 0) and w[11:13] == (1, 1) and w[14] == 1,
            "original validator exit/output/reap result differs")
    return {"output": "HIAQOK01", "exit_code": 0, "complete_qrr": content(raw),
            "complete_qrr_hex": raw.hex()}


def collect_faults(plan, compressed, phase):
    expected = CLI[phase]
    require(content(plan) == {key: expected[key] for key in ("bytes", "sha256")}
            and len(plan) >= 32 and plan[:8] == b"HIAQPL01"
            and struct.unpack_from("<3Q", plan, 8) == (expected["nodes"], 0, 0),
            "original complete CLI plan differs")
    logical, chunk_counts = decode_journal(compressed)
    p, at, handles, selected = 32, 0, {}, {}
    fault_indices = {row[0]: (mode, row[1], row[2])
                     for mode, row in enumerate(expected["cases"], 1)}
    validator_indices = {row[1] for row in expected["cases"]}
    comparison_indices = {row[2] for row in expected["cases"]}
    for index in range(expected["nodes"]):
        require(p + 32 <= len(plan) and at + 64 <= len(logical), "truncated complete plan/journal domain")
        op, handle, nargs, payload_size = struct.unpack_from("<4Q", plan, p)
        require(nargs <= 1024 and payload_size <= 64 * MIB, "bounded plan vector")
        extent = nargs * 8 + payload_size
        require(p + 32 + extent <= len(plan), "plan node extent")
        magic, seen, jop, jhandle, jnargs, jpayload, size, failure = struct.unpack_from("<8s7Q", logical, at)
        require(magic == b"HIAQJL01" and (seen, jop, jhandle, jnargs, jpayload)
                == (index, op, handle, nargs, payload_size) and failure == 0
                and at + 64 + extent + size <= len(logical)
                and logical[at + 64:at + 64 + extent] == plan[p + 32:p + 32 + extent],
                "journal changed the original plan operation/arguments/payload or failed")
        args = struct.unpack_from("<" + "Q" * nargs, plan, p + 32) if nargs else ()
        result = memoryview(logical)[at + 64 + extent:at + 64 + extent + size]
        if index in fault_indices:
            mode, validator, comparison = fault_indices[index]
            require(op == 5 and nargs == 7 and args[2:5] == (15, 0, 1)
                    and args[0] in handles and args[1] in handles
                    and content(handles[args[0]]) == FAULT,
                    "original fault does not invoke the exact retained fault image")
            row = fault_result(bytes(result), bytes(handles[args[1]]), mode)
            row.update(phase=phase, op5_node=index, original_validator_op5_node=validator,
                       original_comparison_node=comparison)
            selected[index] = row
        elif index in validator_indices:
            require(op == 5 and nargs == 5 and args[2:5] == (20, 0, 0),
                    "original fault validator invocation differs")
            selected[index] = validator_result(bytes(result))
        elif index in comparison_indices:
            require(op == 6 and handle == 0 and size == 0, "original fault comparison did not pass")
            selected[index] = {"original_comparison_passed": True}
        if op == 11:
            for dropped in args:
                handles.pop(dropped, None)
        if handle != 0:
            handles[handle] = result
        p += 32 + extent
        at += 64 + extent + size
    require(p == len(plan) and at == len(logical), "plan/journal has missing or trailing complete nodes")
    cases = []
    for fault, validator, comparison in expected["cases"]:
        require({fault, validator, comparison} <= set(selected), "one original fault witness is missing")
        cases.append({**selected[fault], "original_validator": selected[validator], **selected[comparison]})
    require(len({row["pid"] for row in cases}) == 3, "fault PIDs overlap within the original phase")
    return {"phase": phase, "plan": content(plan), "journal": content(compressed),
            "logical_journal": content(logical), "full_node_domain": expected["nodes"],
            "chunk_counts": chunk_counts, "cases": cases}



def associate_trace(raw, cases):
    """Associate six admitted original owner PIDs, after the unchanged global guard."""
    selected = {row["pid"]: row for row in cases}
    require(len(selected) == 6, "six original negative-case PIDs must be distinct")
    pending, rows, terminals = {}, {pid: [] for pid in selected}, {}
    for line in raw.decode("ascii").splitlines(keepends=True):
        require(line.endswith("\n"), "truncated case trace line")
        match = re.fullmatch(r"(?:\[pid\s+)?([0-9]+)(?:\])?\s+(.+)\n", line)
        require(match is not None, "invalid complete case trace line")
        pid, body = int(match[1]), match[2]
        if pid not in selected:
            continue
        resumed = re.fullmatch(r"<\.\.\. (execve|execveat) resumed>(.*)", body)
        if resumed:
            require(pid in pending and pending[pid][0] == resumed[1], "unmatched selected trace resume")
            _, prefix = pending.pop(pid)
            body = prefix + resumed[2]
        if body.startswith(("execve(", "execveat(")):
            require(pid not in pending and pid not in terminals, "selected trace process reuse")
            kind = body.split("(", 1)[0]
            if body.endswith("<unfinished ...>"):
                pending[pid] = (kind, body[:-len("<unfinished ...>")])
                continue
            require(kind == "execveat" and re.match(r'^execveat\([0-9]+, "", ', body)
                    and re.search(r", AT_EMPTY_PATH\s*\)\s+=", body)
                    and re.search(r"\)\s+=\s+(?:0|-1 [A-Z0-9_]+ \([^\n]*\))$", body),
                    "original fault trace still lacks a literal empty path")
            rows[pid].append(body)
        elif body.startswith("+++"):
            terminal = re.fullmatch(r"\+\+\+ exited with ([0-9]+) \+\+\+", body)
            require(terminal is not None and pid not in pending and pid not in terminals,
                    "original fault has an invalid or missing normal terminal trace")
            terminals[pid] = int(terminal[1])
        else:
            require(body.startswith("--- SIG") and body.endswith(" ---"), "unexpected selected trace event")
    require(not pending, "selected fault trace has unfinished calls")
    result = []
    for pid, row in selected.items():
        require(terminals.get(pid) == 4 and rows[pid], "original fault exit4 is not externally visible")
        target = [body for body in rows[pid] if body.startswith(
            'execveat(' + str(row["exec_elf_fd"]) + ', "", ') and re.search(r"\)\s+=\s+0$", body)]
        require(len(target) == 1, "original undumpable target descriptor call is not uniquely decoded")
        result.append({"phase": row["phase"], "mode": row["mode"], "pid": pid,
                       "input_exec_fd": row["exec_elf_fd"], "literal_empty_target_call": target[0],
                       "all_selected_exec_calls": rows[pid], "terminal_exit_code": terminals[pid],
                       "identity_source": "complete original phase QRR/owner receipt and actual input frame"})
    return result


def original_data_controls():
    """Read-only original-byte and malformed-data checks; no native fixture is authored."""
    observed = []
    for case in ORIGINAL_FAULT_DATA:
        raw, frame = bytes.fromhex(case["qrr_hex"]), bytes.fromhex(case["input_hex"])
        actual = fault_result(raw, frame, case["mode"])
        require(actual["pid"] == case["expected_pid"]
                and actual["exec_elf_fd"] == case["expected_exec_fd"]
                and actual["owner_words"][1:] == case["owner_fields"],
                "original six-receipt decoder disagrees with the retained complete raw record")
        validator_result(bytes.fromhex(case["validator_qrr_hex"]))
        observed.append({"phase": case["phase"], "mode": case["mode"],
                         "original_qrr": content(raw), "original_input": content(frame)})
    def rejected(label, callback):
        try:
            callback()
        except (ValueError, struct.error, UnicodeError):
            return {"name": label, "rejected": True}
        raise ValueError("malformed data was accepted: " + label)
    raw = bytes.fromhex(ORIGINAL_FAULT_DATA[0]["qrr_hex"])
    frame = bytes.fromhex(ORIGINAL_FAULT_DATA[0]["input_hex"])
    mutations = []
    for label, changed in (
        ("truncated QRR", raw[:-1]),
        ("trailing QRR byte", raw + b"x"),
        ("wrong QRR reserved", raw[:56] + struct.pack("<Q", 1) + raw[64:]),
        ("wrong child exit", raw[:64 + 9 * 8] + struct.pack("<Q", 0) + raw[64 + 10 * 8:]),
        ("timeout cannot mean completed", raw[:64 + 10 * 8] + struct.pack("<Q", 1) + raw[64 + 11 * 8:]),
        ("missing ECHILD", raw[:64 + 22 * 8] + struct.pack("<Q", 0) + raw[64 + 23 * 8:]),
    ):
        mutations.append(rejected(label, lambda changed=changed: fault_result(changed, frame, 1)))
    literal = b"original receipt data" * 4
    first = struct.pack("<8s3Q", OLD, len(literal), len(literal), 0) + literal
    reference = struct.pack("<8s4Q", b"HIAQAZ03", len(literal), 8, 3, 0)
    require(decode_journal(first + reference)[0] == literal * 2,
            "literal/back-reference data decoder differs")
    for label, bad in (
        ("reference to itself", struct.pack("<8s4Q", b"HIAQAZ03", 4, 8, 3, 0)),
        ("reference to payload interior", first + reference[:-8] + struct.pack("<Q", 33)),
        ("reference logical extent mismatch", first + struct.pack("<8s4Q", b"HIAQAZ03", 1, 8, 3, 0)),
        ("reference to a reference", first + reference + reference[:-8] + struct.pack("<Q", len(first))),
        ("truncated reference", first + reference[:-1]),
    ):
        mutations.append(rejected(label, lambda bad=bad: decode_journal(bad)))
    fake = {"pid": 11, "phase": "data-only", "mode": 1, "exec_elf_fd": 9}
    cases = [{**fake, "pid": pid} for pid in range(11, 17)]
    def lines(opaque=False):
        return "".join(str(row["pid"]) + ' execveat(9, ' + ('0x1234' if opaque else '""')
                       + ', ["child"], 0x9, AT_EMPTY_PATH) = 0\n'
                       + str(row["pid"]) + " +++ exited with 4 +++\n" for row in cases).encode()
    require(len(associate_trace(lines(), cases)) == 6, "literal-path data association differs")
    mutations.append(rejected("opaque pointer remains refused", lambda: associate_trace(lines(True), cases)))
    return {"original_complete_fault_receipts": observed, "malformed_data": mutations,
            "literal_reference_data": True, "literal_trace_data": True,
            "product_executed": False, "privilege_setup": False,
            "qualification_inherited": False}


def file_inventory(root, paths, observer):
    result = {}
    for path in sorted(set(Path(path).absolute() for path in paths)):
        require(path.is_relative_to(root), "bound output escapes this fresh evidence directory")
        before = path.lstat()
        pin = observer.pin(path)
        require(physical(path.lstat()) == physical(before), "bound evidence changed during full hashing")
        result[path.relative_to(root).as_posix()] = {"pin": pin, "physical": list(physical(before))}
    return result


def recheck_inventory(root, inventory, observer):
    require(type(inventory) is dict and 1 <= len(inventory) <= 20000, "bound evidence inventory is invalid")
    for name, row in inventory.items():
        require(type(name) is str and not name.startswith("/")
                and all(part not in ("", ".", "..") for part in name.split("/")),
                "bound evidence path is not relative and canonical")
        path = root / name
        require(list(physical(path.lstat())) == row["physical"]
                and observer.pin(path) == row["pin"]
                and list(physical(path.lstat())) == row["physical"], "bound evidence changed: " + name)



def modules(runtime):
    chain = load_source("fixed_private_cold_chain", runtime / "tests/hia_native_execution_chain.py",
                        RUNTIME_PINS["tests/hia_native_execution_chain.py"])
    language = load_source("fixed_private_cold_physical_readers", runtime / "tests/hia_native_language_coverage.py",
                           RUNTIME_PINS["tests/hia_native_language_coverage.py"])
    return chain, language, chain.observer, chain.custody


def preflight(args):
    identity = verify_sources(args.runtime, args.hepta, args.distribution, args.expected_runtime)
    # Fresh checkouts must not contain any non-Git bytecode used by nested retained readers.
    for source in (args.runtime / "tests", args.hepta / "tools"):
        require(not any(source.rglob("*.pyc")), "fresh reader source contains cached bytecode")
    controls = original_data_controls()
    return {"schema": SCHEMA, "status": "SOURCE_AND_DATA_CONTROLS_PASS",
            "qualification_scope": "SOURCE_AND_DATA_ONLY", "identity": identity,
            "controls": controls, "native_executed": False, "capability_granted": False,
            "absolute_proof": False, "qualification_inherited": False}


def admit(args):
    identity = verify_sources(args.runtime, args.hepta, args.distribution, args.expected_runtime)
    chain, language, observer, custody = modules(args.runtime)
    root, staging, toolchain, cold = args.evidence, args.evidence / "bootstrap", args.evidence / "toolchain", args.evidence / "cold"
    report_path = cold / "final-cold.json"
    binding, sources = chain.distribution_reader.admit_staged_distribution(
        args.hepta, args.distribution, F, D, staging)
    contract, source_again = custody.admit_hepta_source_contract(args.hepta)
    require(sources == source_again and len(sources) == 1910,
            "the complete original 1910-source closure is required")
    source_path = staging / "source"
    roots, entry = staging / "bootstrap", staging / "hia-cold-build"
    entry_pin = {key: binding["executables"]["hia-cold-build"][key] for key in ("bytes", "sha256")}
    prebuild = observer.admit_execution(root / "stage/prebuild-execution", source=F, stage="prebuild",
        expected_argv=[str(entry), "--source", str(source_path), "--bootstrap", str(roots), "--output", str(toolchain)],
        expected_entry=entry_pin, expected_result=toolchain / "build.receipt",
        owner_receipt=toolchain / "process-owner.receipt")
    tools, construction = chain.admit_construction(args.hepta, toolchain, sources,
        magic=b"HIATBOK1", recipe="examples/hia_bootstrap/cold_build_recipe.hiadat")
    for name in (*chain.distribution_reader.ROOT_NAMES, chain.distribution_reader.ENTRY):
        require(tools.get(name) == {key: binding["executables"][name][key] for key in ("bytes", "sha256")},
                "prebuild did not independently reconstruct the complete original root: " + name)
    require(tools.get("roots/artifact-051-fault") == FAULT, "retained original fault tool differs")
    cold_observation = observer.admit_execution(root / "stage/cold-execution", source=F, stage="cold",
        expected_argv=[str(toolchain / "hia-cold"), "--source", str(source_path), "--output", str(cold),
                       "--toolchain", str(toolchain), "--bundle", str(toolchain / "cold-bundle.hiadat")],
        expected_entry=tools["hia-cold"], expected_result=report_path,
        owner_receipt=cold / "process-owner.receipt")
    pre_row = observer.read_json(root / "stage/prebuild-execution/observation.json")
    cold_row = observer.read_json(root / "stage/cold-execution/observation.json")
    for row in (pre_row, cold_row):
        require(row["private_tracer_required"] is True and row["tracer_terminal_observed"] is True
                and row["observer_timeout_seconds"] == 360
                and row["qualified_scope"] == SCOPE and row["tracer_image_identity_method"] == IDENTITY_METHOD
                and row["absolute_proof"] is False, "required actual private tracer evidence is incomplete")
    require(pre_row["private_tracer"] == cold_row["private_tracer"],
            "prebuild and cold did not retain the same exact private lease")
    raw_cold = ordinary(report_path, 64 * MIB)
    report = custody.native_json(raw_cold)
    b3 = ordinary(cold / "qualification/base/B3.flat", MIB)
    observer_image = ordinary(cold / "qualification/base/native-observer.elf", 1107)
    require(content(observer_image) == INDEPENDENT_OBSERVER, "independent ABI observer bytes changed")
    native = load_source("fixed_original_cold_report_admission", args.hepta / "tools/hia_native_cold_admission.py",
                         HEPTA_PINS["tools/hia_native_cold_admission.py"])
    require(native.admit_native_report(b3, raw_cold, contract=contract, sources=sources,
                                      observer_bytes=observer_image) == sources,
            "complete original native cold report admission failed")
    require(sum(row["node_count"] for row in report["phases"]) == 479882,
            "original 479882-node domain changed")
    _, reread_observer, generations = language.cold_successors(report_path,
        {"cold_report_sha256": sha256(raw_cold).hexdigest(), "compiler_sha256": sha256(b3).hexdigest()})
    require(reread_observer == observer_image, "independent observer changed during physical successor admission")
    phase_paths = []
    for row in report["phases"]:
        phase_paths += [cold / "qualification" / (row["id"] + ".hiaqar"),
                        cold / "qualification" / row["id"] / "evidence.hiaqj"]
    require(sum(path.lstat().st_size for path in phase_paths) <= 8 * 1024 * MIB,
            "physical phase evidence exceeds the declared read-only 8GiB bound")
    phases = language.phase_evidence(report_path)
    decoded = []
    for phase in CLI:
        plan = ordinary(args.hepta / "examples/hia_bootstrap/cold_plans" / (phase + ".hiacases"), 64 * MIB)
        journal = ordinary(cold / "qualification" / phase / "evidence.hiaqj", MAX_LOGICAL)
        decoded.append(collect_faults(plan, journal, phase))
    cases = [case for row in decoded for case in row["cases"]]
    trace = ordinary(root / "stage/cold-execution/execution.trace", 64 * MIB)
    association = associate_trace(trace, cases)
    require(content(trace) == {key: cold_observation["trace"][key] for key in ("bytes", "sha256")},
            "case association did not read the globally admitted complete original trace")
    # Preserve whole physical cold sources as well as the independently selected F.
    source_outputs = []
    for name, digest in sources.items():
        path = cold / "source" / name
        raw = custody.ordinary_bytes(path, 64 * MIB, allow_empty=True)
        require(sha256(raw).hexdigest() == digest, "physical cold source differs: " + name)
        source_outputs.extend((path, staging / "source" / name))
    bound = [report_path, cold / "master.receipt", cold / "process-owner.receipt",
             toolchain / "build.receipt", toolchain / "process-owner.receipt",
             toolchain / "source.manifest.hiasxm", toolchain / "toolchain.manifest.hiasxm",
             root / "stage/native-trace-observer/lease.json",
             root / "stage/source-tuple-admission.json", root / "stage/source-tuple-checkouts.json",
             root / "stage/bootstrap-distribution.json"]
    require(len(ordinary(cold / "master.receipt", 11648)) == 11648,
            "complete original sixty-phase master receipt is missing")
    bound += [toolchain / name for name in tools] + phase_paths + source_outputs
    bound += [Path(row["path"]) for row in generations.values()]
    bound += [staging / "hia-cold-build", *(roots / name for name in chain.distribution_reader.ROOT_NAMES)]
    for directory in (root / "stage/prebuild-execution", root / "stage/cold-execution"):
        bound += [directory / name for name in ("observation.json", "privileges.json", "stdout", "stderr", "execution.trace")]
    for row in construction["stages"]:
        directory = toolchain / "build-evidence" / ("s" + str(row["id"]))
        bound += [directory / "driver.receipt", directory / "evidence.hiaqj"]
    inventory = file_inventory(root, bound, observer)
    # Second full source admission is deliberate; neither native claims nor Git status replace it.
    following, following_sources = chain.distribution_reader.admit_staged_distribution(
        args.hepta, args.distribution, F, D, staging)
    require(following == binding and following_sources == sources,
            "source/distribution physical bytes changed during full admission")
    require(verify_sources(args.runtime, args.hepta, args.distribution, args.expected_runtime) == identity,
            "exact source identity changed during full admission")
    return {"schema": SCHEMA, "status": "ADMITTED_AWAITING_CAPABILITY_REVOKE", "passed": False,
            "qualified_scope": SCOPE, "tracer_image_identity_method": IDENTITY_METHOD,
            "absolute_proof": False, "qualification_inherited": False,
            "identity": identity, "distribution_binding": binding,
            "prebuild": prebuild, "prebuild_construction": construction, "cold_observation": cold_observation,
            "private_profile": pre_row["private_tracer"],
            "native_cold": {"scope": "NATIVE_COLD_COMPILER_ONLY", "status": "PASS",
                "report": content(raw_cold), "phase_count": len(report["phases"]), "node_count": 479882,
                "source_count": len(sources), "checks": report["checks"], "families": report["qualification_families"],
                "scheduler": report["scheduler"], "nested_wall_elapsed_ns": report["nested_wall_elapsed_ns"],
                "cleanup_wall_elapsed_ns": report["cleanup_wall_elapsed_ns"],
                "qualification_wall_limit_seconds": 180, "cleanup_wall_limit_seconds": 3},
            "physical_generations": generations, "physical_phases": phases,
            "original_faults": decoded, "literal_empty_path_associations": association,
            "bound_output_inventory": inventory, "whole_runtime_replaced": False,
            "release_qualified": False, "installed_qualified": False, "mcp_qualified": False,
            "rust_qualified": False, "old_6ed_external_trace_status": "HOLD",
            "source_terminal_reread": True}



def cleanup_state(args):
    """Observe the one fixed private path even if setup/revoke failed; do not clean it."""
    helper = load_source("fixed_private_tracer_state_reader",
        args.runtime / "tests/fixtures/hia_native_trace_privileges.py",
        RUNTIME_PINS["tests/fixtures/hia_native_trace_privileges.py"])
    directory = args.evidence / "stage/native-trace-observer"
    result = {"schema": "hepta.runtime.private-tracer-path-observation.v1",
              "status": "READ_ONLY_PRIVATE_PATH_OBSERVATION", "passed": False,
              "path": str(directory), "cleanup_executed_by_reader": False,
              "native_executed_by_reader": False, "execution_or_terminal_authority": False}
    try:
        if not directory.exists() and not directory.is_symlink():
            result["directory_exists"] = False
            return result
        result["directory_exists"] = True
        result["directory_physical"] = helper.private_directory(directory)
        for name in ("strace", "lease.json", "cleanup.json"):
            path = directory / name
            if not path.exists() and not path.is_symlink():
                result[name] = {"exists": False}
                continue
            result[name] = {"exists": True, "record": helper.file_record(path)}
        copied = result["strace"]
        result["copy_observed_without_capability_or_execute_permission"] = (
            copied.get("exists") is True and not copied["record"]["capability_hex"]
            and stat.S_IMODE(copied["record"]["physical"][2]) == 0o400)
    except Exception as exc:
        result["observation_error"] = {"type": type(exc).__name__, "message": str(exc)}
    return result


def finalize(args):
    require(re.fullmatch(r"[0-9a-f]{64}", args.expected_admission_sha or "") is not None,
            "the prior admission step's complete SHA is required")
    raw = ordinary(args.evidence / "review/admission.json", 16 * MIB)
    require(sha256(raw).hexdigest() == args.expected_admission_sha,
            "the admitted report was replaced after its producing step")
    admitted = object_json(raw)
    require(admitted["schema"] == SCHEMA and admitted["status"] == "ADMITTED_AWAITING_CAPABILITY_REVOKE"
            and admitted["passed"] is False and admitted["qualified_scope"] == SCOPE
            and admitted["tracer_image_identity_method"] == IDENTITY_METHOD
            and admitted["absolute_proof"] is False and admitted["old_6ed_external_trace_status"] == "HOLD",
            "prior admission did not retain its explicit limited scope")
    identity = verify_sources(args.runtime, args.hepta, args.distribution, args.expected_runtime)
    require(identity == admitted["identity"], "source identity changed before final revoke admission")
    chain, _, observer, _ = modules(args.runtime)
    helper = observer.privilege_helper()
    directory = args.evidence / "stage/native-trace-observer"
    profile = admitted["private_profile"]
    require(helper.private_directory(directory) == profile["directory_physical"]
            and {path.name for path in directory.iterdir()} == {"strace", "lease.json", "cleanup.json"},
            "retired private tracer directory identity or member domain differs")
    cleanup_raw = ordinary(directory / "cleanup.json", MIB)
    cleanup = object_json(cleanup_raw)
    require(cleanup.get("schema") == "hepta.runtime.private-ptrace-observer-cleanup.v1"
            and cleanup.get("lease") == profile["lease"]
            and cleanup.get("before") == profile["definition"]["private_strace"]
            and cleanup.get("after") == helper.file_record(directory / "strace")
            and cleanup.get("capability_removed") is True and cleanup.get("execute_permission_removed") is True
            and cleanup.get("product_executed_by_cleanup") is False and cleanup.get("whole_stack_native") is False,
            "private capability/execute-permission cleanup is not bound to this run")
    state_raw = ordinary(args.evidence / "review/private-path-state.json", MIB)
    state = object_json(state_raw)
    require(state.get("copy_observed_without_capability_or_execute_permission") is True
            and state.get("strace", {}).get("record") == cleanup["after"]
            and state.get("cleanup_executed_by_reader") is False,
            "independent private path readback does not confirm the cleanup result")
    before, after = cleanup["before"], cleanup["after"]
    require(after["pin"] == before["pin"] and after["physical"][:2] == before["physical"][:2]
            and not after["capability_hex"] and stat.S_IMODE(after["physical"][2]) == 0o400,
            "private tracer remains privileged/executable or changed complete bytes")
    require(helper.file_record(directory / "lease.json") == profile["lease"]
            and helper.file_record(helper.SYSTEM_STRACE, system=True) == profile["definition"]["system_strace"]
            and helper.kernel_identity() == profile["definition"]["kernel"],
            "lease, original system tracer or kernel changed")
    recheck_inventory(args.evidence, admitted["bound_output_inventory"], observer)
    binding, sources = chain.distribution_reader.admit_staged_distribution(
        args.hepta, args.distribution, F, D, args.evidence / "bootstrap")
    require(binding == admitted["distribution_binding"] and len(sources) == 1910
            and verify_sources(args.runtime, args.hepta, args.distribution, args.expected_runtime) == identity,
            "terminal full source/distribution reread differs")
    return {"schema": SCHEMA, "status": "PRIVATE_OBSERVER_ORIGINAL_COLD_PASS", "passed": True,
            "qualified_scope": SCOPE, "tracer_image_identity_method": IDENTITY_METHOD,
            "absolute_proof": False, "qualification_inherited": False, "identity": identity,
            "admission": content(raw), "cleanup": {"pin": content(cleanup_raw), "observation": cleanup},
            "independent_private_path_observation": content(state_raw),
            "original_fault_modes": [1, 2, 3], "both_original_compilers": True,
            "full_original_phase_count": 60, "full_original_node_count": 479882,
            "full_original_source_count": 1910, "all_fourteen_cold_checks": True,
            "all_nineteen_families_both_compilers": True, "seven_initial_roots_rebuilt": True,
            "all_six_original_undumpable_target_calls_literal_empty": True,
            "actual_entry_caps_zero_nnp1_seccomp2": True, "actual_tracer_only_cap_sys_ptrace": True,
            "actual_tracer_pidfd_and_terminal_confirmed": True, "source_terminal_reread": True,
            "bound_outputs_terminal_reread": True, "whole_runtime_replaced": False,
            "release_qualified": False, "installed_qualified": False, "mcp_qualified": False,
            "rust_qualified": False, "old_6ed_external_trace_status": "HOLD"}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("preflight", "admit", "cleanup-state", "finalize"))
    for name in ("runtime", "hepta", "distribution", "evidence", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--expected-runtime", required=True)
    parser.add_argument("--expected-admission-sha")
    parser.add_argument("--github-output", type=Path)
    args = parser.parse_args()
    for name in ("runtime", "hepta", "distribution", "evidence", "output"):
        setattr(args, name, getattr(args, name).absolute())
    started = time.monotonic_ns()
    try:
        result = {"preflight": preflight, "admit": admit, "cleanup-state": cleanup_state, "finalize": finalize}[args.operation](args)
    except BaseException as exc:
        # Retain the failure, never transform it into a passing or retried qualification.
        result = {"schema": SCHEMA, "status": "HOLD", "passed": False, "operation": args.operation,
                  "error": {"type": type(exc).__name__, "message": str(exc)}, "absolute_proof": False,
                  "native_executed_by_reader": False, "original_requests_replayed": False}
        result["reader_elapsed_ns"] = time.monotonic_ns() - started
        write_json(args.output, result)
        raise
    result["reader_elapsed_ns"] = time.monotonic_ns() - started
    pin = write_json(args.output, result)
    if args.github_output is not None:
        require(args.operation == "admit", "only the completed admission step emits its final content pin")
        with args.github_output.open("a") as stream:
            stream.write("admission_sha256=" + pin["sha256"] + "\n")
    print(json.dumps({"status": result["status"], "output": str(args.output), **pin}, sort_keys=True))


if __name__ == "__main__":
    main()
