#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive explicit build and registry additions, retaining every prior inverse."""
from pathlib import Path
import argparse
import ast
import hashlib
import json


PINS = {
    "scripts/public_nine_build.py": {"bytes": 61989,
        "sha256": "999ab6ffd81c16048322532b43666309fd2803c0143092032b473b17de88f448"},
    "scripts/hia_native_runtime_mcp_build.py": {"bytes": 12799,
        "sha256": "ffe6c5b51bd005d86308b190284e8eb633c19ea3070ed045a0d99b000d481121"},
    "scripts/hia_native_route_registry.py": {"bytes": 31616,
        "sha256": "51d9e725b40e33d218e6dbf1b458b507e79c7ed3f7d1d43f5b3a4b0b847398bb"},
    "scripts/test_hia_native_route_registry.py": {"bytes": 13737,
        "sha256": "655a0430a5d1440b2a536ce883d9bab19947ab34dd5a58cf8d9521aee36e1919"},
}


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def derive(root):
    files, relations = {}, {}
    for name, expected in PINS.items():
        original = (root / "authoring/host_processes_public/retained_build" / name).read_bytes()
        assert identity(original) == expected, ("complete preceding source differs", name)
        current, changes = original.decode(), []

        def replace(old, new, count=1):
            nonlocal current
            actual = current.count(old)
            assert actual == count, (name, old, actual, count)
            current = current.replace(old, new)
            changes.append({"before": old, "after": new, "count": count})

        if name.endswith("/public_nine_build.py"):
            anchor = "from public_process_list_build import extend_adapter as extend_process_list_adapter\n"
            replace(anchor, anchor + "from public_host_processes_build import (extend_adapter as extend_host_processes_adapter,\n"
                    "    build_dependencies as build_host_processes_dependencies)\n")
            replace("('mcp', 'public_process_list_frontend', 'history.v1')",
                    "('mcp', 'public_host_processes_frontend', 'history.v1')")
            anchor = "    ('rf_owner', 'effect_owner_fence', 'standard'),\n"
            rows = (("host_processes_gateway", "host_processes_call"),
                    ("host_processes_params", "host_processes_params"),
                    ("host_processes_config", "public_host_processes_config_v1"),
                    ("host_processes_wire", "host_processes_wire"),
                    ("host_processes_result", "host_processes_result"),
                    ("host_processes_error", "host_processes_result_error"),
                    ("host_processes_pretty", "host_processes_result_pretty"))
            replace(anchor, "".join("    " + repr((member, source, "history.v1")) + ",\n"
                                    for member, source in rows) + anchor)
            replace("              'service_helpers', 'service_pretty', None, None])",
                    "              'service_helpers', 'service_pretty', 'host_processes_gateway', 'read_ssh'])")
            anchor = "    raise ValueError('native process_list fixed global domain differs')\n"
            replace(anchor, anchor +
                    "EXTRA.extend(['host_processes_params', 'host_processes_config', 'host_processes_wire',\n"
                    "              'host_processes_result', 'host_processes_error', 'host_processes_pretty', 'host_processes_helpers'])\n"
                    "if len(EXTRA) != 142 or EXTRA[126:128] != ['host_processes_gateway', 'read_ssh']:\n"
                    "    raise ValueError('native host_processes fixed global domain differs')\n")
            replace("return extend_audit_intent(root, extend_process_list_adapter(root, extend_adapter(root, previous)))",
                    "return extend_host_processes_adapter(root,\n"
                    "        extend_audit_intent(root, extend_process_list_adapter(root, extend_adapter(root, previous))))")
            replace("    images.update(public_images)\n", "    images.update(public_images)\n"
                    "    host_images, host_build = build_host_processes_dependencies(root, build, folder)\n"
                    "    images.update(host_images)\n")
            replace("len(physical) != len(MEMBERS) + 6 or len(MEMBERS) != 158",
                    "len(physical) != len(MEMBERS) + 7 or len(MEMBERS) != 165")
            replace("+ catalog_build['additional_runtime_hia_images'] + public_build['runtime_hia_image_instances']),",
                    "+ catalog_build['additional_runtime_hia_images'] + public_build['runtime_hia_image_instances']\n"
                    "                  + host_build['runtime_hia_image_instances']),")
            anchor = "              'public_hia_service_dependencies': public_build,\n"
            replace(anchor, anchor + "              'host_processes_dependencies': host_build,\n"
                    "              'host_processes_public_selector': 44,\n"
                    "              'host_processes_globals': [126,127,135,136,137,138,139,140,141],\n"
                    "              'host_processes_gateway_children': [135,11,136,127,138],\n"
                    "              'host_processes_result_children': [81,10,140,139],\n"
                    "              'host_processes_pending_edges': [[18,126],[126,127]],\n"
                    "              'host_processes_public_source_registered': True,\n"
                    "              'host_processes_public_qualified': False,\n"
                    "              'host_processes_current_unix_master_qualified': False,\n")
            replace("'private_slots': 135,", "'private_slots': 142,")
            anchor = "              'process_list_pending_node_span': [3280,3576],\n"
            replace(anchor, anchor + "              'host_processes_pending_node_span': [4096,4408],\n"
                    "              'host_processes_process_cell_offset': 28712,\n"
                    "              'pending_node_capacity': 8192, 'pending_node_guard_bytes': 4096,\n")
            replace("'host_health', 'host_list', 'process_list'",
                    "'host_health', 'host_list', 'host_processes', 'process_list'", 2)
            replace("'source_registered_route_count': 35,", "'source_registered_route_count': 36,")
            replace("'source_unregistered_route_count': 101,", "'source_unregistered_route_count': 100,")
        elif name.endswith("/hia_native_runtime_mcp_build.py"):
            replace("includes 158 direct HIA members", "includes 165 direct HIA members")
            replace("adds 61 runtime images, and its service-status helper adds eight.",
                    "adds 61 runtime images, its service-status helper adds eight, and its native host-process helper adds one.")
            replace("len(MEMBERS) == 158 and len(EXTRA) == 135", "len(MEMBERS) == 165 and len(EXTRA) == 142")
            replace('"service_wire", "service_helpers", "service_pretty", None, None]',
                    '"service_wire", "service_helpers", "service_pretty", "host_processes_gateway", "read_ssh"]')
            old = "and EXTRA[128:135] == ['process_list_gateway', 'process_list_registry', 'process_params', 'process_record_io', 'process_record', 'process_list_rows', 'process_errno'],"
            replace(old, old[:-1] + "\n                and EXTRA[135:142] == ['host_processes_params', 'host_processes_config', 'host_processes_wire',\n"
                    "                    'host_processes_result', 'host_processes_error', 'host_processes_pretty', 'host_processes_helpers'],")
            replace('md["physical_images"] == 164 and len(md["members"]) == 158 and md["runtime_hia_images"] == 332',
                    'md["physical_images"] == 172 and len(md["members"]) == 165 and md["runtime_hia_images"] == 340')
            replace("fresh == 158 - len(reuse)", "fresh == 165 - len(reuse)")
            replace("physical_images=164, runtime_hia_images=332,", "physical_images=172, runtime_hia_images=340,")
            replace("direct_hia_members=158,", "direct_hia_members=165,")
            anchor = "            process_list_public_source_registered=True, process_list_public_qualified=False,\n"
            replace(anchor, anchor +
                    "            host_processes_slots=[126,127,135,136,137,138,139,140,141], host_processes_public_selector=44,\n"
                    "            host_processes_public_source_registered=True, host_processes_public_qualified=False,\n"
                    "            host_processes_current_unix_master_qualified=False, fresh_host_processes_helper_compiles=1,\n")
        elif name.endswith("/hia_native_route_registry.py"):
            replace('FRONTEND_COMPOSITION = "native/public_process_list_frontend_composition.json"',
                    'FRONTEND_COMPOSITION = "native/public_host_processes_frontend_composition.json"')
            anchor = '    "authoring/public_process_v1/author_integration.py",\n'
            replace(anchor, anchor + '    "authoring/host_processes_public/author_integration.py",\n')
        else:
            replace("import os\n", "import os\nimport re\n")
            replace('result["source_registered_route_count"], 35', 'result["source_registered_route_count"], 36')
            replace('result["source_unregistered_route_count"], 101', 'result["source_unregistered_route_count"], 100')
            replace('result["direct_hia_members"], 158', 'result["direct_hia_members"], 165')
            replace('result["descriptor_slots"], 135', 'result["descriptor_slots"], 142')
            anchor = '            "service_status": (40, 40, 120), "process_list": (41, 41, 128),\n'
            replace(anchor, anchor + '            "host_processes": (44, 44, 126),\n')
            replace("        old = '  v402:u64 = const() {\"value\":41}'\n",
                    "        matches = re.findall(r'^  v\\d+:u64 = const\\(\\) \\{\"value\":41\\}$', body, re.M)\n"
                    "        self.assertEqual(len(matches), 1)\n        old = matches[0]\n")
            replace('body.replace(old, old.replace("41", "0"))',
                    'body.replace(old, old.replace(\'"value":41\', \'"value":0\'))')
            replace('"35 source-registered routes", "22 source-registered routes"',
                    '"36 source-registered routes", "22 source-registered routes"')
        restored = current
        for row in reversed(changes):
            assert restored.count(row["after"]) == row["count"], (name, row)
            restored = restored.replace(row["after"], row["before"])
        assert restored.encode() == original
        ast.parse(current)
        files[name] = current.encode()
        relations[name] = {"prior": identity(original), "current": identity(files[name]),
                           "changes": changes, "whole_original_source_inverse_exact": True}
    proof = {"schema": "hepta.runtime.public-host-processes.build-source-relation.v1",
             "files": relations, "author": identity(Path(__file__).read_bytes()),
             "direct_hia_members": 165, "descriptor_slots": 142,
             "expected_physical_images": 172, "expected_runtime_hia_images": 340,
             "source_registered_routes": 36, "unregistered_declarations": 100,
             "all_original_qualification_flags_remain_false": True,
             "production_activated": False, "whole_runtime_replaced": False}
    files["build_composition.json"] = (json.dumps(proof, sort_keys=True, indent=2) + "\n").encode()
    return files


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    files = derive(args.runtime.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in files.items():
        path = args.output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    print(json.dumps({name: identity(raw) for name, raw in files.items()}, sort_keys=True))
