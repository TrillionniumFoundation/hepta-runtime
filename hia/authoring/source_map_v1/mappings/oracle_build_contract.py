#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read-only admission of a freshly rebuilt, source-pinned Rust parser oracle."""
import hashlib
import json
from pathlib import Path
import re
import tomllib

CONTRACT=json.loads(r'''{"runtime_source_commit":"8da8ca25a59c186c155d9456ae17bd3836e53dd5","source_files":{"src/mcp/rea_source_map_parser.rs":{"bytes":17915,"sha256":"201ac0637581eddad3a34af444279ce73febf5dad1d29cad28ae92d556cc8cef"},"src/mcp/rea_source_map_content.rs":{"bytes":3350,"sha256":"1b1e3e62002a5c1b13b9df3735f0261c163994b4f3a78a3c2ab4fcb88c9027fb"},"src/mcp/rea_source_map.rs":{"bytes":7179,"sha256":"5818f53fca5b4a8a85c844dea7377c26198a66b6e1809f26e88e8cc078f102e0"},"src/mcp/rea_source_map_worker.rs":{"bytes":5766,"sha256":"75087faa8d5ccc6aa288243ec68b843b2ecd0204f645e631964dd2c149ddf3b8"},"src/mcp/rea_source_map_tests.rs":{"bytes":19161,"sha256":"a27d0a67503ce25d221181a359aaeb8e5b197fb59ec1acad469af28b0c5982ef"},"src/mcp/rea_source_map_content_tests.rs":{"bytes":3681,"sha256":"7fc8de0771c38172947737298c4e903db0b98a3b4fda9a9c42963487f5cb83b5"},"src/mcp/rea_files.rs":{"bytes":8671,"sha256":"a4c920dd16647f3a61cbf1f9e68b9510ae123d2d7b2a8fd6b72f13ec147f0d11"},"src/mcp/rea_files_tests.rs":{"bytes":5385,"sha256":"4eb7e89b386f493bd8feb38f9072e485abb14c8e38dc0204274c4998033b7ee1"},"src/mcp/rea_seccomp.rs":{"bytes":4624,"sha256":"d789cc3c4846fc7f35b7d72ffb7d0780a8a02c3b5dd93ad056fbd9e6ed3e1c0b"},"Cargo.toml":{"bytes":4259,"sha256":"bf00111f6ec88df9df4d0d1d14c125a64ce4f6bdc6724ba20e70498f56dcae7f"},"Cargo.lock":{"bytes":90188,"sha256":"1509860cac0e7f26e6a845edfec1c87ae3bd92380ecaa357457e5263e861d631"},"scripts/rea-source-map-content-reference.mjs":{"bytes":11590,"sha256":"2d38f9b0224b71e80962954b01c41fd024c689bf9213cb2d80c7df3100fe6d69"},"tests/fixtures/rea_source_map/content-position-rea-6_8_0.json":{"bytes":387197,"sha256":"d7759254c1fa7732aed2cce36b118dd36bc14f2616e6756afdf10fa4192c72b1"}},"package_inputs":{"README.md":{"bytes":5514,"sha256":"c0423a684c1355b42dcf4641a73eaac11c6cf09954d31a6b50e7266bc8745f65"},"adapter/Cargo.toml":{"bytes":685,"sha256":"a098cf0c64b1c298cc0f05c1961e8b4a7caf6707515ac0b6cae9d9745ca70aa4"},"adapter/main.rs":{"bytes":699,"sha256":"6026fc6a02018e2301ed618e650a80d879c21309c1168f746111f46fad563405"},"adapter/mcp-mod.rs":{"bytes":541,"sha256":"2750d41214c87dbc566d245188805b83ae91a55d07722fb269ddc0c1ac4858f0"},"adapter/parent-visibility.rs.append":{"bytes":315,"sha256":"0dc8054ca0b6f6d4a520af4a740a577a78ae41c8c123318b44ecce675bfae8fa"},"adapter/parser-visibility.rs.append":{"bytes":5690,"sha256":"c9277dfe8dde21b5f7d43a9ae8b672fd363e0e27ddd2734ce42105554d6cf718"},"build_oracle.py":{"bytes":10272,"sha256":"04dce7f4568b1424d1419de10854d282bd5a2fecdbf34db5b9845541ad842049"},"oracle.Cargo.lock":{"bytes":26591,"sha256":"2410fc6a0353288a81a914e8b54e0e13cdbaddd9cd505a4c8725b8c142a3b297"},"reference/FROZEN.json":{"bytes":2405,"sha256":"58029f6536646759ed933c2674bf12684b661d91b46148348bb1ef336d47e0c6"},"reference/build-original.json":{"bytes":698,"sha256":"77f3bda6a916c38234db1528d1596e3269936b2ed8a06a49d94764206f4b6616"},"reference/build-original.stderr":{"bytes":6879,"sha256":"335150bd8e3ee707e73a04a48a9b5abfd7d7d197477e9684277ce1bfdb305681"},"reference/dependency-lock-subset.json":{"bytes":295,"sha256":"587cfc251960ea08d290b20cc6a0c627f2579a9a2fd14c1973a1a9d14ff1534f"},"reference/oracle-binary.json":{"bytes":294,"sha256":"14ef9acb9de992e7298403056f3b3c7f67b99ff97fea33edbf7da3641b399f84"},"reference/test-original-source-map.json":{"bytes":745,"sha256":"fb879be835c81ea2c4d7a929b8d13ff819bc150cae8178f9e41bd28988fd58b5"},"reference/test-original-source-map.stderr":{"bytes":2381,"sha256":"0322f77825fbd8ff831e9a1de8e6a04e1919c64dcb0a9d04f81ac7a7903b2141"},"reference/test-original-source-map.stdout":{"bytes":2545,"sha256":"8eb2298ab40fcbc54582dd430f288926a0d37db66f1a287b663794b0fc6de8dd"},"source-pins.json":{"bytes":2110,"sha256":"19558fcde1d486cf09703792138be48062571fcb74619526fa62040f4e518d72"}},"test_names":["mcp::rea_source_map::parser::content::tests::aggregate_line_budget_includes_empty_sources_and_commits_only_complete_indexes","mcp::rea_source_map::parser::content::tests::all_web_line_endings_exclude_terminators_and_preserve_the_final_empty_line","mcp::rea_source_map::parser::content::tests::offsets_count_utf16_including_the_middle_of_a_valid_surrogate_pair","mcp::rea_source_map::parser::content::tests::seven_admitted_offsets_match_the_frozen_actual_original_function","mcp::rea_source_map::tests::coincident_mappings_and_negative_column_delta_are_preserved","mcp::rea_source_map::tests::content_position_profile_change_invalidates_old_continuations","mcp::rea_source_map::tests::embedded_line_budget_is_checked_for_the_complete_map_before_returning_summary","mcp::rea_source_map::tests::file_admission_identity_and_cancellation_are_enforced","mcp::rea_source_map::tests::frozen_real_rea_content_positions_cover_121_admitted_6_refused_and_6_profile_gaps","mcp::rea_source_map::tests::indexed_offsets_apply_column_only_to_first_child_line","mcp::rea_source_map::tests::invalid_indexes_duplicate_contract_members_and_mixed_maps_are_errors","mcp::rea_source_map::tests::malformed_vlq_segments_and_out_of_bounds_indexes_are_errors","mcp::rea_source_map::tests::mapping_and_query_budgets_fail_without_truncating_coverage","mcp::rea_source_map::tests::missing_empty_and_present_embedded_content_are_distinct","mcp::rea_source_map::tests::named_mapping_is_decoded_without_column_interpolation","mcp::rea_source_map::tests::nested_sections_compose_offsets_without_source_inheritance","mcp::rea_source_map::tests::page_identity_rejects_changed_map_and_empty_content_does_not_equal_missing","mcp::rea_source_map::tests::point_lookup_crosses_empty_lines_and_preserves_actual_selected_position","mcp::rea_source_map::tests::section_overlap_overflow_and_depth_refuse_all_output","mcp::rea_source_map::tests::signed_zero_vlq_is_minimum_integer_instead_of_zero","mcp::rea_source_map::tests::source_map_symlink_is_not_followed","mcp::rea_source_map::tests::source_original_and_name_deltas_persist_across_generated_lines","mcp::rea_source_map::tests::unmapped_segments_remain_unmapped_when_lookup_crosses_lines"],"toolchain":"1.95.0"}''')
PIN=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}

def require(condition,message):
    if not condition:
        raise ValueError(message)

def validate_metadata(manifest):
    require(manifest["schema"]=="hepta.runtime.source-map-oracle.build.v1" and
            manifest["status"]=="PASS","oracle build is not complete")
    for key in ("runtime_source_commit","source_files","package_inputs","test_names","toolchain"):
        require(manifest[key]==CONTRACT[key],"oracle pinned "+key+" differs")
    require(manifest["original_tests_passed"]==23,"oracle original test count differs")
    for key in ("original_parser_prefix","original_parent_prefix","original_tests_unchanged"):
        require(manifest[key] is True,"oracle original preservation receipt missing: "+key)
    for key in ("production_runtime_configuration_available","source_map_urls_followed",
                "parsed_javascript_executed"):
        require(manifest[key] is False,"oracle pure-data boundary differs: "+key)

def verify_oracle_build(manifest_path,oracle_path,oracle_root):
    root=Path(oracle_root).resolve(strict=True)
    manifest_path=Path(manifest_path).resolve(strict=True)
    oracle=Path(oracle_path).resolve(strict=True)
    require(manifest_path==root/"BUILD.json","oracle manifest must be its root BUILD.json")
    require(oracle==root/"frozen/hia-source-map-oracle","oracle must be the frozen build artifact")
    pins={}
    def read(path):
        path=Path(path).resolve(strict=True)
        require(path.is_relative_to(root),"oracle evidence path leaves the build root")
        raw=path.read_bytes()
        pins[path]=PIN(raw)["sha256"]
        return raw
    manifest_raw=read(manifest_path)
    manifest=json.loads(manifest_raw)
    validate_metadata(manifest)
    require(Path(manifest["binary_path"]).resolve(strict=True)==oracle,"oracle binary path differs")
    binary_raw=read(oracle)
    require(PIN(binary_raw)==manifest["binary"],"oracle build binary identity differs")
    require(PIN(read(root/"target/debug/hia-source-map-oracle"))==manifest["binary"],
            "oracle frozen artifact differs from the built artifact")
    originals={}
    for relative,expected in CONTRACT["source_files"].items():
        raw=read(root/"original"/relative)
        require(PIN(raw)==expected,"oracle original source differs: "+relative)
        originals[relative]=raw
    additions={"src/mcp/rea_source_map_parser.rs":"adapter/parser-visibility.rs.append",
               "src/mcp/rea_source_map.rs":"adapter/parent-visibility.rs.append"}
    for relative,raw in originals.items():
        if relative.startswith("src/"):
            current=read(root/"project"/relative)
            if relative in additions:
                require(current.startswith(raw),"oracle original prefix differs: "+relative)
                require(PIN(current[len(raw):])==CONTRACT["package_inputs"][additions[relative]],
                        "oracle private wrapper differs: "+relative)
            else:
                require(current==raw,"oracle original source or test differs: "+relative)
    for destination,adapter in {"Cargo.toml":"adapter/Cargo.toml",
            "src/main.rs":"adapter/main.rs","src/mcp/mod.rs":"adapter/mcp-mod.rs"}.items():
        require(PIN(read(root/"project"/destination))==CONTRACT["package_inputs"][adapter],
                "oracle adapter differs: "+destination)
    subset=read(root/"project/Cargo.lock")
    require(PIN(subset)==CONTRACT["package_inputs"]["oracle.Cargo.lock"],
            "oracle resolved lock differs")
    package_id=lambda item:tuple(item.get(key) for key in ("name","version","source","checksum"))
    baseline={package_id(item) for item in tomllib.loads(originals["Cargo.lock"].decode())["package"]}
    dependencies=[item for item in tomllib.loads(subset.decode())["package"]
                  if item["name"]!="hia-source-map-oracle"]
    require(len(dependencies)==110 and all(package_id(item) in baseline for item in dependencies),
            "oracle original lock dependency closure differs")
    lock={"original_lock":PIN(originals["Cargo.lock"]),"resolved_lock":PIN(subset),
          "resolved_dependencies":110,"every_dependency_exact_original_name_version_source_checksum":True}
    require(manifest["dependency_lock"]==lock,"oracle manifest lock evidence differs")
    require(json.loads(read(root/"receipts/dependency-lock-subset.json"))==lock,
            "oracle lock receipt differs")
    for label in ("build-original","test-original-source-map"):
        receipt=json.loads(read(root/"receipts"/(label+".json")))
        require(receipt["returncode"]==0,"oracle build or tests failed")
        stdout=read(root/"receipts"/(label+".stdout"))
        stderr=read(root/"receipts"/(label+".stderr"))
        require(PIN(stdout)==receipt["stdout"] and PIN(stderr)==receipt["stderr"],
                "oracle build or test logs differ")
        command=receipt["command"]
        if label=="test-original-source-map":
            require(command[1:]==["+1.95.0","test","--offline","--locked",
                                  "mcp::rea_source_map","--","--nocapture"],
                    "oracle original test command differs")
            names=sorted(re.findall(r"^test (mcp::rea_source_map[^ ]+) \.\.\. ok$",
                                     stdout.decode(),re.MULTILINE))
            require(names==CONTRACT["test_names"],"oracle complete original test set differs")
            require(b"23 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out" in stdout,
                    "oracle original test summary differs")
        else:
            require(command[1:]==["+1.95.0","build","--offline","--locked",
                                  "--bin","hia-source-map-oracle"],"oracle build command differs")
    summary={"mode":"rebuilt_original","build_manifest":PIN(manifest_raw),
             "binary":manifest["binary"],"runtime_source_commit":manifest["runtime_source_commit"],
             "all_original_files_verified":len(originals),"original_tests_passed":23,
             "original_test_names_verified":True,"exact_locked_dependencies_verified":110,
             "original_parser_and_parent_prefixes_verified":True,
             "private_wrapper_and_adapter_bytes_verified":True,"toolchain":"1.95.0",
             "binary_bit_identity_across_build_paths_claimed":False}
    return summary,pins
