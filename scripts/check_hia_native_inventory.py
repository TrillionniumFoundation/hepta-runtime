"""Check the source-owned HIA migration inventory without declaring API parity.

This inventory is a coverage boundary, not a behavioral test. Native executable
qualification is performed separately by qualify_hia_runtime_native.py.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from hia_native_build import HEPTA_COMMIT, HEPTA_TREE
from check_hia_native_target import inspect_target

RUNTIME_BASE_COMMIT = "a0dcdda1991ec536d5e2d252c006a778993fa566"
RUNTIME_BASE_TREE = "98d96c88d54082637c27f1cbfae61a66d0dd81e7"
ORIGINAL_RUNTIME_BLOBS = {
    "src/mcp/fs/background.rs": "32d887d98269d9db2b3adf979567c417a2e38db6",
    "src/mcp/fs/background_tests.rs": "6ab06ae4c8eb673bbc15a8aa9a3de799810a42fe",
    "src/mcp/fs/shell.rs": "3a232a5b5cbaa5693ccfcf6c5d1c5d686f20df9f",
    "src/mcp/fs/shell_tests.rs": "aaf5477c6435a7ef30402535a0ddf36762d093ad",
    "src/mcp/runtime/namespace_version.rs": "4672d33a9ede7470a469f619da4dae91f89fcecd",
    "src/mcp/mod.rs": "31e9867c660929950f0ae3b4fc7de1d03efa0d43",
    'src/mcp/runtime/request_results.rs': '10bd49baff3482643322e77966ed9449fa7d9f4e',
    'src/mcp/runtime/request_audit.rs': '984668cfdfcee0a7eb00de14e02086f5ad90bcc0',
    'src/mcp/hia_contract.rs': 'f5a17e918d7b4fedf0bbc220c5e9fa8f42c69f09',
    'src/mcp/hia_provider.rs': '8753395459a5b1b9ead73d7f5607d8f9928803bc',
    'src/mcp/hia_tool_catalog.json': '5d69d45291559cc17c17b50581ee006dedda644f',
    'src/mcp/rea_engine_profile.rs': 'eb05488c5c08be98ae49410cc3fece84f53b1fc4',
    'src/mcp/rea_provider.rs': '1ff7e4c7f520c3a5f4af9b2bd9da90436ad23f22',
    'src/mcp/runtime/config_tests.rs': 'a5320a1614deee65cd592dc4f257192d009e83c6',
    'src/mcp/runtime/effective_config.rs': '671998a03830f7b6448a14972ca01575d4a2634e',
    'src/mcp/runtime/effective_config_tests.rs': '2a0314c071ae44f3bba8e91f0d6fd6a152616604',
    'src/mcp/runtime/inspect_tests.rs': '0571cb9bdc618b38e7e3c3864852c1bb2af39b3a',
    'src/mcp/weight_config.rs': '133458dffde4f226913892ae5f346f794376736f',
    'src/utils/json_size.rs': 'e1c3b5f6e91e2c2ae73a2fb78de8b81a5a0bb483',
    "src/mcp/runtime/effect_owner_fence.rs": "bbb7565103061b79e063e3aa5452ec74d04e4f34",
    "src/mcp/runtime/effect_owner_fence_acquisition_tests.rs": "69c878983c38c77ac7b36afd57ca9cfa6f1b57ea",
    "Cargo.lock": "dec7d4e88dbae3e9e2415e98a55400bc1f81f939",
    "Cargo.toml": "246f38e394de474fa0d55297b6b93cea40b77393",
    "src/main.rs": "b4e43b5571aab1d758915429585ad3f20c008d04",
    "src/mcp/runtime/caller_scope.rs": "a8bbf0dc80afa4e83aaa3c3c29d51a4f5c3b41f7",
    "src/mcp/runtime/caller_scope_tests.rs": "85dc33890891dc45fd0152608e2890d489341428",
    "src/mcp/runtime/search_jobs.rs": "851193efb9f567130b47641bb00b35a285bf7d99",
    "src/mcp/fs/core.rs": "e6459083ab7636cd573807a5ae1c2e02cedabb56",
    "src/mcp/fs/core_tests.rs": "9e04e88dc52734af0d8f9eebb30c6c9fbb2d0d06",
    "src/mcp/fs/delta_tests.rs": "9d985284554db50fabf6bf79fe28da192bbebb8b",
    "src/mcp/fs/file_ops.rs": "dc43bd59c2dff679b8a741d52d1d7861002c0150",
    "src/mcp/fs/parity_ops.rs": "65a861d8938ddb83af542a7acebb67d20be8a62a",
    "src/mcp/fs/workdir.rs": "441f32d116380758a92f575e6af7c29acc9260db",
    "src/mcp/mod.rs": "31e9867c660929950f0ae3b4fc7de1d03efa0d43",
    "src/mcp/fs/fs_tests.rs": "7c4fe232b5c7f7439d06f95f916cbb9f07100ff1",
    "src/mcp/fs/text_editing.rs": "4a8114e72a51238608201e108288294c6282ab20",
    "src/mcp/fs/text_file_write.rs": "f531d2a51ea2ad0bdf0e93576e5bb64bf3fbeb43",
    "src/mcp/fs/remote.rs": "b570130be0f545e91160339076388f255bd83abe",
    "src/mcp/request_ctx.rs": "0150c07b2d7ac593851c30557f71c628083d083b",
    "src/utils/line_hash.rs": "0e521656ba24869dbc05afc51d62aa4af79b5e44",
    "src/utils/truncation.rs": "a14ad26adedbff7624c67f5b89672e54fe60918e",
    "src/mcp/fs/delta.rs": "76681c01b571536e80f5bd1b93d79053d9df8985",
    "src/mcp/runtime/config.rs": "e55d9f536c069b7612f7a7cf81e691fd2394439c",
    "src/mcp/runtime/execution.rs": "541d7bf2ee069ae082b01ac10e0b1ed215927683",
    "src/mcp/runtime/execution_tests.rs": "09d1c012436ed94aaa6a0c88de040e1ba6ef0b8b",
    "src/mcp/runtime/jobs.rs": "7b9ca9d1c00f31411265c1dc26a18ead79907ec9",
    "src/mcp/runtime/binary.rs": "7195d29297e018be1b640f6ad5caab02738a87a5",
    "src/mcp/runtime/binary_file.py": "e5dddd844cb9ab869f4784a93f228a8a5ac91a74",
    "src/mcp/runtime/file_metadata.py": "a289f7c52a554f0c299541b932fcf30fba9251f5",
    "src/mcp/runtime/inode_patch.py": "25bdc18a30bfe23e84f9b25a5e77dd761841d5cd",
    "src/mcp/runtime/inspect.rs": "9cc9f7c799c45dd0cef98cef76094c338fc215c8",
    "src/mcp/runtime/ssh.rs": "35f54b9abb26e3f5c61750766168fa4084117362",
    "src/mcp/server.rs": "90fe15fd6a998e9b165739bc27e6f3854022221d",
    "src/mcp/runtime/multi_read.rs": "95c3494d381dd25c8281c4881e44d3e6d49ac6fd",
    "src/mcp/runtime/multi_read_host.py": "ed5085977b19e3dce417ebfbfe18e23f2e7eea0d",
    "src/mcp/runtime/operation_crypto.rs": "0c07318a6d85efb920069ce4f190c4f2ed56e84f",
}

ORIGINAL_RUNTIME_COPIES = {
    'tests/hia_native/batch_public_oracle/original/oracle/original/Cargo.lock': 'Cargo.lock',
    'tests/hia_native/batch_public_oracle/original/oracle/original/Cargo.toml': 'Cargo.toml',
    'tests/hia_native/batch_public_oracle/original/oracle/original/config.rs': 'src/mcp/runtime/config.rs',
    'tests/hia_native/batch_public_oracle/original/oracle/original/core.rs': 'src/mcp/fs/core.rs',
    'tests/hia_native/batch_public_oracle/original/oracle/original/delta.rs': 'src/mcp/fs/delta.rs',
    'tests/hia_native/batch_public_oracle/original/oracle/original/effect_owner_fence.rs': 'src/mcp/runtime/effect_owner_fence.rs',
    'tests/hia_native/batch_public_oracle/original/oracle/original/line_hash.rs': 'src/utils/line_hash.rs',
    'tests/hia_native/batch_public_oracle/original/oracle/original/mcp_mod.rs': 'src/mcp/mod.rs',
    'tests/hia_native/batch_public_oracle/original/oracle/original/remote.rs': 'src/mcp/fs/remote.rs',
    'tests/hia_native/batch_public_oracle/original/oracle/original/request_ctx.rs': 'src/mcp/request_ctx.rs',
    'tests/hia_native/batch_public_oracle/original/oracle/original/server.rs': 'src/mcp/server.rs',
    'tests/hia_native/batch_public_oracle/original/oracle/original/text_editing.rs': 'src/mcp/fs/text_editing.rs',
    'tests/hia_native/batch_public_oracle/original/oracle/original/truncation.rs': 'src/utils/truncation.rs',
    "tests/hia_native/request_registry_sdk/original/runtime-Cargo.lock": "Cargo.lock",
    "tests/hia_native/text_publication_oracle/ordinary/original/text_file_write.rs": "src/mcp/fs/text_file_write.rs",
    "tests/hia_native/text_publication_oracle/ordinary/original/Cargo.lock": "Cargo.lock",
    "tests/hia_native/filesystem_parity/oracle/original_parity_ops.rs": "src/mcp/fs/parity_ops.rs",
    "tests/hia_native/config_span/guard_original/original/config.rs": "src/mcp/runtime/config.rs",
    "tests/hia_native/config_span/guard_original/original/runtime.Cargo.lock": "Cargo.lock",
}


def check_original_sources(root: Path) -> dict:
    """Bind copied oracle bodies to the exact original owner files, not an index flag."""
    result = {}
    for name, expected in ORIGINAL_RUNTIME_BLOBS.items():
        path = root / name
        if not path.is_file() or path.is_symlink() or path.resolve() != path:
            raise ValueError("original runtime reference must be a regular unsymlinked file: " + name)
        raw = path.read_bytes()
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        if blob != expected:
            raise ValueError("original runtime reference differs from pinned baseline: " + name)
        result[name] = {"git_blob": blob, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
    for copied, original in ORIGINAL_RUNTIME_COPIES.items():
        path = root / copied
        if not path.is_file() or path.is_symlink() or path.resolve() != path:
            raise ValueError("copied original reference must be a regular unsymlinked file: " + copied)
        if path.read_bytes() != (root / original).read_bytes():
            raise ValueError("copied original reference differs from complete pinned owner: " + copied)
    return result


def inspect(root: Path) -> dict:
    document = json.loads((root / "native/migration.json").read_bytes())
    if document.get("schema") != "hepta.runtime.hia-migration.v1":
        raise ValueError("unknown migration inventory schema")
    for field in ("runtime_base_commit", "runtime_base_tree", "compiler_commit", "compiler_tree"):
        if not re.fullmatch(r"[0-9a-f]{40}", document.get(field, "")):
            raise ValueError("missing full Git identity: " + field)
    if (document["compiler_commit"], document["compiler_tree"]) != (HEPTA_COMMIT, HEPTA_TREE):
        raise ValueError("inventory compiler identity differs from the actual build pin")
    if (document["runtime_base_commit"], document["runtime_base_tree"]) != (RUNTIME_BASE_COMMIT, RUNTIME_BASE_TREE):
        raise ValueError("inventory runtime baseline differs from the original reference pin")
    original_sources = check_original_sources(root)
    target_coverage = inspect_target(root, document)
    server = (root / "src/mcp/server.rs").read_text()
    declared = re.findall(r"#\[tool\(.*?\)\]\s*async fn (\w+)", server, re.S)
    rows = document["legacy_tool_handlers"]
    if [row["name"] for row in rows] != declared or len(set(declared)) != len(declared):
        raise ValueError("legacy MCP tool coverage differs from the actual server")
    # This initial native service has no production handler replacements. A future
    # integration must change this checker together with real call sites/tests;
    # changing a JSON flag alone cannot mark the migration finished.
    if any(row["status"] != "not_ported" or row["native_owner"] is not None for row in rows):
        raise ValueError("this native profile has no migrated production MCP handlers")
    for field in ("whole_runtime_replaced", "old_stack_removal_qualified", "production_activated"):
        if document.get(field) is not False:
            raise ValueError("unsupported complete-migration claim: " + field)
    native_sources = []
    seen = set()
    for component in document["native_components"]:
        name = component["source"]
        relative = Path(name)
        if (relative.is_absolute() or ".." in relative.parts or relative.suffix != ".hepta"
                or relative.parts[0] != "native" or name in seen):
            raise ValueError("invalid or duplicate native source path")
        seen.add(name)
        path = root / relative
        if path.is_symlink() or not path.is_file():
            raise ValueError("missing regular HIA source: " + name)
        raw = path.read_bytes()
        if not raw.startswith(b"hia-asm.v1 hepta.hia.program.v8 "):
            raise ValueError("source is not the declared HIA assembly profile: " + name)
        if component.get("legacy_call_sites_replaced") is not False:
            raise ValueError("unqualified production call-site substitution")
        native_sources.append({"path": name, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)})
    actual = {path.relative_to(root).as_posix() for path in (root / "native").rglob("*.hepta")}
    if actual != seen:
        raise ValueError("native source coverage differs from files in the tree")
    prohibited = [path for path in (root / "native").rglob("*")
                  if path.is_file() and path.suffix.lower() in {".hia", ".hiaasm", ".rs", ".py", ".c", ".cpp"}]
    if prohibited:
        raise ValueError("unexpected non-HIA implementation or obsolete suffix in native/")
    state = document["cleanup"]
    if not (state.get("legacy_implementation_retained") is True
            and state.get("historical_evidence_retained") is True
            and state.get("history_rewrite") is False):
        raise ValueError("cleanup state would remove owners before their replacement")
    return {
        "schema": "hepta.runtime.hia-source-inventory.v1",
        "inventory_valid": True,
        "runtime_base_commit": document["runtime_base_commit"],
        "runtime_base_tree": document["runtime_base_tree"],
        "compiler_commit": document["compiler_commit"],
        "compiler_tree": document["compiler_tree"],
        "original_sources": original_sources,
        "native_sources": native_sources,
        "legacy_tool_count": len(rows),
        "native_production_tool_count": 0,
        "target_coverage": target_coverage,
        "remaining_tool_families": dict(sorted(Counter(row["family"] for row in rows).items())),
        "remaining_system_owners": [item["name"] for item in document["remaining_system_owners"]],
        "whole_runtime_replaced": False,
        "old_stack_removal_qualified": False,
        "production_activated": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--require-complete", action="store_true",
                        help="return 2 while any production tool/system owner remains unported")
    args = parser.parse_args()
    try:
        result = inspect(args.root.resolve(strict=True))
        if args.require_complete:
            result["completion_check"] = "INCOMPLETE"
        raw = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.write_text(raw)
        print(raw, end="")
        return 2 if args.require_complete else 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps({"inventory_valid": False, "error": str(exc)}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
