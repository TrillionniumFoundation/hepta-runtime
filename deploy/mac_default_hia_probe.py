#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual default-Worker discovery from a Mac controller to its configured host.

The Runtime adapter deliberately has a new cross-host observation schema.
It does not claim the unchanged Hepta local-source preflight ran on the Mac.
Admission separately requires the original remote load_candidate owner before
and after this session, full default execution, and the native Mac build review.
"""
import argparse
from contextlib import closing
import copy
import hashlib
import json
import re
from pathlib import Path
import sys
import types

PREFLIGHT_SHA256 = "9e505ef39697fb3f27e05e01e6f363a567c3f0bf90c363e3aaee771741ce709e"
TRANSPORT_SHA256 = "86c100d949c1740f040e2aa3759b2709a0e5fb153a6c9860931fc67720e06dc4"
SOURCE_OBSERVER_SHA256 = "6bbabbfd2f1fd8bb5ee5734dcda6e3996105192726a556703d3faa62f85cb738"
PHYSICAL_SHA256 = "880796bbe566b94201af9347614ce3370ee39d599bdf1ddf70944880276e5414"
SOURCE_OBSERVER_SCHEMA = "hepta.mac.default12-source-custody.v1"
SCHEMA = "hepta.mac.default12-cross-host-preflight.v1"
ORIGIN = "actual_configured_stdio_mcp_with_remote_source_owners"

def require(value, message):
    if not value:
        raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def load_module(path, raw, name):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module

def observe(support, transport, candidate, configuration, binary, binary_sha, contract, runtime_root):
    """Keep the original full manifest/resource algorithm and MCP resolver."""
    _, binary_metadata = support.read_pinned(binary, binary_sha, "actual Mac Runtime", 512 * 1024 * 1024)
    pins, selection = candidate["source_pair"]["installation"], support.candidate_selection(candidate)
    require(candidate["schema"] == support.SELECTED_SCHEMA and set(selection) == {
        "native_helpers_manifest", "native_helpers_sha256"}, "explicit default helper candidate required")
    client = transport.MCPStdio([str(binary), "mcp", "--runtime-config", str(configuration)],
                                cwd=runtime_root, timeout=60)
    with closing(client.process.stdout), client:
        tools = {"tools": client.list_tools()}
        contract.verify(support.complete_tools(tools))
        arguments = {"section": "manifest"}
        described = client.call("hia_describe", arguments)
        if described.get("status") != "completed":
            raise support.IncompleteProbe("hia_describe", arguments, described)
        result = described["result"]
        require(result.get("catalog_sha256") == pins["catalog_sha256"], "actual default catalog differs")
        artifact = result["manifest"]
        arguments = {"catalog_sha256": pins["catalog_sha256"], "artifact": artifact, "max_bytes": 65536}
        read = client.call("hia_read", arguments)
        if read.get("status") != "completed":
            raise support.IncompleteProbe("hia_read", arguments, read)
        page = read["result"]
        require(page.get("artifact") == artifact and page.get("encoding") == "utf8"
                and page.get("next_cursor") is None and type(page.get("content")) is str,
                "complete original manifest page required")
        raw = page["content"].encode()
        require(sha(raw) == artifact["sha256"], "original manifest bytes differ")
        manifest = support.decode(raw)
        require(manifest.get("schema") == "hepta.hia.agent.manifest.v1", "original manifest schema differs")
        installation = support.validate_pins(manifest.get("installation"), selection=selection)
        checks = support.verify_captures(candidate, tools, installation, contract)
        resources = support.discovery_resources(client, manifest, pins["catalog_sha256"])
        resources["manifest"], resources["manifest_sha256"] = copy.deepcopy(artifact), sha(raw)
        transcript = client.protocol_records
    support.read_pinned(binary, binary_sha, "actual Mac Runtime after probe", 512 * 1024 * 1024)
    return checks, {
        "native-tools.json": support.json_bytes(tools),
        "worker-manifest.json": support.json_bytes(installation),
        "stdio-transcript.json": support.json_bytes(transcript),
        "discovery-resources.json": support.json_bytes(resources)}, binary_metadata

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-checkout", "candidate", "configuration", "runtime-binary", "full-contract",
                 "preflight-source", "transport-source", "output-directory"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("runtime-revision", "candidate-sha256", "runtime-binary-sha256", "full-contract-sha256"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    try:
        require(re.fullmatch(r"[0-9a-f]{40}", args.runtime_revision)
                and all(re.fullmatch(r"[0-9a-f]{64}", item) for item in
                        (args.candidate_sha256, args.runtime_binary_sha256, args.full_contract_sha256)),
                "explicit complete source and input pins required")
        require(sys.platform == "darwin" and sys.flags.isolated and sys.dont_write_bytecode,
                "this observation requires the isolated actual Mac controller")
        # The unchanged source observer bootstrap only loads exact trusted bytes.
        observer_path = args.runtime_checkout / "deploy/mac_default_hia_source_observer.py"
        require(observer_path.is_absolute() and observer_path.resolve(strict=True) == observer_path,
                "source observer helper path is aliased")
        # Use the source-selected Runtime's regular-file bootstrap, after its
        # own source bytes are compared to the explicit Git commit below.
        import subprocess
        original = subprocess.run(["/usr/bin/git", "--no-replace-objects", "--no-optional-locks",
            "-C", str(args.runtime_checkout), "show", args.runtime_revision + ":deploy/mac_default_hia_source_observer.py"],
            check=True, capture_output=True, timeout=30)
        require(len(original.stdout) <= 1024 * 1024 and sha(original.stdout) == SOURCE_OBSERVER_SHA256
                and observer_path.read_bytes() == original.stdout,
                "source observer helper differs from selected Runtime")
        bootstrap = load_module(observer_path, original.stdout, "default_source_bootstrap")
        physical = bootstrap.bootstrap(args.runtime_checkout / "deploy/mac_private_config_observer.py", PHYSICAL_SHA256)
        observer_raw, observer_meta = physical.snapshot(observer_path, 1024 * 1024)
        require(observer_raw == original.stdout, "observer changed before trusted import")
        support_raw, support_meta = physical.snapshot(args.preflight_source, 1024 * 1024)
        transport_raw, transport_meta = physical.snapshot(args.transport_source, 1024 * 1024)
        require(sha(support_raw) == PREFLIGHT_SHA256 and sha(transport_raw) == TRANSPORT_SHA256,
                "original Hepta discovery implementation differs")
        support = load_module(args.preflight_source, support_raw, "original_hia_preflight")
        transport = load_module(args.transport_source, transport_raw, "original_hia_transport")
        support.configure_runtime(args.runtime_checkout, args.runtime_revision)
        own_raw, own_meta = physical.snapshot(Path(__file__).absolute(), 1024 * 1024)
        require(support.blob_sha(own_raw) == support.git(
            args.runtime_checkout, "rev-parse", args.runtime_revision + ":deploy/mac_default_hia_probe.py").strip(),
            "actual cross-host probe differs from the selected Runtime")
        raw, candidate_meta = physical.snapshot(args.candidate, 16 * 1024 * 1024)
        require(sha(raw) == args.candidate_sha256, "captured original candidate pin differs")
        candidate = physical.decode(raw)
        require(candidate["source_pair"]["runtime_commit"] == args.runtime_revision,
                "original source candidate selects another Runtime")
        config_raw, config_meta = physical.snapshot(args.configuration, 16 * 1024 * 1024)
        require(config_meta["sha256"] == candidate["configuration_sha256"],
                "actual private configuration differs")
        contract = support.ToolContract.load(args.full_contract, args.full_contract_sha256)
        binary_physical = physical.snapshot(args.runtime_binary, 512 * 1024 * 1024, executable=True)[1]
        checks, files, binary_meta = observe(support, transport, candidate, args.configuration,
            args.runtime_binary, args.runtime_binary_sha256, contract, args.runtime_checkout)
        for path, expected, cap in ((args.candidate, candidate_meta, 16 * 1024 * 1024),
            (args.configuration, config_meta, 16 * 1024 * 1024),
            (args.preflight_source, support_meta, 1024 * 1024),
            (args.transport_source, transport_meta, 1024 * 1024),
            (observer_path, observer_meta, 1024 * 1024),
            (Path(__file__).absolute(), own_meta, 1024 * 1024)):
            require(physical.snapshot(path, cap)[1] == expected, "original probe input physical identity changed")
        require(physical.snapshot(args.runtime_binary, 512 * 1024 * 1024, executable=True)[1] == binary_physical,
                "actual Mac Runtime physical identity changed during probe")
        support.configure_runtime(args.runtime_checkout, args.runtime_revision)
        result = {"schema": SCHEMA, "status": "observed", "entrypoint_observed": True,
            "source_pair_sha256": candidate["source_pair_sha256"], "candidate_sha256": candidate_meta["sha256"],
            "configuration_sha256": config_meta["sha256"], "full_contract_file_sha256": args.full_contract_sha256,
            "checks": checks, "evidence": {"origin": ORIGIN, "runtime_binary": binary_meta,
                "captures": {name: sha(raw) for name, raw in files.items()},
                "cross_host_probe_sha256": own_meta["sha256"], "transport_sha256": transport_meta["sha256"],
                "original_preflight_sha256": support_meta["sha256"]},
            "required_remote_source_schema": SOURCE_OBSERVER_SCHEMA,
            "source_admission": "requires_separate_original_before_and_after_owners",
            "local_load_candidate_executed": False, "production_deployed": False}
        files["preflight.json"] = support.json_bytes(result)
        support.publish(args.output_directory, files)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError, AssertionError, RuntimeError) as error:
        print(json.dumps({"status": "rejected", "error_type": type(error).__name__,
                          "error": str(error)[:1024], "production_deployed": False}), file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
