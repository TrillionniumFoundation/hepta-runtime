"""Admit the explicitly selected native service without aliasing the old product.

The current domains are the exact D11, D12 and D13 deliveries. Their native recipe publishes
both product families. This reader proves custody and selection only; it does
not inherit execution qualification from a manifest or a previous campaign.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

ORIGINAL = "original-14"
JOB_CONTROL = "job-control-v1"
PROFILES = (ORIGINAL, JOB_CONTROL)
D11 = ("53e240fdf392353b3a0a00956d130c9d9e47dbb2",
       "86289d81e63ee6ea29a78bdd7c98ec48f24b7ec4")
D12 = ("5bf4a0d37461a2d773210c5f062296c7b4e4595c",
       "445b5a6f7702717c8282c027f9bffa9a0819d712")
D13 = ("527263f6427c0f510907bc140ebc3c776e659262",
       "679762576022189293b2306355ac478c456c65cb")
PROFILE_FILE = "hia-mcp-job-control-v1.json"
EXTENSION = "HIA_JOB_CONTROL_V1_CATALOG_EXTENSION.json"
AUTHOR = "tools/generate_hia_job_control_v1_release.py"
AUTHOR_SHA256 = "2cbda6a6079694c30fc93f2e98750042cdc802eca89f1ecf57a1c8439bb38c24"
SOURCE_SHA256 = {
    "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json": "bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26",
    "docs/HIA_JOB_CONTROL_V1_CATALOG_EXTENSION.json": "9ba3cc68c4c7c41d8a90a7dd3f4a5f9693acb9328ae1c0a69803aab760a4f38c",
    "examples/hia_bootstrap/agent_response_schema.hepta": "9eb0d9f2386a67dd81aad29f0b33f8d0d237fc6c277d2eda715951e33dff08c4",
    "examples/hia_bootstrap/job_terminal_receipt.hepta": "dcea3705dc0068decfa1cf578ead8c2246631dd74b481599b22daddceb276a99",
    "examples/hia_bootstrap/mcp_canonical.hepta": "5fc2d1707ab7101e3e6ee06d8bcd699999c3512a11c7f6c23b423a69d4e7a941",
    "examples/hia_bootstrap/mcp_catalog_wire.hepta": "4249f85ec08afb799d06facf99d0986239c00241fbc64b2409534ad568568f13",
    "examples/hia_bootstrap/mcp_input_diagnostic.hepta": "75fceb7ed4ec151e16bf8ca8d1f0655ff59514c7a5b24e7c5c944e617bfbb169",
    "examples/hia_bootstrap/mcp_job_bridge_audit.hepta": "f08d38d581d802fbeacb8755d9d3c8943b7527bef845422ccb520b7188de4ef7",
    "examples/hia_bootstrap/mcp_job_bridge_compat.hepta": "91abf59b104074da9722e2ad66fe42d03facd6e34c42b9852b4f569384afeca8",
    "examples/hia_bootstrap/mcp_job_bridge_fence.hepta": "e8b669c4b81687c6308981b2f21963428bed9a6bb0394674fb17c893004aed59",
    "examples/hia_bootstrap/mcp_job_bridge_files.hepta": "1466b4b947ef104c8839869aab82bae42de2132a519e033d99f0f138e31b3e6f",
    "examples/hia_bootstrap/mcp_job_bridge_json.hepta": "5282faba9c184ae9fa6a7b8149e46845e18c93705b19edcb7a84b63c8b267154",
    "examples/hia_bootstrap/mcp_job_bridge_packer.hepta": "f1e80804e135fadd74e6fb4ee6f63f6b7359bf21ad28fccd9ca7ff356cc2be2a",
    "examples/hia_bootstrap/mcp_job_bridge_pages.hepta": "c83a531e4bc515db46fedb96caaa619bccedd623da2faf4c3fdd6c2066e47d75",
    "examples/hia_bootstrap/mcp_job_bridge_provider.hepta": "a1e53880abc6bbf57fa5f419f877545786a4e9da49b07c7786372e5b90473ce9",
    "examples/hia_bootstrap/mcp_job_bridge_replay.hepta": "77958b31c5a4aea1ff2e76c2a55d15839f2362ffb1e462d115db02385835c07c",
    "examples/hia_bootstrap/mcp_job_bridge_status.hepta": "1064b7154d5ba03c5167437ddaaeb0d2f857ed8bc2b3c513b4faeab2e9eff68d",
    "examples/hia_bootstrap/mcp_job_bridge_transactions.hepta": "6d9f4671bd4b56f18d92a4af8c1db730f29bf316c22f6c4a57d470ee41526ef6",
    "examples/hia_bootstrap/mcp_job_bridge_transport.hepta": "1f11d0dae0f1a003c3da575754a975dfbf60a8826c8dc0a21a996081b2407fc5",
    "examples/hia_bootstrap/mcp_jobs_v1_audit_archive_query.hepta": "7198fb582ed840403b93ec1525b82b3a18e66de18aeabc34c3771ed58509bd9d",
    "examples/hia_bootstrap/mcp_jobs_v1_audit_records.hepta": "dc83b47662137cff0f5eb71d783ee1f79f46baa3febb3162ba7f44dd6dedfb76",
    "examples/hia_bootstrap/mcp_jobs_v1_audit_session.hepta": "b52040e5b076be51e34b33124826e439d1e4911a1bf7a24c5ebaeb5fff6fb1a5",
    "examples/hia_bootstrap/mcp_jobs_v1_bridge_bootstrap.hepta": "03548b072c26f0be621f4e0f5507a9a6e70489c0b31d58cb78927bd9a81734dd",
    "examples/hia_bootstrap/mcp_jobs_v1_bridge_process.hepta": "469e64c6555ae69bcd57de110e566a30aad8fcab8180a3ca12b08f29713818dd",
    "examples/hia_bootstrap/mcp_jobs_v1_bridge_registry.hepta": "78e58bbbaee2c45e8bce1267f6368ecf26a8021c9b838a63e902ca7d31c75d9f",
    "examples/hia_bootstrap/mcp_jobs_v1_bridge_result.hepta": "164e647700eef915fe8f08132734ffcc1edeb75607aba1c82558bc2eddf35a73",
    "examples/hia_bootstrap/mcp_jobs_v1_sdk_request.hepta": "83abd521bf2a9822b30e8d2c20c5a931b3607e29087269f0198a3d27a3c2b54a",
    "examples/hia_bootstrap/mcp_jobs_v1_service_dispatch.hepta": "b232043f014438b66153372385e090462dbed14e8050d8cc1034ea0cea0f5da1",
    "examples/hia_bootstrap/mcp_jobs_v1_service_response.hepta": "ec70b2d9b771f6329acb62a047f5112d2185c203ae2f996797b028f3170dfa31",
    "examples/hia_bootstrap/mcp_request_audit_archive.hepta": "15bfe76d503676044c5499ea12eba07055d6020c66b58dd69972857394a26f10",
    "examples/hia_bootstrap/mcp_request_audit_batch.hepta": "f129f4b88f6eee99efcddb48cc37f7bb44a453d0f1395f9abe8773e933fff304",
    "examples/hia_bootstrap/mcp_request_audit_files.hepta": "0fffe540b7a97798bf5cce65db15c87dcbf372c9d4f72173d91d445384402990",
    "examples/hia_bootstrap/mcp_request_audit_history.hepta": "b984621368d1c5bcdd9fd0dc1cb4c008d16ecdec5543e0609cd40c5b05c727d9",
    "examples/hia_bootstrap/mcp_request_audit_index.hepta": "f39d66b05d01e5a59c4d9937f60c5c503adc4d005e404d18d1469b7298765902",
    "examples/hia_bootstrap/mcp_request_audit_index_tree.hepta": "390323a842cc16394e73aaa3861c4c687f6ce51fb62d82870c3e43c48b3a2a50",
    "examples/hia_bootstrap/mcp_request_audit_intent.hepta": "82d0921a73ea249f14382f059b3937366cce01d27f2c5b93848ed1768b46aa80",
    "examples/hia_bootstrap/mcp_request_audit_json.hepta": "d3551f6938f6c7c90b053ab9d3769f6ab34b97512804064f8d5e8fd9d32c1dd2",
    "examples/hia_bootstrap/mcp_request_audit_layout.hepta": "230b137f6172cd0131881d3e4d38ccd65a7fbd61be831c937a58afce1faf7b2a",
    "examples/hia_bootstrap/mcp_request_audit_leases.hepta": "575011938495555009306edb24ca9dff80c1309bb3938a9d3f8b559e6599ae8f",
    "examples/hia_bootstrap/mcp_request_audit_metadata.hepta": "e24a968a73a6932a876a3ff40777881cdf540c1dd86c3b3c68a0b98cf59efccb",
    "examples/hia_bootstrap/mcp_request_audit_open.hepta": "7c3898c4865c9450404ecd6902fa2b429f4030aa9bf9f8214d03f0f6d04d1e31",
    "examples/hia_bootstrap/mcp_request_audit_packer.hepta": "ad6354b753fadae807153084199f325274b67a2896df96415d2873d993cdd396",
    "examples/hia_bootstrap/mcp_request_audit_recovery.hepta": "9acf9a9f826a2b7467a86ed6caa576a702868bdecb2a35d945d11aee089bc296",
    "examples/hia_bootstrap/mcp_request_audit_response.hepta": "1719b96aacae7fa1872564c789659a37f0d39d459c10bcc5d7bf58654505c2a8",
    "examples/hia_bootstrap/mcp_request_audit_retention.hepta": "10b3043fc0b1665823f0f228a6860e69cdd154d8e150630db2c262282f3644fd",
    "examples/hia_bootstrap/mcp_request_audit_root.hepta": "71e30c30ec036a4ed656defef23cecf4eff852bfa56b474cdc4a6c8c7692f294",
    "examples/hia_bootstrap/mcp_request_audit_scan.hepta": "5f5eab97df0d392545b19e607d6ee01b85ba473d185bf030186c461334458c90",
    "examples/hia_bootstrap/mcp_request_audit_write.hepta": "2a532cdb4bdff4d993d31402ef192e03764fe78ee4b0a7096b714e1e8f8585a8",
    "examples/hia_bootstrap/mcp_service_admission.hepta": "5dfdc7156d8de298a8676c11895c17a82fd7d6e76aca9ca42e29cd13aa6f2882",
    "examples/hia_bootstrap/mcp_service_audit_transport.hepta": "2b0265b80df5a5d7c2a5c1417c3f329cfee9496ff0db7e417c427a4a57da3430",
    "examples/hia_bootstrap/mcp_service_bootstrap.hepta": "6f36219928454c3c5b4adbc3d63a781b406c3115b0d444b8cae0317744c05de4",
    "examples/hia_bootstrap/mcp_service_files.hepta": "45cd484534bedeb5f3ecf1dc2d4a29c35258fc5969cf5d619b400707418fe512",
    "examples/hia_bootstrap/mcp_service_json.hepta": "37475fd30d30395ede76b98ae74eed208a1c0a666485889f9392972197abcb9e",
    "examples/hia_bootstrap/mcp_service_operator_cwd_v1.hepta": "0db8929e46aea9480e8e628996ca9ba2f04d05ea4f5865c503b115afc657a40c",
    "examples/hia_bootstrap/mcp_service_packer.hepta": "b1149bb77c6cfe31b344ae220eae888ff8a93dcb73f75981932d28a697967226",
    "examples/hia_bootstrap/mcp_service_reply.hepta": "296fb8b66990908845e8ca1d55937579ebf3077c14876b68c7abaf7305804781",
    "examples/hia_bootstrap/mcp_service_scheduler.hepta": "fa61f595992e8aa3ced5d70ef5952e7cac8ce45f5b8f352858dd9375839cfe08",
    "examples/hia_bootstrap/mcp_service_session.hepta": "bd1fb9bcf58bb5fa550a42c2014d62a4602c2e574e20be8213d987856175c293",
    "examples/hia_bootstrap/mcp_service_setup.hepta": "ed2136798bef29083a5673f3f0d2ed6cd740d267b4e3a357bd6dedccb7bb0451",
    "examples/hia_bootstrap/mcp_service_state.hepta": "c360aa6212cc4feaa5c5dd4f58e6108aaba741e0f615c44534448b1939c141a3",
    "examples/hia_bootstrap/mcp_service_stream.hepta": "b501566705c9ff701137ee2d2fbf203b9f6be28aeff691d1035e86c8bd6176b0",
    "examples/hia_bootstrap/mcp_service_transport.hepta": "66486c69499ed29c540873756f0f690983241c353388804083336b8b99c71d49",
    "examples/hia_bootstrap/native_controller_delivery.hepta": "2602c20a46f83b826d853969ef24195a92d9855f56b069404331a2faceaa16a6",
    "examples/hia_bootstrap/native_controller_filter_packer.hepta": "acacededc72234b76ce53af79ee311d7cd86fda7216e62992653f6ef5263281d",
    "examples/hia_bootstrap/native_filter_packer.hepta": "63ec799f8b427e089c2a66bc345c1ca1ed6b022c12e6af5bfebd6953d66b4c2d",
    "examples/hia_bootstrap/selfhost.hepta": "4280fe2c1b14ee1345e92dd55927b5f4dc2cca35f34da02cca85832151a61359",
    "examples/hia_bootstrap/sha256_stream.hepta": "80df3148e5dc8df8ab4c43e5d1edd1b4057dcdcffe5a06c3635bfee17a779054",
    "examples/hia_bootstrap/source_build_packer.hepta": "7e57561ac5623e662b86549bdcf02c673f1192aadedebb69a7344b0f51616d69",
    "examples/hia_bootstrap/source_native_filter_pack.hepta": "970e4de3827db0631246415281fcd5a550461bb8cfebb003ffdf917b08d94d89",
    "examples/hia_bootstrap/source_worker_install_identity.hepta": "5e7c6f499fdac4bdee619b3f6a398e8d526a4632952f863ea9f8d23dee5d642a",
    "examples/hia_bootstrap/worker_config_json.hepta": "951d2661cf1b62e79ca88d945807a7ef6d397167b250ef8ed22f2aac178c2c44",
    "tools/hia_mcp_job_bridge_syscalls.S": "e3db11dbff76c1f726db074c46c27d163995eb401d479c4a0df47724240e0b47",
    "tools/hia_mcp_request_audit_syscalls.S": "3f67e3da2fd32610990f07545e5b95a94c9d1e1277da49180905f660a09e6f8a",
    "tools/hia_mcp_service_syscalls.S": "794187f787dd28b6231f1cc7a16340b6eb6c992aa8b0371238d9ef9494c767a2"
}
FIXED_FIELDS = {
    "catalog_extension": "HIA_JOB_CONTROL_V1_CATALOG_EXTENSION.json",
    "contract": "hepta.hia.job-control.v1",
    "controller_role_names": [
        "HIA_AGENT_NATIVE_TOOL_CATALOG.json",
        "hia-agent-job-terminal-receipt",
        "hia-agent-mcp-catalog",
        "hia-agent-mcp-input-schema",
        "hia-agent-mcp-negotiation",
        "hia-agent-mcp-proof-schema",
        "hia-agent-mcp-reply",
        "hia-agent-mcp-request",
        "hia-agent-mcp-response-schema",
        "hia-agent-mcp-terminal",
        "hia-agent-mcp-uri",
        "hia-job-cancel",
        "hia-job-entry",
        "hia-job-launch",
        "hia-job-observation",
        "hia-job-receipt",
        "hia-job-submit",
        "hia-job-supervisor",
        "hia-worker-prepare"
    ],
    "controller_schema": "hepta.hia.mcp.controller.v26",
    "original_catalog_replaced": False,
    "original_public_tool_count": 14,
    "original_selected_executable": "hia-mcp-service",
    "public_tool_count": 16,
    "runtime_arguments": [
        "runtime_config",
        "runtime_config_sha256",
        "controller_manifest",
        "controller_manifest_sha256"
    ],
    "schema": "hepta.hia.job-control-release-profile.v1",
    "selected_executable": "hia-mcp-service-jobs-v1"
}
PRODUCTS = ("hia-mcp-job-bridge-v1", "hia-mcp-request-audit-v1",
            "hia-mcp-service-jobs-v1")
ORIGINAL_PRODUCTS = ("hia-mcp-job-bridge", "hia-mcp-request-audit", "hia-mcp-service")
EXTRA_TOOLS = frozenset(("hia_job_status_v1", "hia_job_cancel_v1"))
AUDIT_TOOLS = frozenset(("request_history", "request_archive", "usage_stats"))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def read_json(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            require(key not in value, "duplicate service-profile field: " + key)
            value[key] = item
        return value
    def constant(value):
        raise ValueError("nonfinite service-profile value: " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def service_name(profile):
    require(profile in PROFILES, "unknown explicit native service profile")
    return "hia-mcp-service" if profile == ORIGINAL else "hia-mcp-service-jobs-v1"


def source_tuple(source):
    source = Path(source)
    require(source.is_absolute() and source.resolve() == source,
            "service source root must be a physical absolute checkout")
    argv = ["git", "--no-replace-objects", "-C", str(source), "rev-parse"]
    values = subprocess.check_output([*argv, "HEAD", "HEAD^{tree}", "--show-toplevel"],
                                     text=True).splitlines()
    require(len(values) == 3 and values[2] == str(source), "service source Git root differs")
    require(tuple(values[:2]) in (D11, D12, D13),
            "job-control profile requires an exact published D11, D12 or D13 commit/tree")
    return {"commit": values[0], "tree": values[1]}


def _metadata(info):
    return {name: getattr(info, "st_" + name) for name in
            ("dev", "ino", "mode", "uid", "gid", "nlink", "size", "mtime_ns", "ctime_ns")}


def read_file(path, limit, mode=None):
    path = Path(path)
    require(path.is_absolute() and path.resolve() == path,
            "service-profile input has a path alias: " + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid == os.geteuid() and not before.st_mode & 0o022
                and 0 <= before.st_size <= limit,
                "unsafe service-profile input: " + str(path))
        if mode is not None:
            require(stat.S_IMODE(before.st_mode) == mode, "service-profile mode differs: " + str(path))
        parts = []
        remaining = before.st_size
        while remaining:
            part = os.read(fd, min(1 << 20, remaining))
            require(bool(part), "short service-profile input: " + str(path))
            parts.append(part)
            remaining -= len(part)
        require(os.read(fd, 1) == b"", "service-profile input grew: " + str(path))
        raw = b"".join(parts)
        require(_metadata(os.fstat(fd)) == _metadata(before)
                == _metadata(path.stat(follow_symlinks=False)),
                "service-profile input changed while read: " + str(path))
        return raw, {"path": str(path), "limit": limit, "required_mode": mode,
                     "identity": {**_metadata(before), **pin(raw)}}
    finally:
        os.close(fd)


def validate_profile(document, members):
    require(type(document) is dict
            and set(document) == set(FIXED_FIELDS) | {"files", "original_products", "source_files"},
            "service profile has missing or additional fields")
    for name, expected in FIXED_FIELDS.items():
        value = document[name]
        require(type(value) is type(expected) and value == expected,
                "service profile fixed field differs: " + name)
        if type(expected) is list:
            require(all(type(item) is str for item in value), "service profile list item is not text")
    require(type(document["source_files"]) is dict and document["source_files"] == SOURCE_SHA256,
            "service profile does not bind the complete original 74-source domain")
    for field, names in (("files", (*PRODUCTS, EXTENSION)), ("original_products", ORIGINAL_PRODUCTS)):
        values = document[field]
        require(type(values) is dict and set(values) == set(names),
                "service profile product inventory differs: " + field)
        for name in names:
            require(type(values[name]) is str and re.fullmatch("[0-9a-f]{64}", values[name]) is not None
                    and name in members and values[name] == members[name]["sha256"],
                    "service profile product differs from the admitted complete package: " + name)
    require(PROFILE_FILE in members, "complete package did not publish the service profile")
    return document


def admit(*, profile, selected, source, manifest, binding):
    """Read all current inputs before execution; the original domain is unchanged."""
    service_name(profile)
    if profile == ORIGINAL:
        return None
    source = Path(source)
    identity = source_tuple(source)
    depot = Path(selected["depot"])
    require(depot.is_absolute() and depot.resolve() == depot,
            "service depot must be the physical ordinary installation")
    require(depot.name == selected["package_sha256"]
            and re.fullmatch("[0-9a-f]{64}", selected["package_sha256"]) is not None,
            "service depot differs from its complete package")
    guards = {}
    def capture(path, limit, mode=None, expected=None):
        raw, record = read_file(path, limit, mode)
        if expected is not None:
            require(pin(raw) == expected, "complete service-profile bytes differ: " + str(path))
        old = guards.get(str(path))
        require(old is None or old == record, "service-profile input changed between reads")
        guards[str(path)] = record
        return raw
    members = selected["members"]
    def member(name):
        require(name in members and type(members[name]) is dict
                and set(members[name]) == {"bytes", "sha256"},
                "complete package member identity is missing: " + name)
        mode = 0o500 if name in (*PRODUCTS, *ORIGINAL_PRODUCTS) else 0o400
        raw = capture(depot / name, 64 << 20, mode, members[name])
        if mode == 0o500:
            require(raw[:7] == b"\x7fELF\x02\x01\x01", "service product is not native ELF: " + name)
        return raw
    profile_raw = member(PROFILE_FILE)
    document = validate_profile(read_json(profile_raw), members)
    for name in (*PRODUCTS, *ORIGINAL_PRODUCTS, EXTENSION):
        member(name)
    require(pin(capture(source / AUTHOR, 1 << 20))["sha256"] == AUTHOR_SHA256,
            "the normal native service author changed")
    for name, expected in SOURCE_SHA256.items():
        raw = capture(source / name, 8 << 20)
        require(pin(raw)["sha256"] == expected, "complete service source changed: " + name)
    extension_raw = capture(source / ("docs/" + EXTENSION), 8 << 20)
    require(extension_raw == member(EXTENSION), "installed extension differs from exact source")
    extension = read_json(extension_raw)
    original_tools = read_json(capture(source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", 8 << 20))["tools"]
    require(type(original_tools) is list and len(original_tools) == 11
            and len({row["name"] for row in original_tools}) == 11,
            "the original eleven-tool catalog changed")
    require(extension["contract"] == FIXED_FIELDS["contract"]
            and extension["original_catalog_replaced"] is False
            and extension["whole_runtime_replaced"] is False
            and type(extension["additional_tools"]) is list
            and len(extension["additional_tools"]) == 2
            and {row["name"] for row in extension["additional_tools"]} == EXTRA_TOOLS
            and set(extension["original_hia_tools"]) == {row["name"] for row in original_tools},
            "the versioned catalog extension differs")
    require(type(binding.get("roles")) is dict
            and sorted(binding["roles"]) == FIXED_FIELDS["controller_role_names"],
            "service profile and actual nineteen-role installation differ")
    manifest = Path(manifest)
    manifest_raw = capture(manifest, 16384)
    require(pin(manifest_raw)["sha256"] == binding["controller_manifest_sha256"]
            and read_json(manifest_raw)["schema"] == FIXED_FIELDS["controller_schema"],
            "service profile has another installed controller")
    result = {"schema": "hepta.runtime.current-native-service-selection.v1",
              "profile": profile, "source": identity, "source_directory": str(source),
              "depot": str(depot), "package_sha256": selected["package_sha256"],
              "selected_executable": service_name(profile), "profile_file": pin(profile_raw),
              "controller_manifest": pin(manifest_raw),
              "controller_role_names": sorted(binding["roles"]),
              "tools": sorted({row["name"] for row in original_tools} | AUDIT_TOOLS | EXTRA_TOOLS),
              "additional_tool_descriptors": extension["additional_tools"],
              "inputs": guards, "execution_qualified": False,
              "original_product_replaced": False, "whole_runtime_replaced": False}
    recheck(result)
    return result


def recheck(admission):
    if admission is None:
        return
    require(admission["schema"] == "hepta.runtime.current-native-service-selection.v1"
            and admission["profile"] == JOB_CONTROL
            and source_tuple(Path(admission["source_directory"])) == admission["source"],
            "selected service source changed")
    for name, expected in admission["inputs"].items():
        _, actual = read_file(Path(name), expected["limit"], expected["required_mode"])
        require(actual == expected, "selected service input changed: " + name)


def same_json(actual, expected):
    """Compare decoded JSON without Python's bool/integer equality aliases."""
    if type(actual) is not type(expected):
        return False
    if type(expected) is dict:
        return (actual.keys() == expected.keys()
                and all(same_json(actual[key], expected[key]) for key in expected))
    if type(expected) is list:
        return (len(actual) == len(expected)
                and all(same_json(a, b) for a, b in zip(actual, expected)))
    return actual == expected


def validate_listing(listing, admission):
    """The two additional descriptors must match the normally published catalog."""
    require(admission is not None, "versioned listing requires explicit admission")
    require(type(listing) is list and len(listing) == 16
            and all(type(row) is dict and type(row.get("name")) is str for row in listing)
            and len({row["name"] for row in listing}) == 16
            and {row["name"] for row in listing} == set(admission["tools"]),
            "versioned service did not advertise its exact sixteen routes")
    by_name = {row["name"]: row for row in listing}
    for expected in admission["additional_tool_descriptors"]:
        actual = by_name[expected["name"]]
        require(same_json(actual, expected), "versioned public tool descriptor differs: " + expected["name"])
    recheck(admission)
