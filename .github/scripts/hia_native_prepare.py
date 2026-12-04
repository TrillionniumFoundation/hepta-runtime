"""Schedule unchanged native qualification work after the original cold owner.

The workflow inverse below supplies historical admission inputs only. It does
not qualify this launcher or the current workflows: their controls and actual
CI execution are separate evidence. No frozen reader, deadline or assertion is
replaced. Scheduling logs live outside the native build's sealed inventory.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time


SELF = ".github/scripts/hia_native_prepare.py"
MAP = ".github/scripts/hia_native_prepare_projection.json"
PRODUCT_MAP = ".github/scripts/hia_runtime_product_source_relation.json"
PRODUCT_MAP_PIN = {"bytes": 5936, "sha256": "2b2976f8432aa2decaecf689c88102b8c7662da1510695cb4daf244447c1734f",
                   "git_blob": "673eb83b014825cd818c06dd900974c3c1a8fe57"}
HELPER_PRODUCT_MAP = ".github/scripts/hia_runtime_helper_source_relation.json"
HELPER_PRODUCT_MAP_PIN = {'bytes': 7546, 'sha256': '6d0a611d4a43b20762509f9c68654d7342d6c81cd99dbbff258193517733ce17', 'git_blob': 'a0b04e5036de3061498d6b2a7504e903173b983b'}
OPERATOR_CWD_MAP = ".github/scripts/hia_runtime_operator_cwd_source_relation.json"
OPERATOR_CWD_MAP_PIN = {'bytes': 17182, 'sha256': '09e07aed91f8016493919f6f707d90d991f96350ad9c0f0b86d16f186309d3d1', 'git_blob': 'd83844ec5acd3364ddc6d18624644183bd30bb43'}
MAIN_PRODUCT_MAP = ".github/scripts/hia_runtime_main_source_relation.json"
MAIN_PRODUCT_MAP_PIN = {"bytes": 19534,
    "sha256": "5b677ccc6da581ad3973d25558c85f4cc753ed81d84cc8c9aae8e26b7c1d9289",
    "git_blob": "faaafe09c5eac4db0728062b61cee1c0f94e36a7", "mode": 0o644}
MAIN_PRODUCT_FILES = ("src/mcp/hia_provider.rs", "src/mcp/hia_provider_tests.rs",
    "src/mcp/hia_scoped_proof_fixture.json", "tests/hia_native_helper_mcp_integration.py",
    "tests/test_hia_native_helper_mcp_integration.py")
ENVIRONMENT_PRODUCT_MAP = '.github/scripts/hia_runtime_environment_source_relation.json'
ENVIRONMENT_PRODUCT_MAP_PIN = {'bytes': 49632, 'sha256': 'dcb8f8991af30162d6700f4604d689e82897b63929d83fe1b9c90da7da73f1f3', 'git_blob': '8cf0acc934ceb1c48c159d7e623a144b29d400db', 'mode': 420}
ENVIRONMENT_CURRENT_COMMIT = '8ae0d76dfcf00b4ca04ec8e00a4b7a028535db1d'
ENVIRONMENT_PREVIOUS_COMMIT = '0a7727ea05da105dc13269b87c437d8f38c682f3'
ENVIRONMENT_PRODUCT_FILES = ('src/mcp/hia_provider.rs', 'src/mcp/hia_provider_tests.rs', 'src/mcp/rea_provider.rs', 'src/mcp/runtime/jobs.rs', 'src/mcp/runtime/jobs_environment_profile_tests.rs', 'src/mcp/runtime/jobs_native_profile_tests.rs', 'src/mcp/runtime/jobs_security_tests.rs', 'src/mcp/runtime/jobs_tests.rs', 'src/mcp/runtime/operator.rs', 'src/mcp/weight.rs')
ENVIRONMENT_ADDED_FILE = 'src/mcp/runtime/jobs_environment_profile_tests.rs'
ENVIRONMENT_CURRENT_PINS = {'src/mcp/hia_provider.rs': {'bytes': 32763, 'sha256': '0237036710d7d14c27b2478c8a32e5203ee0f34f016ae25ee4e9b4d7953834bb', 'git_blob': '1f1f98c105f74e84ca6fb555e1699b8d512df9a2', 'mode': 420}, 'src/mcp/hia_provider_tests.rs': {'bytes': 31783, 'sha256': 'dec5488cb48078f5863b73b5bce30f592ca9314d9e9e95c36ffe48ef81d773be', 'git_blob': '7c71b126610a7d2a5d63865853dd7fed3a67916d', 'mode': 420}, 'src/mcp/rea_provider.rs': {'bytes': 25568, 'sha256': '49274117e038a068b5a838af64055496e1d17f4fd52eddfd16b3ab485d8d521e', 'git_blob': 'fb71509200a1e94a3e69db1bcb3af457f632c0ed', 'mode': 420}, 'src/mcp/runtime/jobs.rs': {'bytes': 265465, 'sha256': 'b81b28705d0375383f9c4f89f9e9f64749a937ab6f9972af86a078cd501f9671', 'git_blob': '99c776397d3db2dbf8f2e2fc3910cfc15c11322e', 'mode': 420}, 'src/mcp/runtime/jobs_environment_profile_tests.rs': {'bytes': 7364, 'sha256': '604a68fb05ec397a34942cb726ebad7dce883bb7325a7074ec73c99278eb313f', 'git_blob': 'b1d63a0b8b2553193162b7b6047749569f40e270', 'mode': 420}, 'src/mcp/runtime/jobs_native_profile_tests.rs': {'bytes': 11399, 'sha256': '2c4e639f3676776257b04f3db5637fb5dd50bbde1e5bfa22d2a24844a7a913de', 'git_blob': '2a713f52e4d2ee6d9e1f47b9fe2c4d5d89688a2c', 'mode': 420}, 'src/mcp/runtime/jobs_security_tests.rs': {'bytes': 32160, 'sha256': '988a87acc91be0e0a779d63016e2f8981ccace5bc898279d6c5fc630829d37f9', 'git_blob': 'd16f745c30156c31e5298e59c4cb4791c841fc3a', 'mode': 420}, 'src/mcp/runtime/jobs_tests.rs': {'bytes': 108605, 'sha256': '90f1fc5978e6b71016acfae810868a23da0e460197ca8af73146d868cbe67fff', 'git_blob': '6f40fdc95174f4ba9c7428beefe2a47c3372aea6', 'mode': 420}, 'src/mcp/runtime/operator.rs': {'bytes': 11467, 'sha256': '21d56dacd4c8b4c6b27fc5d2d73c0a0eddd629d7429bab0a488d558a3d1d0361', 'git_blob': '02847eb3758196b60722396d67aca0c69c628a90', 'mode': 420}, 'src/mcp/weight.rs': {'bytes': 27693, 'sha256': 'f70e58599d1ae59a6eca9259109dee734fc7daf98d8d17ca83fb269e9f9cfd1b', 'git_blob': '0a861b23844a69af43d4bd7dff63a5cbf72d7108', 'mode': 420}}
ENVIRONMENT_PREVIOUS_PINS = {'src/mcp/hia_provider.rs': {'bytes': 32077, 'sha256': 'a758a36772a8661addfc3c5b7da2ae6757ca9a341468faae823d591bdf342e88', 'git_blob': 'fc6b0052733e59e4096df518a6a8673f2511ea40', 'mode': 420}, 'src/mcp/hia_provider_tests.rs': {'bytes': 28732, 'sha256': '511a076ef7cb535ab246bb09444714d23a0b2d6627e5a815fbe96512757c6ea9', 'git_blob': '1cac4f06259140f1e21066fed162f7b4fc58e0b2', 'mode': 420}, 'src/mcp/rea_provider.rs': {'bytes': 25535, 'sha256': 'c3a440361c7bcc45b6ea8673f4fb0a8988cd524bcac2530d64597660bbe1a7aa', 'git_blob': '8e3f9b19321a2d26c7a6469debb2f28becdaf70d', 'mode': 420}, 'src/mcp/runtime/jobs.rs': {'bytes': 262681, 'sha256': 'f3887a9d5cc8d997bff230be1296242c7bf0f110680a5e6479066b20f5ab8c0c', 'git_blob': '2cd807df3c1c705d3106eeb1d1a6b1c4cc1bc557', 'mode': 420}, 'src/mcp/runtime/jobs_environment_profile_tests.rs': {'absent': True}, 'src/mcp/runtime/jobs_native_profile_tests.rs': {'bytes': 10073, 'sha256': '77c3ddf796a82570ef4106539b37cf89a341a78678cf0e1bd084cfd75474d929', 'git_blob': 'df6ed1b89f490a75f035fd3646784ee0f8b08049', 'mode': 420}, 'src/mcp/runtime/jobs_security_tests.rs': {'bytes': 32061, 'sha256': '4882b7d40a7baeabc1d05c8195c5f0db3e934e7d8df208c75443049831be2341', 'git_blob': 'c784de4c00e6d8db236190a98e6b49ebccdfaca1', 'mode': 420}, 'src/mcp/runtime/jobs_tests.rs': {'bytes': 108539, 'sha256': '9c2eaac996c9a1f162f913dc24a9e469e0df3bbd6f32889c03da790acdb4fcc3', 'git_blob': '988cfb41864e3dde9bbb9f9c86f96ef7810de526', 'mode': 420}, 'src/mcp/runtime/operator.rs': {'bytes': 11434, 'sha256': 'f9adf20f5cb6bdcfd15f993c1a548c5f35936fc060e0844a22742025b0afcaa3', 'git_blob': '26579ea30c56784a2291dd0aa9c677fabb49ecc8', 'mode': 420}, 'src/mcp/weight.rs': {'bytes': 27627, 'sha256': '6da2c5667469cb76bd8c61bf69b25ba9a39d376bf966b1a30eaddcbb20852f6a', 'git_blob': '7b122f4e5bac2f29be1c1b07a7eb240df287579a', 'mode': 420}}
CATALOG = "src/mcp/hia_tool_catalog.json"
CATALOG_REFERENCE = "tests/fixtures/hia_protocol_reference_catalog_d022649.json"
CATALOG_CURRENT_PIN = {"bytes": 233965, "sha256": "bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26",
                       "git_blob": "9e9df0c266e0d7d5e2c16ad30938b4eb55cbffe5", "mode": 0o644}
CATALOG_REFERENCE_PIN = {"bytes": 233965, "sha256": "b6b8054ce46ae9ceac260e99a3d1beaf5d6c9343bc4c6e5d96281eedd3c3edfd",
                         "git_blob": "2cb355307a6a8fcd0b95bf3f42147ae5a9be5857", "mode": 0o644}
CATALOG_TESTS = "src/mcp/hia_contract_tests.rs"
CATALOG_TESTS_REFERENCE = "tests/fixtures/hia_contract_tests_reference_491884.rs"
CATALOG_TESTS_CURRENT_PIN = {"bytes": 11847, "sha256": "88dd6477e6f2b86180781596aa73fb3723959888e6c24c49de0e20e9ca17025b",
                             "git_blob": "ae26f785a84587a9f6e5b1303ead438e7b068c12", "mode": 0o644}
CATALOG_TESTS_REFERENCE_PIN = {"bytes": 10387, "sha256": "0b20969043674adef9aabfb7c32de9b50a3ff37b9548379724eeb5aaad517bbc",
                               "git_blob": "32c0f791934f6f38bf6b76e541b9e94706c36000", "mode": 0o644}
PREFIX = "tests/hia_native/historical_public58/"
DIRECTORIES = ("native", "asm", "scripts", "src", "tests", ".github", "authoring",
               "vendor", "runtime_support", "qualification")
ROOT_FILES = ("Cargo.toml", "Cargo.lock", "rustfmt.toml", "README.md", "AGENTS.md")
CONTROL_NAMES = (
    "test_migration_target.py", "test_evidence_snapshot.py", "test_native_pipeline.py",
    "test_public_routes_projection.py", "test_batch_recipe_routing.py",
    "test_shell_process_spawn_capture.py",
)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def regular(root, name):
    relative = Path(name)
    require(not relative.is_absolute() and ".." not in relative.parts, "ordinary relative source path required")
    path = root / relative
    require(path.resolve(strict=True) == path and not path.is_symlink()
            and stat.S_ISREG(path.stat().st_mode), "ordinary source file required: " + str(name))
    return path.read_bytes(), stat.S_IMODE(path.stat().st_mode)


def file_names(root):
    names = set()
    for name in DIRECTORIES:
        folder = root / name
        if not folder.exists():
            continue
        require(folder.resolve(strict=True) == folder and folder.is_dir(), "ordinary source directory required")
        for path in folder.rglob("*"):
            if "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            require(not path.is_symlink(), "source mapping refuses symbolic links")
            if not path.is_dir():
                names.add(path.relative_to(root).as_posix())
    names.update(name for name in ROOT_FILES if (root / name).exists())
    return sorted(names)


def snapshot(root):
    """Hash every original selected byte through retained directory descriptors.

    Each scan is fresh. Directory-relative no-follow opens avoid resolving the
    same ancestor chain for every file; nothing is admitted by a cached digest,
    timestamp alone, or a previous snapshot. The result has the original exact
    name/byte/mode domain and still refuses a changed or redirected source.
    """
    root = root.absolute()
    require(root.resolve(strict=True) == root and root.is_dir(), "ordinary source root required")
    result = {}
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW

    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
                info.st_mtime_ns, info.st_ctime_ns)

    def read_file(parent, leaf, name):
        descriptor = os.open(leaf, flags | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode), "ordinary source file required: " + name)
            sha256 = hashlib.sha256()
            blob = hashlib.sha1(b"blob " + str(before.st_size).encode() + b"\0")
            size = 0
            while chunk := stream.read(1 << 20):
                size += len(chunk)
                sha256.update(chunk)
                blob.update(chunk)
            require(stamp(os.fstat(stream.fileno())) == stamp(before) and size == before.st_size,
                    "source file changed while reading: " + name)
            require(stamp(os.stat(leaf, dir_fd=parent, follow_symlinks=False)) == stamp(before),
                    "source file replaced while reading: " + name)
        result[name] = {"bytes": size, "sha256": sha256.hexdigest(),
                        "git_blob": blob.hexdigest(), "mode": stat.S_IMODE(before.st_mode)}

    def walk(parent, leaf, prefix):
        descriptor = os.open(leaf, flags | os.O_DIRECTORY, dir_fd=parent)
        try:
            before = os.fstat(descriptor)
            with os.scandir(descriptor) as entries:
                names = sorted(entry.name for entry in entries)
            for name in names:
                if name == "__pycache__":
                    continue
                info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
                relative = prefix + "/" + name
                if stat.S_ISDIR(info.st_mode):
                    walk(descriptor, name, relative)
                elif Path(name).suffix != ".pyc":
                    require(not stat.S_ISLNK(info.st_mode), "source mapping refuses symbolic links")
                    read_file(descriptor, name, relative)
            require(stamp(os.fstat(descriptor)) == stamp(before)
                    and stamp(os.stat(leaf, dir_fd=parent, follow_symlinks=False)) == stamp(before),
                    "source directory changed during scan: " + prefix)
        finally:
            os.close(descriptor)

    descriptor = os.open(root, flags | os.O_DIRECTORY)
    try:
        before = os.fstat(descriptor)
        for name in DIRECTORIES:
            folder = root / name
            if folder.exists():
                require(folder.resolve(strict=True) == folder and folder.is_dir(), "ordinary source directory required")
                if "__pycache__" not in root.parts:
                    walk(descriptor, name, name)
        for name in ROOT_FILES:
            if (root / name).exists():
                read_file(descriptor, name, name)
        require(stamp(os.fstat(descriptor)) == stamp(before)
                and stamp(root.stat()) == stamp(before), "source root changed during scan")
    finally:
        os.close(descriptor)
    return dict(sorted(result.items()))


def write_json(path, value, *, exclusive=True):
    with path.open("x" if exclusive else "w") as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write("\n")


def historical_workflows(source):
    raw, _ = regular(source, MAP)
    mapping = json.loads(raw)
    require(mapping["schema"] == "hepta.runtime.native-preparation-historical-input-map.v1"
            and mapping["historical_pass_relabelled"] is False
            and mapping["current_workflow_qualified"] is False, "historical-input mapping scope changed")
    restored = {}
    for name, record in mapping["files"].items():
        require(name.startswith(".github/workflows/") and name.endswith(".yml"),
                "only declared current workflow inputs may be mapped")
        current, _ = regular(source, name)
        previous = current
        for edit in reversed(record["edits"]):
            old, new = edit["old"].encode(), edit["current"].encode()
            require(new and previous.count(new) == edit["count"] and edit["count"] > 0,
                    "current workflow edit differs: " + name)
            previous = previous.replace(new, old)
        require(pin(previous) == record["historical_input"], "complete historical workflow input differs: " + name)
        replay = previous
        for edit in record["edits"]:
            old, new = edit["old"].encode(), edit["current"].encode()
            require(old and replay.count(old) == edit["count"], "ambiguous workflow forward edit: " + name)
            replay = replay.replace(old, new)
        require(replay == current, "current workflow forward replay differs: " + name)
        restored[name] = previous
    require(".github/workflows/hia-runtime-native.yml" in restored, "native workflow mapping is missing")
    return restored


def historical_products(source):
    """Map complete reviewed product tuples without qualifying their behavior.

    The original relation and its fixed identity remain unchanged. The helper
    freeze separately binds all three admission inputs, including mod.rs, so
    neither a mixed tuple nor an unreviewed helper registration can fall back
    to the two-file relation.
    """
    raw, _ = regular(source, PRODUCT_MAP)
    require(pin(raw) == PRODUCT_MAP_PIN, "complete frozen production input relation changed")
    relation = json.loads(raw)
    require(relation["schema"] == "hepta.runtime.production-historical-input-relation.v1"
            and relation["current_product_source_commit"] == "544f9b8fbea31129151d8503cb3d91e8b0d7ee75"
            and relation["historical_input_commit"] == "6a4b29ab7cf21111b4dcf5769bdb73ace07c6e62"
            and relation["historical_admission_only"] is True
            and all(relation[name] is False for name in ("current_product_qualified", "current_workflow_qualified",
                                                        "historical_pass_relabelled", "production_activated"))
            and set(relation["files"]) == {"src/mcp/runtime/jobs.rs", "src/mcp/server.rs"},
            "production input relation scope changed")
    helper_raw, _ = regular(source, HELPER_PRODUCT_MAP)
    require(pin(helper_raw) == HELPER_PRODUCT_MAP_PIN, "complete frozen helper input relation changed")
    helper = json.loads(helper_raw)
    require(helper["schema"] == "hepta.runtime.production-historical-input-relation.v1"
            and helper["current_product_source_commit"] == "9d6f0f2ffbe70753aa35a5961c0c0b37350f105c"
            and helper["historical_input_commit"] == relation["historical_input_commit"]
            and helper["historical_admission_only"] is True
            and all(helper[name] is False for name in ("current_product_qualified", "current_workflow_qualified",
                                                      "historical_pass_relabelled", "production_activated"))
            and set(helper["files"]) == {"src/mcp/mod.rs", "src/mcp/runtime/jobs.rs", "src/mcp/server.rs"}
            and all(helper["files"][name]["historical_input"] == row["historical_input"]
                    for name, row in relation["files"].items()),
            "helper input relation scope changed")
    complete_actual = {}
    for name in helper["files"]:
        current, mode = regular(source, name)
        complete_actual[name] = {**pin(current), "mode": mode}
    physical_actual = dict(complete_actual)
    environment_files, environment_relation = ({}, None)
    if complete_actual["src/mcp/runtime/jobs.rs"] == ENVIRONMENT_CURRENT_PINS["src/mcp/runtime/jobs.rs"]:
        environment_files, environment_relation = historical_environment_inputs(source)
        require(environment_relation["source_profile"] == "current-8ae0d76",
                "explicit-environment helper requires the current complete tuple")
        complete_actual["src/mcp/runtime/jobs.rs"] = {
            **pin(environment_files["src/mcp/runtime/jobs.rs"]),
            "mode": complete_actual["src/mcp/runtime/jobs.rs"]["mode"]}
    helper_frozen = all(complete_actual[name] == row["current"] for name, row in helper["files"].items())
    legacy_frozen = (all(complete_actual[name] == row["current"] for name, row in relation["files"].items())
                     and complete_actual["src/mcp/mod.rs"] == helper["files"]["src/mcp/mod.rs"]["historical_input"])
    retained = all(complete_actual[name] == row["historical_input"] for name, row in helper["files"].items())
    require(sum((helper_frozen, legacy_frozen, retained)) == 1,
            "production source tuple differs from complete frozen input relations")
    if helper_frozen:
        relation, raw = helper, helper_raw
    frozen = helper_frozen or legacy_frozen
    restored = {}
    actual = {name: complete_actual[name] for name in relation["files"]}
    for name, row in relation["files"].items():
        current, mode = regular(source, name)
        require({**pin(current), "mode": mode} == physical_actual[name], "production source changed before inverse")
        current = environment_files.get(name, current)
        require({**pin(current), "mode": mode} == actual[name], "production source changed before inverse")
        previous = current
        if frozen:
            for edit in reversed(row["edits"]):
                before, after = edit["historical"].encode(), edit["current"].encode()
                require(after and previous.count(after) == edit["count"] and edit["count"] > 0,
                        "production complete inverse differs: " + name)
                previous = previous.replace(after, before)
        require({**pin(previous), "mode": mode} == row["historical_input"],
                "complete historical production input differs: " + name)
        replay = previous
        for edit in row["edits"]:
            before, after = edit["historical"].encode(), edit["current"].encode()
            require(before and replay.count(before) == edit["count"] and edit["count"] > 0,
                    "production complete forward relation differs: " + name)
            replay = replay.replace(before, after)
        require({**pin(replay), "mode": mode} == row["current"] and (not frozen or replay == current),
                "complete current production forward replay differs: " + name)
        restored[name] = previous
    if environment_relation is not None:
        require(historical_environment_inputs(source) == (environment_files, environment_relation),
                "explicit-environment helper source changed at terminal readback")
    return restored, {**({"environment_input_relation": environment_relation,
                         "physical_current_files": physical_actual,
                         "composition_input_files": complete_actual} if environment_relation is not None else {}),
                      "relation": pin(raw),
                      "source_pair": "frozen-current-" + relation["current_product_source_commit"][:7]
                      if frozen else "retained-6a4b29a",
                      "current_product_source_commit": relation["current_product_source_commit"] if frozen
                      else relation["historical_input_commit"],
                      "relation_current_product_source_commit": relation["current_product_source_commit"],
                      "historical_input_commit": relation["historical_input_commit"],
                      "current_files": actual,
                      "complete_source_tuple": complete_actual,
                      "historical_input_files": {name: row["historical_input"] for name, row in relation["files"].items()},
                      "historical_admission_only": True, "current_product_qualified": False,
                      "historical_pass_relabelled": False, "production_activated": False}



def historical_operator_cwd(source):
    """Restore only the exact pre-admission config pair for historical readers.

    Current Rust execution and its controls keep the operator cwd policy.
    The historical relation binds both full files and replays the complete
    inverse and forward edit; it cannot admit a partially updated pair.
    """
    raw, _ = regular(source, OPERATOR_CWD_MAP)
    require(pin(raw) == OPERATOR_CWD_MAP_PIN,
            "complete frozen operator cwd input relation changed")
    relation = json.loads(raw)
    require(relation["schema"] == "hepta.runtime.operator-cwd-historical-input-relation.v1"
            and relation["current_product_source_commit"] == "21f9ebb2758e807a925170317cea5ad3c9c6bf25"
            and relation["historical_input_commit"] == "79cd6acdc6a412152a8fc80cc12097d1122a57f0"
            and relation["historical_admission_only"] is True
            and all(relation[key] is False for key in
                    ("current_product_qualified", "historical_pass_relabelled", "production_activated"))
            and set(relation["files"]) ==
                    {"src/mcp/runtime/config.rs", "src/mcp/runtime/config_tests.rs"},
            "operator cwd input relation scope changed")
    captured = {name: regular(source, name) for name in relation["files"]}
    actual = {name: {**pin(data), "mode": mode}
              for name, (data, mode) in captured.items()}
    current = all(actual[name] == row["current"] for name, row in relation["files"].items())
    retained = all(actual[name] == row["historical_input"] for name, row in relation["files"].items())
    require(current != retained, "operator cwd source tuple differs from complete frozen relation")
    restored = {}
    for name, row in relation["files"].items():
        data, mode = captured[name]
        previous = data
        if current:
            for edit in reversed(row["edits"]):
                before, after = edit["historical"].encode(), edit["current"].encode()
                require(after and edit["count"] > 0 and previous.count(after) == edit["count"],
                        "operator cwd complete inverse differs: " + name)
                previous = previous.replace(after, before)
        require({**pin(previous), "mode": mode} == row["historical_input"],
                "complete historical operator cwd input differs: " + name)
        replay = previous
        for edit in row["edits"]:
            before, after = edit["historical"].encode(), edit["current"].encode()
            require(before and edit["count"] > 0 and replay.count(before) == edit["count"],
                    "operator cwd complete forward relation differs: " + name)
            replay = replay.replace(before, after)
        require({**pin(replay), "mode": mode} == row["current"] and (not current or replay == data),
                "complete current operator cwd forward replay differs: " + name)
        restored[name] = previous
    require(all(regular(source, name) == captured[name] for name in captured),
            "operator cwd source changed at terminal readback")
    return restored, {
        "relation": pin(raw),
        "source_pair": "current-21f9ebb" if current else "retained-79cd6ac",
        "current_product_source_commit": relation["current_product_source_commit"] if current
            else relation["historical_input_commit"],
        "relation_current_product_source_commit": relation["current_product_source_commit"],
        "historical_input_commit": relation["historical_input_commit"],
        "current_files": actual,
        "historical_input_files": {name: row["historical_input"]
                                   for name, row in relation["files"].items()},
        "historical_admission_only": True, "current_product_qualified": False,
        "historical_pass_relabelled": False, "production_activated": False,
    }


def _main_source_content(root, name):
    """Read the entire selected file and every physical parent from its path."""
    root = Path(root).absolute()
    relative = Path(name)
    require(relative.parts and not relative.is_absolute()
            and ".." not in relative.parts, "ordinary main-composition source path required")
    require(root.resolve(strict=True) == root, "main-composition source root redirected")
    def stamp(info):
        return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns]
    opened = []
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    def keep(descriptor, path):
        try:
            record = (descriptor, path, stamp(os.fstat(descriptor)), sorted(os.listdir(descriptor)))
        except BaseException:
            os.close(descriptor)
            raise
        opened.append(record)
        return descriptor
    try:
        descriptor = keep(os.open(root, flags | os.O_DIRECTORY), root)
        path = root
        for part in relative.parts[:-1]:
            path /= part
            descriptor = keep(os.open(part, flags | os.O_DIRECTORY, dir_fd=descriptor), path)
        descriptor = os.open(relative.parts[-1], flags | os.O_NONBLOCK, dir_fd=descriptor)
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode), "ordinary main-composition source file required")
            raw = stream.read()
            require(len(raw) == before.st_size and stamp(os.fstat(stream.fileno())) == stamp(before)
                    and stamp((root / name).lstat()) == stamp(before),
                    "main-composition source changed during complete read")
        require((root / name).resolve(strict=True) == root / name,
                "main-composition source pathname redirected")
        for fd, directory, original, names in opened:
            require(stamp(os.fstat(fd)) == original and stamp(directory.lstat()) == original
                    and sorted(os.listdir(fd)) == names,
                    "main-composition source directory changed during complete read")
        physical = {"file": stamp(before), "parents": [
            {"path": path.relative_to(root).as_posix(), "physical": original, "names": names}
            for _, path, original, names in opened]}
        return raw, {**pin(raw), "mode": stat.S_IMODE(before.st_mode)}, physical
    except OSError as error:
        raise ValueError("main-composition source missing or redirected: " + name) from error
    finally:
        for descriptor, _, _, _ in reversed(opened):
            os.close(descriptor)


def _environment_added_content(source):
    """Bind real absence to the opened parent inventory, never an empty file."""
    path = source / ENVIRONMENT_ADDED_FILE
    try:
        path.lstat()
    except FileNotFoundError:
        _, _, physical = _main_source_content(source, "src/mcp/runtime/jobs.rs")
        parent = next(row for row in physical["parents"] if row["path"] == "src/mcp/runtime")
        require(Path(ENVIRONMENT_ADDED_FILE).name not in parent["names"],
                "environment added source absence differs from its parent inventory")
        try:
            path.lstat()
        except FileNotFoundError:
            return None, {"absent": True}, {"file": None, "parents": physical["parents"]}
        raise ValueError("environment added source appeared during absence capture")
    return _main_source_content(source, ENVIRONMENT_ADDED_FILE)


def _environment_capture(source):
    result = {ENVIRONMENT_PRODUCT_MAP: _main_source_content(source, ENVIRONMENT_PRODUCT_MAP)}
    for name in ENVIRONMENT_PRODUCT_FILES:
        result[name] = (_environment_added_content(source) if name == ENVIRONMENT_ADDED_FILE
                        else _main_source_content(source, name))
    return result


def historical_environment_inputs(source):
    """Compose exactly 8ae's ten files with 0a's nine files and real absence.

    This returns historical admission bytes, not a product implementation or a
    qualification. The current source and every opened parent retain their own
    physical identities; generated preimages are recorded separately.
    """
    captured = _environment_capture(source)
    raw, identity, _ = captured[ENVIRONMENT_PRODUCT_MAP]
    require(identity == ENVIRONMENT_PRODUCT_MAP_PIN,
            "complete frozen explicit-environment input relation changed")
    relation = json.loads(raw)
    require(relation["schema"] == "hepta.runtime.explicit-environment-historical-input-relation.v1"
            and relation["current_product_source_commit"] == ENVIRONMENT_CURRENT_COMMIT
            and relation["historical_input_commit"] == ENVIRONMENT_PREVIOUS_COMMIT
            and relation["frozen_helper_relation"] == {"path": HELPER_PRODUCT_MAP, **HELPER_PRODUCT_MAP_PIN}
            and relation["frozen_main_relation"] == {"path": MAIN_PRODUCT_MAP, **MAIN_PRODUCT_MAP_PIN}
            and set(relation["files"]) == set(ENVIRONMENT_PRODUCT_FILES)
            and relation["historical_admission_only"] is True
            and all(relation[key] is False for key in ("current_product_qualified", "current_workflow_qualified",
                                                       "historical_pass_relabelled", "production_activated")),
            "explicit-environment input relation scope changed")
    actual = {name: captured[name][1] for name in ENVIRONMENT_PRODUCT_FILES}
    current = all(actual[name] == row["current"] for name, row in relation["files"].items())
    retained = all(actual[name] == row["historical_input"] for name, row in relation["files"].items())
    require(current != retained, "explicit-environment source tuple differs from the complete ten-file relation")
    restored = {}
    for name, row in relation["files"].items():
        data, identity, _ = captured[name]
        if name == ENVIRONMENT_ADDED_FILE:
            require(row["historical_input"] == {"absent": True}
                    and type(row["added_source"]) is str and row["added_source"]
                    and {**pin(row["added_source"].encode()), "mode": 0o644} == row["current"]
                    and (data is None if retained else data == row["added_source"].encode()),
                    "explicit-environment added-file whole inverse or forward differs")
            restored[name] = None
            continue
        previous = data
        if current:
            for edit in reversed(row["edits"]):
                before, after = edit["historical"].encode(), edit["current"].encode()
                require(after and type(edit["count"]) is int and edit["count"] > 0
                        and previous.count(after) == edit["count"],
                        "explicit-environment complete inverse occurrence differs")
                previous = previous.replace(after, before)
        require({**pin(previous), "mode": identity["mode"]} == row["historical_input"],
                "explicit-environment whole historical source differs")
        replay = previous
        for edit in row["edits"]:
            before, after = edit["historical"].encode(), edit["current"].encode()
            require(before and type(edit["count"]) is int and edit["count"] > 0
                    and replay.count(before) == edit["count"],
                    "explicit-environment complete forward occurrence differs")
            replay = replay.replace(before, after)
        require({**pin(replay), "mode": identity["mode"]} == row["current"]
                and (not current or replay == data), "explicit-environment whole forward source differs")
        restored[name] = previous
    require(_environment_capture(source) == captured,
            "explicit-environment source or relation changed at terminal readback")
    return restored, {"relation": captured[ENVIRONMENT_PRODUCT_MAP][1],
        "source_profile": "current-8ae0d76" if current else "retained-0a7727e",
        "current_product_source_commit": ENVIRONMENT_CURRENT_COMMIT if current else ENVIRONMENT_PREVIOUS_COMMIT,
        "relation_current_product_source_commit": ENVIRONMENT_CURRENT_COMMIT,
        "historical_input_commit": ENVIRONMENT_PREVIOUS_COMMIT,
        "current_files": actual,
        "historical_input_files": {name: row["historical_input"] for name, row in relation["files"].items()},
        "physical_input_custody": {name: captured[name][2] for name in captured},
        "historical_admission_only": True, "current_product_qualified": False,
        "current_workflow_qualified": False, "historical_pass_relabelled": False, "production_activated": False}


def _environment_inputs_for_mapping(source):
    """Keep original input domains separate; never let a current tuple fall back."""
    try:
        (source / ENVIRONMENT_PRODUCT_MAP).lstat()
    except FileNotFoundError:
        # Published old sources and the original retained controls have no new
        # relation. Any actual new file (or the added path, even empty) requires
        # the complete relation; the old reader may not normalize a mixed tuple.
        for name, expected in ENVIRONMENT_CURRENT_PINS.items():
            try:
                (source / name).lstat()
            except FileNotFoundError:
                continue
            raw, mode = regular(source, name)
            if name == ENVIRONMENT_ADDED_FILE or pin(raw) == {k: expected[k] for k in ("bytes", "sha256", "git_blob")}:
                raise ValueError("explicit-environment current source is missing its complete relation")
            if name not in ("src/mcp/runtime/jobs.rs", "src/mcp/hia_provider.rs", "src/mcp/hia_provider_tests.rs"):
                require({**pin(raw), "mode": mode} == ENVIRONMENT_PREVIOUS_PINS[name],
                        "explicit-environment unreviewed source cannot use the original domain")
        return {}, None
    return historical_environment_inputs(source)


def historical_main_composition(source):
    """Map one complete reviewed main tuple solely for the unchanged old reader.

    Actual current Rust and MCP consumers retain main's native-selection check
    and its replay refusals. Neither this inverse nor the retained tuple claims
    product qualification. Whole bytes, modes and physical custody are reread.
    """
    names = (MAIN_PRODUCT_MAP, *MAIN_PRODUCT_FILES)
    captured = {name: _main_source_content(source, name) for name in names}
    require(captured[MAIN_PRODUCT_MAP][1] == MAIN_PRODUCT_MAP_PIN,
            "complete frozen main-composition input relation changed")
    relation = json.loads(captured[MAIN_PRODUCT_MAP][0])
    require(relation["schema"] == "hepta.runtime.main-proof-selection-historical-input-relation.v1"
            and relation["current_product_source_commit"] == "b304384adc70cfd61b542732d1d5f886f573deef"
            and relation["historical_input_commit"] == "bb0737776df39df6348e33ae2ed18a8bd6f16c16"
            and relation["main_source_commit"] == "0d6496483b0119bc8a55ee08779ac4e4d4ec0366"
            and relation["historical_admission_only"] is True
            and all(relation[key] is False for key in ("current_product_qualified", "current_workflow_qualified",
                                                       "historical_pass_relabelled", "production_activated"))
            and set(relation["files"]) == set(MAIN_PRODUCT_FILES),
            "main-composition input relation scope changed")
    environment_files, environment_relation = ({}, None)
    if any(captured[name][1] == ENVIRONMENT_CURRENT_PINS[name]
           for name in ("src/mcp/hia_provider.rs", "src/mcp/hia_provider_tests.rs")):
        environment_files, environment_relation = historical_environment_inputs(source)
        require(environment_relation["source_profile"] == "current-8ae0d76",
                "explicit-environment main requires the current complete tuple")
    main_input = {name: environment_files.get(name, captured[name][0]) for name in MAIN_PRODUCT_FILES}
    actual = {name: {**pin(main_input[name]), "mode": captured[name][1]["mode"]}
              for name in MAIN_PRODUCT_FILES}
    current = all(actual[name] == row["current"] for name, row in relation["files"].items())
    retained = all(actual[name] == row["historical_input"] for name, row in relation["files"].items())
    require(current != retained, "main-composition source tuple differs from complete frozen relation")
    restored = {}
    for name, row in relation["files"].items():
        raw, identity = main_input[name], captured[name][1]
        previous = raw
        if current:
            for edit in reversed(row["edits"]):
                before, after = edit["historical"].encode(), edit["current"].encode()
                require(after and type(edit["count"]) is int and edit["count"] > 0
                        and previous.count(after) == edit["count"], "main-composition complete inverse differs")
                previous = previous.replace(after, before)
        require({**pin(previous), "mode": identity["mode"]} == row["historical_input"],
                "complete historical main-composition source differs")
        replay = previous
        for edit in row["edits"]:
            before, after = edit["historical"].encode(), edit["current"].encode()
            require(before and type(edit["count"]) is int and edit["count"] > 0
                    and replay.count(before) == edit["count"], "main-composition complete forward occurrence differs")
            replay = replay.replace(before, after)
        require({**pin(replay), "mode": identity["mode"]} == row["current"]
                and (not current or replay == raw), "complete current main-composition forward source differs")
        restored[name] = previous
    require({name: _main_source_content(source, name) for name in names} == captured,
            "main-composition source or relation changed at terminal readback")
    if environment_relation is not None:
        require(historical_environment_inputs(source) == (environment_files, environment_relation),
                "explicit-environment main source changed at terminal readback")
    return restored, {**({"environment_input_relation": environment_relation,
                         "physical_current_files": {name: captured[name][1] for name in MAIN_PRODUCT_FILES},
                         "composition_input_files": actual} if environment_relation is not None else {}),
        "relation": captured[MAIN_PRODUCT_MAP][1],
        "source_pair": "current-b304384" if current else "retained-bb07377",
        "current_product_source_commit": relation["current_product_source_commit"] if current
            else relation["historical_input_commit"],
        "relation_current_product_source_commit": relation["current_product_source_commit"],
        "historical_input_commit": relation["historical_input_commit"], "current_files": actual,
        "historical_input_files": {name: row["historical_input"] for name, row in relation["files"].items()},
        "physical_input_custody": {name: captured[name][2] for name in names},
        "historical_admission_only": True, "current_product_qualified": False,
        "current_workflow_qualified": False, "historical_pass_relabelled": False, "production_activated": False}


def historical_catalog(source):
    """Supply the exact catalog and its controls to the historical source copy.

    Both complete byte identities and their one-field inverse are fixed here.
    The original historical reader, reference profile and restored runtime
    catalog remain unchanged; current production keeps the shared native one.
    """
    previous, previous_mode = regular(source, CATALOG_REFERENCE)
    require({**pin(previous), "mode": previous_mode} == CATALOG_REFERENCE_PIN,
            "complete historical catalog fixture changed")
    old = b"MCP, negotiated by existing hepta-runtime rmcp transport"
    new = b"MCP, negotiated by the native HIA JSON-RPC session owner"
    require(previous.count(old) == 1 and new not in previous,
            "historical catalog transport inverse changed")
    replay = previous.replace(old, new, 1)
    require({**pin(replay), "mode": previous_mode} == CATALOG_CURRENT_PIN,
            "complete current catalog forward relation changed")
    current, mode = regular(source, CATALOG)
    actual = {**pin(current), "mode": mode}
    native = actual == CATALOG_CURRENT_PIN
    retained = actual == CATALOG_REFERENCE_PIN
    require(native != retained and current == (replay if native else previous),
            "catalog source differs from the two exact frozen profiles")
    previous_tests, previous_tests_mode = regular(source, CATALOG_TESTS_REFERENCE)
    require({**pin(previous_tests), "mode": previous_tests_mode} == CATALOG_TESTS_REFERENCE_PIN,
            "complete historical catalog controls fixture changed")
    tests, tests_mode = regular(source, CATALOG_TESTS)
    actual_tests = {**pin(tests), "mode": tests_mode}
    require(actual_tests == (CATALOG_TESTS_CURRENT_PIN if native else CATALOG_TESTS_REFERENCE_PIN)
            and (native or tests == previous_tests), "catalog and control source tuple differs")
    return {CATALOG: previous, CATALOG_TESTS: previous_tests}, {
        "schema": "hepta.runtime.catalog-historical-input-relation.v1",
        "source_profile": "current-native" if native else "historical-reference-d022649",
        "current_catalog": actual, "historical_input_catalog": CATALOG_REFERENCE_PIN,
        "reference_fixture": CATALOG_REFERENCE, "reference_commit": "d022649c64b48fb2a43263faf90103a9a8957b94",
        "current_contract_controls": actual_tests, "historical_contract_controls": CATALOG_TESTS_REFERENCE_PIN,
        "contract_controls_fixture": CATALOG_TESTS_REFERENCE,
        "contract_controls_reference_commit": "491884d89956953e6d1cc279d14c2794f6056669",
        "only_catalog_difference": "/transport/protocol" if native else None,
        "historical_admission_only": True, "current_product_qualified": False,
        "historical_pass_relabelled": False, "production_activated": False,
    }


def normalize_source(source, output, evidence):
    """Copy all selected bytes; map exact workflow, product and catalog inputs."""
    source, output, evidence = source.absolute(), output.absolute(), evidence.absolute()
    require(source.resolve(strict=True) == source and source.is_dir(), "ordinary current source required")
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(source)
            and not source.is_relative_to(output), "fresh independent historical-input root required")
    require(evidence.parent.resolve(strict=True) == evidence.parent and not evidence.exists()
            and not evidence.is_symlink() and not evidence.is_relative_to(source)
            and not evidence.is_relative_to(output), "fresh independent source evidence required")
    require(regular(source, SELF)[0] == Path(__file__).read_bytes(), "executing current launcher differs from source")
    environment_files, environment_relation = _environment_inputs_for_mapping(source)
    workflows = historical_workflows(source)
    products, product_relation = historical_products(source)
    catalogs, catalog_relation = historical_catalog(source)
    cwd_files, cwd_relation = historical_operator_cwd(source)
    main_files, main_relation = historical_main_composition(source)
    restore = {**environment_files, **workflows, **products, **catalogs, **cwd_files, **main_files}
    before = snapshot(source)
    expected = dict(before)
    for name, raw in restore.items():
        if raw is None:
            require(name == ENVIRONMENT_ADDED_FILE and environment_relation is not None,
                    "only the exact added environment control may map to absence")
            expected.pop(name, None)
        else:
            expected[name] = {**pin(raw), "mode": before[name]["mode"]}
    output.mkdir(mode=0o700)
    evidence.mkdir(mode=0o700)
    for name, identity in before.items():
        raw, mode = regular(source, name)
        require({**pin(raw), "mode": mode} == identity, "current source changed before copy: " + name)
        if name in restore and restore[name] is None:
            continue
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(restore.get(name, raw))
        target.chmod(mode)
    require(snapshot(output) == expected, "complete historical-input source bytes or modes differ")
    require(snapshot(source) == before, "current source changed during historical-input mapping")
    require(historical_workflows(source) == workflows, "workflow inverse changed at terminal readback")
    require(historical_products(source) == (products, product_relation),
            "production input relation changed at terminal readback")
    require(historical_catalog(source) == (catalogs, catalog_relation),
            "catalog input relation changed at terminal readback")
    require(historical_operator_cwd(source) == (cwd_files, cwd_relation),
            "operator cwd input relation changed at terminal readback")
    require(historical_main_composition(source) == (main_files, main_relation),
            "main-composition input relation changed at terminal readback")
    require(_environment_inputs_for_mapping(source) == (environment_files, environment_relation),
            "explicit-environment input relation changed at terminal readback")
    write_json(evidence / "source-files.json", {"current_files": before, "historical_input_files": expected})
    receipt = {
        "schema": ("hepta.runtime.native-preparation-source-map.v7" if environment_relation is not None
                   else "hepta.runtime.native-preparation-source-map.v6"),
        **({"explicit_environment_input_relation": environment_relation} if environment_relation is not None else {}),
        "status": "HISTORICAL_ADMISSION_INPUTS_MAPPED",
        "source": str(source), "historical_input": str(output),
        "current_launcher": before[SELF], "current_mapping": before[MAP],
        "current_workflows": {name: before[name] for name in workflows},
        "historical_workflows": {name: expected[name] for name in workflows},
        "product_input_relation": product_relation,
        "catalog_input_relation": catalog_relation,
        "operator_cwd_input_relation": cwd_relation,
        "main_composition_input_relation": main_relation,
        "source_inventory": pin((evidence / "source-files.json").read_bytes()),
        "source_files": len(before), "complete_input_and_output_bytes_and_modes_checked": True,
        "historical_admission_only": True, "current_workflow_qualified": False,
        "historical_pass_relabelled": False, "native_or_rust_executed": False,
    }
    write_json(evidence / "source-map.json", receipt)
    return receipt


def verify_source_map(source, historical_input, evidence):
    receipt = json.loads((evidence / "source-map.json").read_bytes())
    inventory_raw = (evidence / "source-files.json").read_bytes()
    environment_files, environment_relation = _environment_inputs_for_mapping(source)
    expected_schema = ("hepta.runtime.native-preparation-source-map.v7" if environment_relation is not None
                       else "hepta.runtime.native-preparation-source-map.v6")
    require(receipt["schema"] == expected_schema
            and receipt["status"] == "HISTORICAL_ADMISSION_INPUTS_MAPPED"
            and receipt["source"] == str(source) and receipt["historical_input"] == str(historical_input)
            and receipt["historical_admission_only"] is True
            and all(receipt[key] is False for key in ("current_workflow_qualified", "historical_pass_relabelled",
                                                     "native_or_rust_executed")), "source-map scope or identity differs")
    require(receipt["source_inventory"] == pin(inventory_raw), "source-map inventory bytes changed")
    inventory = json.loads(inventory_raw)
    current = snapshot(source)
    expected = dict(current)
    workflows = historical_workflows(source)
    products, product_relation = historical_products(source)
    catalogs, catalog_relation = historical_catalog(source)
    cwd_files, cwd_relation = historical_operator_cwd(source)
    main_files, main_relation = historical_main_composition(source)
    restore = {**environment_files, **workflows, **products, **catalogs, **cwd_files, **main_files}
    for name, raw in restore.items():
        if raw is None:
            require(name == ENVIRONMENT_ADDED_FILE and environment_relation is not None,
                    "only the exact added environment control may map to absence")
            expected.pop(name, None)
        else:
            expected[name] = {**pin(raw), "mode": current[name]["mode"]}
    require(inventory == {"current_files": current, "historical_input_files": expected}
            and snapshot(historical_input) == expected, "source-map complete inventory changed")
    require(receipt["source_files"] == len(current) and receipt["current_launcher"] == current[SELF]
            and receipt["current_mapping"] == current[MAP]
            and receipt["current_workflows"] == {name: current[name] for name in workflows}
            and receipt["historical_workflows"] == {name: expected[name] for name in workflows}
            and receipt["product_input_relation"] == product_relation
            and receipt["catalog_input_relation"] == catalog_relation
            and receipt["operator_cwd_input_relation"] == cwd_relation
            and receipt["main_composition_input_relation"] == main_relation,
            "source-map current identity changed")
    require(_environment_inputs_for_mapping(source) == (environment_files, environment_relation),
            "explicit-environment input relation changed at terminal readback")
    require((receipt.get("explicit_environment_input_relation") == environment_relation
             if environment_relation is not None else "explicit_environment_input_relation" not in receipt),
            "source-map explicit-environment identity changed")
    return receipt


def proc_table():
    result = {}
    for path in Path("/proc").iterdir():
        if not path.name.isdigit():
            continue
        try:
            raw = (path / "stat").read_text()
            tail = raw[raw.rfind(")") + 2:].split()
            result[int(path.name)] = {"ppid": int(tail[1]), "start_ticks": int(tail[19])}
        except (FileNotFoundError, ProcessLookupError):
            continue
    return result


class Owner:
    """Linux subreaper with pidfd-scoped cancellation, including new sessions."""

    def __init__(self):
        require(sys.platform == "linux" and hasattr(os, "pidfd_open")
                and hasattr(signal, "pidfd_send_signal"), "Linux pidfd process ownership is required")
        libc = ctypes.CDLL(None, use_errno=True)
        require(libc.prctl(36, 1, 0, 0, 0) == 0, "cannot enable child subreaper")
        self.processes = {}
        self.direct_pidfds = {}
        self.live = {}
        self.events = []
        self.interrupted = None
        self.observed_echild = False
        self.next_observation = 0.0
        self.handlers = {}
        for signum in (signal.SIGINT, signal.SIGTERM):
            self.handlers[signum] = signal.signal(signum, self.on_signal)

    def on_signal(self, signum, _frame):
        if self.interrupted is None:
            self.interrupted = signum
            self.events.append({"kind": "interrupted", "signal": signum, "at_ns": time.monotonic_ns()})

    def launch(self, name, command, evidence, *, cwd=None, env=None):
        require(not self.interrupted, "preparation interrupted before child launch")
        with (evidence / (name + ".stdout")).open("xb") as stdout, (evidence / (name + ".stderr")).open("xb") as stderr:
            child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                     start_new_session=True, cwd=cwd, env=env)
        self.processes[child.pid] = child
        # This direct child cannot be reaped or have its PID reused before our
        # first tick. Hold its kernel identity even if /proc observation fails.
        self.direct_pidfds[child.pid] = os.pidfd_open(child.pid)
        self.observed_echild = False
        self.events.append({"kind": "started", "name": name, "pid": child.pid, "command": list(command),
                            "at_ns": time.monotonic_ns()})
        return child

    def observe(self):
        table = proc_table()
        owned = {os.getpid()}
        while True:
            more = {pid for pid, row in table.items() if row["ppid"] in owned} - owned
            if not more:
                break
            owned.update(more)
        owned.discard(os.getpid())
        for key, descriptor in list(self.live.items()):
            if key[0] not in table or table[key[0]]["start_ticks"] != key[1]:
                os.close(descriptor)
                del self.live[key]
        for pid in owned:
            key = (pid, table[pid]["start_ticks"])
            if key in self.live:
                continue
            descriptor = None
            try:
                descriptor = os.pidfd_open(pid)
                raw = (Path("/proc") / str(pid) / "stat").read_text()
                start = int(raw[raw.rfind(")") + 2:].split()[19])
                if start != key[1]:
                    os.close(descriptor)
                    continue
                self.live[key] = descriptor
            except (FileNotFoundError, ProcessLookupError):
                if descriptor is not None:
                    # A pidfd opened immediately before process exit still belongs
                    # to that process; close it without targeting a reused PID.
                    if descriptor not in self.live.values():
                        os.close(descriptor)
        return owned

    def reap(self):
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                self.observed_echild = True
                return
            if pid == 0:
                self.observed_echild = False
                return
            code = os.waitstatus_to_exitcode(status)
            if pid in self.processes:
                self.processes[pid].returncode = code
            self.events.append({"kind": "reaped", "pid": pid, "returncode": code,
                                "at_ns": time.monotonic_ns()})

    def tick(self):
        self.reap()
        if time.monotonic() >= self.next_observation:
            self.observe()
            self.next_observation = time.monotonic() + 0.2

    def cleanup(self):
        started = time.monotonic()
        errors = []
        sent = set()
        remaining = None
        def failed(error):
            message = type(error).__name__ + ": " + str(error)
            if message not in errors:
                errors.append(message)
        while time.monotonic() - started < 3:
            try:
                self.reap()
            except BaseException as error:
                failed(error)
            if self.observed_echild:
                break
            try:
                remaining = sorted(self.observe())
            except BaseException as error:
                failed(error)
                remaining = None
            signum = signal.SIGTERM if time.monotonic() - started < 0.25 else signal.SIGKILL
            known = {(pid, None): fd for pid, fd in self.direct_pidfds.items()}
            known.update(self.live)
            for key, descriptor in list(known.items()):
                if (key, signum) in sent:
                    continue
                try:
                    signal.pidfd_send_signal(descriptor, signum)
                    sent.add((key, signum))
                    self.events.append({"kind": "cleanup_signal", "pid": key[0], "start_ticks": key[1],
                                        "signal": signum, "at_ns": time.monotonic_ns()})
                except ProcessLookupError:
                    pass
                except OSError as error:
                    failed(error)
            time.sleep(0.02)
        try:
            self.reap()
        except BaseException as error:
            failed(error)
        try:
            remaining = sorted(self.observe())
        except BaseException as error:
            failed(error)
            remaining = None
        return {"complete": self.observed_echild and not errors, "observed_echild": self.observed_echild,
                "elapsed_seconds": time.monotonic() - started, "cleanup_seconds": 3,
                "remaining_children": remaining, "errors": errors}

    def close(self):
        try:
            for descriptor in (*self.live.values(), *self.direct_pidfds.values()):
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            self.live.clear()
            self.direct_pidfds.clear()
        finally:
            for signum, handler in self.handlers.items():
                signal.signal(signum, handler)


def cold_owner_ready(output):
    """A scheduling barrier only; the unchanged producer still validates cold."""
    report_path = output / "compiler-cold.json"
    owner_path = output / "compiler-cold.cold/process-owner.json"
    try:
        raw, _ = regular(output, report_path.name)
        owner_raw, _ = regular(output, "compiler-cold.cold/process-owner.json")
        report, owner = json.loads(raw), json.loads(owner_raw)
    except (FileNotFoundError, json.JSONDecodeError):
        return None
    embedded = report.get("process_owner", {})
    cleanup = owner.get("cleanup", {})
    if not (report.get("status") == "COLD_SELFHOST_REPLAY_PASS" and report.get("returncode") == 0
            and report.get("qualification_wall_limit_seconds") == 180
            and report.get("cleanup_wall_limit_seconds") == 3
            and embedded.get("receipt_sha256") == hashlib.sha256(owner_raw).hexdigest()
            and embedded.get("supervisor_returncode") == 0
            and {k: v for k, v in embedded.items() if k not in ("receipt_sha256", "supervisor_returncode")} == owner
            and owner.get("schema") == "hepta.hia.selfhost-process-owner.v1"
            and owner.get("status") == "OWNED_PROCESS_COMPLETED" and owner.get("returncode") == 0
            and owner.get("qualification_seconds") == 180 and owner.get("cleanup_seconds") == 3
            and owner.get("subreaper_enabled") is True and owner.get("exit_observed_before_deadline") is True
            and owner.get("timed_out") is False and owner.get("event_overflow") is False
            and owner.get("interrupted_signals") == []
            and all(cleanup.get(key) is True for key in ("attempted", "complete", "leader_reaped", "observed_echild"))
            and cleanup.get("deadline_exceeded") is False and cleanup.get("remaining_direct_children") == []
            and cleanup.get("errors") == []):
        return None
    return {"report": pin(raw), "owner": pin(owner_raw), "observed_at_ns": time.monotonic_ns()}


def supervise(prepare_command, guards, barrier, evidence, metadata, *, source_transport=None):
    """Run every guard serially after cold cleanup, overlapping image construction."""
    evidence.mkdir(mode=0o700, parents=False, exist_ok=False)
    owner = Owner()
    result = {"schema": "hepta.runtime.native-preparation.v1", "status": "RUNNING", **metadata,
              "prepare_command": list(prepare_command), "guards": [], "cold_barrier": None,
              "source_transport": None,
              "historical_pass_relabelled": False, "started_at_ns": time.monotonic_ns()}
    current = None
    prepare = None
    transport = None
    error = None
    try:
        prepare = owner.launch("prepare", prepare_command, evidence)
        next_guard = 0
        while True:
            owner.tick()
            if owner.interrupted:
                raise InterruptedError("current preparation was cancelled")
            if result["cold_barrier"] is None:
                result["cold_barrier"] = barrier()
            # If the producer has failed, the original controls still run in
            # sequence for complete diagnostics. Success never follows this path.
            if result["cold_barrier"] is None and prepare.returncode is not None and next_guard == 0:
                result["failed_producer_cleanup"] = owner.cleanup()
                require(result["failed_producer_cleanup"]["complete"],
                        "failed producer still owns descendants before source controls")
            may_check = result["cold_barrier"] is not None or prepare.returncode is not None
            if current is not None and current.returncode is not None:
                result["guards"][-1]["returncode"] = current.returncode
                result["guards"][-1]["finished_at_ns"] = time.monotonic_ns()
                current = None
            if may_check and current is None and next_guard < len(guards):
                name, command = guards[next_guard]
                current = owner.launch("control-" + str(next_guard + 1), command, evidence)
                result["guards"].append({"name": name, "command": list(command), "pid": current.pid,
                                          "started_at_ns": time.monotonic_ns(), "returncode": None})
                next_guard += 1
            controls_done = current is None and next_guard == len(guards)
            if (source_transport is not None and transport is None and controls_done
                    and result["cold_barrier"] is not None
                    and all(row["returncode"] == 0 for row in result["guards"])
                    and prepare.returncode in (None, 0)):
                transport = owner.launch("source-transport", source_transport, evidence)
                result["source_transport"] = {"command": list(source_transport), "pid": transport.pid,
                    "started_at_ns": time.monotonic_ns(), "returncode": None}
            if transport is not None and transport.returncode is not None and result["source_transport"]["returncode"] is None:
                result["source_transport"].update(returncode=transport.returncode, finished_at_ns=time.monotonic_ns())
            transport_done = source_transport is None or (transport is not None and transport.returncode is not None)
            producer_failed = prepare.returncode not in (None, 0) or any(row["returncode"] not in (None, 0) for row in result["guards"])
            missing_cold = prepare.returncode is not None and result["cold_barrier"] is None
            if prepare.returncode is not None and controls_done and (transport_done or producer_failed or missing_cold):
                break
            time.sleep(0.02)
        require(result["cold_barrier"] is not None, "original complete cold owner did not pass")
        require(prepare.returncode == 0, "original native preparation failed")
        require(all(row["returncode"] == 0 for row in result["guards"]), "original source controls failed")
        require(source_transport is None or (transport is not None and transport.returncode == 0),
                "complete source transport packing failed")
        require(owner.observed_echild, "preparation left an owned descendant after command completion")
    except BaseException as caught:
        error = caught
        result["error"] = {"type": type(caught).__name__, "message": str(caught)}
    finally:
        try:
            result["cleanup"] = owner.cleanup()
            result["interrupted_signal"] = owner.interrupted
            result["prepare_returncode"] = prepare.returncode if prepare else None
            result["events"] = owner.events
            result["finished_at_ns"] = time.monotonic_ns()
            result["status"] = "CURRENT_PREPARATION_PASS" if error is None and result["cleanup"]["complete"] else "FAIL"
            write_json(evidence / "preparation-result.json", result)
        finally:
            owner.close()
    if result["interrupted_signal"]:
        return 128 + result["interrupted_signal"]
    return 0 if result["status"] == "CURRENT_PREPARATION_PASS" else 1


def mapped_paths(output):
    return output.with_name(output.name + ".preparation-input"), output.with_name(output.name + ".preparation-evidence")


def materialize(args):
    source, output = args.source.absolute(), args.output.absolute()
    historical_input, evidence = mapped_paths(output)
    receipt = normalize_source(source, historical_input, evidence)
    script = "materialize.py" if args.action == "materialize" else "workflow_source_projection.py"
    command = [sys.executable, "-I", "-B", str(historical_input / PREFIX / script),
               "--source", str(historical_input), "--output", str(output)]
    owner = Owner()
    child = None
    error = None
    try:
        child = owner.launch("historical-reader", command, evidence)
        while child.returncode is None:
            owner.tick()
            if owner.interrupted:
                raise InterruptedError("historical input materialization was cancelled")
            time.sleep(0.02)
        require(child.returncode == 0, "unchanged historical reader failed; see historical-reader.stderr")
        require(owner.observed_echild, "historical reader left an owned descendant")
        verify_source_map(source, historical_input, evidence)
    except BaseException as caught:
        error = caught
    finally:
        try:
            cleanup = owner.cleanup()
            write_json(evidence / "historical-reader-result.json", {
                "command": command, "returncode": child.returncode if child else None,
                "cleanup": cleanup, "interrupted_signal": owner.interrupted, "events": owner.events,
                "status": "PASS" if error is None and cleanup["complete"] else "FAIL",
                "current_workflow_qualified": False, "historical_pass_relabelled": False,
                "error": str(error) if error else None,
            })
            interrupted = owner.interrupted
        finally:
            owner.close()
    if interrupted:
        return 128 + interrupted
    require(error is None and cleanup["complete"], "historical materialization failed: " + str(error))
    value = json.loads((evidence / "historical-reader.stdout").read_bytes())
    value["current_preparation_historical_input_mapping"] = receipt
    print(json.dumps(value, sort_keys=True))
    return 0


def _load_source_transport(source, source_map, source_evidence):
    """Execute precisely the already admitted transport source, never its pyc.

    The caller has verified the complete source map. Bind this captured module
    to that inventory before execution, then retain its physical custody through
    sealing. A valid timestamp cache is neither an authority nor an input here.
    """
    name = ".github/scripts/hia_native_prepare_transport.py"
    inventory = _main_source_content(source_evidence, "source-files.json")
    require(pin(inventory[0]) == source_map["source_inventory"],
            "source transport inventory differs from verified source map")
    expected = json.loads(inventory[0])["current_files"][name]
    captured = _main_source_content(source, name)
    require(captured[1] == expected, "source transport differs from complete admitted inventory")

    def terminal():
        require(_main_source_content(source, name) == captured
                and _main_source_content(source_evidence, "source-files.json") == inventory,
                "source transport or inventory changed at terminal readback")

    module = type(sys)("hia_prepared_source_transport")
    module.__file__ = str(source / name)
    exec(compile(captured[0], module.__file__, "exec"), module.__dict__)
    terminal()
    return module, terminal


def prepare(args):
    source, qualification = args.source.absolute(), args.qualification_source.absolute()
    historical_input, source_evidence = mapped_paths(qualification)
    source_map = verify_source_map(source, historical_input, source_evidence)
    head = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"], check=True,
                          stdout=subprocess.PIPE, text=True).stdout.strip()
    command = [sys.executable, "-I", "-B", str(qualification / "scripts/hia_native_pipeline.py"), "prepare",
               "--hepta", str(args.hepta.absolute()), "--output", str(args.output.absolute()),
               "--invocation", args.invocation, "--github-output", str(args.github_output.absolute())]
    guards = [(name, [sys.executable, "-I", "-B", str(
        (historical_input if name == "test_public_routes_projection.py" else qualification)
        / "tests/hia_native" / name)]) for name in CONTROL_NAMES]
    metadata = {"current_source_head": head, "invocation": args.invocation,
                "current_launcher": source_map["current_launcher"],
                "current_workflows": source_map["current_workflows"],
                "historical_input_mapping": pin((source_evidence / "source-map.json").read_bytes()),
                "qualification_source": str(qualification),
                "cold_original_seconds": 180, "cold_original_cleanup_seconds": 3,
                "current_workflow_qualified_by_source_mapping": False}
    transport_command = [sys.executable, "-I", "-B", str(source / ".github/scripts/hia_native_prepare_transport.py"),
                         "pack", "--source", str(source), "--qualification-source", str(qualification),
                         "--output", str(args.source_transport.absolute())]
    code = supervise(command, guards, lambda: cold_owner_ready(args.output.absolute()),
                     args.evidence.absolute(), metadata, source_transport=transport_command)
    if code == 0:
        try:
            verify_source_map(source, historical_input, source_evidence)
            terminal_head = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"], check=True,
                                           stdout=subprocess.PIPE, text=True).stdout.strip()
            require(terminal_head == head, "current source HEAD changed during preparation")
            transport, terminal_transport = _load_source_transport(source, source_map, source_evidence)
            transport.seal(args, sys.modules[__name__], head)
            terminal_transport()
        except BaseException as error:
            receipt = json.loads((args.evidence / "preparation-result.json").read_bytes())
            receipt.update(status="FAIL", terminal_source_error=str(error))
            write_json(args.evidence / "preparation-result.json", receipt, exclusive=False)
            code = 1
    print(json.dumps({"status": "PASS" if code == 0 else "FAIL", "returncode": code,
                      "current_source_head": head, "evidence": str(args.evidence)}, sort_keys=True))
    return code


def main():
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
            "current preparation requires -I -B and enabled assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("materialize", "retained"):
        command = commands.add_parser(name)
        command.add_argument("--source", type=Path, required=True)
        command.add_argument("--output", type=Path, required=True)
    command = commands.add_parser("prepare")
    for option in ("source", "qualification-source", "hepta", "output", "evidence", "github-output", "source-transport"):
        command.add_argument("--" + option, type=Path, required=True)
    command.add_argument("--invocation", required=True)
    args = parser.parse_args()
    return prepare(args) if args.action == "prepare" else materialize(args)


if __name__ == "__main__":
    raise SystemExit(main())
