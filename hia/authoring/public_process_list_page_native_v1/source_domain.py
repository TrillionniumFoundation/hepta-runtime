"""Complete, fixed source admission for the opt-in process-page Rust consumer.

This module never compiles or loads an artifact and does not grant qualification.
It extends the current source author with the exact non-HIA files it consumes.
"""
from pathlib import Path
import hashlib
import os
import stat

HERE = "authoring/public_process_list_page_native_v1/"
DOMAIN = HERE + "SOURCE_DOMAIN.json"
COMPOSITION = HERE + "SOURCE_COMPOSITION.json"
DOMAIN_PIN = {'bytes': 11368, 'sha256': 'b71b3dfefa88727b5631f223f8a41b90b192c63551719a8e97424c594df7ebe0'}
COMPOSITION_PIN = {'bytes': 8152, 'sha256': 'e18b6953198744ad68c14daa9bec7bc544851bb2b716fe723e2360d8d2d98716'}
BASE_COMMIT = "666441f58b8da7681f1a11444142f7ceecc05d0a"
BASE_TREE = "5313c1a060786d94e9c2e32483d451cd808f25fc"
OUTSIDE_FILES = ('.gitignore', 'Cargo.lock', 'Cargo.toml', 'build.rs', 'scripts/prepare_hia_process_page_artifacts.py', 'scripts/sync_hia_process_page_sources.py', 'scripts/test_hia_process_page_sources.py', 'src/mcp/runtime/config.rs', 'src/mcp/runtime/fixtures/hia_process_list_page_v1/build.rs', 'src/mcp/runtime/fixtures/hia_process_list_page_v1/process_list_page_cursor_v1.hepta', 'src/mcp/runtime/fixtures/hia_process_list_page_v1/process_list_page_render_v1.hepta', 'src/mcp/runtime/fixtures/hia_process_list_page_v1/process_list_page_wire_v1.hepta', 'src/mcp/runtime/jobs.rs', 'src/mcp/runtime/jobs_inventory_cache.rs', 'src/mcp/runtime/jobs_inventory_cache_tests.rs', 'src/mcp/runtime/jobs_inventory_capture.rs', 'src/mcp/runtime/jobs_inventory_capture_tests.rs', 'src/mcp/runtime/jobs_inventory_digest_tests.rs', 'src/mcp/runtime/jobs_inventory_fence_retry_tests.rs', 'src/mcp/runtime/jobs_inventory_full_walk_tests.rs', 'src/mcp/runtime/jobs_inventory_lease_tests.rs', 'src/mcp/runtime/jobs_inventory_names.rs', 'src/mcp/runtime/jobs_inventory_names_tests.rs', 'src/mcp/runtime/jobs_inventory_native.rs', 'src/mcp/runtime/jobs_inventory_native_contract.rs', 'src/mcp/runtime/jobs_inventory_native_link.rs', 'src/mcp/runtime/jobs_inventory_native_tests.rs', 'src/mcp/runtime/jobs_inventory_parallel.rs', 'src/mcp/runtime/jobs_inventory_parallel_tests.rs', 'src/mcp/runtime/jobs_inventory_pending.rs', 'src/mcp/runtime/jobs_inventory_pending_tests.rs', 'src/mcp/runtime/jobs_inventory_prefetch.rs', 'src/mcp/runtime/jobs_inventory_prefetch_progress_tests.rs', 'src/mcp/runtime/jobs_inventory_prefetch_tests.rs', 'src/mcp/runtime/jobs_inventory_progress.rs', 'src/mcp/runtime/jobs_inventory_progress_tests.rs', 'src/mcp/runtime/jobs_inventory_source.rs', 'src/mcp/runtime/jobs_inventory_source_tests.rs', 'src/mcp/runtime/jobs_inventory_streaming_tests.rs', 'src/mcp/runtime/mod.rs', 'src/mcp/server.rs')
CANONICAL_FILES = ('native/process_list_page_cursor_v1.hepta', 'native/process_list_page_render_v1.hepta', 'native/process_list_page_wire_v1.hepta')
PRODUCTION_FILES = ('src/mcp/runtime/jobs_inventory_cache.rs', 'src/mcp/runtime/jobs_inventory_source.rs', 'src/mcp/runtime/jobs_inventory_capture.rs', 'build.rs')
FALSE_FLAGS = ("native_executed", "artifact_images_generated", "public_route_registered",
               "qualified", "historical_qualification_transferred", "rust_tests_executed")


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def checked_record(value):
    require(type(value) is dict and set(value) == {"bytes", "sha256", "git_blob", "mode"},
            "pagination source record fields differ")
    require(type(value["bytes"]) is int and value["bytes"] >= 0
            and type(value["mode"]) is int and value["mode"] in (0o644, 0o755),
            "pagination source record types differ")
    for key, length in (("sha256", 64), ("git_blob", 40)):
        require(type(value[key]) is str and len(value[key]) == length
                and all(ch in "0123456789abcdef" for ch in value[key]),
                "pagination source digest differs: " + key)
    return value


class Admission:
    def __init__(self, hia, api):
        self.hia, self.api = Path(hia), api
        self.rows = {}
        self.inverses = {}

    def take(self, root, name):
        path = self.api.source_path(root, name)
        raw, identity = self.api.physical(path)
        if path in self.rows:
            require(self.rows[path] == (raw, identity),
                    "pagination source changed before reuse: " + str(path))
        self.rows[path] = (raw, identity)
        return raw

    def record(self, root, name, expected):
        raw = self.take(root, name)
        identity = self.rows[self.api.source_path(root, name)][1]
        actual = self.api.record(raw, stat.S_IMODE(identity["st_mode"]))
        require(actual == checked_record(expected), "complete pagination source differs: " + name)
        return raw

    def recheck(self):
        for path, expected in self.rows.items():
            require(self.api.physical(path) == expected,
                    "pagination source changed after admission: " + str(path))


def admit(hia, api, domain_raw=None, composition_raw=None):
    hia = Path(hia).absolute()
    require(hia.resolve(strict=True) == hia, "pagination HIA root is not canonical")
    captured = Admission(hia, api)
    raw = captured.take(hia, DOMAIN)
    require(pin(raw) == DOMAIN_PIN and (domain_raw is None or raw == domain_raw),
            "complete pagination source-domain declaration differs")
    value = api.decode(raw)
    require(set(value) == {"schema", "base_commit", "base_tree", "profile", "outside_files",
                           "canonical_files", "composition", *FALSE_FLAGS}
            and value["schema"] == "hepta.runtime.process-page-source-domain.v1"
            and value["base_commit"] == BASE_COMMIT and value["base_tree"] == BASE_TREE
            and value["profile"] == "native-process-page-v1"
            and all(value[name] is False for name in FALSE_FLAGS),
            "pagination source identity or qualification scope differs")
    require(type(value["outside_files"]) is dict
            and tuple(value["outside_files"]) == OUTSIDE_FILES
            and type(value["canonical_files"]) is dict
            and tuple(value["canonical_files"]) == CANONICAL_FILES
            and value["composition"] == COMPOSITION_PIN,
            "pagination complete member domain differs")
    bodies = {name: captured.record(hia.parent, name, expected)
              for name, expected in value["outside_files"].items()}
    for name, expected in value["canonical_files"].items():
        canonical = captured.record(hia, name, expected)
        packaged = "src/mcp/runtime/fixtures/hia_process_list_page_v1/" + Path(name).name
        require(canonical == bodies[packaged], "pagination package source is not the complete canonical source")

    complete = captured.take(hia, COMPOSITION)
    require(pin(complete) == COMPOSITION_PIN
            and (composition_raw is None or complete == composition_raw),
            "complete pagination source composition differs")
    composition = api.decode(complete)
    require(composition["schema"] == "runtime.process-list-page-native-source-candidate.v1"
            and composition["base_commit"] == BASE_COMMIT
            and composition["base_tree"] == BASE_TREE
            and all(composition[name] is False for name in
                    ("native_executed", "artifact_images_generated", "public_route_registered", "qualified"))
            and tuple(row["path"] for row in composition["changed_existing"]) == PRODUCTION_FILES,
            "pagination composition identity or scope differs")
    for row in composition["changed_existing"]:
        name, raw = row["path"], bodies[row["path"]]
        require(row["mode"] == "100644" and row["complete_inverse_verified"] is True
                and {key: api.record(raw)[key] for key in ("bytes", "sha256", "git_blob")} == row["after"],
                "pagination complete production postimage differs: " + name)
        restored = raw
        for change in reversed(row["replacements"]):
            before, after = change["before"].encode(), change["after"].encode()
            require(restored.count(after) == 1, "pagination production inverse is not unique: " + name)
            restored = restored.replace(after, before, 1)
        require({key: api.record(restored)[key] for key in ("bytes", "sha256", "git_blob")} == row["before"],
                "complete pagination production predecessor differs: " + name)
        captured.inverses[name] = restored
    for name, expected in composition["new_source_pins"].items():
        require(name in bodies and pin(bodies[name]) == expected,
                "pagination new source composition differs: " + name)
    require(pin(bodies["src/mcp/runtime/jobs_inventory_pending.rs"]) == composition["unchanged_pending_pin"],
            "pagination pending lifecycle source differs")
    captured.recheck()
    return captured


def copy_runtime_fixture(source_hia, target_hia, api):
    """Supply only the fixed outside files to the original complete-HIA fixture.

    The caller still makes the original independent complete HIA copy. Every
    added file is create-only, with full byte, mode and source-identity checks.
    """
    source = admit(source_hia, api)
    source_hia, target_hia = Path(source_hia).absolute(), Path(target_hia).absolute()
    require(target_hia.resolve(strict=True) == target_hia, "pagination fixture HIA root differs")
    for name in OUTSIDE_FILES:
        original = api.source_path(source_hia.parent, name)
        raw, identity = source.rows[original]
        target = api.source_path(target_hia.parent, name)
        target.parent.mkdir(parents=True, exist_ok=True)
        require(target.parent.resolve(strict=True) == target.parent, "pagination fixture parent is not canonical")
        with target.open("xb") as stream:
            stream.write(raw)
            os.fchmod(stream.fileno(), stat.S_IMODE(identity["st_mode"]))
        after, observed = api.physical(target)
        require(after == raw and stat.S_IMODE(observed["st_mode"]) == stat.S_IMODE(identity["st_mode"])
                and (observed["st_dev"], observed["st_ino"]) != (identity["st_dev"], identity["st_ino"]),
                "pagination fixture is not an independent complete copy")
    source.recheck()
    return admit(target_hia, api)
