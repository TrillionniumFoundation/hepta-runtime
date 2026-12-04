#!/usr/bin/env python3
"""Build the complete public graph with HIA service and certificate successors.

The retained original graph and source gate execute unchanged. New source,
native component and fixed address tables have their own complete binding.
This constructor does not claim public protocol or installed Worker qualification.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import public_nine_build as prior
from hia_native_build import NativeBuild, json_bytes, write_new
from public_hia_owner_pack import pack

SHA = lambda raw: hashlib.sha256(raw).hexdigest()
PIN = lambda raw: {"bytes": len(raw), "sha256": SHA(raw)}
SOURCE_MANIFEST = "native/public_hia_owner_sources.json"
ADDED = [
    ("hia_registry", "public_hia_owner_registry", "batch-plan.v1"),
    ("hia_gateway", "public_hia_owner_gateway", "batch-plan.v1"),
    ("hia_hub", "public_hia_owner_hub", "history.v1"),
    ("hia_json", "public_hia_owner_relay_json", "history.v1"),
    ("hia_sha", "public_hia_owner_sha", "standard"),
    ("hia_admin", "public_hia_owner_admin", "history.v1"),
    ("certificate_gateway", "continuation_certificate_public_gateway", "batch-plan.v1"),
    ("certificate_params", "continuation_certificate_public_params_callable", "batch-plan.v1"),
    ("certificate_diagnostic", "continuation_certificate_public_diagnostic_callable", "batch-plan.v1"),
]
MEMBERS = [(name, {"owner": "public_hia_held_configuration",
                   "mcp": "public_hia_owner_frontend"}.get(name, source), profile)
           for name, source, profile in prior.MEMBERS[:-5]] + ADDED + prior.MEMBERS[-5:]
EXTRA = [*prior.EXTRA, "hia_registry", "hia_gateway", "certificate_gateway", None, None,
         None, "certificate_params", "certificate_diagnostic", None, None, None]
BOUNDARY_FILES = [
    "scripts/runtime_mcp_configuration_borrow.S",
    "scripts/runtime_mcp_hia_owner_bridge.S",
    "scripts/runtime_mcp_generic_owner_tasks.S",
    "scripts/runtime_mcp_hia_owner_admin.S",
    "scripts/runtime_mcp_certificate_address_bridge.S",
    "asm/public_hia_owner_hub.S",
]
AUTHOR_FILES = [
    "authoring/public_hia_owner/author_boundary.py",
    "authoring/public_hia_owner/author_certificate_address.py",
    "authoring/public_hia_owner/author_public_pack.py",
]

def require(value, message):
    if not value:
        raise ValueError(message)

def author(root, filename):
    path = root / filename
    spec = importlib.util.spec_from_file_location("public_author_" + path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for name, raw in module.outputs(root).items():
        require((root / name).read_bytes() == raw, "Complete successor derivation differs: " + name)
    return module

def source_check(root):
    original = prior.source_check(root)
    raw = (root / SOURCE_MANIFEST).read_bytes()
    current = json.loads(raw)
    require(current.get("schema") == "hepta.runtime.public-hia-owner.source-closure.v1",
            "Public successor source schema differs.")
    require(current.get("original_manifest_sha256") == original["manifest_sha256"],
            "The original complete source endpoint differs.")
    require(type(current.get("sources")) is dict, "Successor source inventory differs.")
    boundary = author(root, AUTHOR_FILES[0])
    for path in AUTHOR_FILES[1:]:
        author(root, path)
    required = {SOURCE_MANIFEST, "scripts/public_hia_owner_build.py",
                "scripts/public_hia_owner_pack.py", "scripts/build_public_hia_service.py",
                *BOUNDARY_FILES, *AUTHOR_FILES, *boundary.OUTPUTS.values(),
                "authoring/public_hia_owner/boundary_predecessors.json",
                "authoring/public_hia_owner/author_historical_modes.py",
                "authoring/public_hia_owner/historical_source_modes.json",
                "native/public_hia_owner_boundary_composition.json",
                "native/public_certificate_address_composition.json",
                "native/public_hia_owner_pack_composition.json",
                "native/public_hia_service_lease_composition.json",
                "native/public_hia_service_bootstrap_lease.hepta",
                "native/public_hia_service_state_lease.hepta",
                "authoring/public_hia_owner/author_service_lease.py",
                "authoring/continuation_certificate/build_native.py",
                "native/continuation_certificate_port_component.json",
                "native/continuation_certificate_worker_component.json",
                "scripts/runtime_mcp_certificate_bridge.S",
                *("native/" + source + ".hepta" for _, source, _ in MEMBERS)}
    covered = set(current["sources"]) | set(original["files"]) | {SOURCE_MANIFEST}
    require(required <= covered, "The source closure omits an actual successor input.")
    for name, expected in current["sources"].items():
        relative = Path(name)
        require(not relative.is_absolute() and ".." not in relative.parts and relative.as_posix() == name,
                "Successor source path escaped the checkout.")
        path = root / relative
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and path.resolve() == path,
                "Successor source is not an ordinary file: " + name)
        require(PIN(path.read_bytes()) == expected, "Successor source identity differs: " + name)
    return {"schema": current["schema"], "manifest": PIN(raw), "files": current["sources"],
            "original": original}

def checked_service(runtime, manifest, expected):
    raw = manifest.read_bytes()
    require(SHA(raw) == expected, "Complete native service build receipt differs.")
    data = json.loads(raw)
    require(data.get("schema") == "hepta.runtime.public-hia-owner.service-build.v1"
            and data.get("status") == "PASS"
            and data.get("all_service_bridge_audit_sources_freshly_compiled") is True
            and data.get("prior_release_executable_used") is False
            and data.get("all_inputs_terminal_stable") is True,
            "The complete native service construction was not admitted.")
    hepta = Path(data["hepta_source"]).resolve(strict=True)
    require(subprocess.check_output(["git", "--no-replace-objects", "-C", str(hepta), "rev-parse", "HEAD"]).strip().decode()
            == data["hepta_source_commit"], "Native service source commit differs.")
    for key, row in data["input_sources"].items():
        prefix, relative = key.split(":", 1)
        require(prefix in ("hepta", "runtime"), "Unknown native service source domain.")
        part = Path(relative)
        require(not part.is_absolute() and ".." not in part.parts, "Native service source path escaped.")
        path = (hepta if prefix == "hepta" else runtime) / part
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and path.resolve() == path
                and stat.S_IMODE(info.st_mode) == row["mode"]
                and PIN(path.read_bytes()) == {key: row[key] for key in ("bytes", "sha256")},
                "Bound native service input differs: " + key)
    require("runtime:scripts/build_public_hia_service.py" in data["input_sources"],
            "Native service producer source is not bound.")
    for role, row in data["images"].items():
        require(PIN((manifest.parent / (role + ".flat")).read_bytes()) == row["image"],
                "Native service compiled image differs: " + role)
    for group, row in data["products"].items():
        require(group in ("bridge", "audit", "service")
                and Path(row["file"]).name == row["file"]
                and PIN((manifest.parent / row["file"]).read_bytes()) == {k: row[k] for k in ("bytes", "sha256")},
                "Native service packed product differs: " + group)
    require(set(data["products"]) == {"bridge", "audit", "service"},
            "Native service product inventory differs.")
    require({row["case"] for row in data["controls"]} ==
            {group + "." + case for group in ("bridge", "audit", "service")
             for case in ("complete", "truncated", "trailing", "wrong-magic", "short-output")}
            and all(row["all_buffers_and_guards_equal"] for row in data["controls"]),
            "Complete native packing controls differ.")
    construction = data["construction"]
    require(PIN((manifest.parent / construction["file"]).read_bytes()) ==
            {k: construction[k] for k in ("bytes", "sha256")}, "Native construction log differs.")
    image = manifest.parent / data["products"]["service"]["file"]
    return image, {"manifest": str(manifest), **PIN(raw), "product": data["products"]["service"],
                   "source_commit": data["hepta_source_commit"], "runtime_policy_images": 61}

def checked_certificate(root, folder, expected):
    manifest = folder / "build.receipt.json"
    raw = manifest.read_bytes()
    require(SHA(raw) == expected, "Complete certificate build receipt differs.")
    data = json.loads(raw)
    require(data.get("schema") == "hepta.runtime.continuation-certificate-native-build.v1"
            and data.get("status") == "ACTUAL_HIA_CERTIFICATE_BUILD_PASS",
            "The certificate native producer did not finish.")
    for name, row in data["source_capture"].items():
        relative = Path(name)
        require(not relative.is_absolute() and ".." not in relative.parts, "Certificate source path escaped.")
        path = root / relative
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and path.resolve() == path
                and PIN(path.read_bytes()) == {k: row[k] for k in ("bytes", "sha256")}
                and stat.S_IMODE(info.st_mode) == row["mode"], "Complete certificate source differs: " + name)
    for group in ("worker", "port"):
        path = folder / group / ("certificate-" + group + ".elf")
        prior_component = json.loads((root / "native" / ("continuation_certificate_" + group + "_component.json")).read_bytes())
        component = json.loads((folder / group / "component.json").read_bytes())
        require(SHA(path.read_bytes()) == data[group] == component["executable_sha256"]
                == prior_component["executable_sha256"]
                and component["exports"] == prior_component["exports"],
                "Complete certificate " + group + " product differs.")
    port = folder / "port/certificate-port.elf"
    component = json.loads((folder / "port/component.json").read_bytes())
    reused = {"certificate_gateway": data["modules"]["slot100"]["manifest"],
              "certificate_params": data["modules"]["slot104"]["manifest"],
              "certificate_diagnostic": data["modules"]["slot105"]["manifest"]}
    return port, component, reused, {"manifest": str(manifest), **PIN(raw),
        "port": PIN(port.read_bytes()), "worker_sha256": data["worker"], "public_stdio_qualified": False}

def adapter_source(root, service_bytes, certificate, *, private_pump_fixture=False,
                   private_pump_trace=False, private_publication_trace=False):
    require(not private_pump_trace or private_pump_fixture, "Fixed trace requires the original fixed journal fixture.")
    require(not private_publication_trace or private_pump_trace, "Publication observation requires the original trace entry.")
    boundary = author(root, AUTHOR_FILES[0])
    transport = (root / boundary.OUTPUTS[prior.TRANSPORT]).read_text()
    fixed = prior.combine_async(boundary.combine_admin(root, transport))
    anchor = "\n_start:\n"
    require(fixed.count(anchor) == 1, "The complete public start anchor differs.")
    fixed = fixed.replace(anchor, anchor + ".if PM_FIXED_FIXTURE_FDS\n    call pump_fixture_preflight\n.endif\n", 1)
    source = (".equ HIA_HAVE_CERTIFICATE,1\n.equ HIA_HAVE_HOST,0\n"
              + ".equ HIA_SERVICE_BYTES," + str(service_bytes) + "\n"
              + ".equ PM_FIXED_FIXTURE_FDS," + str(int(private_pump_fixture)) + "\n"
              + ".equ PM_FIXED_TRACE_FD," + str(int(private_pump_trace)) + "\n"
              + ".equ PM_FIXED_PUBLICATION_TRACE," + str(int(private_publication_trace)) + "\n"
              + ".equ RUNTIME_LOCK_WAKE_HOOK,1\n" + prior.read_constants(root))
    for name, row in certificate["exports"].items():
        require(re.fullmatch(r"[a-z_]+", name) is not None and type(row["offset"]) is int
                and 0 < row["offset"] < certificate["executable_bytes"], "Certificate export differs.")
        source += ".equ CPX_" + name + "," + str(row["offset"]) + "\n"
    source += "\n".join((root / boundary.OUTPUTS.get(name, name)).read_text() for name in prior.BOUNDARIES)
    source += "\n" + "\n".join((root / name).read_text() for name in BOUNDARY_FILES if not name.endswith("_admin.S"))
    source += "\n" + fixed
    for name in re.findall(r"^\.global ([A-Za-z_][A-Za-z_0-9]*)$", source, re.M):
        if name == "_start":
            continue
        alias = name + "_flat"
        if "\n" + alias + ":" not in source:
            source = source.replace("\n" + name + ":", "\n" + name + ":\n" + alias + ":")
        source = re.sub(r"\b(call|jmp) " + re.escape(name) + r"\b",
                        lambda match: match[1] + " " + alias, source)
        source = source.replace("[rip + " + name + "]", "[rip + " + alias + "]")
    return source

def historical_io_dependencies(root, view, native, folder):
    """Restore all 1,539 original modes only in the complete private predecessor."""
    root, view, folder = root.resolve(strict=True), view.resolve(strict=True), folder.resolve(strict=True)
    require(view == folder / "current-catalog-prior-public-source" and view != root,
            "Mode restoration is limited to the independent predecessor snapshot.")
    mode_path = root / "authoring/public_hia_owner/historical_source_modes.json"
    mode_raw = mode_path.read_bytes()
    require(PIN(mode_raw) == {"bytes": 381138, "sha256":
            "34b3cc1f68bc35ba8aec859db6c0c86796b652a788d94751d477c7b4ed932aab"},
            "The complete original Git mode proof differs.")
    modes = json.loads(mode_raw)
    require(modes["schema"] == "hepta.runtime.public-hia-owner.historical-git-modes.v1"
            and modes["authority_commit"] == "402031d0dd89fcbe2716c930d11c2d6bbf589eb4"
            and modes["authority_tree"] == "3b37fefbe844e474a3bb17dc1c3f58cad92fa89f",
            "The original Git mode authority differs.")
    source_raw = (view / "native/runtime_mcp_sources.json").read_bytes()
    require(PIN(source_raw) == modes["original_source_manifest"] ==
            {"bytes": 324359, "sha256": "a890e50040e5101278cae6323cff43bb76f8a1d297459c5d3affb0efaa54745b"},
            "Complete retained source manifest differs.")
    sources = json.loads(source_raw)["sources"]
    require(len(sources) == 1539 and set(sources) == set(modes["sources"]),
            "Complete retained source and mode domains differ.")
    rows = []
    for name, expected in sources.items():
        relative = Path(name)
        row = modes["sources"][name]
        selected = ("authoring/current_hia_catalog_v1/public_base/scripts/public_nine_build.py"
                    if name == "scripts/public_nine_build.py" else name)
        require(not relative.is_absolute() and ".." not in relative.parts and relative.as_posix() == name
                and row["selected"] == selected and row["git_mode"] in ("100644", "100755"),
                "Retained source path or original Git mode differs.")
        path = view / relative
        info, content = path.lstat(), path.read_bytes()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and path.resolve() == path
                and (info.st_dev, info.st_ino) !=
                    ((root / selected).stat().st_dev, (root / selected).stat().st_ino),
                "Historical source is not an independent ordinary file: " + name)
        require(PIN(content) == expected
                and hashlib.sha1(b"blob " + str(len(content)).encode() + b"\0" + content).hexdigest()
                == row["git_blob"], "Complete original source bytes differ: " + name)
        rows.append({"path": name, **expected, **row,
                     "physical_mode_before": stat.S_IMODE(info.st_mode),
                     "physical_mode_after": 0o755 if row["git_mode"] == "100755" else 0o644})
    receipt = {"schema": "hepta.runtime.public-hia-owner.complete-prior-modes.v1",
               "private_source": str(view), "mode_proof": PIN(mode_raw),
               "source_manifest": PIN(source_raw), "files": rows,
               "all_1539_source_bytes_and_git_blobs_verified_before_mode_changes": True}
    write_new(folder / "PRIOR_SOURCE_MODES.before.json", json_bytes(receipt))
    for row in rows:
        (view / row["path"]).chmod(row["physical_mode_after"])
    images, report = prior.read_build_images(view, native, folder)
    require(mode_path.read_bytes() == mode_raw
            and (view / "native/runtime_mcp_sources.json").read_bytes() == source_raw,
            "Original mode proof or source manifest changed.")
    for row in rows:
        path = view / row["path"]
        info, content = path.lstat(), path.read_bytes()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and path.resolve() == path and stat.S_IMODE(info.st_mode) == row["physical_mode_after"]
                and PIN(content) == {key: row[key] for key in ("bytes", "sha256")},
                "Original source changed during complete dependency construction.")
    receipt["original_complete_dependency_builder_completed"] = True
    receipt["all_retained_bytes_and_modes_terminal_stable"] = True
    write_new(folder / "PRIOR_SOURCE_MODES.json", json_bytes(receipt))
    return images, {**report, "historical_source_modes": receipt}


def build(hepta, output, *, source_root=ROOT, name="public-hia-owner", manifests=None,
          bellman_port_build, bellman_port_package, bellman_worker_build,
          service_component, service_component_sha256, certificate_build, certificate_build_sha256,
          private_pump_fixture=False, private_pump_trace=False, private_publication_trace=False):
    root = source_root.resolve(strict=True)
    binding = source_check(root)
    service, service_receipt = checked_service(root, service_component, service_component_sha256)
    certificate, certificate_meta, certificate_reused, certificate_receipt = checked_certificate(
        root, certificate_build, certificate_build_sha256)
    compiler_cache = NativeBuild(hepta, output)
    compiler_cache.bootstrap()
    folder = output / name
    folder.mkdir(parents=True, exist_ok=False)
    # The retained dependency authors use fixed create-only module labels.
    # Each complete construction gets its own namespace and independently
    # admits the complete already verified B1/B2/B3 compiler buffers.
    native = NativeBuild(hepta, folder / "native-build")
    shutil.copytree(compiler_cache.root / "bootstrap", native.root / "bootstrap")
    native.bootstrap()
    started = time.monotonic()
    reused = dict(certificate_reused)
    if manifests is not None:
        reused.update(manifests)
    members, images, processes = [], {}, []
    for member, source, profile in MEMBERS:
        manifest = Path(reused[member]).resolve(strict=True) if member in reused else native.compile(
            name + "-" + member.replace("_", "-"), root / "native" / (source + ".hepta"),
            standalone=None, buffer_profile=profile)
        row, images[member] = prior.checked_member(native, root, member, source, profile, manifest)
        row["fresh_compile"] = member not in reused
        members.append(row)
        print("PUBLIC_NATIVE_MEMBER", member, row["image_bytes"], row["image_sha256"], flush=True)
    package = bellman_port_package.resolve(strict=True)
    port_build = bellman_port_build.resolve(strict=True)
    worker_build = bellman_worker_build.resolve(strict=True)
    sys.path.insert(0, str(package / "recipe"))
    from qualify_port import source_evidence
    from port_build_evidence import verify_build
    port_sources = source_evidence(package, prior.PORT_PACKAGE_SHA256)
    port_evidence = verify_build(port_build, package / "source", worker_build, package / "worker-source")
    images["bellman_port"] = port_build / "bellman-port-packed.elf"
    component = json.loads((root / "native/bellman_port_component.json").read_bytes())
    require(PIN(images["bellman_port"].read_bytes()) == component["executable"],
            "Original complete Bellman capability differs.")
    authority_profile = json.loads((root / "native/caller_owner_export_profile.json").read_bytes())
    authority_names = ["authority", "authority_record", "authority_kdf", "rf_sha", "authority_aead",
                       "authority_nonce", "authority_scope", "authority_entropy", "authority_loader"]
    require(len(authority_profile["members"]) == 9, "Original authority profile member count differs.")
    for expected, key in zip(authority_profile["members"], authority_names, strict=True):
        actual = next(row for row in members if row["name"] == key)
        require(all(actual[k] == expected[k] for k in ("source_sha256", "image_sha256", "image_bytes")),
                "Original authority source/image identity differs: " + key)
    read_images, read_build = prior.build_prior_catalog_dependencies(
        root, native, folder, lambda view, build, out: historical_io_dependencies(root, view, build, out),
        prior.verify_public_base)
    images.update(read_images)
    images["catalog"], catalog_build = prior.build_catalog_image(root, native, folder, images["catalog"])
    images["hia_service"], images["certificate_port"] = service, certificate
    assembly = adapter_source(root, service.stat().st_size, certificate_meta,
        private_pump_fixture=private_pump_fixture, private_pump_trace=private_pump_trace,
        private_publication_trace=private_publication_trace)
    write_new(folder / "combined.S", assembly.encode())

    def execute(out, label, command, timeout):
        before, timed = time.monotonic(), False
        with (out / (label + ".stdout")).open("xb") as stdout, (out / (label + ".stderr")).open("xb") as stderr:
            try:
                code = subprocess.run(command, cwd=root, stdout=stdout, stderr=stderr, timeout=timeout).returncode
            except subprocess.TimeoutExpired:
                code, timed = None, True
        receipt = {"name": label, "command": command, "cwd": str(root), "timeout_seconds": timeout,
                   "elapsed_seconds": time.monotonic() - before, "exit_code": code, "timed_out": timed}
        for stream in ("stdout", "stderr"):
            receipt[stream] = PIN((out / (label + "." + stream)).read_bytes())
        write_new(out / (label + ".process.json"), json_bytes(receipt))
        require(code == 0 and not timed, label + " failed; complete streams were retained.")
        return receipt

    processes.append(execute(folder, "assemble", ["as", "--64", "-o", str(folder / "bridge.o"),
                                                  str(folder / "combined.S")], 60))
    configuration = {symbol: images[member] for symbol, member in zip(prior.CONFIG_SYMBOLS, prior.CONFIG)}
    configuration.update({key: images[key] for key in prior.FENCE})
    configuration.update(text_publication_body=images["publisher_body"], text_publication_codec=images["rf_sha"],
        text_publication_errno=images["publisher_errno"], publication_worker_pool=images["publisher_worker"],
        jobs_audit_owner=images["jobs_audit"], jobs_audit_namespace=images["jobs_audit_namespace"],
        jobs_audit_canonical=images["jobs_audit_canonical"], jobs_audit_sha=images["rf_sha"],
        jobs_audit_errno=images["publisher_errno"], hia_admin=images["hia_admin"])
    extra = {slot: images[member] for slot, member in enumerate(EXTRA) if member is not None}
    extra[57] = images["bellman_port"]
    physical = {}
    for slot, image in extra.items():
        physical.setdefault(image, []).append("grow_image_" + str(slot))
    for member, source, profile in MEMBERS:
        if member == prior.FENCE[0]:
            physical.setdefault(service, []).append("complete_hia_service")
            physical.setdefault(certificate, []).append("complete_certificate_port")
        physical.setdefault(images[member], []).append("member_" + member)
    require(len(MEMBERS) == 153 and len(EXTRA) == 109 and len(physical) == len(MEMBERS) + 6
            and list(physical)[-5:] == [images[key] for key in prior.FENCE],
            "The complete fixed graph or retained fence signal range differs.")
    view_images = {key: images[key] for key in prior.VIEW}
    elf, link, packed, steps = pack(folder, native, physical, configuration, extra,
        view_images, prior.VIEW, execute, root,
        create_images=[images[n] for n in ("lc_spec","lc_read","lc_path","lc_mkdir","lc_write","key","cache")],
        body_images=[images[n] for n in ("tb_body","lc_read","key","tb_lock","tb_edit","tb_match","tb_history","tb_atomic","cache","tb_render","tb_unlink","view_error")],
        authority_images=[images[n] for n in authority_names],
        batch_images=[images[n] for n in ("batch_body","batch_lock","key","tb_history","tb_atomic","cache","lc_read","tb_lock","tb_edit","batch_plan","endpoint","batch_verify","batch_apply","batch_render")],
        extract_images=[images[n] for n in ("extract_body","lc_read","key","tb_lock","tb_edit","extract_data","tb_history","tb_atomic","cache","lc_path","lc_mkdir","view_error","endpoint","extract_line_verify")],
        hia_images=[images[n] for n in ("hia_service","hia_hub","hia_json","hia_sha")],
        certificate_port=certificate)
    processes.extend(steps)
    binary = folder / "runtime-mcp.elf"
    write_new(binary, elf, 0o500)
    processes.append(execute(folder, "readelf", ["readelf", "-lW", str(binary)], 30))
    headers = (folder / "readelf.stdout").read_bytes()
    require(b"INTERP" not in headers and b"RWE" not in headers and b"GNU_STACK" in headers,
            "Public executable segment permissions differ.")
    native._recheck()
    require(source_check(root) == binding, "Complete source closure changed during the actual build.")
    require(checked_service(root, service_component, service_component_sha256)[1] == service_receipt,
            "Native service construction changed during public linking.")
    require(checked_certificate(root, certificate_build, certificate_build_sha256)[3] == certificate_receipt,
            "Certificate construction changed during public linking.")
    for member, source, profile in MEMBERS:
        before = next(row for row in members if row["name"] == member)
        after, _ = prior.checked_member(native, root, member, source, profile, Path(before["manifest"]))
        require(all(before[key] == value for key, value in after.items()), "Public member changed during linking.")
    result = {"schema": "hepta.runtime.public-hia-owner-build.v1", "status": "PASS",
        "source_root": str(root), "source_binding": binding, "members": members,
        "compiler_commit": native.identity["commit"], "compiler_image_sha256": native.compiler_sha256,
        "elf": binary.name, **{"elf_" + k: v for k, v in PIN(elf).items()},
        "physical_images": len(physical), "extra_table": EXTRA, "config_table": prior.CONFIG,
        "view_table": prior.VIEW, "fence_table": prior.FENCE,
        "physical_image_members": [names for names in physical.values()],
        "original_source_gate_executed": True, "original_authority_images_exact": True,
        "original_bellman_capability": {"sources": port_sources, "build": port_evidence},
        "public_io_dependencies": read_build, "public_catalog_dependency": catalog_build,
        "service": service_receipt, "certificate": certificate_receipt,
        "new_fixed_slots": {"registry":98,"hia_gateway":99,"certificate_gateway":100,
                           "certificate_worker":101,"hia_hub":102,"host_gateway":103,
                           "certificate_params":104,"certificate_diagnostic":105,
                           "host_params":106,"host_diagnostic":107,"host_actor":108},
        "host_slots_installed": False, "private_slots":109,"private_engine_bytes":16384,
        "private_work_high":15168,"private_output_high":15176,
        "process_cells":{"hia":1240,"certificate":1248,"host":1256},
        "engine_cells":{"hia":15184,"certificate":15192,"host":15200},
        "administrator_profile":["--config","CONFIG","--hia-controller","MANIFEST","--hia-controller-sha256","SHA256"],
        "original_argc_one_and_three_profiles_retained": True,
        "link":link,"pack":packed,"boundary_processes":processes,
        "assembled_source":PIN(assembly.encode()),"object":PIN((folder/"bridge.o").read_bytes()),
        "private_pump_fixture":private_pump_fixture,"private_pump_trace":private_pump_trace,
        "private_publication_trace":private_publication_trace,
        "public_hia_routes_qualified":False,"public_certificate_route_qualified":False,
        "all_136_routes_qualified":False,"actual_installed_worker_qualified":False,
        "runtime_python_required":False,"runtime_rust_required":False,
        "production_activated":False,"elapsed_seconds":time.monotonic()-started}
    manifest=folder/"manifest.json"
    write_new(manifest,json_bytes(result))
    return manifest

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runtime",type=Path,default=ROOT)
    p.add_argument("--name",default="public-hia-owner")
    for key in ("hepta","build","bellman-port-build","bellman-port-package","bellman-worker-build",
                "service-component","certificate-build"):
        p.add_argument("--"+key,type=Path,required=True)
    for key in ("service-component-sha256","certificate-build-sha256"):
        p.add_argument("--"+key,required=True)
    p.add_argument("--member-manifests-json",type=Path)
    for key in ("private-pump-fixture","private-pump-trace","private-publication-trace"):
        p.add_argument("--"+key,action="store_true")
    a=p.parse_args()
    manifests=json.loads(a.member_manifests_json.read_bytes()) if a.member_manifests_json else None
    print(build(a.hepta.resolve(strict=True),a.build.resolve(),source_root=a.runtime,name=a.name,manifests=manifests,
        bellman_port_build=a.bellman_port_build,bellman_port_package=a.bellman_port_package,
        bellman_worker_build=a.bellman_worker_build,service_component=a.service_component,
        service_component_sha256=a.service_component_sha256,certificate_build=a.certificate_build,
        certificate_build_sha256=a.certificate_build_sha256,private_pump_fixture=a.private_pump_fixture,
        private_pump_trace=a.private_pump_trace,private_publication_trace=a.private_publication_trace))

if __name__=="__main__":
    main()
