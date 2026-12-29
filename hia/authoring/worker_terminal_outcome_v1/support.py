# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the four-outcome policy; separately bind an existing manager installation.

The build stage does not install a manager or publish an operator selection.
The manifest stage validates the existing root-owned configuration through the
exact projected manager. Neither stage runs a Worker or grants a release lease.
"""
from __future__ import annotations
import ast
import ctypes
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import types

import os
import time

_FAILURE_PACKAGE = Path(__file__).resolve().parent.parent / "worker_terminal_failure_v1"
sys.path.insert(0, str(_FAILURE_PACKAGE))
import source_profiles
if Path(source_profiles.__file__).resolve() != _FAILURE_PACKAGE / "source_profiles.py":
    raise ValueError("foreign original source-profile module")

COMPILER_SHA=source_profiles.selected()["compiler_image_sha256"]
COMPILER_SOURCE_SHA=source_profiles.selected()["compiler_source_sha256"]
LOADER_SHA="c9fdb41614b566f3b99fd832da61ec28c9e87fdb5673223ee9921a7fed14b56f"
SOURCE_PATH="hia/native/worker_terminal_outcome_policy_v1.hepta"
BUILD_SCHEMA="hepta.runtime.worker-terminal-outcome.native-development.v1"
MANIFEST_SCHEMA="hepta.hia.worker-terminal-outcome-native-manifest.v1"
PROFILE="same-boot-legacy-worker-system-manager-installed-gateway-terminal-development-v1"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def require(value,message):
    if not value:
        raise ValueError(message)

def load_author(runtime):
    path=runtime/"hia/authoring/worker_terminal_outcome_v1/author.py"
    spec=importlib.util.spec_from_file_location("terminal_outcome_author",path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def authored_source(runtime, hepta):
    """Use the original complete failure inputs and the selected Core author."""
    runtime, hepta = Path(runtime).resolve(strict=True), Path(hepta).resolve(strict=True)
    author = load_author(runtime)
    first = runtime / "hia/authoring/worker_terminal_failure_v1/author.py"
    second = runtime / "hia/native/worker_terminal_failure_policy_v1.hepta"
    original_author = author.fixed_source(first, author.AUTHOR_BYTES, author.AUTHOR_SHA256)
    original_hia = author.fixed_source(second, author.FAILURE_BYTES, author.FAILURE_SHA256)
    prior = list(sys.path)
    try:
        sys.path.insert(0, str(hepta))
        result = author.generate(original_author, original_hia)
        for name, module in tuple(sys.modules.items()):
            if name not in ("hepta", "tools") and not name.startswith(("hepta.", "tools.")):
                continue
            expected = hepta.joinpath(*name.split("."))
            filename = getattr(module, "__file__", None)
            if filename is None:
                require(name == "tools" and set(module.__path__) == {str(expected)},
                    "foreign Core author namespace")
            else:
                require(Path(filename) in (expected.with_suffix(".py"), expected / "__init__.py"),
                    "foreign Core author module")
        require(author.fixed_source(first, author.AUTHOR_BYTES, author.AUTHOR_SHA256) == original_author
            and author.fixed_source(second, author.FAILURE_BYTES, author.FAILURE_SHA256) == original_hia,
            "original source changed during authoring")
        return result
    finally:
        sys.path[:] = prior


def _qualification_io(runtime):
    path = runtime / "hia/authoring/worker_terminal_success_v1/qualification_io.py"
    raw = path.read_bytes()
    require(len(raw) == 12436 and sha(raw) ==
        "6742bf306b1894ff1635de8bed9992d4aa384d6076d755d4ff8e6c3382426a28",
        "original complete qualification IO differs")
    module = types.ModuleType("terminal_outcome_qualification_io")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module, raw


def _projected_sources(runtime, source_sha256, image_sha256):
    path = runtime / "hia/authoring/worker_terminal_outcome_v1/transport_projection.py"
    module = types.ModuleType("terminal_outcome_transport_projection")
    module.__file__ = str(path)
    raw = path.read_bytes()
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    declaration, selected, start = module.generate(runtime, source_sha256, image_sha256)
    document = (json.dumps(declaration, ensure_ascii=False, indent=2) + "\n").encode()
    prefix = runtime / "src/mcp/runtime"
    require((prefix / "hia_worker_installed_terminal.projection.json").read_bytes() == document
        and (prefix / "hia_worker_installed_terminal_policy.source.sha256").read_bytes() == source_sha256.encode()
        and (prefix / "hia_worker_installed_terminal_policy.image.sha256").read_bytes() == image_sha256.encode(),
        "tracked complete terminal projection or policy pins differ")
    require(path.read_bytes() == raw, "projection author changed")
    return declaration, selected, start


class ArtifactInputs:
    """The original held-FD checks shared by the two ordinary entry points."""
    def __init__(self, runtime, deadline):
        self.runtime, self.deadline = Path(runtime), deadline
        self.io, self.io_raw = _qualification_io(self.runtime)
        self.items = []

    def capture(self, path, maximum=1 << 20):
        path = Path(path)
        fd = self.io.open_path(path)
        try:
            before = os.fstat(fd)
            import stat
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid in (0, os.geteuid()) and not before.st_mode & 0o022
                and 0 <= before.st_size <= maximum, "ordinary complete artifact required")
            chunks = []; size = 0
            while size < before.st_size:
                require(time.monotonic() < self.deadline, "original artifact capture deadline")
                part = os.read(fd, min(65536, before.st_size - size))
                require(bool(part), "artifact truncated")
                chunks.append(part); size += len(part)
            require(not os.read(fd, 1) and self.io.stamp(os.fstat(fd)) == self.io.stamp(before),
                "complete artifact changed during capture")
            raw = b"".join(chunks)
        finally:
            os.close(fd)
        item = self.io.Capture(str(path), self.io.pin(raw), self.deadline, maximum=maximum)
        self.items.append(item)
        return item.raw
    def check(self):
        for item in self.items: item.check()
        require(_qualification_io(self.runtime)[1] == self.io_raw,
            "original qualification IO source changed")

    def close(self):
        primary = None
        for item in reversed(self.items):
            try: item.close()
            except BaseException as error:
                if primary is None: primary = error
                else: primary.add_note("artifact close: " + repr(error))
        if primary is not None: raise primary


def selected_package(runtime):
    require(Path(__file__).resolve() == runtime / "hia/authoring/worker_terminal_outcome_v1/support.py"
        and Path(source_profiles.__file__).resolve() == runtime / "hia/authoring/worker_terminal_failure_v1/source_profiles.py",
        "ordinary support and current source profiles must belong to the selected Runtime")


def hold_projection_inputs(runtime, capture):
    for name in (
        "hia/authoring/worker_terminal_failure_v1/protocol.py",
        "hia/authoring/worker_terminal_failure_v1/source_profiles.py",
        "hia/authoring/worker_terminal_success_v1/qualification_io.py",
        "hia/authoring/worker_terminal_outcome_v1/support.py",
        "hia/authoring/worker_terminal_outcome_v1/transport_projection.py",
        "src/mcp/runtime/hia_worker_terminal_native.py",
        "src/mcp/runtime/hia_worker_system_manager.py",
        "src/mcp/runtime/hia_worker_terminal_custody.py",
        "src/mcp/runtime/hia_worker_system_manager_custody.py",
        "src/mcp/runtime/jobs.rs",
        "src/mcp/runtime/hia_worker_installed_terminal.projection.json",
        "src/mcp/runtime/hia_worker_installed_terminal_policy.source.sha256",
        "src/mcp/runtime/hia_worker_installed_terminal_policy.image.sha256",
    ):
        capture(runtime / name)


def validate_artifact(runtime, artifact, io, capture, *, baseline=False):
    """Share the complete artifact checks between qualification and installation."""
    require(type(baseline) is bool, "explicit original or outcome artifact required")
    raw = capture(artifact, 4 << 20); document = io.decode(raw)
    require(type(document) is dict and set(document) == {
        "schema", "source_profile", "compiler_sha256", "row", "compiler_source_manifest",
        "compiler_checkout", "development_fixed_point", "cold_qualified", "default_route_enabled",
        "installed_release_lease_consumed", "successful_consumer_changed"}
        and document["schema"] == ("hepta.runtime.worker-terminal-failure.native-development.v1" if baseline else BUILD_SCHEMA) and document["source_profile"] == source_profiles.CURRENT
        and document["development_fixed_point"] is True
        and all(document[key] is False for key in ("cold_qualified", "default_route_enabled",
            "installed_release_lease_consumed", "successful_consumer_changed")),
        "complete current build artifact contract differs")
    selected_profile = source_profiles.selected(source_profiles.CURRENT)
    require(document["compiler_sha256"] == selected_profile["compiler_image_sha256"],
        "current Runtime source-profile compiler differs")
    row = document["row"]; folder = artifact.parent
    require(type(row) is dict and set(row) == {
        "source", "source_sha256", "image", "image_sha256", "compile_receipt"}
        and row["source"] == str(folder / "source.hepta")
        and row["image"] == str(folder / "policy.image.bin")
        and row["compile_receipt"] == str(folder / "policy.receipt.json"),
        "closed complete artifact member layout differs")
    members = {"policy_source": folder / "source.hepta", "policy_image": folder / "policy.image.bin",
        "compiler_input": folder / "policy.input.bin", "compiler_output": folder / "policy.output.bin",
        "compiler_receipt": folder / "policy.receipt.json"}
    values = {name: capture(path) for name, path in members.items()}
    source, image = values["policy_source"], values["policy_image"]
    require(source == capture(runtime / ("hia/native/worker_terminal_failure_policy_v1.hepta" if baseline else SOURCE_PATH)) == values["compiler_input"]
        and sha(source) == row["source_sha256"] and sha(image) == row["image_sha256"],
        "tracked policy, compiler input or complete image differs")
    receipt = io.decode(values["compiler_receipt"])
    require(receipt["status"] == "returned" and type(receipt["abi_status"]) is int
        and receipt["abi_status"] == 0 and receipt["source_unchanged"] is True
        and receipt["forbidden_compiler_modules_loaded"] == []
        and receipt["artifact_sha256"] == receipt["image_sha256"] == document["compiler_sha256"]
        and receipt["source_sha256"] == receipt["input_sha256"] == sha(source)
        and receipt["input_bytes"] == len(source) and receipt["produced_sha256"] == sha(image)
        and all(type(receipt[key]) is int and receipt[key] == len(image)
            for key in ("produced_bytes", "core_u32", "result_u64"))
        and receipt["limits"]["output_capacity"] == receipt["limits"]["workspace_bytes"] == 1 << 20,
        "complete original compilation receipt differs")
    full = values["compiler_output"]
    require(len(full) == 1 << 20 and full[:len(image)] == image
        and full[len(image):] == b"\xa5" * ((1 << 20) - len(image))
        and sha(full) == receipt["output_sha256"], "complete compiler output or tail differs")
    request = io.decode(capture(folder / "policy.request.json"))
    require(type(request) is dict and set(request) == {"capacity", "format", "image", "image_sha256", "output",
        "source", "source_sha256", "workspace_fill", "workspace_size"}
        and request == {"capacity": 1 << 20, "format": "flat-x86-64", "image": request["image"],
            "image_sha256": document["compiler_sha256"], "output": str(folder / "policy.output.bin"),
            "source": str(folder / "policy.input.bin"), "source_sha256": sha(source),
            "workspace_fill": 0, "workspace_size": 1 << 20}, "complete original compiler request differs")
    compiler = Path(request["image"])
    require(compiler.name == "B3.image.bin" and compiler.is_absolute()
        and compiler.resolve(strict=True) == compiler, "actual original B3 locator differs")
    for index, label in enumerate(("B1", "B2", "B3")):
        raw_image = capture(compiler.parent / (label + ".image.bin"))
        raw_source = capture(compiler.parent / (label + ".input.bin"))
        raw_output = capture(compiler.parent / (label + ".output.bin"))
        bootstrap_receipt = io.decode(capture(compiler.parent / (label + ".receipt.json")))
        require(len(raw_image) == selected_profile["compiler_image_bytes"]
            and sha(raw_image) == selected_profile["compiler_image_sha256"]
            and len(raw_source) == selected_profile["compiler_source_bytes"]
            and sha(raw_source) == selected_profile["compiler_source_sha256"]
            and len(raw_output) == 1 << 20 and raw_output[:len(raw_image)] == raw_image
            and sha(raw_output) == bootstrap_receipt["output_sha256"], "original bootstrap bytes differ")
        require(bootstrap_receipt["status"] == "returned" and type(bootstrap_receipt["abi_status"]) is int
            and bootstrap_receipt["abi_status"] == 0 and bootstrap_receipt["source_unchanged"] is True
            and bootstrap_receipt["forbidden_compiler_modules_loaded"] == []
            and bootstrap_receipt["input_sha256"] == selected_profile["compiler_source_sha256"]
            and bootstrap_receipt["produced_sha256"] == selected_profile["compiler_image_sha256"]
            and all(type(bootstrap_receipt[key]) is int and bootstrap_receipt[key] == len(raw_image)
                for key in ("produced_bytes", "core_u32", "result_u64")), "original bootstrap receipt differs")
        if index:
            require(bootstrap_receipt["artifact_sha256"] == bootstrap_receipt["image_sha256"]
                == selected_profile["compiler_image_sha256"], "original bootstrap predecessor differs")
    require(capture(folder / "policy.stderr.log") == b""
        and all(receipt.get(key) == value for key, value in
            io.decode(capture(folder / "policy.stdout.log")).items()), "complete compiler streams differ")
    if baseline:
        require(len(image) == 56303 and sha(image) ==
            "65e07083bb99c4466ba8e939f1467345e1d8e66a54749ee6799d0c7be35fda8d",
            "original failure image differs")
    return document, selected_profile, row, members, values, source, image


def installed_manifest(runtime, artifact, installation, installation_sha256, output, *, seconds=20):
    """Read existing artifacts and installation; execute no manager or native image."""
    require(type(seconds) is int and seconds == 20, "original finite observation window required")
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
        "isolated manifest observer required")
    runtime = Path(runtime).resolve(strict=True)
    selected_package(runtime)
    artifact = Path(artifact)
    output = Path(output)
    require(artifact.is_absolute() and artifact.resolve(strict=True) == artifact
        and output.is_absolute() and output.parent.resolve(strict=True) == output.parent
        and not output.exists() and not output.is_symlink()
        and not output.is_relative_to(runtime), "canonical independent manifest output required")
    began = time.monotonic(); deadline = began + seconds
    inputs = ArtifactInputs(runtime, deadline)
    io, io_raw = inputs.io, inputs.io_raw
    capture, captures = inputs.capture, inputs.items
    primary = None
    result = None
    try:
        hold_projection_inputs(runtime, capture)
        document, selected_profile, row, members, values, source, image = validate_artifact(
            runtime, artifact, io, capture)
        projection_path = runtime / "hia/authoring/worker_terminal_outcome_v1/transport_projection.py"
        capture(projection_path)
        for name in ("hia_worker_installed_terminal.projection.json",
                     "hia_worker_installed_terminal_policy.source.sha256",
                     "hia_worker_installed_terminal_policy.image.sha256"):
            capture(runtime / "src/mcp/runtime" / name)
        declaration, projected, _ = _projected_sources(runtime, sha(source), sha(image))
        manager = types.ModuleType("terminal_outcome_selected_manager")
        manager.__file__ = str(projection_path) + ":manager"
        exec(compile(projected["manager"], manager.__file__, "exec", dont_inherit=True), manager.__dict__)
        manager.SOURCE_SHA256 = sha(projected["manager"].encode())
        require(manager.PROFILE_SCOPES == {PROFILE: manager.INSTALLED_SCOPE}
            and manager.INSTALLED_SCOPE == "system-manager-installed-gateway-legacy-terminal-v1",
            "exact projected installed manager domain required")
        installation_pin = {"path": str(installation), "sha256": installation_sha256}
        authority = manager.installed_configuration(installation_pin, deadline)
        require(authority["configuration"]["core_commit"] == selected_profile["core"],
            "existing manager installation selects another current Core")
        result = {"schema": MANIFEST_SCHEMA, "profile": PROFILE,
            "compiler_sha256": document["compiler_sha256"], "cold_qualified": False,
            "whole_stack_closure": False, "manager_installation": installation_pin}
        for name, path in members.items():
            result[name] = {"path": str(path), "sha256": sha(values[name])}
        require(len({value["path"] for name, value in result.items() if name in members
            or name == "manager_installation"}) == 6, "operator manifest members overlap")
        for item in captures: item.check()
        require(_qualification_io(runtime)[1] == io_raw
            and _projected_sources(runtime, sha(source), sha(image))[0] == declaration,
            "manifest observer source changed")
        require(manager.installed_configuration(installation_pin, deadline) == authority,
            "existing installation bytes or native identity changed")
        require(time.monotonic() < deadline, "original manifest observation deadline")
    except BaseException as error:
        primary = error
    finally:
        for item in reversed(captures):
            try: item.check()
            except BaseException as error:
                if primary is None: primary = error
                else: primary.add_note("final artifact capture: " + repr(error))
            try: item.close()
            except BaseException as error:
                if primary is None: primary = error
                else: primary.add_note("artifact capture close: " + repr(error))
    if primary is not None: raise primary
    require(time.monotonic() < deadline, "original manifest publication deadline")
    raw = io.wire(result)
    ref = io.write_new(output, raw)
    require(io.retained_file(output.parent, output.name, 65536) == raw,
        "complete new operator manifest readback differs")
    return {"manifest": ref, "profile": PROFILE,
        "manager_installation": installation_pin, "installation": authority,
        "manager_source_sha256": manager.SOURCE_SHA256, "elapsed_seconds": time.monotonic() - began,
        "native_execution_count": 0, "manager_invoked": False, "installation_modified": False,
        "lease_acquired": False, "lease_released": False, "live_qualified": False,
        "whole_stack_closure": False}


def loader(runtime,compiler_sha=COMPILER_SHA):
    source_profiles.compiler_profile(compiler_sha)
    require(not sys.flags.optimize,"native qualification requires assertions")
    path=runtime/"hia/authoring/public_process_wait_v1/diagnose_native.py"
    raw=path.read_bytes()
    require(len(raw)==28217 and sha(raw)==LOADER_SHA,"complete diagnostic loader differs")
    old=b"COMPILER_SHA = 'cb47c1688d72db1fa8ea6867629125a7a2332ae7af3a3135904175c891c4fc03'"
    new=("COMPILER_SHA = '"+compiler_sha+"'").encode()
    require(raw.count(old)==1 and new not in raw,"diagnostic compiler pin anchor differs")
    derived=raw.replace(old,new,1)
    require(derived.replace(new,old,1)==raw,"diagnostic loader inverse differs")
    guards=lambda source:[ast.dump(node) for node in ast.walk(ast.parse(source))
                          if isinstance(node,(ast.Assert,ast.Raise))]
    require(guards(raw)==guards(derived),"diagnostic loader guards changed")
    module=types.ModuleType("terminal_failure_diagnostic_loader")
    module.__file__="<development-terminal-loader>"
    exec(compile(derived,module.__file__,"exec",dont_inherit=True),module.__dict__)
    return module

def compile_candidate(runtime,hepta,bootstrap,output,source_profile=source_profiles.CURRENT):
    selected_package(runtime)
    selected=source_profiles.selected(source_profile)
    compiler_sha=selected["compiler_image_sha256"]
    compiler_source_sha=selected["compiler_source_sha256"]
    require(not sys.flags.optimize,"native qualification requires assertions")
    output.mkdir(mode=0o700,parents=True,exist_ok=False)
    source=(runtime/SOURCE_PATH).read_bytes()
    require(authored_source(runtime,hepta)==source,"tracked HIA source differs from author")
    compiler_source=(hepta/"examples/hia_bootstrap/selfhost.hepta").read_bytes()
    require(len(compiler_source)==selected["compiler_source_bytes"] and sha(compiler_source)==compiler_source_sha,"compiler source differs")
    for index,label in enumerate(("B1","B2","B3")):
        raw=(bootstrap/(label+".image.bin")).read_bytes()
        receipt=json.loads((bootstrap/(label+".receipt.json")).read_text())
        full=(bootstrap/(label+".output.bin")).read_bytes()
        require(len(raw)==selected["compiler_image_bytes"] and sha(raw)==compiler_sha,"development compiler image differs")
        require((bootstrap/(label+".input.bin")).read_bytes()==compiler_source,"bootstrap input differs")
        require(len(full)==1<<20 and full[:len(raw)]==raw and sha(full)==receipt["output_sha256"],"bootstrap full output differs")
        require(receipt["status"]=="returned" and type(receipt["abi_status"]) is int
            and receipt["abi_status"]==0 and receipt["source_unchanged"] is True
            and receipt["forbidden_compiler_modules_loaded"]==[]
            and receipt["input_sha256"]==compiler_source_sha
            and receipt["produced_sha256"]==compiler_sha
            and receipt["produced_bytes"]==receipt["core_u32"]==receipt["result_u64"]==len(raw),"bootstrap receipt differs")
        if index:
            require(receipt["artifact_sha256"]==receipt["image_sha256"]==compiler_sha,"bootstrap predecessor differs")
    sys.path.insert(0,str(hepta))
    from tools import qualify_hia_selfhost as compiler
    before=compiler.source_manifest()
    source_path=output/"source.hepta"
    source_path.write_bytes(source)
    image,receipt=compiler.compile_stage(output,"policy",bootstrap/"B3.image.bin",source)
    row={"source":str(source_path),"source_sha256":sha(source),"image":str(image),
        "image_sha256":sha(image.read_bytes()),"compile_receipt":str(output/"policy.receipt.json")}
    require(compiler.source_manifest()==before and (runtime/SOURCE_PATH).read_bytes()==source,"source changed during compile")
    document={"schema":BUILD_SCHEMA,
        "source_profile":source_profile,"compiler_sha256":compiler_sha,
        "row":row,"compiler_source_manifest":before,"compiler_checkout":compiler.checkout_identity(),
        "development_fixed_point":True,"cold_qualified":False,"default_route_enabled":False,
        "installed_release_lease_consumed":False,"successful_consumer_changed":False}
    path=output/"native.json"
    path.write_text(json.dumps(document,sort_keys=True,indent=2)+"\n")
    return path

class Native:
    def __init__(self,runtime,manifest):
        self.loader=loader(runtime)
        self.inputs=self.loader.Inputs()
        document=json.loads(self.inputs.read(manifest))
        require(document["schema"]==BUILD_SCHEMA,"development manifest differs")
        require(document["cold_qualified"] is False and document["default_route_enabled"] is False,"development scope differs")
        compiler_sha=document.get("compiler_sha256",source_profiles.selected(source_profiles.HISTORICAL)["compiler_image_sha256"])
        self.loader=loader(runtime,compiler_sha)
        self.row=document["row"]
        require(self.inputs.read(runtime/SOURCE_PATH)==self.inputs.read(self.row["source"]),"native source differs from checkout")
        self.image=self.loader.Image(self.row,self.inputs)
        self.pin=self.row["source_sha256"]
        self.calls=0

    def once(self,wire,capacity=320,workspace=64):
        out,work=self.loader.Buffer(capacity),self.loader.Buffer(workspace)
        try:
            ctypes.memset(out.address,0xa5,out.size)
            ctypes.memset(work.address,0x5a,work.size)
            returned=self.image.call(wire,out,work)
            self.calls+=1
            raw=out.read()
            require(work.read()==b"\x5a"*workspace,"stateless native policy modified workspace")
            if returned==256:
                require(raw[256:]==b"\xa5"*(capacity-256),"native policy changed output tail")
                return returned,raw[:256]
            require(returned==0xfffffffd and raw==b"\xa5"*capacity,"native policy ABI refusal differs")
            return returned,b""
        finally:
            out.close()
            work.close()

    def close(self):
        try:
            self.inputs.recheck()
        finally:
            self.image.close()

def main():
    import argparse
    parser=argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands=parser.add_subparsers(dest="operation", required=True)
    build=commands.add_parser("build", allow_abbrev=False)
    for name in ("runtime","hepta","bootstrap","output"):
        build.add_argument("--"+name,type=Path,required=True)
    build.add_argument("--source-profile",choices=tuple(source_profiles.SOURCE_PROFILES),default=source_profiles.CURRENT)
    manifest=commands.add_parser("manifest", allow_abbrev=False)
    for name in ("runtime", "artifact", "manager-installation", "output"):
        manifest.add_argument("--"+name,type=Path,required=True)
    manifest.add_argument("--manager-installation-sha256", required=True)
    args=parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
        "isolated -I -B authoring entry required")
    if args.operation == "build":
        require(os.environ.get("GIT_OPTIONAL_LOCKS") == "0", "readonly Git observation requires GIT_OPTIONAL_LOCKS=0")
        print(compile_candidate(args.runtime.resolve(strict=True),args.hepta.resolve(strict=True),
            args.bootstrap.resolve(strict=True),args.output.absolute(),args.source_profile))
    else:
        print(json.dumps(installed_manifest(args.runtime, args.artifact,
            args.manager_installation, args.manager_installation_sha256, args.output.absolute()),
            sort_keys=True, separators=(",", ":")))


if __name__=="__main__": main()
