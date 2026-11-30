#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Real Torch-generated public PT fixture; no original model or neural computation."""
import collections
import hashlib
import io
import json
import os
from pathlib import Path
import pickle
import resource
import struct
import subprocess
import sys
import time
import zipfile

SELECTED = ["center", "head.0.weight", "head.1.weight", "head.2.weight"]
WORDS = [192, 1024, 1024, 1024]


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def save(path, value):
    write(path, (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode())


class Metadata(pickle.Unpickler):
    """Only our just-created public OrderedDict; do not call this on original input."""
    def find_class(self, module, name):
        if (module, name) == ("collections", "OrderedDict"):
            return collections.OrderedDict
        if (module, name) == ("torch", "FloatStorage"):
            return "F32"
        if (module, name) == ("torch._utils", "_rebuild_tensor_v2"):
            def tensor(storage, offset, shape, stride, *extra):
                return dict(dtype=storage[1], storage_key=storage[2],
                    storage_words=storage[4], storage_offset_words=offset,
                    shape=list(shape), stride=list(stride))
            return tensor
        raise ValueError("unexpected public-fixture pickle global")

    def persistent_load(self, identity):
        if (type(identity) is not tuple or len(identity) != 5
                or identity[0] != "storage" or identity[1] != "F32"
                or identity[3] != "cpu"):
            raise ValueError("public fixture storage tuple")
        return identity


def execute(binary, out):
    start = time.monotonic()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    report = dict(schema="hepta.scalenet.public-pt-core.controls.v1",
        source_commit=os.environ["EXPECTED_SOURCE"], gates={}, work={},
        original_checkpoint_calls=0, model_forward_calls=0, gradient_calls=0,
        runtime_owner_or_cancellation_or_crash_qualified=False, promotion=False,
        scope="Manufactured complete PT bytes, original APIs and actual Torch weights_only load only.",
        complete_cost_unknown=True, all_pass=False)
    work = report["work"]
    out.mkdir(mode=0o700)
    try:
        import torch
        if torch.__version__ != "2.6.0+cpu":
            raise ValueError("fixed qualified public Torch writer/reader")
        torch.set_num_threads(1)
        state = collections.OrderedDict()
        for index, name in enumerate(SELECTED):
            state[name] = torch.full((3 if index == 0 else 16, 64), index + .25, dtype=torch.float32)
        for index in range(26):
            state["guard_" + str(index)] = torch.full((1040000 if index == 0 else 16,),
                index + 4.25, dtype=torch.float32)
        parent_path = out / "fixture.pt"
        work["torch_saves_attempted"] = 1
        torch.save(state, parent_path)
        # Torch2.6 creates34 members. Add the two public opaque metadata members
        # used by the fixed36-member contract; existing local headers remain actual Torch bytes.
        with zipfile.ZipFile(parent_path, "a", compression=zipfile.ZIP_STORED) as archive:
            names = archive.namelist()
            prefix = names[0].split("/")[0]
            for suffix, data in [(".format_version", b"1"), (".storage_alignment", b"64")]:
                name = prefix + "/" + suffix
                if name in names:
                    raise ValueError("fixture writer changed its original format")
                archive.writestr(name, data)
        parent = parent_path.read_bytes()
        with zipfile.ZipFile(io.BytesIO(parent)) as archive:
            if len(archive.infolist()) != 36 or archive.testzip() is not None:
                raise ValueError("complete manufactured36-member CRC")
            pickle_raw = archive.read(prefix + "/data.pkl")
            mapped = Metadata(io.BytesIO(pickle_raw)).load()
            if list(mapped) != list(state):
                raise ValueError("all30 actual tensor name mappings")
            members = []
            for member in archive.infolist():
                if member.compress_type != zipfile.ZIP_STORED:
                    raise ValueError("stored public fixture")
                local = member.header_offset
                nl, el = struct.unpack_from("<HH", parent, local + 26)
                payload = local + 30 + nl + el
                raw = archive.read(member.filename)
                if parent[payload:payload + len(raw)] != raw:
                    raise ValueError("independent ZIP payload offset")
                members.append(dict(name=member.filename, bytes=len(raw), sha256=digest(raw),
                    local_header_offset=local, payload_offset=payload,
                    flags=member.flag_bits, crc32=member.CRC))
        tensors = [dict(name=name, **mapped[name]) for name in state]
        if len({item["storage_key"] for item in tensors}) != 30:
            raise ValueError("manufactured storage alias")
        profile = dict(name="PUBLIC_MANUFACTURED_ONLY", checkpoint_bytes=len(parent),
            checkpoint_sha256=digest(parent), pickle_sha256=digest(pickle_raw),
            layout=dict(archive_prefix=prefix, members=members, tensors=tensors))
        save(out / "PROFILE.json", profile)
        proposal = b"".join(struct.pack("<f", index + .75) * words
            for index, words in enumerate(WORDS))
        write(out / "PROPOSAL.f32", proposal)

        def invoke(name, proposed):
            work["native_byte_processes_attempted"] = work.get("native_byte_processes_attempted", 0) + 1
            command = [str(binary), "public-fixture", str(parent_path),
                str(out / "PROFILE.json"), str(proposed), str(out / name)]
            try:
                child = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
            except subprocess.TimeoutExpired as error:
                write(out / (name + ".stdout"), error.stdout or b"")
                write(out / (name + ".stderr"), error.stderr or b"")
                work["native_byte_process_timeouts"] = work.get("native_byte_process_timeouts", 0) + 1
                raise
            write(out / (name + ".stdout"), child.stdout)
            write(out / (name + ".stderr"), child.stderr)
            work["native_byte_processes_reaped"] = work.get("native_byte_processes_reaped", 0) + 1
            return child.returncode

        if invoke("valid", out / "PROPOSAL.f32") != 0:
            raise RuntimeError("native public byte transform")
        native = json.loads((out / "valid" / "RESULT.json").read_bytes())
        candidate = (out / "valid" / "CANDIDATE.pt").read_bytes()
        restored = (out / "valid" / "RESTORED.pt").read_bytes()
        if restored != parent or (out / "valid" / "ORIGINAL.pt").read_bytes() != parent:
            raise ValueError("full original and restored byte equality")
        loaded = []
        for path in [parent_path, out / "valid" / "CANDIDATE.pt", out / "valid" / "RESTORED.pt"]:
            work["torch_weights_only_loads_attempted"] = work.get("torch_weights_only_loads_attempted", 0) + 1
            loaded.append(torch.load(path, map_location="cpu", weights_only=True))
            work["torch_weights_only_loads_completed"] = work.get("torch_weights_only_loads_completed", 0) + 1
        before_state, candidate_state, restored_state = loaded
        if not all(list(item) == list(state) for item in loaded):
            raise ValueError("actual loaded30-name identity")
        for name, tensor in before_state.items():
            if not torch.equal(tensor, restored_state[name]):
                raise ValueError("actual restored fullstate")
            if name in SELECTED:
                expected = torch.full_like(tensor, SELECTED.index(name) + .75)
                if not torch.equal(candidate_state[name], expected):
                    raise ValueError("actual edited tensor values")
            elif not torch.equal(tensor, candidate_state[name]):
                raise ValueError("actual protected tensor values")
            if tensor.dtype != candidate_state[name].dtype or tensor.shape != candidate_state[name].shape:
                raise ValueError("actual dtype/shape")
        for item in loaded:
            if len({value.untyped_storage().data_ptr() for value in item.values()}) != 30:
                raise ValueError("actual loaded alias set differs")
        with zipfile.ZipFile(io.BytesIO(candidate)) as archive:
            if archive.testzip() is not None or archive.read(prefix + "/data.pkl") != pickle_raw:
                raise ValueError("independent candidate CRC or pickle bytes")
            selected_keys = {mapped[name]["storage_key"] for name in SELECTED}
            with zipfile.ZipFile(io.BytesIO(parent)) as original:
                for name in archive.namelist():
                    if not any(name == prefix + "/data/" + key for key in selected_keys):
                        if archive.read(name) != original.read(name):
                            raise ValueError("independent protected member bytes")
        ranges = native["preparation"]["allowed_changed_ranges"]
        covered = bytearray(len(parent))
        for at, length in ranges:
            if at < 0 or length < 0 or at + length > len(parent) or any(covered[at:at + length]):
                raise ValueError("independent allowed extent validation")
            covered[at:at + length] = b"\1" * length
        if any(a != b and not allowed for a, b, allowed in zip(parent, candidate, covered)):
            raise ValueError("independent complete protected physical bytes")
        bad = bytearray(proposal)
        bad[:4] = struct.pack("<I", 0x7fc00000)
        write(out / "NAN.f32", bad)
        write(out / "SHORT.f32", proposal[:-4])
        report["gates"] = dict(actual_complete_torch30_loads=True,
            four_exact_candidate_tensors=True, protected26_tensors=True,
            same30_disjoint_storage_aliases=True, complete_original_inverse_bytes=True,
            pickle_and_opaque_metadata_unchanged=True, independent_member_crc=True,
            complete_protected_physical_bytes=True,
            nan_refused_without_output=invoke("nan", out / "NAN.f32") != 0 and not (out / "nan").exists(),
            short_refused_without_output=invoke("short", out / "SHORT.f32") != 0 and not (out / "short").exists(),
            original_source_unchanged=parent_path.read_bytes() == parent)
        report.update(parent=dict(bytes=len(parent), sha256=digest(parent)),
            candidate=dict(bytes=len(candidate), sha256=digest(candidate)),
            native_preparation=native["preparation"], torch_version=torch.__version__)
        report["all_pass"] = all(report["gates"].values())
        report["complete_cost_unknown"] = False
    except BaseException as error:
        report["error_type"] = type(error).__name__
        report["error_sha256"] = digest(str(error).encode())
        raise
    finally:
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        current = resource.getrusage(resource.RUSAGE_SELF)
        report["waited_children_cpu_seconds"] = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
        report["whole_process_cpu_seconds"] = current.ru_utime + current.ru_stime + after.ru_utime + after.ru_stime
        report["body_wall_seconds"] = time.monotonic() - start
        save(out / "QUALIFICATION.json", report)
        print("SCALENET_TORCH_BYTE_QUALIFICATION " + json.dumps(report, sort_keys=True))
    if not report["all_pass"]:
        raise RuntimeError("manufactured byte core gate failed")


if __name__ == "__main__":
    execute(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
