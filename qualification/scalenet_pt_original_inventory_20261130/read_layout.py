# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read exactly two fixed original PT files; emit metadata proposals, never weights."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import resource
import stat
import struct
import time
import zipfile

import pickle_metadata

SELECTED_BINDING = (
    "7e0fba7ae409cdf42092755c0b31e9b81ed8243eb3fc8d34afea51644e27d60e-"
    "46e822214f4e8b8cdf10f82d434e349b120d8ecebb4dbc159e0c440bb5bcc442-"
    "434c0cab40491d6049b44ee74d3b7ab57b07bd2676d2a6e365a7f2caf96ae3bb")
PINS = {
    "full": {"bytes": 4200045, "sha256": "79afa01977a492080f97022849071cdb5af9e29abea5445a7a51301a3de1fdd3",
        "pickle_sha256": "f17431e92ccdc68a73e8d0f632b38016250734c8613983ade736c0b6fa2d8511",
        "binding": SELECTED_BINDING, "selected_step": 2638},
    "noprice": {"bytes": 4200045, "sha256": "b454fc2115e0be1b5df7e2ac0d7a2ad2e638a178fcad989e7b7601261e267a19",
        "pickle_sha256": "d7a6ad908678c117921d52365747eef3f9d50d32bb85d47b9a1907d21cd2e772",
        "binding": SELECTED_BINDING, "selected_step": 2666},
}
SELECTED = ["center", "head.0.weight", "head.1.weight", "head.2.weight"]
COUNTS = [192, 1024, 1024, 1024]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def stable_read(path, expected):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size != expected["bytes"]:
            raise ValueError("fixed complete regular original")
        raw = stream.read(expected["bytes"] + 1)
        after = os.fstat(stream.fileno())
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if identity(before) != identity(after) or len(raw) != expected["bytes"] or sha(raw) != expected["sha256"]:
        raise ValueError("complete original source identity differs")
    return raw


def scan_layout(raw, name, pin):
    # The CLI only calls this after stable_read with immutable PINS. A caller's
    # descriptor is never a Runtime original-source admission grant.
    if len(raw) != pin["bytes"] or sha(raw) != pin["sha256"]:
        raise ValueError("full source identity before ZIP or pickle parsing")
    if not 22 <= len(raw) <= 8 * 1024 * 1024:
        raise ValueError("bounded metadata source")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        records = archive.infolist()
        names = [item.filename for item in records]
        if len(records) != 36 or len(set(names)) != 36 or archive.comment:
            raise ValueError("exact unique uncommented36-member ZIP")
        if any(not n.isascii() or len(n) > 256 or "\\" in n or ":" in n or "\0" in n
                or any(part in ("", ".", "..") for part in n.split("/")) for n in names):
            raise ValueError("safe complete member names")
        prefixes = {n.split("/")[0] for n in names}
        if len(prefixes) != 1:
            raise ValueError("one original archive prefix")
        prefix = next(iter(prefixes))
        if len(prefix) > 128 or any(not (c.isascii() and (c.isalnum() or c in "_- .")) for c in prefix) or " " in prefix:
            raise ValueError("fixed archive prefix grammar")
        if any(item.is_dir() or item.compress_type != zipfile.ZIP_STORED
                or item.flag_bits & ~0x808 or item.comment
                or item.compress_size != item.file_size or item.file_size > 8 * 1024 * 1024 for item in records):
            raise ValueError("bounded unencrypted stored members")
        if sum(item.file_size for item in records) > len(raw) or archive.testzip() is not None:
            raise ValueError("complete decoded extent and member CRC")
        pickle_raw = archive.read(prefix + "/data.pkl")
        if len(pickle_raw) > 256 * 1024 or sha(pickle_raw) != pin["pickle_sha256"]:
            raise ValueError("complete pinned pickle before metadata interpretation")
        if archive.read(prefix + "/byteorder") != b"little":
            raise ValueError("original little-endian storage")
        mapped, opcode_count, container = pickle_metadata.parse(pickle_raw)
        if container["kind"] == "hepta_scalenet_selected_checkpoint_v1":
            if (container["binding"] != pin.get("binding")
                    or container["selected_step"] != pin.get("selected_step")):
                raise ValueError("complete selected wrapper binding and step pins")
        elif "binding" in pin or "selected_step" in pin:
            raise ValueError("pinned original requires exact selected checkpoint wrapper")
        members, physical = [], []
        for item in records:
            at = item.header_offset
            if at < 0 or raw[at:at + 4] != b"PK\x03\x04" or at + 30 > len(raw):
                raise ValueError("actual local header")
            flags, method = struct.unpack_from("<HH", raw, at + 6)
            name_length, extra_length = struct.unpack_from("<HH", raw, at + 26)
            payload = at + 30 + name_length + extra_length
            content = archive.read(item.filename)
            if (flags != item.flag_bits or method != 0
                    or raw[at + 30:at + 30 + name_length] != item.filename.encode("ascii")
                    or raw[payload:payload + len(content)] != content):
                raise ValueError("independent exact local payload binding")
            physical.append((at, payload + len(content)))
            members.append(dict(name=item.filename, bytes=len(content), sha256=sha(content),
                local_header_offset=at, payload_offset=payload, flags=flags, crc32=item.CRC))
        physical.sort()
        if physical[0][0] != 0 or any(end > following[0] for (_, end), following in zip(physical, physical[1:])):
            raise ValueError("overlapping member extents")
        by_name = {item["name"]: item for item in members}
        storage_names = {n for n in names if n.startswith(prefix + "/data/")}
        if len(storage_names) != 30:
            raise ValueError("exact thirty physical storages")
        tensors, aliases, storage_semantics = [], {}, {}
        for tensor_name, item in mapped.items():
            storage = item.storage
            member = prefix + "/data/" + storage.key
            if member not in storage_names or by_name[member]["bytes"] != storage.count * storage.word_bytes:
                raise ValueError("full storage key/dtype/extent binding")
            semantics = (storage.dtype, storage.word_bytes, storage.count, storage.location)
            if storage.key in storage_semantics and semantics != storage_semantics[storage.key]:
                raise ValueError("inconsistent shared storage descriptor")
            storage_semantics[storage.key] = semantics
            aliases.setdefault(storage.key, []).append(tensor_name)
            tensors.append(dict(name=tensor_name, dtype=storage.dtype, shape=list(item.shape),
                stride=list(item.stride), storage_key=storage.key, storage_offset_words=item.offset,
                storage_words=storage.count))
        for index, tensor_name in enumerate(SELECTED):
            item = mapped[tensor_name]
            expected_shape = (3 if index == 0 else 16, 64)
            if (item.storage.dtype != "F32" or item.shape != expected_shape or item.stride != (64, 1)
                    or item.offset != 0 or item.storage.count != COUNTS[index]
                    or aliases[item.storage.key] != [tensor_name]):
                raise ValueError("selected complete contiguous unaliased F32 storage")
        if len({mapped[n].storage.key for n in SELECTED}) != 4:
            raise ValueError("four selected storages must be distinct")
    profile = dict(name=name, checkpoint_bytes=len(raw), checkpoint_sha256=pin["sha256"],
        pickle_sha256=pin["pickle_sha256"],
        layout=dict(archive_prefix=prefix, members=members, tensors=tensors))
    return dict(profile_proposal=profile, aliases=aliases,
        checkpoint_container=container,
        unmapped_storage_members=sorted(storage_names - {prefix + "/data/" + key for key in aliases}),
        selected_tensor_order=SELECTED, proposal_f32_words=3264,
        metadata_opcode_count=opcode_count, pickle_global_functions_executed=0,
        torch_imported=False, parameter_values_exported=False,
        native_parser_qualified=False, compiled_original_layout_installed=False,
        original_positive_trial_qualified=False, mutation_authority=False)


def put(path, value):
    encoded = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(encoded)
        stream.flush()
        os.fsync(stream.fileno())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("full"); parser.add_argument("noprice"); parser.add_argument("output")
    args = parser.parse_args()
    os.umask(0o077)
    start, cpu = time.monotonic(), time.process_time()
    out = Path(args.output)
    out.mkdir(mode=0o700)
    report = dict(schema="hepta.scalenet.original-layout.readonly.v1", complete=False,
        original_files_read_attempted=0, original_files_hash_verified=0, results={},
        model_forwards=0, gradient_calls=0, torch_loads=0, source_modified=False,
        compiled_original_layout_installed=False, original_positive_trial_qualified=False,
        mutation_authority=False, promotion=False)
    try:
        for name in ("full", "noprice"):
            if time.monotonic() - start >= 15 or time.process_time() - cpu >= 10:
                raise TimeoutError("bounded metadata admission budget")
            report["original_files_read_attempted"] += 1
            raw = stable_read(getattr(args, name), PINS[name])
            report["original_files_hash_verified"] += 1
            result = scan_layout(raw, name, PINS[name])
            put(out / (name + ".json"), result)
            report["results"][name] = dict(bytes=(out / (name + ".json")).stat().st_size,
                sha256=sha((out / (name + ".json")).read_bytes()),
                checkpoint_sha256=PINS[name]["sha256"], pickle_sha256=PINS[name]["pickle_sha256"],
                metadata_opcode_count=result["metadata_opcode_count"])
        if time.monotonic() - start > 15 or time.process_time() - cpu > 10:
            raise TimeoutError("whole metadata body budget")
        report["complete"] = True
    except BaseException as error:
        report["error"] = dict(type=type(error).__name__, message_sha256=sha(str(error).encode()))
    finally:
        report["body_cpu_seconds"] = time.process_time() - cpu
        report["body_wall_seconds"] = time.monotonic() - start
        usage = resource.getrusage(resource.RUSAGE_SELF)
        report["process_cpu_seconds"] = usage.ru_utime + usage.ru_stime
        report["budget_scope"] = "cooperative10CPU/15wall body includes reads, parse and profile writes; final summary/imports remain explicit process cost, no hard-kill or external owner claim"
        put(out / "RESULT.json", report)
    print(json.dumps(report, sort_keys=True))
    return 0 if report["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
