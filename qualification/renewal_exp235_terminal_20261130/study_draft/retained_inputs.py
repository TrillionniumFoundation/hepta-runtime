# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bound complete retained files; not a model-source or owner capability."""
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import zipfile
import zlib

FITS = (11, 23, 37, 53, 71)
MAX_ROWS = 4096
EXPECTED_ROWS = 2157
EXPECTED_OLD_DIFFERENCES = (8, 18, 28, 14, 6)


def need(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def bump(work, name, amount=1):
    work[name] = work.get(name, 0) + amount


def decode(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "duplicate original JSON key")
            result[key] = value
        return result
    def invalid(_):
        raise ValueError("nonfinite original JSON constant")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def read(path, expected, cap, work):
    bump(work, "file_reads_attempted")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= cap, "bounded regular source")
        raw = stream.read(cap + 1)
        bump(work, "file_bytes_read", len(raw))
        after = os.fstat(stream.fileno())
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    need(len(raw) == before.st_size and identity(before) == identity(after), "stable whole source")
    need(expected is None or pin(raw) == expected, "complete original file pin")
    bump(work, "file_reads_completed")
    return raw


def original_archive(path, commitments, work, budget):
    """Caller must first authenticate the immutable study protocol containing commitments."""
    raw = read(path, commitments["archive"], 3 << 20, work)
    selected_names = {"RESULT.json"}
    for fit in FITS:
        selected_names.update({str(fit) + "/NATIVE.json", str(fit) + "/COMPARISON.json"})
    retained, member_pins = {}, {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        names = [info.filename for info in infos]
        need(len(names) == 38 and len(set(names)) == 38, "all38 original unique members")
        need(not any(info.is_dir() or info.flag_bits & 1 or info.file_size > 32 << 20 for info in infos),
             "bounded original members")
        need(sum(info.file_size for info in infos) <= 64 << 20, "bounded full original archive")
        manifest_raw = archive.read("ARTIFACT_MEMBERS.json")
        bump(work, "archive_member_bytes_read", len(manifest_raw))
        need(pin(manifest_raw) == commitments["manifest"], "complete original manifest pin")
        manifest = decode(manifest_raw)
        need(type(manifest) is list and names == [r["path"] for r in manifest] + ["ARTIFACT_MEMBERS.json"],
             "complete original member order")
        table = {row["path"]: row for row in manifest}
        need(selected_names <= set(table), "all five fixed records")
        for info in infos:
            if info.filename == "ARTIFACT_MEMBERS.json":
                continue
            budget()
            bump(work, "archive_members_attempted")
            body = archive.read(info)
            bump(work, "archive_member_bytes_read", len(body))
            expected = {key: table[info.filename][key] for key in ("bytes", "sha256")}
            need(pin(body) == expected and len(body) == info.file_size, "complete member CRC/SHA")
            member_pins[info.filename] = expected
            if info.filename in selected_names:
                retained[info.filename] = decode(body)
            bump(work, "archive_members_completed")
    need(member_pins["RESULT.json"] == commitments["original_result"], "original full result identity")
    original = retained["RESULT.json"]
    need(original.get("complete") is True and original.get("cleanup_certain") is True,
         "original completed diagnostic")
    records = original["records"]
    need([row["fit"] for row in records] == list(FITS), "original ordered five-parent record set")
    for index, record in enumerate(records):
        fit = FITS[index]
        need(record == retained[str(fit) + "/COMPARISON.json"], "fullresult and member same record")
        need(record["gen_list_index"] == 0, "fixed original GEN ordinal0")
        need(record["native_output_sha256"] == member_pins[str(fit) + "/NATIVE.json"]["sha256"],
             "native output binding")
        need(record["score_sha256"] == record["bank_score_sha256"], "old host and Bank anchor equality")
        need(record["parity"]["six_scores"]["mismatched_words"] == EXPECTED_OLD_DIFFERENCES[index],
             "unchanged original strict mismatch record")
    return retained, records, member_pins


def original_graphs(root, expected_protocol, work, budget):
    root = Path(root)
    need(root.is_absolute() and not root.is_symlink(), "absolute original source root")
    protocol_raw = read(root / "ORIGINAL_PROTOCOL.json", expected_protocol, 1 << 20, work)
    original = decode(protocol_raw)
    need(original["fit_ids"] == list(FITS), "original fixed five-parent protocol")
    cases = []
    for fit in FITS:
        budget()
        specs = original["fits"][str(fit)]["graphs"]
        need(len(specs) == 32, "original GEN cohort")
        selected = specs[0]
        relative = Path(selected["graph"]["path"])
        need(not relative.is_absolute() and ".." not in relative.parts, "original relative graph")
        path = root
        for part in relative.parts:
            path = path / part
            need(not path.is_symlink(), "no symlinked graph component")
        raw = read(path, None, 131072, work)
        need(pin(raw)["sha256"] == selected["graph"]["sha256"], "original GEN0 graph whole pin")
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        body = inflater.decompress(raw, (4 << 20) + 1)
        need(len(body) <= 4 << 20 and inflater.eof and not inflater.unused_data and not inflater.unconsumed_tail,
             "one complete bounded graph gzip")
        graph = decode(body)
        need(graph["state_order_sha256"] == selected["state_order_sha256"], "original state order")
        cases.append(dict(fit=fit, selected=selected, graph=graph, graph_pin=pin(raw)))
    return cases


def ordered_case(np, graph, response, comparison, state_bytes):
    """Pure retained row copies. No hidden/readout/DAG/DP execution."""
    need(response["schema"] == "hepta.renewal.private-fma-graph-probe.v1", "original native schema")
    nodes = response["graph"]["nodes"]
    keys = [state_bytes(state) for state in graph["states"]]
    native_keys = [state_bytes(node["state"]) for node in nodes]
    need(0 < len(keys) <= MAX_ROWS and len(set(keys)) == len(keys), "all unique original states")
    need(len(set(native_keys)) == len(native_keys) and set(native_keys) == set(keys),
         "exact complete original state set including zero-edge-only states")
    need(all(hashlib.sha256(key).hexdigest() == node["state_bits_sha256"] for key, node in zip(native_keys, nodes)),
         "native state word hashes")
    p = comparison["parity"]
    need(p["full_state_set_equal"] is True and p["raw_logits"]["bit_equal"] is True
         and p["raw_logits"]["compared_words"] == 4 * len(keys)
         and p["original_total_states"] == len(keys) and p["native_states"] == len(keys),
         "original complete raw4 equality")
    table = dict(zip(native_keys, nodes))
    raw = np.array([table[key]["raw_logits"] for key in keys], dtype="<f8", order="C")
    old_six = np.array([table[key]["network_scores"] for key in keys], dtype="<f8", order="C")
    need(raw.shape == (len(keys), 4) and raw.strides == (32, 8) and np.isfinite(raw).all()
         and old_six.shape == (len(keys), 6) and np.isfinite(old_six).all(), "complete finite retained arrays")
    need(old_six[:, 0].tobytes() == bytes(8 * len(keys)) and
         np.ascontiguousarray(old_six[:, 1:4]).tobytes() == np.ascontiguousarray(raw[:, :3]).tobytes(),
         "old native STOP and unchanged Q words")
    return raw, old_six, keys


def admitted_cases(np, original_root, archive_path, commitments, state_bytes, work, budget):
    """Finish every byte/state gate before the caller starts any exp vector."""
    retained, records, member_pins = original_archive(archive_path, commitments, work, budget)
    graphs = original_graphs(original_root, commitments["original_protocol"], work, budget)
    answer = []
    for graph_case, record in zip(graphs, records):
        budget()
        fit = graph_case["fit"]
        need(record["fit"] == fit, "same fixed fit")
        raw, old_six, keys = ordered_case(np, graph_case["graph"],
            retained[str(fit) + "/NATIVE.json"], record, state_bytes)
        answer.append(dict(fit=fit, raw=raw, old_six=old_six, keys=keys,
            baseline_sha256=record["score_sha256"], bank_sha256=record["bank_score_sha256"],
            original_comparison=record, graph_pin=graph_case["graph_pin"],
            selected=graph_case["selected"],
            native_member=member_pins[str(fit) + "/NATIVE.json"],
            comparison_member=member_pins[str(fit) + "/COMPARISON.json"]))
    need(len(answer) == 5 and sum(len(case["keys"]) for case in answer) == EXPECTED_ROWS,
         "all five original graphs and2157 rows; no subset replacement")
    budget()
    return answer
