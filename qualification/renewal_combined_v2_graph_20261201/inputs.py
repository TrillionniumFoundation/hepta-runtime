# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Whole-byte source/reference admission. No NumPy, model evaluation or DP."""
import hashlib
import io
import json
import math
import os
from pathlib import Path
import stat
import struct
import zipfile
import zlib

FITS = (11, 23, 37, 53, 71)
ROWS = (437, 324, 817, 306, 273)
WORLDS = (62, 50, 16, 48, 59)
OLD_DIFFERENCES = (8, 18, 28, 14, 6)
PROFILE = "hepta.renewal.complete-fixed-b-source-graph.fused-tanh-exp235.v2"


def need(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def bump(work, key, amount=1):
    work[key] = work.get(key, 0) + amount


def decode(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out, "duplicate JSON key")
            out[key] = value
        return out
    def invalid(_):
        raise ValueError("nonfinite JSON constant")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def read(path, expected, cap, work):
    path = Path(path)
    need(path.is_absolute() and not any(p.is_symlink() for p in (path, *path.parents)),
         "absolute source without symlink components")
    bump(work, "source_reads_attempted")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= cap, "bounded regular source")
        raw = stream.read(cap + 1)
        bump(work, "source_bytes_read", len(raw))
        after = os.fstat(stream.fileno())
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    need(len(raw) == before.st_size and identity(before) == identity(after), "stable complete source")
    need(expected is None or pin(raw) == expected, "whole source pin")
    bump(work, "source_reads_completed")
    return raw


def relative(root, name):
    path = Path(name)
    need(not path.is_absolute() and path.parts and all(p not in (".", "..") for p in path.parts),
         "fixed relative source")
    return Path(root) / path


def inflate(raw, cap, work):
    bump(work, "gzip_decodes_attempted")
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    body = inflater.decompress(raw, cap + 1)
    need(len(body) <= cap and inflater.eof and not inflater.unconsumed_tail and not inflater.unused_data,
         "one complete bounded gzip stream")
    bump(work, "gzip_bytes_decoded", len(body))
    bump(work, "gzip_decodes_completed")
    return body


def words(values):
    need(type(values) is list and all(type(x) in (int, float) and math.isfinite(x) for x in values),
         "finite original F64 values")
    return b"".join(struct.pack("<d", x) for x in values)


def finite_bytes(raw, count):
    need(type(raw) is bytes and len(raw) == 8 * count, "complete F64 byte extent")
    need(all(math.isfinite(x[0]) for x in struct.iter_unpack("<d", raw)), "finite stored F64 words")


def archive(path, expected, manifest_pin, total_members, selected, work, budget, first_manifest):
    """Validate every member even when only selected records are retained in RAM."""
    raw = read(path, expected, 4 << 20, work)
    retained = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos = z.infolist()
        names = [x.filename for x in infos]
        need(len(names) == total_members and len(set(names)) == total_members, "complete unique archive")
        need(all(not x.is_dir() and not x.flag_bits & 1 and x.file_size <= 32 << 20 for x in infos),
             "bounded unencrypted file members")
        need(sum(x.file_size for x in infos) <= 64 << 20, "complete expanded archive budget")
        for name in names:
            relative(Path("/"), name)
        manifest_raw = z.read("ARTIFACT_MEMBERS.json")
        need(pin(manifest_raw) == manifest_pin, "complete archive manifest pin")
        manifest = decode(manifest_raw)
        if first_manifest:
            need(type(manifest) is dict and set(manifest) == {"schema", "members"}
                 and type(manifest["members"]) is dict, "terminal complete member map")
            table = manifest["members"]
            need(names == ["ARTIFACT_MEMBERS.json"] + sorted(table), "terminal full order")
        else:
            need(type(manifest) is list and all(set(row) == {"path", "bytes", "sha256"} for row in manifest),
                 "FMA complete member list")
            table = {row["path"]: {k:row[k] for k in ("bytes", "sha256")} for row in manifest}
            need(len(table) == len(manifest) and names == [row["path"] for row in manifest] + ["ARTIFACT_MEMBERS.json"],
                 "FMA full order")
        need(set(selected) <= set(table), "all predefined retained references")
        for info in infos:
            budget()
            body = z.read(info)  # ZIP reader checks CRC for every complete member.
            bump(work, "archive_member_bytes_read", len(body))
            bump(work, "archive_members_checked")
            need(len(body) == info.file_size, "whole member byte count")
            if info.filename == "ARTIFACT_MEMBERS.json":
                need(body == manifest_raw, "same complete manifest")
            else:
                need(pin(body) == table[info.filename], "whole member SHA and byte count")
                if info.filename in selected:
                    retained[info.filename] = body
    return retained, table


def admit(config, commitments, state_bytes, work, budget):
    fma_names = {"RESULT.json"}
    terminal_names = {"attempt/RESULT.json", "attempt/native/NATIVE.bin"}
    for fit in FITS:
        fma_names.update(f"{fit}/{name}.json" for name in ("REQUEST", "NATIVE", "COMPARISON"))
        terminal_names.update(f"attempt/{fit}/{name}" for name in
            ("ADMISSION.json", "STATE_KEYS.json", "RAW4.f64", "six.bin", "six.json", "trace19.bin", "trace19.json"))
    fma, fma_table = archive(config["fma_archive"], commitments["fma_archive"], commitments["fma_manifest"],
                            38, fma_names, work, budget, False)
    terminal, terminal_table = archive(config["terminal_archive"], commitments["terminal_archive"],
        commitments["terminal_manifest"], 155, terminal_names, work, budget, True)
    need(pin(fma["RESULT.json"]) == commitments["fma_result"], "original FMA result")
    need(pin(terminal["attempt/RESULT.json"]) == commitments["terminal_result"], "PR260 complete result")
    old_result = decode(fma["RESULT.json"])
    result = decode(terminal["attempt/RESULT.json"])
    need(old_result.get("complete") is True and old_result.get("cleanup_certain") is True, "old FMA completed")
    need(all(result.get(k) is True for k in ("complete_diagnostic", "all_word_parity", "cleanup_certain", "source_and_numeric_gates")),
         "PR260 complete, source admitted, all words equal")
    need(result.get("native_child_launch_attempts") == 1 and result.get("native_process", {}).get("complete") is True,
         "PR260 one complete frame")
    owner = decode(read(config["terminal_owner_final"], commitments["terminal_owner_final"], 65536, work))
    external = decode(read(config["terminal_external_wait"], commitments["terminal_external_wait"], 65536, work))
    need(owner.get("complete_diagnostic_qualified") is True and owner.get("new_original2157_parity_qualified") is True
         and owner.get("archive") == commitments["terminal_archive"] and owner.get("result") == commitments["terminal_result"],
         "PR260 owned reference chain")
    need(external.get("reaped") is True and external.get("exit_code") == 0 and external.get("error") is None,
         "PR260 independent real exit")
    protocol_raw = read(relative(config["original_root"], "ORIGINAL_PROTOCOL.json"), commitments["original_protocol"], 1 << 20, work)
    original = decode(protocol_raw)
    need(original["fit_ids"] == list(FITS) and len(commitments["cases"]) == 5, "fixed original five parents")
    old_records, new_records = old_result["records"], result["comparisons"]
    need([r["fit"] for r in old_records] == list(FITS) and [r["fit"] for r in new_records] == list(FITS), "prior full fit orders")
    cases = []
    for ordinal, expected in enumerate(commitments["cases"]):
        budget()
        fit, rows = FITS[ordinal], ROWS[ordinal]
        need(expected["fit"] == fit and expected["rows"] == rows and expected["world_index"] == WORLDS[ordinal], "no reselected graph")
        source = original["fits"][str(fit)]
        selected = source["graphs"][0]
        need(len(source["graphs"]) == 32 and selected["world_index"] == WORLDS[ordinal], "original GEN ordinal0")
        need(selected["row_end"] - selected["row_start"] == rows and selected["state_order_sha256"] == expected["state_order_sha256"],
             "entire original declared graph slice")
        for name, declaration in (("model", source["model"]), ("graph", selected["graph"])):
            wanted = expected[name]
            need(declaration["path"] == wanted["path"] and declaration["sha256"] == wanted["sha256"]
                 and declaration["bytes"] == wanted["bytes"], "original whole compressed identity")
        model_raw = read(relative(config["original_root"], expected["model"]["path"]),
                         {k:expected["model"][k] for k in ("bytes", "sha256")}, 1 << 20, work)
        model_json = inflate(model_raw, 1 << 20, work)
        need(pin(model_json) == expected["decoded_model"], "original gzip and decoded identity")
        graph_raw = read(relative(config["original_root"], expected["graph"]["path"]),
                         {k:expected["graph"][k] for k in ("bytes", "sha256")}, 131072, work)
        graph = decode(inflate(graph_raw, 4 << 20, work))
        need(graph["state_order_sha256"] == expected["state_order_sha256"], "original entire state-order commitment")
        request = decode(fma[f"{fit}/REQUEST.json"])
        old = decode(fma[f"{fit}/NATIVE.json"])
        record = decode(fma[f"{fit}/COMPARISON.json"])
        need(record == old_records[ordinal] and record["gen_list_index"] == 0, "original comparison binding")
        need(record["parity"]["six_scores"]["mismatched_words"] == OLD_DIFFERENCES[ordinal], "old negative result preserved")
        need(all(record["parity"][name]["bit_equal"] is True for name in ("hidden", "raw_logits")), "old complete H and raw4 parity")
        need(record["parity"]["full_state_set_equal"] is True
             and record["parity"]["original_total_states"] == record["parity"]["native_states"] == rows
             and record["parity"]["hidden"]["compared_words"] == 49*rows
             and record["parity"]["raw_logits"]["compared_words"] == 4*rows,
             "old positive result covers every retained H/raw4 word")
        need(request["checkpoint_json"].encode() == model_json and request["expected_checkpoint_sha256"] == pin(model_json)["sha256"],
             "exact old source JSON, not regenerated model")
        public_raw = request["public_json"].encode()
        need(pin(public_raw) == expected["public_json"] and request["expected_public_sha256"] == pin(public_raw)["sha256"],
             "complete original public law JSON")
        need(canonical(decode(public_raw)) == canonical(graph["public"]), "original public law same complete object")
        need(old["schema"] == "hepta.renewal.private-fma-graph-probe.v1", "original FMA schema")
        old_graph = old["graph"]
        need(old_graph["identity"]["checkpoint_sha256"] == request["expected_checkpoint_sha256"]
             and old_graph["identity"]["public_sha256"] == request["expected_public_sha256"]
             and old_graph["identity"]["source_sha256"] == commitments["old_fma_graph_source_sha256"], "old graph source identity")
        keys = [state_bytes(s) for s in graph["states"]]
        old_keys = [state_bytes(n["state"]) for n in old_graph["nodes"]]
        need(len(keys) == rows and len(set(keys)) == rows and len(old_keys) == rows
             and len(set(old_keys)) == rows and set(keys) == set(old_keys), "complete state set, including all source states")
        need(all(hashlib.sha256(k).hexdigest() == n["state_bits_sha256"] for k,n in zip(old_keys,old_graph["nodes"])),
             "old complete state word hashes")
        ordered_keys = decode(terminal[f"attempt/{fit}/STATE_KEYS.json"])
        need(ordered_keys == [k.hex() for k in keys], "PR260 row order is original complete state order")
        raw = terminal[f"attempt/{fit}/RAW4.f64"]
        six = terminal[f"attempt/{fit}/six.bin"]
        trace = terminal[f"attempt/{fit}/trace19.bin"]
        for name, body, columns in (("six",six,6),("trace19",trace,19)):
            meta = decode(terminal[f"attempt/{fit}/{name}.json"])
            need(meta == dict(pin(body), shape=[rows,columns], strides=[8*columns,8], dtype="<f8"), "full reference array metadata")
            finite_bytes(body, rows*columns)
        finite_bytes(raw, rows*4)
        table = dict(zip(old_keys, old_graph["nodes"]))
        copied_raw = b"".join(words(table[key]["raw_logits"]) for key in keys)
        need(copied_raw == raw, "PR260 raw4 is entire original FMA head output")
        need(b"".join(trace[i*152:i*152+32] for i in range(rows)) == raw
             and b"".join(trace[i*152+104:(i+1)*152] for i in range(rows)) == six,
             "trace19 first4 and last6 exact byte projection")
        need(pin(six)["sha256"] == record["score_sha256"] == record["bank_score_sha256"], "old Python and Bank six-byte anchor")
        admission = decode(terminal[f"attempt/{fit}/ADMISSION.json"])
        need(admission["original_comparison"] == record and admission["graph_pin"] == pin(graph_raw)
             and admission["selected"] == selected, "PR260 fixed input admission")
        need(new_records[ordinal]["all_stage_words_equal"] is True and new_records[ordinal]["six_words_equal"] is True,
             "PR260 original full stage gate")
        need(pin(trace) == expected["trace19"] and pin(six) == expected["reference_six"]
             and pin(raw) == expected["reference_raw4"], "frozen reference byte pins")
        for name in ("REQUEST", "NATIVE", "COMPARISON"):
            need(fma_table[f"{fit}/{name}.json"] == expected["fma_members"][name], "all original FMA member commitments")
        bump(work, "reference_cases_authenticated")
        bump(work, "reference_hidden_words_retained", rows*49)
        bump(work, "reference_raw4_words_retained", rows*4)
        bump(work, "reference_six_words_retained", rows*6)
        cases.append(dict(fit=fit, rows=rows, world_index=WORLDS[ordinal], keys=keys, graph=graph,
            old_graph=old_graph, expected=expected, reference_raw4=raw, reference_six=six,
            reference_trace19=trace, params=dict(profile=PROFILE, checkpoint_json=model_json.decode(),
                expected_checkpoint_sha256=request["expected_checkpoint_sha256"],
                public_json=request["public_json"], expected_public_sha256=request["expected_public_sha256"])))
    budget()
    need(len(cases) == 5 and sum(c["rows"] for c in cases) == 2157, "complete all-five barrier")
    prior_frame = terminal["attempt/native/NATIVE.bin"]
    need(len(prior_frame) == 20 + 2157*152, "complete PR260 native trace frame")
    magic, count, before, after = struct.unpack("<8sIII", prior_frame[:20])
    need(magic == b"RXF235O1" and count == 2157 and (before | after) & 0xe040 == 0
         and before & 0x1f80 == after & 0x1f80 == 0x1f80,
         "PR260 frame header and admitted modes")
    need(prior_frame[20:] == b"".join(c["reference_trace19"] for c in cases),
         "every saved Python trace word equals the previously retained native frame")
    return cases
