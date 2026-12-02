# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Public literal fixtures only. No original array, model or numeric exp reference."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import struct
import zipfile
import state_compare as S

FITS = (11, 23, 37, 53, 71)
COUNTS = (431, 431, 431, 432, 432)
OLD_DIFFERENCES = (8, 18, 28, 14, 6)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def state(index):
    return dict(tick=index % 7, budget=3, pending=None, broken=False, last_symbol=-1,
                last_reliability=0., history=[], elapsed=0., charges=index / 1024.,
                terminal=False, submitted=None)


def literal_raw(fit, index):
    # ±0 belief logits have exp=1 and belief=1/2 exactly, independent of a libm oracle.
    return [-0.0 if index % 2 else 0.0, ((fit + index) % 97 - 48) / 16.,
            2.0 ** -1022 if index % 3 else -2.0 ** -1022, -0.0 if index % 2 else 0.0]


def make(root, *, corrupt_tail=False, duplicate_last_state=False):
    root = Path(root)
    root.mkdir(mode=0o700, exist_ok=False)
    source = root / "original"
    source.mkdir(mode=0o700)
    bodies, records, fits = {}, [], {}
    for fit, count, different in zip(FITS, COUNTS, OLD_DIFFERENCES):
        states = [state(index) for index in range(count)]
        keys = [S.state_bytes(value) for value in states]
        raw = [literal_raw(fit, index) for index in range(count)]
        reference_six = [[0., *row[:3], 0., 0.] for row in raw]
        reference_bytes = b"".join(struct.pack("<6d", *row) for row in reference_six)
        reference_pin = hashlib.sha256(reference_bytes).hexdigest()
        nodes = []
        for index in reversed(range(count)):
            old = list(reference_six[index])
            if index < different // 2:
                old[4], old[5] = 2.0 ** -1074, -2.0 ** -1074
            nodes.append(dict(state=states[index], state_bits_sha256=hashlib.sha256(keys[index]).hexdigest(),
                              raw_logits=raw[index], network_scores=old))
        if duplicate_last_state and fit == FITS[-1]:
            nodes[-1]["state"] = nodes[-2]["state"]
            nodes[-1]["state_bits_sha256"] = nodes[-2]["state_bits_sha256"]
        native = canonical(dict(schema="hepta.renewal.private-fma-graph-probe.v1", graph=dict(nodes=nodes)))
        comparison = dict(fit=fit, gen_list_index=0, native_output_sha256=pin(native)["sha256"],
            score_sha256=reference_pin, bank_score_sha256=reference_pin,
            parity=dict(full_state_set_equal=True, original_total_states=count, native_states=count,
                        raw_logits=dict(bit_equal=True, compared_words=4*count),
                        six_scores=dict(bit_equal=False, mismatched_words=different)))
        bodies[str(fit) + "/NATIVE.json"] = native
        bodies[str(fit) + "/COMPARISON.json"] = canonical(comparison)
        records.append(comparison)
        order_sha = hashlib.sha256(b"".join(keys)).hexdigest()
        graph = canonical(dict(states=states, state_order_sha256=order_sha))
        compressed = gzip.compress(graph, mtime=0)
        relative = "graphs/fit_" + str(fit) + "/world_public.json.gz"
        path = source / relative
        path.parent.mkdir(parents=True)
        path.write_bytes(compressed)
        selected = dict(graph=dict(path=relative, **pin(compressed)), state_order_sha256=order_sha,
                        world_index=0, row_start=0, row_end=count)
        fits[str(fit)] = dict(graphs=[selected] * 32)
    bodies["RESULT.json"] = canonical(dict(complete=True, cleanup_certain=True, records=records))
    # Original consumer authenticates every declared member, not just the selected eleven.
    for index in range(26):
        bodies["public_padding/" + str(index) + ".txt"] = ("public fixture " + str(index) + "\n").encode()
    manifest = canonical([dict(path=name, **pin(body)) for name, body in bodies.items()])
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, body in bodies.items():
            if corrupt_tail and name == "public_padding/25.txt":
                body += b"tampered after manifest"
            archive.writestr(name, body)
        archive.writestr("ARTIFACT_MEMBERS.json", manifest)
    archive_raw = buffer.getvalue()
    archive_path = root / "RETAINED_PUBLIC.zip"
    archive_path.write_bytes(archive_raw)
    protocol_raw = canonical(dict(fit_ids=list(FITS), fits=fits))
    (source / "ORIGINAL_PROTOCOL.json").write_bytes(protocol_raw)
    return source, archive_path, dict(archive=pin(archive_raw), manifest=pin(manifest),
        original_result=pin(bodies["RESULT.json"]), original_protocol=pin(protocol_raw))
