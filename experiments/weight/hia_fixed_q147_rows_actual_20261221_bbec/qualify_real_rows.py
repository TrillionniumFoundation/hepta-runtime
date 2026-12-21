"""Bind the full saved 563a checkpoint and execute one native 319-state batch.

Reuse the original complete-byte provenance readers and stored inverse catalog.
No Actor, body, DP, inverse, projection or optimizer is evaluated here.
"""
import argparse
from collections import Counter
import copy
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import time
import traceback
import zipfile

from qualify_rows import need, sha, save_json, execute_case, Fenv

ALL147_SHA = "1fff3e652b01415cb1899a7d2d89a098f0c2885d74a8c3cee1de4ee45386f639"
PREPARATION_SHA = "d8913943e186b6b0d0d05bacc94db30ee2c13f40a4f7933b486960407cf2de1c"
ELF_SHA = "02ef2d7c2bb244361ff5d1ca060723ac2fe43a78d6cdd960c19e8c8dbea28739"


def verified_tree(root):
    manifest = json.loads((root / "ARCHIVE_MANIFEST.json").read_text())
    for pin in manifest["files"]:
        raw = (root / pin["path"]).read_bytes()
        need(len(raw) == pin["bytes"] and sha(raw) == pin["sha256"], "whole retained archive payload")
    return len(manifest["files"])


def main(args):
    start = time.perf_counter_ns()
    original = Path(args.all147).resolve()
    preparation = Path(args.inverse_preparation).resolve()
    source = Path(args.source).resolve()
    build = Path(args.build).resolve()
    out = Path(args.output).resolve()
    out.mkdir(parents=True, exist_ok=False)
    result = {"passed": False, "native_calls": 0, "new_inverse_calls": 0,
              "new_projection_calls": 0, "new_model_body_or_Actor_calls": 0,
              "new_candidate_or_training_calls": 0}
    try:
        archive = preparation / "inputs/003_Hepta_All147_Local_Actual_Full_Originals_20261221.private.zip"
        need(sha(archive.read_bytes()) == ALL147_SHA, "exact full all147 archive")
        with zipfile.ZipFile(archive) as saved:
            need(saved.testzip() is None, "all original ZIP CRCs")
            for name in saved.namelist():
                need((original / name).read_bytes() == saved.read(name), "all169 exact original members")
        result["all147_verified_payloads"] = verified_tree(original)
        result["inverse_preparation_verified_payloads"] = verified_tree(preparation)
        numeric_sources = original / "preparation/source"
        inverse_sources = preparation / "preparation/source"
        # Original readers enforce private single-link inputs. These are our
        # newly extracted copies, never the user's training files.
        for path in (original / "preparation/inputs59").iterdir():
            path.chmod(0o600)
        sys.path[:0] = [str(numeric_sources), str(inverse_sources), str(source / "source")]
        from provenance_binding import bind_producer_and_family
        from catalog_binding import bind_qualified_safe_sets
        from outer_binding import bind_outer
        from exact_input_words import prepare_words
        from exact_rounding import Arithmetic
        from io_support import parse_unique, bounded_gzip, typed_canonical
        from saved_inverse_adapter import (bind_inverse_dataset, extract_complete_catalog,
                                           read_caches, lift_f32)
        from retained_inputs_binding import inspect_controller
        from row_codec import make_wire
        from row_layout import (OUTPUT_MAGIC, VERSION, STATE_OUTPUT, OUTPUT_HEADER,
                                PRODUCTS_OFFSET, PREFIXES_OFFSET, BIAS_OFFSET,
                                output_row_offset, output_state_offset, output_size)
        from connect_saved_inverse import connect_saved_inverse
        p = json.loads((original / "preparation/PROTOCOL_FROZEN.json").read_text())
        view = json.loads((original / "preparation/references/LEGACY_59_INPUT_PROTOCOL_ORIGINAL.json").read_text())
        need(len(view["inputs"]) == len(p["inputs"]) == 59, "original complete59 roles")
        for role, pin in p["inputs"].items():
            paths = tuple((original / "preparation/inputs59").glob(role + "__*"))
            need(len(paths) == 1, "one immutable input for role " + role)
            need(pin["sha256"] == view["inputs"][role]["sha256"] and
                 pin["bytes"] == view["inputs"][role]["bytes"], "unchanged role bytes")
            view["inputs"][role] = dict(pin, path=str(paths[0]))
        counts = Counter()
        blobs, case_identity, producer = bind_producer_and_family(view, counts)
        inner, masks, inner_binding = bind_qualified_safe_sets(view, blobs, counts)
        outer, outer_binding = bind_outer(view, blobs, inner, masks, counts)
        arithmetic = Arithmetic(294, lambda: None)
        rows, _, source_numbers = prepare_words(blobs, masks, arithmetic, counts)
        need(len(rows) == 319 and counts["data_files_pinned"] == 59, "all real rows and original inputs")
        retained_protocol = json.loads((preparation / "preparation/PROTOCOL_FROZEN.json").read_text())

        def original_pin(pin):
            suffix = pin["path"].split("/original/", 1)[1]
            data = (original / suffix).read_bytes()
            need(len(data) == pin["bytes"] and sha(data) == pin["sha256"], "same original retained pin")
            return data

        raw_roles = {role: original_pin(pin) for role, pin in retained_protocol["data_pins"].items()}
        controller_raw = {role: original_pin(pin) for role, pin in retained_protocol["upstream_controller_pins"].items()}
        for pin in retained_protocol["upstream_physical_pins"].values():
            original_pin(pin)
        controller = inspect_controller(controller_raw, retained_protocol["data_pins"],
                                        retained_protocol["upstream_physical_pins"])
        dataset = bind_inverse_dataset(raw_roles, retained_protocol["data_pins"])
        calls, _, call_summary = extract_complete_catalog(dataset)
        parent_f32 = struct.pack("<147I", *dataset.geometry.parent_words)
        need(parent_f32 == blobs["family_base_q147_f32"], "stored parent head belongs to complete563a checkpoint")
        parent_q = tuple(lift_f32(w) for w in dataset.geometry.parent_words)
        biases = tuple(parent_q[49 * r + 48] for r in range(3))
        baseline = parse_unique(bounded_gzip(blobs["family_base_checkpoint"]), preserve_all_number_lexemes=True)
        non_q = copy.deepcopy(baseline)
        non_q["network"]["w2"] = non_q["network"]["w2"][3:]
        non_q["network"]["b2"] = non_q["network"]["b2"][3:]
        commitments = (hashlib.sha256(Path(__file__).read_bytes()).digest(),
                       bytes.fromhex(sha(blobs["family_base_checkpoint"])),
                       hashlib.sha256(typed_canonical(non_q)).digest(),
                       hashlib.sha256(blobs["H48"] + blobs["forward50"] + blobs["world_gzip"]).digest(),
                       bytes.fromhex(sha((original / "preparation/PROTOCOL_FROZEN.json").read_bytes())))
        wire, trusted = make_wire(parent_q, rows, commitments=commitments)
        expected = bytearray(output_size(319))
        struct.pack_into("<8Q", expected, 0, OUTPUT_MAGIC, VERSION, 319, STATE_OUTPUT,
                         OUTPUT_HEADER, 0, 319, 1)
        saved_states = []
        for i in range(319):
            raw_state, expected_sha = dataset.state_bytes(i)
            need(sha(raw_state) == expected_sha, "all full saved state bytes")
            scores = struct.unpack_from("<6Q", raw_state, 64)
            h48 = struct.unpack_from("<48Q", raw_state, 112)
            hidden, fixed, mask = rows[i]
            need(h48 == hidden and fixed == (scores[0], scores[4], scores[5])
                 and raw_state[14] == mask, "saved state equals full original H/fixed/mask source")
            caches = read_caches(raw_state, dataset.geometry, mask)
            struct.pack_into("<8Q", expected, output_state_offset(i), i, mask, *scores)
            saved_rows = []
            for row, (legal, winner, present, _, cut, products, prefixes, _) in enumerate(caches):
                competitor = None if winner == 255 else winner
                strict = present and row + 1 > winner
                offset = output_row_offset(i, row)
                struct.pack_into("<8Q", expected, offset, row, row + 1,
                                 (1 << 64) - 1 if competitor is None else competitor,
                                 int(legal), int(present), cut, int(strict), 0)
                struct.pack_into("<48Q", expected, offset + PRODUCTS_OFFSET, *products)
                struct.pack_into("<49Q", expected, offset + PREFIXES_OFFSET, *prefixes)
                struct.pack_into("<Q", expected, offset + BIAS_OFFSET, biases[row])
                saved_rows.append(dict(row=row, target=row + 1, competitor=competitor,
                                       target_legal=legal, threshold=cut if present else None,
                                       products=products, prefixes=prefixes, bias=biases[row]))
            saved_states.append(dict(index=i, legal_mask=mask, scores=scores, rows=tuple(saved_rows)))
        result.update(parent_checkpoint_sha256=sha(blobs["family_base_checkpoint"]),
                      original_all147_archive_sha256=ALL147_SHA,
                      state_count=319, row_count=957, parameter_count=147,
                      all_parent_F32_words_lifted_exactly=True,
                      complete_original_producer_binding=producer,
                      saved_controller_binding=controller,
                      source_number_binding=source_numbers,
                      saved_inverse_catalog=call_summary,
                      original_reader_counts=dict(counts),
                      source_decimal_roundings=arithmetic.total,
                      source_multiply_add_reference_calls=0)
        save_json(out / "INPUT_BINDING.json", result)
        library = build / "fixed_q147_rows.so"
        need(sha(library.read_bytes()) == ELF_SHA and
             json.loads((build / "RESULT.json").read_text())["passed"] is True,
             "same already-qualified constructor ELF")
        handle = ctypes.CDLL(str(library), mode=os.RTLD_NOW | os.RTLD_LOCAL)
        fn = handle.hia_fixed_q147_rows_v1
        fn.argtypes, fn.restype = [ctypes.c_void_p, ctypes.c_uint64] * 3, ctypes.c_uint64
        case = dict(name="original563a_all319", wire=wire, trusted=trusted,
                    out_bytes=len(expected), literal_output_words=())
        record, actual = execute_case(fn, case, 0, bytes(expected), out, 0, Fenv())
        result["native_calls"] = 1
        result["native_result"] = record
        returned_calls, connection = connect_saved_inverse(actual, trusted, tuple(saved_states), calls)
        need(returned_calls is calls, "unchanged exact original18117 request tuple")
        result["inverse_chain_connection"] = connection
        result["source_defined_native_multiply_count"] = 319 * 3 * 48
        result["source_defined_native_add_count"] = 319 * 3 * 49
        result["new_build_or_compiler_calls"] = 0
        result["actual_BLAS_or_NDU_quality_claimed"] = False
        result["passed"] = True
    except BaseException as error:
        result["error"] = {"type": type(error).__name__, "message": str(error),
                           "traceback": traceback.format_exc()}
        raise
    finally:
        result["wall_ns"] = time.perf_counter_ns() - start
        save_json(out / "RESULT.json", result)
        print(json.dumps(result))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("all147", "inverse-preparation", "source", "build", "output"):
        parser.add_argument("--" + name, required=True)
    main(parser.parse_args())
