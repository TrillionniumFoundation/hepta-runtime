import os
for variable in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[variable] = "1"
import argparse
from fractions import Fraction
import gzip
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys
import time
import zipfile
from codec import LABELS, PARAMETER_PINS, canonical, pin

def main(options):
    started = time.process_time()
    import numpy as np
    assert np.__version__ == "2.3.5"
    sources = {}
    def read(path, expected):
        raw = path.read_bytes()
        actual = pin(raw)
        assert actual["sha256"] == (expected if isinstance(expected, str) else expected["sha256"])
        if isinstance(expected, dict): assert actual["bytes"] == expected["bytes"]
        sources[str(path)] = actual
        return raw
    def document(path, expected):
        raw = read(path, expected)
        return json.loads(gzip.decompress(raw) if path.suffix == ".gz" else raw)
    protocol = document(options.science / "PROTOCOL.json", "d4614bd44dfef980d168f26dac99e2c5ce0b63cf0618ff9917ff99ce12e20cbe")
    dataset = document(Path(protocol["dataset_root"]) / "DATASET.json", protocol["dataset"])
    bundle = document(options.bundle, "12647d1b556c845ce57a7b2710814acff9bb111779b019191585c8cdda717546")
    first = dataset["cases"][0]
    assert first["name"] == "development_000" and bundle["complete_first_world"] is True and len(bundle["rows"]) == 396
    assert bundle["sources"]["cached_H49"] == first["features"]
    world = document(Path(protocol["dataset_root"]) / first["world"]["file"], first["world"])
    hidden = np.load(io.BytesIO(read(Path(protocol["dataset_root"]) / first["features"]["file"], first["features"])), allow_pickle=False)
    for name in ("prepare_teacher.py", "risk_graph.py", "risk_summary.py", "policy.py"):
        read(options.science / name, protocol["source_files"][name])
    read(options.science.parent / "io_tools.py", protocol["shared_files"]["io_tools.py"])
    sys.path[:0] = [str(options.science), str(options.science.parent)]
    specification = importlib.util.spec_from_file_location("affine_frozen_features", options.science / "prepare_teacher.py")
    teacher = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(teacher)
    keys = [(row["state"], Fraction(row["fee"])) for row in bundle["rows"]]
    physical, features = teacher.feature_rows(np, hidden, world, keys, Fraction(bundle["eta"]))
    assert features.shape == (396, 53)
    parents, shape = [], bytearray()
    for ordinal, row in enumerate(bundle["rows"]):
        assert row["source_index"] == ordinal and physical[ordinal] == row["state"]
        assert row["tick"] == world["states"][row["state"]]["tick"]
        assert row["mask"] == sum(1 << action for action, enabled in enumerate(world["masks"][row["state"]]) if enabled)
        parent = list(map(float, map(Fraction, row["parent_decoder_score_rationals"])))
        assert all(Fraction.from_float(value) == Fraction(exact) for value, exact in zip(parent, row["parent_decoder_score_rationals"], strict=True))
        parents.extend(parent)
        shape.extend((row["tick"], row["mask"]))
    manifest = document(options.rays / "FROZEN_PARAMETERS.private.json", "346a8ea6b4c3bad3c1a04b090e6f71eb00c1e0b0931aadace478f23aceb4e900")
    parameter_bytes = {LABELS[0]: read(options.rays / (LABELS[0] + ".f64le"), PARAMETER_PINS[LABELS[0]])}
    assert manifest["candidates"][LABELS[0]]["parameters"] == pin(parameter_bytes[LABELS[0]])
    archive = zipfile.ZipFile(io.BytesIO(read(options.fit, "89222a8786150149a470e5462ef78d1073bd69056d704f96e7360a0acc2bc0f5")))
    for label in LABELS[1:]:
        parameter_bytes[label] = archive.read(label + ".f64le")
        assert pin(parameter_bytes[label])["sha256"] == PARAMETER_PINS[label]
    archive.close()
    ray_actions = document(options.ray_actions, "b7cbce89a547ac6cfd0be59f3781f6a8e72a470d6cae2b51728352420051e018")
    original_actions = document(options.original_actions, "e4c2c476ee4e5f72972203206b2db860b1c8ce2e53438ef58478b424c037c12b")
    assert ray_actions[LABELS[2]] == original_actions[LABELS[2]]
    assert bytes.fromhex(ray_actions["zero159"]) == bytes(row["parent_decoder_action"] for row in bundle["rows"])
    options.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    entries = {}
    def save(name, raw):
        with (options.output / name).open("xb") as stream: stream.write(raw)
        entries[name] = pin(raw)
    save("features.f64le", features.astype("<f8").tobytes())
    save("parents.f64le", struct.pack("<2376d", *parents))
    save("shapes.bin", bytes(shape))
    for ordinal, label in enumerate(LABELS):
        save("candidate_%d.f64le" % ordinal, parameter_bytes[label])
        actions = bytes.fromhex((ray_actions if ordinal == 0 else original_actions)[label])
        assert len(actions) == 396
        save("actions_%d.bin" % ordinal, actions)
    report = dict(schema="affine159.frozen-inputs.v1", rows=396, labels=list(LABELS), files=entries, sources=sources,
                  feature_source="unchanged original feature_rows from cached H49 and saved metadata; no encoder or candidate dot",
                  parent_scores="original pinned F64 analytic-terminal decoder scores", candidate_dot_calls=0, new_worlds=0,
                  production_adoption=False, CPU_seconds=time.process_time() - started)
    with (options.output / "INPUTS.private.json").open("xb") as stream: stream.write(canonical(report))
    print(json.dumps(dict(completed=True,rows=396,candidates=3,CPU_seconds=report["CPU_seconds"],manifest=pin(canonical(report)))))

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for argument in ("science", "bundle", "rays", "fit", "ray-actions", "original-actions", "output"):
        parser.add_argument("--" + argument, type=Path, required=True)
    main(parser.parse_args())
