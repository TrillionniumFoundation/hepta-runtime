"""Complete immutable Actor artifacts; version identity is separate from epoch."""
from pathlib import Path
import copy
import struct
from installed_profile import canonical, checked, decode, need, read_regular, sha, write_once


class ModelStore:
    def __init__(self, root, profile):
        self.root = Path(root) / "versions"
        self.profile = profile
        self.codec = profile.core["f64_codec"]

    def describe(self, raw):
        model = self.codec.read_model(raw, sha(raw))
        network = model["network"]
        need(type(network["w1"]) is list and len(network["w1"]) == 48, "full Actor w1 rows")
        need(type(network["b1"]) is list and len(network["b1"]) == 48, "full Actor b1")
        body = []
        for row in network["w1"]:
            need(type(row) is list and len(row) == 85, "full Actor w1 columns")
            body.extend(self.codec.number_word(x) for x in row)
        body.extend(self.codec.number_word(x) for x in network["b1"])
        head = self.codec.word_bytes(self.codec.extract_head(model))
        non_q = copy.deepcopy(model)
        for index in range(3):
            non_q["network"]["w2"][index] = [0.0] * 48
            non_q["network"]["b2"][index] = 0.0
        layout = {"w1": [48, 85], "b1": [48], "w2": [4, 48], "b2": [4],
                  "dtype": "represented-F64-little-endian",
                  "head_order": "each row48 followed by bias, four rows",
                  "head_words": 196, "Q_words": 147, "Belief_words": 49,
                  "all_parameters": 4324}
        manifest = {"schema": "hepta.research-full-actor-model.v1",
                    "gzip_sha256": sha(raw), "gzip_bytes": len(raw),
                    "head_sha256": sha(head), "head_bytes": len(head),
                    "body_f64_sha256": sha(b"".join(struct.pack("<Q", x) for x in body)),
                    "non_Q_literal_sha256": sha(canonical(non_q)),
                    "layout": layout, "layout_sha256": sha(canonical(layout)),
                    "actor_identity": self.profile.actor_identity,
                    "expected_numeric_profile_sha256": self.profile.spec["numeric_profile"]["sha256"],
                    "new_Actor_execution_claimed": False}
        return manifest, model, head

    def register_frozen_version(self, raw):
        manifest, model, head = self.describe(raw)
        identity = sha(canonical(manifest))
        folder = self.root / identity
        write_once(folder / "MODEL.json.gz", raw)
        write_once(folder / "HEAD.f64le", head)
        write_once(folder / "MANIFEST.json", canonical(manifest))
        self.read_version(identity)
        return identity

    def read_version(self, identity):
        need(type(identity) is str and len(identity) == 64 and all(x in "0123456789abcdef" for x in identity),
             "immutable version id")
        folder = self.root / identity
        saved_manifest = read_regular(folder / "MANIFEST.json")
        need(sha(saved_manifest) == identity, "immutable model manifest identity")
        manifest = decode(saved_manifest)
        raw = read_regular(folder / "MODEL.json.gz", 2 * 1024 * 1024)
        actual, model, head = self.describe(raw)
        need(canonical(actual) == saved_manifest, "complete model identity and layout")
        need(read_regular(folder / "HEAD.f64le") == head, "complete196 head readback")
        return {"version_id": identity, "manifest": manifest,
                "gzip": raw, "head": head, "model": model}

    def check_only_Q_changed(self, source, target):
        left, right = self.read_version(source), self.read_version(target)
        self.codec.check_only_Q_changed(left["model"], right["model"])
        need(left["manifest"]["non_Q_literal_sha256"] == right["manifest"]["non_Q_literal_sha256"],
             "full non-Q component binding")
        need(left["head"][147 * 8:] == right["head"][147 * 8:], "literal Belief49 bytes")
        return left, right
