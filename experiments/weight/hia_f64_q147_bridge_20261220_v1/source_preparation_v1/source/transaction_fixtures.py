"""Two fixed synthetic gzip/head artifacts for functional transport tests only."""
import copy
import gzip
import struct
from f64_layout import *
from f64_codec import canonical, digest, word_bytes

def artifacts_once():
    source_words = [0] * HEAD_WORDS
    source_words[0], source_words[48], source_words[146] = ONE + 1, SIGN, SIGN | ONE
    source_words[147], source_words[195] = ONE + 7, SIGN
    edits = ((0, source_words[0], ONE + 2), (48, source_words[48], 1),
             (146, source_words[146], ONE + 1))
    target_words = list(source_words)
    for index, _before, after in edits:
        target_words[index] = after
    def artifact(values, timestamp):
        def scalar(word):
            return struct.unpack("<d", struct.pack("<Q", word))[0]
        # The body is an inert literal marker. It is never evaluated as a model.
        model = {"synthetic_transport_fixture_only": True, "network": {
            "w1": [[0.25]], "b1": [0.0],
            "w2": [[scalar(x) for x in values[j * 49:j * 49 + 48]] for j in range(4)],
            "b2": [scalar(values[j * 49 + 48]) for j in range(4)]},
            "non_Q_literal_marker": {"keep": ["original", -0.0, 17]}}
        return gzip.compress(canonical(model), mtime=timestamp)
    source_gzip = artifact(source_words, 123)
    target_gzip = artifact(target_words, 456)
    identities = {key: digest(("fixture:patch:" + key).encode()) for key in PATCH_BINDINGS}
    identities.update(source_gzip=digest(source_gzip), target_gzip=digest(target_gzip),
                      source_head=digest(word_bytes(source_words)), target_head=digest(word_bytes(target_words)),
                      original_parent_gzip=digest(source_gzip))
    return {"source_words": tuple(source_words), "target_words": tuple(target_words), "edits": edits,
            "source_gzip": source_gzip, "target_gzip": target_gzip, "identities": identities,
            "source_generation": 11, "squared_step_numerator": 5, "squared_step_denominator": 1,
            "synthetic_gzip_artifacts_serialized": 2, "model_forward_calls": 0}
