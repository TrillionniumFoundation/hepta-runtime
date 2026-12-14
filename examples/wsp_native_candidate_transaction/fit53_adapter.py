"""Read-only fit53 schema/physical-head adapter; it never writes a checkpoint."""
from dataclasses import dataclass
import gzip
import io
import json
import math
import struct
from api import sha

MAX_CONTAINER = 4 * 1024 * 1024
MAX_JSON = 16 * 1024 * 1024
HEAD_BYTES = 196 * 8

def canonical_model(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate checkpoint JSON key")
        result[key] = value
    return result

def parse(raw):
    return json.loads(raw, object_pairs_hook=unique_object,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))

def head(model):
    if (model.get("schema") != "joint-policy-v1"
            or model.get("public_dimensions") != 43
            or model.get("head_dimensions") != [85,48,4]):
        raise ValueError("fixed fit53 schema differs")
    w, b = model["network"]["w2"], model["network"]["b2"]
    if not isinstance(w, list) or not isinstance(b, list) or len(w) != 4 or len(b) != 4:
        raise ValueError("four physical affine heads required")
    if any(not isinstance(row, list) or len(row) != 48 for row in w):
        raise ValueError("48 weights and one bias per head required")
    values = [x for row, bias in zip(w,b,strict=True) for x in [*row,bias]]
    if any(type(x) not in (float,int) or not math.isfinite(x) for x in values):
        raise ValueError("finite numerical binary64 head required")
    return struct.pack("<196d", *values)

def rebuild(canonical_parent, payload):
    if not isinstance(payload, bytes) or len(payload) != HEAD_BYTES:
        raise ValueError("exact 196-word head required")
    values = struct.unpack("<196d", payload)
    if any(not math.isfinite(x) for x in values):
        raise ValueError("nonfinite proposed head")
    model = parse(canonical_parent)
    for row in range(4):
        model["network"]["w2"][row] = list(values[row*49:row*49+48])
        model["network"]["b2"][row] = values[row*49+48]
    return canonical_model(model)

@dataclass(frozen=True)
class Snapshot:
    artifact: bytes
    canonical: bytes
    payload: bytes
    container: str

    @property
    def triplet(self):
        return (sha(self.artifact), sha(self.canonical), sha(self.payload))

    @classmethod
    def read(cls, artifact, container):
        if not isinstance(artifact, bytes) or len(artifact) > MAX_CONTAINER:
            raise ValueError("bounded immutable checkpoint container required")
        if container == "gzip":
            with gzip.GzipFile(fileobj=io.BytesIO(artifact)) as stream:
                raw = stream.read(MAX_JSON+1)
        elif container == "json":
            raw = artifact
        else:
            raise ValueError("explicit gzip or JSON container required")
        if len(raw) > MAX_JSON:
            raise ValueError("checkpoint JSON bound exceeded")
        model = parse(raw)
        canonical = canonical_model(model)
        return cls(artifact, canonical, head(model), container)

@dataclass(frozen=True)
class EditPlan:
    document: bytes
    support_document: bytes
    forward: bytes
    inverse: bytes
    target: Snapshot

    @property
    def identity(self):
        return sha(self.document)

def plan(parent, target, allowed_indices):
    if not isinstance(allowed_indices, tuple) or not allowed_indices:
        raise ValueError("predeclared nonempty support tuple required")
    if (any(type(x) is not int or not 0 <= x < 196 for x in allowed_indices)
            or tuple(sorted(set(allowed_indices))) != allowed_indices):
        raise ValueError("strictly increasing physical head support required")
    if rebuild(parent.canonical, target.payload) != target.canonical:
        raise ValueError("target changes schema/parameters outside the physical head")
    old = struct.unpack("<196Q", parent.payload)
    new = struct.unpack("<196Q", target.payload)
    records = [(i,x,y) for i,(x,y) in enumerate(zip(old,new,strict=True)) if x != y]
    if not records or any(i not in allowed_indices for i,_,_ in records):
        raise ValueError("empty edit or target outside predeclared support")
    forward = b"".join(struct.pack("<QQQ",*row) for row in records)
    inverse = b"".join(struct.pack("<QQQ",i,y,x) for i,x,y in records)
    support = canonical_model({"schema":"fit53-physical-head-support-v1",
        "word_dtype":"binary64-little-endian", "head_words":196,
        "indices":list(allowed_indices)})
    document = canonical_model({
        "schema":"wsp-offline-native-edit-plan-v1",
        "parent":list(parent.triplet), "candidate":list(target.triplet),
        "support_sha256":sha(support), "forward_patch_sha256":sha(forward),
        "inverse_patch_sha256":sha(inverse), "changed_words":len(records),
        "container_action":"reuse exact retained target only after native payload and full canonical match",
        "production_adoption":False,
    })
    return EditPlan(document,support,forward,inverse,target)

def materialize_retained(parent, edit_plan, native_payload):
    """Reuse a retained container only after native bytes and full canonical agree."""
    target = edit_plan.target
    if native_payload != target.payload:
        raise ValueError("native payload differs from planned target")
    if rebuild(parent.canonical,native_payload) != target.canonical:
        raise ValueError("native head does not reconstruct complete planned model")
    return target

def restored_parent(parent, inverse_payload, fresh_original_artifact):
    if inverse_payload != parent.payload:
        raise ValueError("inverse failed exact 196-word restoration")
    if rebuild(parent.canonical,inverse_payload) != parent.canonical:
        raise ValueError("inverse failed complete canonical restoration")
    fresh = Snapshot.read(fresh_original_artifact,parent.container)
    if fresh.artifact != parent.artifact or fresh.triplet != parent.triplet:
        raise ValueError("original immutable parent container changed")
    return fresh
