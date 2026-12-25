# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact scalar zero-noise NDU path, independent integer oracle and wire.

This is an owner adapter to the semantics of hepta-ndu/recursive.rs, not a
general stochastic FBSDE solver. SHA-256 binds bytes; it grants no authority.
"""
from hashlib import sha256
import json
import struct

Q = 1 << 32
I64_MIN, I64_MAX = -(1 << 63), (1 << 63) - 1
MAX_EVENTS = 512
HEADER, ROW, OUT_HEADER = 320, 96, 288
MAGIC_IN = int.from_bytes(b"NDURQIN1", "little")
MAGIC_OUT = int.from_bytes(b"NDURQOU1", "little")
PROFILE = "hepta.hia.recursive-utility.scalar.zero-noise.q32.v1"
PROFILE_SHA = sha256(PROFILE.encode("ascii")).hexdigest()
CONTEXT = ("objective_digest", "episode_digest", "coefficient_digest",
           "units_digest", "terminal_outcome_digest")
EVIDENCE_DOMAIN = b"hepta.ndu.recursive-utility.scalar.q32.v1"
PATH_KEYS = set(CONTEXT) | {"terminal_q32", "lower_q32", "upper_q32", "events"}
EVENT_KEYS = {"sequence", "event_digest", "preference_digest", "instant_q32", "discount_q32"}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def digest(value):
    return sha256(canonical(value)).hexdigest()


def require_sha(value, *, nonzero=True):
    if (type(value) is not str or len(value) != 64
            or any(c not in "0123456789abcdef" for c in value)
            or (nonzero and value == "0" * 64)):
        raise ValueError("nonzero lowercase SHA-256 required")
    return bytes.fromhex(value)


def integer(value, lower=I64_MIN, upper=I64_MAX):
    if type(value) is not int or not lower <= value <= upper:
        raise ValueError("integer outside the admitted numeric profile")
    return value


def validate_path(path):
    if type(path) is not dict or set(path) != PATH_KEYS or type(path["events"]) is not list:
        raise ValueError("exact recursive path schema required")
    events = path["events"]
    integer(len(events), 1, MAX_EVENTS)
    lo, hi, terminal = (integer(path[k]) for k in ("lower_q32", "upper_q32", "terminal_q32"))
    if not lo < hi or not lo <= terminal <= hi:
        raise ValueError("invalid bounds or terminal")
    for key in CONTEXT:
        require_sha(path[key])
    seen = set()
    for i, event in enumerate(events):
        if type(event) is not dict or set(event) != EVENT_KEYS:
            raise ValueError("exact recursive event schema required")
        if integer(event["sequence"], 1, MAX_EVENTS) != i + 1:
            raise ValueError("sequence must be consecutive from one")
        require_sha(event["event_digest"])
        require_sha(event["preference_digest"])
        if event["event_digest"] in seen:
            raise ValueError("duplicate event digest")
        seen.add(event["event_digest"])
        integer(event["discount_q32"], 0, Q)
        integer(event["instant_q32"], lo, hi)
    return path


def evaluate(path):
    """Independent unbounded-integer form of Rust i128 multiply/add/clip."""
    validate_path(path)
    values = [0] * len(path["events"]) + [path["terminal_q32"]]
    projections = 0
    for i in range(len(path["events"]) - 1, -1, -1):
        event = path["events"][i]
        product = event["discount_q32"] * values[i + 1]
        quotient, remainder = divmod(abs(product), Q)
        if 2 * remainder > Q or (2 * remainder == Q and quotient % 2):
            quotient += 1
        continuation = -quotient if product < 0 else quotient
        raw = event["instant_q32"] + continuation
        values[i] = min(path["upper_q32"], max(path["lower_q32"], raw))
        projections += values[i] != raw
    return {"values_q32": values, "projection_count": projections,
            "evidence_digest": evidence_digest(path, values, projections),
            "authority": "DENY_ALL"}


def evidence_digest(path, values, projections):
    """The original Rust receipt byte stream, including all input/output words."""
    validate_path(path)
    if type(values) is not list or len(values) != len(path["events"]) + 1:
        raise ValueError("one value per time including terminal required")
    integer(projections, 0, len(path["events"]))
    body = bytearray(EVIDENCE_DOMAIN)
    for key in CONTEXT:
        body.extend(require_sha(path[key]))
    body.extend(struct.pack(">qqqQ", path["terminal_q32"], path["lower_q32"],
                            path["upper_q32"], len(path["events"])))
    for event in path["events"]:
        body.extend(struct.pack(">Q", event["sequence"]))
        body.extend(require_sha(event["event_digest"]))
        body.extend(require_sha(event["preference_digest"]))
        body.extend(struct.pack(">qq", event["instant_q32"], event["discount_q32"]))
    body.extend(struct.pack(">" + "q" * len(values), *(integer(x) for x in values)))
    body.extend(struct.pack(">I", projections))
    return sha256(body).hexdigest()


def output_extent(count):
    return OUT_HEADER + 8 * (integer(count, 1, MAX_EVENTS) + 1)


def pack(path, *, binding_sha256):
    validate_path(path)
    body = bytearray(HEADER)
    struct.pack_into("<5Q3q2Q", body, 0, MAGIC_IN, 1, len(path["events"]), ROW,
                     32, path["terminal_q32"], path["lower_q32"], path["upper_q32"], 0, 0)
    for j, key in enumerate(CONTEXT):
        body[80 + j * 32:112 + j * 32] = require_sha(path[key])
    body[240:272] = require_sha(PROFILE_SHA)
    body[272:304] = require_sha(binding_sha256)
    for event in path["events"]:
        body.extend(struct.pack("<QqqQ", event["sequence"], event["instant_q32"],
                                event["discount_q32"], 0))
        body.extend(require_sha(event["event_digest"]))
        body.extend(require_sha(event["preference_digest"]))
    return bytes(body)


def reference(raw, extent):
    """Raw-wire oracle; rejected inputs leave every output byte unchanged."""
    untouched = b"\xa5" * extent
    if len(raw) < HEADER:
        return 10, untouched
    header = struct.unpack_from("<40Q", raw)
    if (header[0] != MAGIC_IN or header[1] != 1 or header[3] != ROW or header[4] != 32
            or any(header[j] != 0 for j in (8, 9, 38, 39))
            or raw[240:272].hex() != PROFILE_SHA):
        return 10, untouched
    count = header[2]
    if not 1 <= count <= MAX_EVENTS:
        return 11, untouched
    if len(raw) != HEADER + ROW * count or extent != OUT_HEADER + 8 * (count + 1):
        return 12, untouched
    terminal, lower, upper = struct.unpack_from("<qqq", raw, 40)
    if not lower < upper or not lower <= terminal <= upper:
        return 13, untouched
    if any(raw[start:start + 32] == bytes(32) for start in (80, 112, 144, 176, 208, 272)):
        return 14, untouched
    path = {key:raw[80 + j * 32:112 + j * 32].hex() for j, key in enumerate(CONTEXT)}
    path.update(terminal_q32=terminal, lower_q32=lower, upper_q32=upper, events=[])
    seen = set()
    for i in range(count):
        start = HEADER + ROW * i
        seq, instant, discount, reserved = struct.unpack_from("<QqqQ", raw, start)
        event, preference = raw[start + 32:start + 64].hex(), raw[start + 64:start + 96].hex()
        if seq != i + 1 or reserved != 0:
            return 1000 + i, untouched
        if event == "0" * 64 or preference == "0" * 64:
            return 2000 + i, untouched
        if event in seen:
            return 3000 + i, untouched
        seen.add(event)
        if not 0 <= discount <= Q:
            return 4000 + i, untouched
        if not lower <= instant <= upper:
            return 5000 + i, untouched
        path["events"].append(dict(sequence=seq, event_digest=event, preference_digest=preference,
                                   instant_q32=instant, discount_q32=discount))
    answer = evaluate(path)
    out = bytearray(OUT_HEADER)
    struct.pack_into("<8Q", out, 0, MAGIC_OUT, 1, count, answer["projection_count"], 32, 0, 0, 0)
    out[64:288] = raw[80:304]
    out.extend(struct.pack("<" + "q" * (count + 1), *answer["values_q32"]))
    return 0, bytes(out)


def decode(raw):
    if len(raw) < OUT_HEADER:
        raise ValueError("truncated recursive output")
    h = struct.unpack_from("<8Q", raw)
    if (h[0] != MAGIC_OUT or h[1] != 1 or not 1 <= h[2] <= MAX_EVENTS or h[3] > h[2]
            or h[4] != 32 or h[5:] != (0, 0, 0) or len(raw) != output_extent(h[2])
            or raw[224:256].hex() != PROFILE_SHA):
        raise ValueError("invalid recursive output profile")
    result = {key:raw[64 + 32 * j:96 + 32 * j].hex() for j, key in enumerate(CONTEXT)}
    result.update(values_q32=list(struct.unpack_from("<" + "q" * (h[2] + 1), raw, OUT_HEADER)),
                  projection_count=h[3], profile_sha256=PROFILE_SHA,
                  binding_sha256=raw[256:288].hex(), authority="DENY_ALL")
    return result
