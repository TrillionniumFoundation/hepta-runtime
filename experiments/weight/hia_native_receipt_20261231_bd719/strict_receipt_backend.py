# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Strict host receipt boundary for the retained HIA WSP research owners.

This adapter changes no native code and grants no model adoption authority. Use
a fresh owner namespace: historical operation records retain their old source
identity. A malformed return remains unknown to the owner, so its reservation is
retained and no candidate head can be published from a fabricated success.
"""
from __future__ import annotations

import json


class NativeReceiptError(RuntimeError):
    """The observed backend result is not the admitted wire contract."""


def _freeze(value):
    pending = [(value, 0)]
    while pending:
        current, depth = pending.pop()
        if depth > 64:
            raise NativeReceiptError("native receipt exceeds the JSON nesting limit")
        if type(current) is dict:
            if any(type(key) is not str for key in current):
                raise NativeReceiptError("native receipt has non-string object keys")
            pending.extend((item, depth + 1) for item in current.values())
        elif type(current) is list:
            pending.extend((item, depth + 1) for item in current)
        elif type(current) not in (type(None), bool, int, float, str):
            raise NativeReceiptError("native receipt contains a non-JSON value")
    try:
        return json.loads(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                    allow_nan=False))
    except (TypeError, ValueError, OverflowError) as exc:
        raise NativeReceiptError("native receipt is not finite JSON") from exc


def _wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _artifact(value):
    if type(value) is not dict or not all(type(value.get(k)) is str and value[k]
                                         for k in ("id", "sha256", "uri")):
        raise NativeReceiptError("artifact reference requires explicit string identities")
    digest = value["sha256"]
    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise NativeReceiptError("artifact digest is not canonical SHA256")


def _generation(value):
    # HIA's actual lease contract uses canonical decimal strings, not integers.
    if (type(value) is not str or not 1 <= len(value) <= 20
            or any(c not in "0123456789" for c in value)
            or value != str(int(value)) or int(value) >= 1 << 64):
        raise NativeReceiptError("generation is not a canonical u64 decimal string")


class StrictReceiptBackend:
    """Validate returned data before a retained owner consumes its authority.

    ``read`` and ``put`` retain the existing backend's artifact authority. This
    layer validates three already documented buffer ABIs and the retained F32
    scalar-page adapter. It neither performs their numerical work nor replaces
    the owner's complete input/output byte, candidate SHA and rollback checks.
    """

    BUFFER_STATUS_MAX = {
        "wsp_f32_page_stage_v1": 7,
        "wsp_f64_words_stage_v1": 7,
        "wsp_bounded_select_v1": 6,
    }

    def __init__(self, backend):
        self.backend = backend

    def __getattr__(self, name):
        return getattr(self.backend, name)

    def _lease(self, lease):
        expected = _freeze(lease)
        if type(expected) is not dict:
            raise NativeReceiptError("code lease is not an object")
        _artifact(expected.get("artifact"))
        _generation(expected.get("generation"))
        return expected

    def _identity(self, result, lease):
        result = _freeze(result)
        if type(result) is not dict or result.get("termination_confirmed") is not True:
            raise NativeReceiptError("native result has no canonical confirmed termination")
        _artifact(result.get("artifact"))
        _generation(result.get("generation"))
        if (_wire(result["artifact"]) != _wire(lease["artifact"])
                or result["generation"] != lease["generation"]):
            raise NativeReceiptError("native result changed the frozen code lease")
        return result

    def invoke(self, lease, function, arguments):
        expected = self._lease(lease)
        if type(function) is not str or function not in self.BUFFER_STATUS_MAX:
            raise NativeReceiptError("unregistered buffer receipt contract")
        # Passing another copy prevents a backend from mutating the reference
        # against which its own result will be checked.
        result = self.backend.invoke(_freeze(expected), function, _freeze(arguments))
        result = self._identity(result, expected)
        if result.get("status") != "returned":
            raise NativeReceiptError("native buffer result did not return")
        values = result.get("values")
        if (type(values) is not list or len(values) != 1
                or type(values[0]) is not int
                or not 0 <= values[0] <= self.BUFFER_STATUS_MAX[function]):
            raise NativeReceiptError("native status requires one exact bounded integer")
        buffers = result.get("buffers")
        if type(buffers) is not list or len(buffers) != 2:
            raise NativeReceiptError("native result omitted its two buffer snapshots")
        for index, kind in enumerate(("readbuf", "mutbuf")):
            item = buffers[index]
            if (type(item) is not dict or type(item.get("argument")) is not int
                    or item["argument"] != index or item.get("kind") != kind):
                raise NativeReceiptError("native buffer ownership is not canonical")
            _artifact(item.get("artifact"))
        return result

    def scalar_batch(self, lease, arguments):
        expected = self._lease(lease)
        arguments = _freeze(arguments)
        if type(arguments) is not list or not 1 <= len(arguments) <= 1024:
            raise NativeReceiptError("scalar-page arguments are not a bounded call list")
        result = self.backend.scalar_batch(_freeze(expected), arguments)
        result = self._identity(result, expected)
        # The historical LeasedBackend scalar-page result has no status field;
        # when supplied, it must agree with its confirmed returned word array.
        if "status" in result and result["status"] != "returned":
            raise NativeReceiptError("scalar-page result did not return")
        values = result.get("values")
        if (type(values) is not list or len(values) != len(arguments)
                or any(type(v) is not int or not 0 <= v < 1 << 64 for v in values)):
            raise NativeReceiptError("scalar-page result requires exact unsigned words")
        return result
