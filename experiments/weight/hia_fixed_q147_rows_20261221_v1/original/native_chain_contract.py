"""SOURCE_ONLY actual-suffix dependency wiring for the retained inverse ELF.

The source of every noninitial suffix/prefix threshold is a prior native
return, after it has matched the original saved word. No inverse is recomputed.
"""
import struct
from saved_inverse_adapter import (
    InverseRequest, INPUT_MAGIC, TOTAL, SUFFIX_TOTAL, PREFIX_TOTAL,
    SUFFIX_BIAS, SUFFIX_PRODUCT, PREFIX, need)


class ChainProgress:
    def __init__(self, calls):
        need(type(calls) is tuple and len(calls) == TOTAL and
             all(type(c) is InverseRequest and c.ordinal == i for i, c in enumerate(calls)),
             "complete frozen original18117 axis")
        self.calls = calls
        self.cursor = 0
        self.pending = None
        self.actual_suffixes = {}
        self.suffix_returns = self.prefix_returns = 0

    def next_input(self):
        need(self.pending is None and self.cursor < TOTAL,
             "one next intent only; an unknown prior invocation cannot be replayed")
        call = self.calls[self.cursor]
        if call.phase == SUFFIX_BIAS:
            threshold = call.threshold_word
            dependency = None
        else:
            key = (call.state, call.row, call.feature)
            need(key in self.actual_suffixes, "required actual suffix return already exists")
            threshold, dependency = self.actual_suffixes[key]
            need(dependency < call.ordinal, "strict original producer dependency order")
        need(threshold == call.threshold_word,
             "actual previous native threshold equals the independently saved expected input")
        wire = struct.pack("<8Q", INPUT_MAGIC, 1, 64, threshold, call.addend_word, 0, 0, 0)
        need(wire == call.wire(), "full deterministic input bytes use the actual dependency")
        self.pending = (call.ordinal, dependency, wire)
        return call, wire, dependency

    def accept_saved_return(self, call, returned_u64, output):
        """Call only after the actual full pages were retained by the evidence sink."""
        need(self.pending is not None and self.pending[0] == call.ordinal == self.cursor and
             call == self.calls[self.cursor] and type(returned_u64) is int and returned_u64 == 0 and
             type(output) is bytes and len(output) == 64,
             "same current invocation and complete successful u64 return")
        magic, version, done, q, predecessor, flags, bits, quotient = struct.unpack("<8Q", output)
        need(magic == 0x0031523436414948 and version == done == 1 and
             q == call.expected_word, "actual native threshold matches saved producer result")
        if call.phase in (SUFFIX_BIAS, SUFFIX_PRODUCT):
            slot = 47 if call.phase == SUFFIX_BIAS else call.feature - 1
            key = (call.state, call.row, slot)
            need(key not in self.actual_suffixes, "no overwritten actual suffix")
            self.actual_suffixes[key] = (q, call.ordinal)
            self.suffix_returns += 1
        else:
            need(call.phase == PREFIX, "original fixed call phase")
            self.prefix_returns += 1
        self.cursor += 1
        self.pending = None

    def complete(self):
        need(self.cursor == TOTAL and self.pending is None and
             self.suffix_returns == len(self.actual_suffixes) == SUFFIX_TOTAL and
             self.prefix_returns == PREFIX_TOTAL, "every original dependency completed exactly once")
        return {"native_suffix_returns_used_as_later_inputs": True,
                "suffix_returns": self.suffix_returns, "prefix_returns": self.prefix_returns,
                "completed": self.cursor, "new_host_inverse_calls": 0,
                "whole147_planner_or_model_body_native": False}

