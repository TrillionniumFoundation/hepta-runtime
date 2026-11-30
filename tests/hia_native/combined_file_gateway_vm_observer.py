"""Scalar HIA VM observer: real HIA allocates, lends, invokes, reads, and drops buffers.

The observed product functions are copied without modification. The appended
scalar wrapper is an observation artifact, never a product source or native
compiler-budget qualification. It uses only the original public execute_program
boundary; no private VM owner or machine is instantiated by host code.
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Buffer:
    name: str
    kind: str
    data: bytes
    capture: bool = True


class BufferVM:
    def __init__(self, source: bytes, aliases: dict, compiler: Path):
        sys.path.insert(0, str(compiler.resolve(strict=True)))
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program import verify_program
        from hepta.hia_program_runtime import execute_program
        self.verify_program, self.execute_program = verify_program, execute_program
        self.original = assemble_program(source).as_dict()
        self.aliases = dict(aliases)
        self.source_sha256 = hashlib.sha256(source).hexdigest()
        self.functions = {function["name"]: function for function in self.original["functions"]}
        self.calls = []

    def invoke(self, function: str, arguments: list, *, max_steps: int = 1_000_000):
        name = self.aliases.get(function, function)
        selected = self.functions[name]
        if len(arguments) != len(selected["params"]):
            raise ValueError("observer argument count differs")
        if any(typ in {"buffer", "chain", "readbuf", "mutbuf"} for typ in selected["returns"]):
            raise ValueError("observer supports only scalar product returns")
        ops, constants, owned, lends, output_layout = [], {}, [], [], []
        serial = 0

        def op(opcode, args=(), typ=None, **attrs):
            nonlocal serial
            outs = []
            types = [] if typ is None else ([typ] if isinstance(typ, str) else typ)
            for item in types:
                outs.append({"name": "v" + str(serial), "type": item})
                serial += 1
            ops.append({"op": opcode, "args": list(args), "out": outs, "attrs": attrs})
            if typ is None:
                return None
            names = [item["name"] for item in outs]
            return names[0] if isinstance(typ, str) else names

        def const(value, typ="u64"):
            key = typ, value
            if key not in constants:
                constants[key] = op("const", typ=typ, value=value)
            return constants[key]

        actual, seen = [], set()
        for parameter, argument in zip(selected["params"], arguments, strict=True):
            kind = parameter["type"]
            if kind not in {"readbuf", "mutbuf"}:
                if isinstance(argument, Buffer):
                    raise ValueError("buffer passed for scalar")
                actual.append(const(argument, kind))
                continue
            if not isinstance(argument, Buffer) or argument.kind != kind or argument.name in seen:
                raise ValueError("observer buffer identity/type differs")
            seen.add(argument.name)
            raw = bytes(argument.data)
            owner = op("buffer.new", [const(len(raw), "usize")], "buffer")
            mutable = op("borrow.mut", [owner], "mutbuf")
            op("buffer.fill", [mutable, const(0, "u8")])
            for index, value in enumerate(raw):
                if value:
                    op("buffer.store", [mutable, const(index, "usize"), const(value, "u8")])
            if kind == "readbuf":
                op("loan.end", [mutable])
                view = op("borrow.read", [owner], "readbuf")
            else:
                view = mutable
            actual.append(view)
            owned.append(owner)
            lends.append(view)
            if argument.capture:
                output_layout.append((argument.name, view, kind, len(raw)))
        values = op("call", actual, selected["returns"], function=name)
        product_returns = len(values)
        returns = list(selected["returns"])
        for label, view, kind, length in output_layout:
            getter = self.aliases["load" if kind == "readbuf" else "get"]
            for offset in range(0, length - length % 8, 8):
                values.append(op("call", [view, const(offset)], "u64", function=getter))
                returns.append("u64")
            for offset in range(length - length % 8, length):
                values.append(op("buffer.load", [view, const(offset, "usize")], "u8"))
                returns.append("u8")
        for view in reversed(lends):
            op("loan.end", [view])
        for owner in reversed(owned):
            op("owner.drop", [owner])
        observer_name = "f" + str(len(self.original["functions"]))
        if observer_name in self.functions:
            raise ValueError("observation name collides")
        observer = {"name": observer_name, "params": [], "returns": returns,
                    "effects": ["alloc", "read", "write", "trap"], "entry": "b0",
                    "blocks": [{"id": "b0", "params": [], "ops": ops,
                                "term": {"op": "ret", "values": values}}]}
        document = copy.deepcopy(self.original)
        document["functions"].append(observer)
        assert document["functions"][:-1] == self.original["functions"]
        checked = self.verify_program(document)
        report = self.execute_program(checked, observer_name, [], max_steps=max_steps)
        actual_values = report["values"]
        output, cursor = {}, product_returns
        for label, _, _, length in output_layout:
            chunks = []
            for _ in range(length // 8):
                chunks.append(actual_values[cursor].to_bytes(8, "little"))
                cursor += 1
            if length % 8:
                chunks.append(bytes(actual_values[cursor:cursor + length % 8]))
                cursor += length % 8
            output[label] = b"".join(chunks)
        assert cursor == len(actual_values)
        summary = {"function": name, "source_sha256": self.source_sha256,
                   "observer_sha256": hashlib.sha256(json.dumps(observer, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                   "product_functions_unchanged": True,
                   "input_files": {arg.name: hashlib.sha256(arg.data).hexdigest() for arg in arguments if isinstance(arg, Buffer)},
                   "output_files": {key: hashlib.sha256(value).hexdigest() for key, value in output.items()},
                   "returned_scalars": actual_values[:product_returns],
                   "vm": {key: value for key, value in report.items() if key not in {"values", "result"}}}
        self.calls.append(summary)
        return {"values": actual_values[:product_returns], "buffers": output, "report": summary}
