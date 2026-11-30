# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded metadata-only pickle interpreter; never import or call pickle globals."""
from dataclasses import dataclass
import pickletools


DTYPES = {"FloatStorage": ("F32", 4), "DoubleStorage": ("F64", 8),
    "HalfStorage": ("F16", 2), "BFloat16Storage": ("BF16", 2),
    "LongStorage": ("I64", 8), "IntStorage": ("I32", 4),
    "ShortStorage": ("I16", 2), "CharStorage": ("I8", 1),
    "ByteStorage": ("U8", 1), "BoolStorage": ("BOOL", 1)}
MARK = object()


@dataclass(frozen=True)
class Global:
    module: str
    name: str


@dataclass(frozen=True)
class Storage:
    dtype: str
    word_bytes: int
    key: str
    location: str
    count: int


@dataclass(frozen=True)
class Tensor:
    storage: Storage
    offset: int
    shape: tuple
    stride: tuple


def integer(value, limit=8 * 1024 * 1024):
    if type(value) is not int or not 0 <= value <= limit:
        raise ValueError("bounded metadata integer")
    return value


def global_tag(module, name):
    if ((module == "torch" and name in DTYPES)
            or (module, name) in {("collections", "OrderedDict"),
                ("torch._utils", "_rebuild_tensor_v2"),
                ("torch._utils", "_rebuild_tensor")}):
        return Global(module, name)
    raise ValueError("pickle global is outside metadata grammar")


def small_metadata(value, depth=0):
    if depth > 8:
        raise ValueError("metadata nesting")
    if value is None or type(value) in (bool, int):
        return
    if type(value) is str and len(value) <= 4096:
        return
    if type(value) is dict and len(value) <= 128:
        for key, item in value.items():
            if type(key) is not str or len(key) > 256:
                raise ValueError("metadata key")
            small_metadata(item, depth + 1)
        return
    raise ValueError("opaque module metadata grammar")


def reduce_metadata(function, arguments):
    if not isinstance(function, Global) or type(arguments) is not tuple:
        raise ValueError("only symbolic metadata reductions")
    if (function.module, function.name) == ("collections", "OrderedDict"):
        if arguments != ():
            raise ValueError("empty ordered metadata mapping constructor")
        return {}
    expected = 6 if function.name == "_rebuild_tensor_v2" else 4
    if function.module != "torch._utils" or len(arguments) not in (expected, expected + 1):
        raise ValueError("bounded tensor descriptor arguments")
    storage, offset, shape, stride = arguments[:4]
    if not isinstance(storage, Storage):
        raise ValueError("tensor persistent storage")
    if type(shape) is not tuple or type(stride) is not tuple or not 0 <= len(shape) <= 8 or len(shape) != len(stride):
        raise ValueError("bounded tensor rank")
    shape = tuple(integer(x) for x in shape)
    stride = tuple(integer(x) for x in stride)
    integer(offset)
    if any(x == 0 for x in shape):
        if offset > storage.count:
            raise ValueError("empty tensor offset")
    elif offset + sum((n - 1) * step for n, step in zip(shape, stride)) >= storage.count:
        raise ValueError("tensor extent outside storage")
    if expected == 6:
        if type(arguments[4]) is not bool or arguments[5] != {}:
            raise ValueError("tensor flags or hooks")
        if len(arguments) == 7:
            small_metadata(arguments[6])
    elif len(arguments) != 4:
        raise ValueError("legacy tensor descriptor arity")
    return Tensor(storage, offset, shape, stride)


def parse(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= 256 * 1024:
        raise ValueError("bounded complete pickle metadata")
    stack, memo = [], {}
    count = 0

    def marked():
        for index in range(len(stack) - 1, -1, -1):
            if stack[index] is MARK:
                result = stack[index + 1:]
                del stack[index:]
                return result
        raise ValueError("missing metadata mark")

    def insert(mapping, key, value):
        if type(mapping) is not dict or type(key) is not str or len(key) > 256 or key in mapping:
            raise ValueError("unique bounded metadata mapping")
        mapping[key] = value

    for opcode, argument, position in pickletools.genops(raw):
        count += 1
        if count > 20000 or len(stack) > 4096 or len(memo) > 4096:
            raise ValueError("pickle metadata work cap")
        name = opcode.name
        if name == "PROTO":
            if position != 0 or argument not in (2, 3, 4, 5):
                raise ValueError("bounded binary pickle protocol")
        elif name == "FRAME":
            if argument > len(raw) - position - 9:
                raise ValueError("frame outside complete pickle")
        elif name == "MARK":
            stack.append(MARK)
        elif name in ("EMPTY_DICT", "EMPTY_TUPLE", "EMPTY_LIST"):
            stack.append({} if name == "EMPTY_DICT" else (() if name == "EMPTY_TUPLE" else []))
        elif name in ("BININT", "BININT1", "BININT2", "LONG1", "LONG4"):
            stack.append(integer(argument, (1 << 63) - 1))
        elif name in ("BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8"):
            if len(argument) > 4096:
                raise ValueError("bounded metadata string")
            stack.append(argument)
        elif name in ("NONE", "NEWTRUE", "NEWFALSE"):
            stack.append(None if name == "NONE" else name == "NEWTRUE")
        elif name == "GLOBAL":
            module, symbol = argument.split(" ")
            stack.append(global_tag(module, symbol))
        elif name == "STACK_GLOBAL":
            symbol, module = stack.pop(), stack.pop()
            stack.append(global_tag(module, symbol))
        elif name in ("BINPUT", "LONG_BINPUT"):
            integer(argument, 4095)
            if argument in memo:
                raise ValueError("duplicate metadata memo")
            memo[argument] = stack[-1]
        elif name == "MEMOIZE":
            if len(memo) in memo:
                raise ValueError("noncanonical metadata memo")
            memo[len(memo)] = stack[-1]
        elif name in ("BINGET", "LONG_BINGET"):
            stack.append(memo[integer(argument, 4095)])
        elif name == "TUPLE":
            stack.append(tuple(marked()))
        elif name in ("TUPLE1", "TUPLE2", "TUPLE3"):
            size = int(name[-1])
            value = tuple(stack[-size:])
            del stack[-size:]
            stack.append(value)
        elif name == "BINPERSID":
            value = stack.pop()
            if type(value) is not tuple or len(value) != 5 or value[0] != "storage":
                raise ValueError("persistent storage descriptor")
            _, dtype, key, location, words = value
            if not isinstance(dtype, Global) or dtype.module != "torch" or dtype.name not in DTYPES:
                raise ValueError("fixed symbolic storage dtype")
            if type(key) is not str or not key.isascii() or not key.isdecimal() or len(key) > 10:
                raise ValueError("bounded decimal storage key")
            if type(location) is not str or len(location) > 32:
                raise ValueError("bounded storage location label")
            kind, word_bytes = DTYPES[dtype.name]
            integer(words)
            if words * word_bytes > 8 * 1024 * 1024:
                raise ValueError("storage extent cap")
            stack.append(Storage(kind, word_bytes, key, location, words))
        elif name == "REDUCE":
            arguments, function = stack.pop(), stack.pop()
            stack.append(reduce_metadata(function, arguments))
        elif name == "SETITEM":
            value, key = stack.pop(), stack.pop()
            insert(stack[-1], key, value)
        elif name == "SETITEMS":
            items = marked()
            if len(items) % 2:
                raise ValueError("complete metadata item pairs")
            for key, value in zip(items[::2], items[1::2]):
                insert(stack[-1], key, value)
        elif name == "BUILD":
            state = stack.pop()
            if type(stack[-1]) is not dict or type(state) is not dict or set(state) != {"_metadata"}:
                raise ValueError("only protected module metadata attributes")
            small_metadata(state)
        elif name == "STOP":
            if position + 1 != len(raw) or len(stack) != 1 or type(stack[0]) is not dict:
                raise ValueError("complete root state dictionary")
            mapped = stack[0]
            container = dict(kind="raw_state_dictionary", state_dict_path=[])
            if set(mapped) == {"binding", "selected_step", "model"}:
                binding, step = mapped["binding"], mapped["selected_step"]
                if (type(binding) is not str or len(binding) != 194
                        or any(len(part) != 64 or any(c not in "0123456789abcdef" for c in part)
                               for part in binding.split("-"))
                        or len(binding.split("-")) != 3):
                    raise ValueError("exact selected checkpoint binding grammar")
                integer(step)
                container = dict(kind="hepta_scalenet_selected_checkpoint_v1",
                    state_dict_path=["model"], binding=binding, selected_step=step)
                mapped = mapped["model"]
            if type(mapped) is not dict:
                raise ValueError("exact model state dictionary")
            if len(mapped) != 30 or not all(isinstance(value, Tensor) for value in mapped.values()):
                raise ValueError("exact thirty tensor descriptors")
            return mapped, count, container
        else:
            raise ValueError("opcode outside metadata-only grammar: " + name)
    raise ValueError("complete pickle STOP missing")
