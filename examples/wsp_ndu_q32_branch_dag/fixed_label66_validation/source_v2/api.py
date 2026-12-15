"""Public synthetic framing; no law, model, objective or policy provenance inferred."""
from dataclasses import dataclass
import ctypes
import hashlib
from pathlib import Path
import struct
import contract as c


@dataclass(frozen=True)
class Edge:
    successor: int
    weight: int


@dataclass(frozen=True)
class Action:
    legal: int
    reward: int
    edges: tuple[Edge, ...]


@dataclass(frozen=True)
class State:
    terminal: int
    terminal_reward: int
    actions: tuple[Action, ...]


@dataclass(frozen=True)
class Graph:
    states: tuple[State, ...]


def integer(value, low, high, name):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(name + ": explicit bounded integer required")
    return value


def validate_graph(graph):
    if not isinstance(graph, Graph) or not isinstance(graph.states, tuple):
        raise TypeError("Graph with immutable state tuple required")
    n = len(graph.states)
    integer(n, 1, c.MAX_STATES, "state count")
    actions = edges = 0
    for owner, state in enumerate(graph.states):
        if not isinstance(state, State) or not isinstance(state.actions, tuple):
            raise TypeError("State with immutable action tuple required")
        integer(state.terminal, 0, 1, "terminal flag")
        integer(state.terminal_reward, -c.REWARD_LIMIT, c.REWARD_LIMIT, "terminal reward")
        integer(len(state.actions), 0, c.MAX_ACTIONS_PER_STATE, "action count")
        if state.terminal:
            if state.actions:
                raise ValueError("terminal state must have no actions")
        elif not state.actions or state.terminal_reward != 0:
            raise ValueError("nonterminal needs actions and zero reserved terminal word")
        actions += len(state.actions)
        integer(actions, 0, c.MAX_ACTIONS, "total actions")
        legal = 0
        for action in state.actions:
            if not isinstance(action, Action) or not isinstance(action.edges, tuple):
                raise TypeError("Action with immutable edge tuple required")
            integer(action.legal, 0, 1, "action mask")
            legal += action.legal
            integer(action.reward, -c.REWARD_LIMIT, c.REWARD_LIMIT, "instant reward")
            integer(len(action.edges), 0, c.MAX_EDGES_PER_ACTION, "edge count")
            edges += len(action.edges)
            integer(edges, 0, c.MAX_EDGES, "total edges")
            mass = 0
            for edge in action.edges:
                if not isinstance(edge, Edge):
                    raise TypeError("Edge required")
                integer(edge.successor, owner + 1, n - 1, "strictly forward successor")
                integer(edge.weight, 0, c.SCALE, "stored nonnegative Q32 coefficient")
                mass += edge.weight
            if mass > c.SCALE:
                raise ValueError("stored action coefficient sum exceeds one")
        if not state.terminal and legal == 0:
            raise ValueError("nonterminal has no legal action")
    return n, actions, edges


def encode_graph(graph):
    n, actions, edges = validate_graph(graph)
    states_raw, actions_raw, edges_raw = [], [], []
    ai = ei = 0
    for state in graph.states:
        states_raw.append(struct.pack("<QQQq", state.terminal, ai,
                                      len(state.actions), state.terminal_reward))
        for action in state.actions:
            actions_raw.append(struct.pack("<QQQq", action.legal, ei,
                                           len(action.edges), action.reward))
            edges_raw.extend(struct.pack("<QQ", e.successor, e.weight) for e in action.edges)
            ei += len(action.edges)
            ai += 1
    packet = (struct.pack("<6Q", c.MAGIC, n, actions, edges, 0, 0)
              + b"".join(states_raw) + b"".join(actions_raw) + b"".join(edges_raw))
    if len(packet) != c.HEADER_BYTES + c.STATE_BYTES*n + c.ACTION_BYTES*actions + c.EDGE_BYTES*edges:
        raise AssertionError("encoded extent differs")
    return packet


def output_bytes(n):
    integer(n, 1, c.MAX_STATES, "output state count")
    return c.OUTPUT_HEADER_BYTES + c.OUTPUT_STATE_BYTES*n


def encode_output(graph, values, choices):
    n, actions, edges = validate_graph(graph)
    if len(values) != n or len(choices) != n:
        raise ValueError("reference vector lengths differ")
    return struct.pack("<3Q", n, actions, edges) + b"".join(
        struct.pack("<qQ", value, choice)
        for value, choice in zip(values, choices, strict=True))


def decode_output(raw, graph):
    n, actions, edges = validate_graph(graph)
    if len(raw) != output_bytes(n) or struct.unpack_from("<3Q", raw) != (n, actions, edges):
        raise ValueError("output extent or metadata differs")
    values, choices = [], []
    first = 0
    for i, state in enumerate(graph.states):
        value, choice = struct.unpack_from("<qQ", raw, c.OUTPUT_HEADER_BYTES + c.OUTPUT_STATE_BYTES*i)
        if not -c.VALUE_LIMIT_EXCLUSIVE < value < c.VALUE_LIMIT_EXCLUSIVE:
            raise ValueError("native value outside proven range")
        if state.terminal:
            if value != state.terminal_reward or choice != c.NO_ACTION:
                raise ValueError("terminal output differs")
        elif not first <= choice < first + len(state.actions) or state.actions[choice-first].legal != 1:
            raise ValueError("chosen row is not a legal action")
        values.append(value)
        choices.append(choice)
        first += len(state.actions)
    return {"states": n, "actions": actions, "edges": edges,
            "values_raw": values, "chosen_action_rows": choices}


class NativeQ32DAG:
    """Only load an image already verified against a frozen build binding."""
    def __init__(self, target, binding):
        target = Path(target).resolve(strict=True)
        image = target / "q32_branch_dag.so"
        if hashlib.sha256(image.read_bytes()).hexdigest() != binding["native_image_sha256"]:
            raise ValueError("bound image changed")
        self.lib = ctypes.CDLL(str(image))
        self.fn = getattr(self.lib, binding["entry"])
        self.fn.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 2
        self.fn.restype = ctypes.c_uint64
        self.attempted_calls = 0
        self.returned_calls = 0

    def _call(self, source, size, output, output_size):
        self.attempted_calls += 1
        result = int(self.fn(source, size, output, output_size))
        self.returned_calls += 1
        return result

    def raw(self, packet, output_size):
        if not isinstance(packet, bytes) or len(packet) > c.FOREIGN_MAX_EXTENT + 1:
            raise ValueError("bounded bytes packet required")
        integer(output_size, 0, c.FOREIGN_MAX_EXTENT + 1, "output extent")
        source = ctypes.create_string_buffer(packet, max(1, len(packet)))
        before = source.raw
        extent = max(1, output_size)
        output = ctypes.create_string_buffer(b"\xa5" * extent, extent)
        sentinel = output.raw
        status = self._call(source, len(packet), output, output_size)
        if source.raw != before:
            raise AssertionError("native changed read-only input")
        return status, output.raw[:output_size], output.raw == sentinel

    def evaluate(self, graph):
        packet = encode_graph(graph)
        extent = output_bytes(len(graph.states))
        status, raw, _ = self.raw(packet, extent)
        if status != extent:
            raise ValueError("native refused valid stored DAG: " + hex(status))
        return decode_output(raw, graph), packet, raw

    def aliased(self, packet, output_offset, output_size):
        """Every qualification pointer lies in one live allocation."""
        if not isinstance(packet, bytes) or not 1 <= len(packet) <= c.MAX_INPUT_BYTES:
            raise ValueError("bounded nonempty packet required")
        integer(output_offset, 0, len(packet), "overlap offset")
        integer(output_size, 1, len(packet) - output_offset, "overlap extent")
        allocation = ctypes.create_string_buffer(packet, len(packet))
        before = allocation.raw
        output = ctypes.c_void_p(ctypes.addressof(allocation) + output_offset)
        status = self._call(allocation, len(packet), output, output_size)
        if allocation.raw != before:
            raise AssertionError("rejected alias changed full shared allocation")
        return status
