"""Call the preserved original 4x48 head, without its heavy constructor."""
import copy
import importlib
import struct
import sys
from pathlib import Path
from screen_io import canonical, need, pin


def require_profile(actual, expected):
    need(actual == expected, "original exact numeric profile")


def bind_dependencies(directory):
    directory = Path(directory).resolve()
    sys.path.insert(0, str(directory))
    modules = {}
    for name in ("common", "value_io", "mathematics", "actual_actor", "actor_and_guard"):
        module = importlib.import_module(name)
        need(Path(module.__file__).resolve() == directory / (name + ".py"),
             "unshadowed original module " + name)
        modules[name] = module
    return modules


def word_layout(model):
    shapes = {"w1": (48, 85), "b1": (48,), "w2": (4, 48), "b2": (4,)}
    network = model["network"]
    need(set(network) == set(shapes), "exact four-array network")
    words = {}
    for name, shape in shapes.items():
        value = network[name]
        need(len(value) == shape[0], "model array first extent")
        if len(shape) == 2:
            need(all(len(row) == shape[1] for row in value), "model array second extent")
            value = [x for row in value for x in row]
        words[name] = b"".join(struct.pack("<d", x) for x in value)
    b49 = b"".join(struct.pack("<d", x) for x in
                  [*network["w2"][3], network["b2"][3]])
    return words, b49


def nonq_identity(model, reference):
    candidate = copy.deepcopy(model)
    for key in ("w2", "b2"):
        candidate["network"][key][:3] = copy.deepcopy(reference["network"][key][:3])
    need(canonical(candidate) == canonical(reference), "complete non-Q literal identity")
    words, b49 = word_layout(model)
    refwords, refb49 = word_layout(reference)
    need(words["w1"] == refwords["w1"] and words["b1"] == refwords["b1"] and b49 == refb49,
         "complete body and Belief49 word identity")
    return {"literal_nonQ": pin(canonical(candidate)), "W1": pin(words["w1"]),
            "b1": pin(words["b1"]), "B49": pin(b49), "layout": "C little-endian F64"}


class HeadOnly:
    def __init__(self, np, dependency_dir, reference):
        self.modules = bind_dependencies(dependency_dir)
        original = self.modules["actual_actor"]
        support = self.modules["actor_and_guard"]
        self.ledger = self.modules["common"].Ledger()
        runtime = support.ActorRuntime.__new__(support.ActorRuntime)
        runtime.np, runtime.ledger = np, self.ledger
        runtime.models = {"parent": reference}
        runtime.proxy = support.ObserveNumpy(np)
        raw = {name: (Path(dependency_dir) / name).read_bytes()
               for name in ("legacy_task.py", "joint_task.py", "joint_deploy.py")}
        runtime.Actor = original.load_actor(runtime.proxy, raw, self.ledger.counts)
        runtime.original = original
        self.runtime = runtime
        self.reserved_rows = 0

    def head(self, model, hidden, parent_forward, masks):
        self.reserved_rows += len(hidden)
        return self.runtime.head(model, hidden, parent_forward, masks)
