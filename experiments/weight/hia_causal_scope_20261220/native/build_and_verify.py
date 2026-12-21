"""Build native HIA and check against an independent set/queue graph traversal."""
from __future__ import annotations
import argparse, ctypes, hashlib, json, platform, random, sys, time
from pathlib import Path
sys.dont_write_bytecode = True
INVALID = 1 << 63

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def reference(graph, changed, claimed):
    if not changed or not claimed or (changed | claimed) >> 8:
        return INVALID
    edges = {i: {j for j in range(8) if graph & (1 << (8 * i + j))} for i in range(8)}
    visited = {i for i in range(8) if changed & (1 << i)}
    queue = list(visited)
    while queue:
        for j in edges[queue.pop()]:
            if j not in visited:
                visited.add(j)
                queue.append(j)
    reached = sum(1 << i for i in visited)
    missing = sum(1 << i for i in range(8) if claimed & (1 << i) and i not in visited)
    return reached | (missing << 8)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler-root", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    root, output = args.compiler_root.resolve(), args.out.resolve()
    output.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(root))
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    from hepta.hia_program_native import build_program_machine
    hia_path = Path(__file__).with_name("wsp_scope8.hia")
    start = time.perf_counter()
    program = assemble_program(hia_path.read_text())
    roundtrip = assemble_program(render_assembly(program))
    if program.canonical_bytes != roundtrip.canonical_bytes:
        raise AssertionError("assembly round trip changed canonical Core")
    (output / "wsp_scope8.core.json").write_text(program.canonical_json + "\n")
    library_path = output / "wsp_scope8.so"
    log = []
    receipt = build_program_machine(program.as_dict(), library_path, kind="shared", linker="cc", command_log=log)
    build_seconds = time.perf_counter() - start
    (output / "NATIVE_BUILD.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    (output / "LINKER_COMMANDS.json").write_text(json.dumps(log, indent=2, sort_keys=True) + "\n")
    library = ctypes.CDLL(str(library_path))
    native = library.wsp_scope8
    native.argtypes, native.restype = [ctypes.c_uint64] * 3, ctypes.c_uint64
    counts = {"all_three_node_graphs": 0, "seeded_eight_node_graphs": 0, "invalid_masks": 0, "boundary_graphs": 0}
    def check(graph, changed, claimed, group):
        actual, expected = int(native(graph, changed, claimed)), reference(graph, changed, claimed)
        if actual != expected:
            raise AssertionError(dict(graph=str(graph), changed=changed, claimed=claimed, expected=str(expected), actual=str(actual)))
        counts[group] += 1
    start = time.perf_counter()
    for compact in range(1 << 9):
        graph = sum(((compact >> (3 * i + j)) & 1) << (8 * i + j) for i in range(3) for j in range(3))
        for changed in range(1, 8):
            for claimed in range(1, 8):
                check(graph, changed, claimed, "all_three_node_graphs")
    rng = random.Random(20261220)
    for _ in range(4096):
        check(rng.getrandbits(64), rng.randint(1, 255), rng.randint(1, 255), "seeded_eight_node_graphs")
    graphs = [0, (1 << 64) - 1, sum(1 << (8 * i + i) for i in range(8)),
              sum(1 << (8 * i + i + 1) for i in range(7)),
              sum(1 << (8 * i + (i + 1) % 8) for i in range(8)),
              sum(1 << (8 * i + i - 1) for i in range(1, 8))]
    for graph in graphs:
        for changed in (1, 128, 255):
            for claimed in (1, 128, 255):
                check(graph, changed, claimed, "boundary_graphs")
        for changed, claimed in ((0, 1), (1, 0), (0, 0), (256, 1), (1, 256), (257, 1), (1, 257), ((1 << 64) - 1, 1), (1, (1 << 64) - 1)):
            check(graph, changed, claimed, "invalid_masks")
    test_seconds = time.perf_counter() - start
    compiler_sources = {}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_file() and path.is_relative_to(root) and path.suffix == ".py":
                compiler_sources[str(path.relative_to(root))] = digest(path)
    result = {
        "schema": "hepta.wsp.causal-scope.native-verification.v1",
        "status": "passed", "native_execution": True,
        "target": platform.machine() + "-" + platform.system().lower(),
        "hia_sha256": digest(hia_path), "canonical_core_sha256": program.sha256,
        "artifact_sha256": digest(library_path), "cases": counts, "total_cases": sum(counts.values()),
        "build_wall_seconds": build_seconds, "verification_wall_seconds": test_seconds,
        "compiler_source_sha256": dict(sorted(compiler_sources.items())),
        "inference_limits": [
            "Graph accuracy is an external source-bound premise; this kernel does not infer model semantics.",
            "Reachability is necessary for a causal claim and never sufficient for quality improvement.",
            "The integer kernel is native HIA; bootstrap compiler, orchestration and independent tests use Python.",
            "No live model, broker state, training process or production checkpoint is modified."]}
    (output / "NATIVE_VERIFICATION.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: v for k, v in result.items() if k != "compiler_source_sha256"}, indent=2))

if __name__ == "__main__":
    main()
