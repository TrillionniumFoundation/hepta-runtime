"""Pure HIA supervision policy for the private REA worker lifetime."""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import stat
import subprocess
import sys
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--hepta", type=Path, required=True)
    args = parser.parse_args()
    paths = ["authoring/rea_json_stream_v1/author.py", "authoring/rea_json_stream_v1/policy.pseudo",
             "authoring/public_publication_v1/source_support.py", "native/binary_codec.hepta",
             "native/binary_codec_composition.json"]
    def read(name):
        path = ROOT / name
        st = path.lstat()
        assert path.resolve(strict=True) == path
        assert stat.S_ISREG(st.st_mode) and st.st_nlink == 1
        return path.read_bytes()
    captured = {name: read(name) for name in paths}
    spec = importlib.util.spec_from_file_location("_rea_stream_source_support", ROOT / paths[2])
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta)
    codec = json.loads(captured["native/binary_codec_composition.json"])
    assert SHA(captured["native/binary_codec.hepta"]) == codec["composed_source_sha256"]
    constants = {name: int.from_bytes(value.encode(), "little") for name, value in
                 {"REQUEST": "HRASJQ01", "RESPONSE": "HRASJR01", "STATE": "HRASJW01"}.items()}
    constants.update(INVALID=0xffffffff, CAPACITY=0xfffffffe, MAX_REPLY=3288334336, STACK=512, DATA=8192, CHUNK=65536, WORK=73728)
    token=b"$serde_json::private::RawValue"
    assert len(token)==30
    constants.update({"TOKEN"+str(i):int.from_bytes(token[i*8:(i+1)*8],"little") for i in range(4)})
    raw, aliases, proof = support.compile_new(
        api, captured["native/binary_codec.hepta"], {"load": "f13", "put": "f22"},
        captured[paths[1]].decode(), constants, "runtime_rea_incremental_json_scanner")
    originals = {}
    for name in ("src/mcp/rea_worker_transport.rs", "src/mcp/rea_worker_transport_tests.rs"):
        data = subprocess.check_output(["git", "-C", str(ROOT), "show",
                                        "fdc1b0ba2a173ff8498a7c06cbfbbc27e2cd6f94:" + name])
        expected = {"src/mcp/rea_worker_transport.rs": (16139, "1f3d6d1a7a828b4bbc1c2dce91310d879fa1d3bfb88d24c0af9adb8270710183"), "src/mcp/rea_worker_transport_tests.rs": (5864, "1675d9039f42bfd717a9b7db2f670bb4aad2fe5bd64fc6202126909f7706d22e")}[name]
        assert (len(data), SHA(data)) == expected
        originals[name] = {"bytes": len(data), "sha256": SHA(data)}
    proof.update(schema="hepta.runtime.rea-json-stream.v1", aliases=aliases, constants=constants,
                 input_files={name: {"bytes": len(data), "sha256": SHA(data)} for name, data in captured.items()},
                 original_source=originals, native_executed=False, public_qualified=False,
                 incremental_syntax_only=True, numeric_and_rawvalue_child_required=True, complete_value_pending=True)
    for name, data in captured.items():
        assert read(name) == data, name
    output = ROOT / "native/rea_json_stream.hepta"
    metadata = ROOT / "native/rea_json_stream_composition.json"
    assert not output.exists() and not metadata.exists()
    output.write_bytes(raw)
    metadata.write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    for name, data in captured.items():
        assert read(name) == data, name
    print(json.dumps({"bytes": len(raw), "sha256": SHA(raw),
                      **{k: proof[k] for k in ("functions", "blocks", "operations")}}), flush=True)
if __name__ == "__main__":
    main()
