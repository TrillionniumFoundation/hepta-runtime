"""Author bounded-step HIA Value ownership; development only."""
from pathlib import Path
import argparse, ast, hashlib, importlib.util, json, stat, sys
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--part", choices=("decode", "finish"), required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    paths = ["authoring/rea_value_stream_v1/author.py", "authoring/rea_value_stream_v1/" + args.part + ".pseudo",
             "authoring/rea_json_stream_v1/policy.pseudo", "native/rea_json_stream.hepta",
             "authoring/public_publication_v1/source_support.py", "native/binary_codec.hepta",
             "native/binary_codec_composition.json"]
    def read(name):
        p = ROOT / name
        st = p.lstat()
        assert stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and p.resolve(strict=True) == p
        return p.read_bytes()
    captured = {name: read(name) for name in paths}
    assert SHA(captured[paths[2]]) == "b118cd7011c110072013f5ff8bc4bcc36b59b4497fcd97e0c0c09b1df4fb3e30"
    assert SHA(captured[paths[3]]) == "b4421ec215a3096969c319bf0d9b2861c2d5307f6fd93719a591994df22398a3"
    spec = importlib.util.spec_from_file_location("_rea_value_source_support", ROOT / paths[4])
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta)
    codec = json.loads(captured[paths[6]])
    assert SHA(captured[paths[5]]) == codec["composed_source_sha256"]
    constants = {name: int.from_bytes(word.encode(), "little") for name, word in {
        "REQUEST": "HRAVDQ01" if args.part == "decode" else "HRAVFQ01",
        "RESPONSE": "HRAVDR01" if args.part == "decode" else "HRAVFR01",
        "STATE": "HRAVDW01"}.items()}
    constants.update(INVALID=0xffffffff, CAPACITY=0xfffffffe, MAX_REPLY=3288334336,
                     STACK=512, DATA=8192, CHUNK=65536, EXTRA=73728, ARENA=77824, NODE=96)
    token = b"$serde_json::private::RawValue"
    constants.update({"TOKEN"+str(i): int.from_bytes(token[i*8:(i+1)*8], "little") for i in range(4)})
    candidate = captured[paths[1]].decode()
    original = {n.name: n for n in ast.parse(captured[paths[2]]).body}
    derived = {n.name: n for n in ast.parse(candidate).body}
    retained = {}
    changed = []
    for name in sorted(original.keys() & derived.keys()):
        before = ast.dump(original[name], include_attributes=False)
        after = ast.dump(derived[name], include_attributes=False)
        if before == after:
            retained[name] = SHA(before.encode())
        else:
            changed.append(name)
    if args.part == "decode":
        assert set(changed) == {"entry", "drive", "publish", "consume", "begin_value", "begin_string", "string"}
        assert original.keys() <= derived.keys()
    raw, aliases, proof = support.compile_new(api, captured[paths[5]],
        {"load": "f13", "put": "f22"}, candidate, constants, "runtime_rea_value_" + args.part)
    proof.update(schema="hepta.runtime.rea-value-" + args.part + ".v1", aliases=aliases,
        constants=constants, input_files={name: {"bytes": len(v), "sha256": SHA(v)} for name,v in captured.items()},
        original_scanner_retained_ast=retained, original_scanner_changed_functions=changed,
        maximum_external_feed_bytes=65536, external_reply_limit=3288334336,
        native_executed=False, public_qualified=False, complete_value_qualified=False)
    for name, before in captured.items():
        assert read(name) == before, name
    path = args.output or ROOT / ("native/rea_value_" + args.part + ".hepta")
    metadata = path.with_suffix(".composition.json")
    assert not path.exists() and not metadata.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    metadata.write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    for name, before in captured.items():
        assert read(name) == before, name
    print(json.dumps({"bytes":len(raw), "sha256":SHA(raw), **{k:proof[k] for k in ("functions","blocks","operations")}}), flush=True)
if __name__ == "__main__":
    main()
