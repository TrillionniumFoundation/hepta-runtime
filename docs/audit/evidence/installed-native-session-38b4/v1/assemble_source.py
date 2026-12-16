"""Splice the explicit scene into frozen source; AST and full inverse only."""
import ast
import difflib
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PATHS = {
    "tests/hia_native_helper_mcp_integration.py": "aff177e71011c0085f1e62b844b26b21977bc483",
    "tests/test_hia_native_helper_mcp_integration.py": "534ef1222ec1c61e89c66ab31db01d7bd49df7de",
}

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def definitions(text):
    lines = text.splitlines(keepends=True)
    return {node.name: "".join(lines[node.lineno - 1:node.end_lineno])
            for node in ast.parse(text).body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}

details, changes = {}, []
for name, old_blob in PATHS.items():
    source = ROOT / "source" / name
    before = ROOT / "before" / name
    if not before.exists():
        raw = source.read_bytes()
        assert pin(raw)["git_blob"] == old_blob
        before.parent.mkdir(parents=True, exist_ok=True)
        before.write_bytes(raw)
    raw = before.read_bytes()
    assert pin(raw)["git_blob"] == old_blob
    old = raw.decode()
    if name.endswith("/hia_native_helper_mcp_integration.py"):
        addition = (ROOT / "SERVICE_ADDITION.py.txt").read_text() + (ROOT / "SESSION_ADDITION.py.txt").read_text()
        marker = "\ndef main(argv=None):\n"
        assert old.count(marker) == 1
        new = old.replace(marker, addition + marker)
        target = '    parser.add_argument("--cold-report", type=Path, required=True)\n'
        args = ('    parser.add_argument("--installed-native-inputs", type=Path,\n'
                '                        help="Explicit existing native installation input manifest; no install/init")\n'
                '    parser.add_argument("--installed-native-inputs-sha256",\n'
                '                        help="Complete raw SHA256 of the original installed-native input manifest")\n')
        assert new.count(target) == 1
        new = new.replace(target, target + args)
        target = '            "the selected image contract is Linux x86_64 LP64")\n'
        branch = ('    installed_selection = installed_native_selection(args)\n'
                  '    if installed_selection is not None:\n'
                  '        return run_installed_native_scene(args, installed_selection)\n')
        assert new.count(target) == 1
        new = new.replace(target, target + branch)
        inverse = new.replace(addition, "", 1).replace(args, "", 1).replace(branch, "", 1)
        assert inverse == old
        unchanged = {k: v for k, v in definitions(old).items() if k != "main"}
        assert all(definitions(new)[k] == v for k, v in unchanged.items())
        assert definitions(new)["main"].replace(args, "", 1).replace(branch, "", 1) == definitions(old)["main"]
    else:
        addition = (ROOT / "TEST_ADDITION.py.txt").read_text()
        marker = '\nif __name__ == "__main__":\n'
        assert old.count(marker) == 1
        new = old.replace(marker, addition + marker)
        assert new.replace(addition, "", 1) == old
        unchanged = definitions(old)
        assert all(definitions(new)[k] == v for k, v in unchanged.items())
    ast.parse(new)
    source.write_text(new)
    details[name] = {"before": pin(raw), "after": pin(new.encode()),
                     "old_complete_top_level_definitions_unchanged": len(unchanged),
                     "complete_inverse_equals_old": True}
    changes.append("".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True),
        fromfile="a/" + name, tofile="b/" + name)))
diff = "".join(changes).encode()
(ROOT / "SOURCE.diff").write_bytes(diff)
(ROOT / "STATIC.json").write_text(json.dumps({"schema": "runtime.installed-native-session.static.v1",
    "parent": "8899afe14031749ccfcfae9b99b9e028cf5276b2", "files": details, "diff": pin(diff),
    "ast_and_full_inverse_only": True, "tests_executed": False,
    "project_native_or_installed_executed": False}, indent=2) + "\n")
print(json.dumps({"files": details, "diff": pin(diff)}, sort_keys=True))
