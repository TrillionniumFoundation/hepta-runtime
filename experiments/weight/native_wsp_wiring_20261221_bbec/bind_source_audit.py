"""Retain source identities for a read-only wiring review, without Git mutation."""
from pathlib import Path
import hashlib, json, subprocess

OUT = Path(__file__).resolve().parent
REPOS = Path('/tmp/bbec3217471b-repos')
RUNTIME = [
    'src/mcp/server.rs', 'src/mcp/weight.rs', 'src/mcp/weight_config.rs',
    'src/mcp/weight_native.rs', 'src/mcp/weight_tensor.rs',
    'src/mcp/weight_artifact.rs', 'src/mcp/weight_artifact_cohort.rs',
    'src/mcp/weight_forward.rs', 'src/mcp/weight_guard.rs',
    'src/mcp/weight_guard_journal.rs', 'src/mcp/weight_ridge.rs',
    'src/mcp/weight_ridge_qr.rs', 'src/mcp/weight_trust_region.rs',
    'src/mcp/hia_provider.rs', 'src/mcp/weight_guard_tests.rs',
    'src/mcp/weight_guard_journal_tests.rs', 'src/mcp/weight_artifact_tests.rs',
    'src/mcp/weight_artifact_cohort_tests.rs', 'workers/weight/PROTOCOL.md',
    'workers/weight/weight_runtime/providers.py',
    'workers/weight/weight_runtime/patches.py',
    'workers/weight/weight_runtime/session.py',
    'workers/weight/weight_runtime/artifacts.py',
    'workers/weight/weight_runtime/mechanism.py',
    'workers/weight/weight_runtime/analysis.py',
    'workers/weight/weight_runtime/transport.py',
    'workers/weight/tests/test_session.py',
    'docs/weight-runtime/RUST_OWNER.md',
    'docs/weight-runtime/NATIVE_ARTIFACTS.md',
    'docs/weight-runtime/NATIVE_LINEAR.md', 'docs/HIA_AGENT_NATIVE_MCP.md',
]

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

records = []
for repo, names in [('hepta-runtime', RUNTIME),
                    ('hepta-private-ci', ['codex-rs/hepta-neuron/src/weight_edit.rs'])]:
    root = REPOS / repo
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
    for name in names:
        raw = subprocess.check_output(['git', 'show', commit+':'+name], cwd=root)
        blob = subprocess.check_output(['git', 'rev-parse', commit+':'+name], cwd=root, text=True).strip()
        records.append({'repository': repo, 'commit': commit, 'path': name,
                        'git_blob': blob, 'sha256': sha(raw), 'bytes': len(raw)})
bridge = Path('/tmp/bbec3217471b-native-bridge')
for name in ['src/run_bridge.py', 'src/research_transaction.py',
             'private/transaction/artifact_transaction.py',
             'private/transaction/f64_codec.py', 'private/transaction/f64_layout.py',
             'attempt2/PROTOCOL_FROZEN.json', 'public/RESULT.json']:
    raw = (bridge/name).read_bytes()
    records.append({'repository': None, 'path': str(bridge/name),
                    'sha256': sha(raw), 'bytes': len(raw)})
prior = OUT/'source_snapshots/hepta-runtime/SOURCE_MANIFEST.json'
records.append({'repository': None, 'path': str(prior),
                'sha256': sha(prior.read_bytes()), 'bytes': prior.stat().st_size})
body = {'schema': 'hepta.readonly.native-wsp-wiring-source-bindings.v1',
        'scope': 'source inspection and retained-byte verification only',
        'tests_executed': 0, 'model_or_native_scientific_calls': 0,
        'source_read_depth': 'functions identified in the accompanying review; not a whole-repository audit',
        'records': records}
raw = (json.dumps(body, ensure_ascii=False, sort_keys=True, indent=2)+'\n').encode()
path = OUT/'SOURCE_AUDIT_BINDINGS.json'
with path.open('xb') as stream:
    stream.write(raw)
print(json.dumps({'path': str(path), 'sha256': sha(raw), 'bytes': len(raw),
                  'source_records': len(records)}))
