"""Read-only producer-manifest audit before the frozen native backend replay.

No scientific parameter or model computation is changed. Selected backend files
must belong to the completed producer run and its pre-test candidate seal.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
from pathlib import Path

HERE=Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--data-dir',required=True,type=Path)
    ap.add_argument('--output',type=Path,default=HERE/'evidence/qvi_origin_audit.json')
    args=ap.parse_args()
    plan_bytes=(HERE/'QVI_INTEGRATION_FROZEN.json').read_bytes()
    plan=json.loads(plan_bytes)
    def read(name):
        raw=(args.data_dir/name).read_bytes()
        return raw,json.loads(raw)
    complete_raw,complete=read('COMPLETE.json')
    manifest_raw,manifest=read('MANIFEST.json')
    results_raw,results=read('RESULTS.json')
    candidates_raw,candidates=read('CANDIDATES_FROZEN.json')
    if complete['status']!='complete':
        raise ValueError('producer did not complete')
    for record in (complete,manifest,results,candidates):
        if record['protocol_sha256']!=plan['science_protocol_sha256']:
            raise ValueError('producer protocol identity differs')
    if complete['results_sha256']!=sha(results_raw) or complete['manifest_sha256']!=sha(manifest_raw):
        raise ValueError('completion receipt does not authenticate result/manifest')
    seal_sha=sha(candidates_raw)
    if results['candidate_seal_sha256']!=seal_sha or complete['candidate_seal_sha256']!=seal_sha:
        raise ValueError('candidate seal differs from completed result')
    if not candidates['all_eight_edits_frozen'] or candidates['new_official_test_scores_seen'] or candidates['official_test_read']:
        raise ValueError('producer did not seal all candidates before official test')
    selected=['fit_packets.npz','feature_cache.npz']
    for parent in plan['parents']:
        selected.append(f'packets/{parent}.ldlt9.f64le')
        selected.extend(f'models/{parent}__{arm}.hcsnq' for arm in ('parent','full_direct','full_gd'))
    observed={}
    for name in selected:
        identity=manifest['files'][name]
        path=Path(name)
        if path.is_absolute() or '..' in path.parts:
            raise ValueError('nonrelative producer manifest path')
        raw=(args.data_dir/path).read_bytes()
        actual=dict(bytes=len(raw),sha256=sha(raw))
        if actual!=identity:
            raise ValueError('producer file differs: '+name)
        observed[name]=actual
    for name,identity in candidates['files'].items():
        if manifest['files'].get(name)!=identity:
            raise ValueError('candidate-sealed file differs: '+name)
    for parent in plan['parents']:
        if observed[f'models/{parent}__parent.hcsnq']['sha256']!=plan['parent_sha256'][parent]:
            raise ValueError('original parent identity differs')
    report=dict(schema='wsp24-qvi-producer-origin-audit-v1',status='pass',
        created_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        scope='Read-only artifact provenance; no native call, feature extraction, fit or score',
        auditor_source_sha256=sha(Path(__file__).read_bytes()),backend_plan_sha256=sha(plan_bytes),
        science_protocol_sha256=plan['science_protocol_sha256'],
        producer_complete_sha256=sha(complete_raw),producer_manifest_sha256=sha(manifest_raw),
        producer_results_sha256=sha(results_raw),candidate_seal_sha256=seal_sha,
        selected_producer_file_bytes_verified=len(observed),
        candidate_sealed_file_identities_match_manifest=len(candidates['files']),
        producer_manifest_entries_authenticated=len(manifest['files']),
        selected_backend_files={name:observed[name] for name in selected},
        source_seal_sha256=results['source_seal_sha256'],all_eight_candidates_sealed_before_test=True)
    with args.output.open('x') as f:
        json.dump(report,f,indent=2,sort_keys=True);f.write('\n')
    print(json.dumps(dict(status='pass',selected_producer_files_verified=len(observed))))


if __name__=='__main__':
    main()
