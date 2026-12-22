"""Copy completed sources, finite summaries and control receipts; no target import."""
from pathlib import Path
import hashlib, json

ROOT = Path(__file__).resolve().parent
OUT = ROOT / 'public_delivery'
OUT.mkdir(exist_ok=False)
REPOSITORY = 'TrillionniumFoundation/hepta-runtime'
PREFIX = 'research/wsp_b49_saved_quality_formal_bridge_20261222_0b80'
items = []

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def add(src, rel):
    raw = Path(src).read_bytes()
    text = raw.decode('utf-8')
    dst = OUT / rel
    assert not dst.exists()
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(raw)
    lines = len(text.splitlines())
    items.append({'path': PREFIX + '/' + rel, 'relative': rel,
        'local_path': str(dst), 'source': str(src), **pin(raw),
        'git_blob_sha': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest(),
        'lines': lines, 'source_doc_lines': lines if dst.suffix in
            ('.py', '.sh', '.md', '.hepta', '.hia', '.patch', '.diff') else 0})

protocol = json.loads((ROOT / 'cases/original_qp/PROTOCOL_FROZEN.json').read_text())
for row in protocol['sources']:
    src = ROOT / 'source' / row['path']
    assert pin(src.read_bytes()) == {k: row[k] for k in ('bytes', 'sha256')}
    add(src, 'source/' + row['path'])
for name in ['qualify_slot_once.py', 'prepare_metadata_only.py',
             'bind_completed_qualification.py', 'archive_completed_once.py']:
    add(ROOT / name, 'source/' + name)
add(Path(__file__), 'source/prepare_publication.py')
for name in ['README.zh.md', 'INTEGRATION_REVIEW_ZH.md',
             'QUALIFICATION_COMPLETED_AND_CASE_REVIEW_ZH.md']:
    add(ROOT / name, name)
for name in ['HEAD_RECOVERY_SOURCE_DIFF.patch', 'FINAL_HEAD_AND_QUALIFICATION_DIFF.patch']:
    add(ROOT / name, 'review/' + name)
for name in ['FINAL_CASE_REVIEW_INDEX.json', 'ROOT_FINAL_CASE_FREEZE.json',
             'SOURCE_ONLY_PINS_FINAL.json', 'QUALIFICATION_BINDING_RECEIPT.json',
             'METADATA_PREPARATION_INITIAL_MISSING_FILE.json',
             'METADATA_PREPARATION_RECEIPT.json', 'SOURCE_FREEZE_METADATA_REVISION.json']:
    add(ROOT / name, 'protocol/' + name)
for name in ['SAVED_TRANSACTION_BYTE_AUDIT.json', 'FULL_STAGE_READBACK.json']:
    add(ROOT / name, 'review/' + name)
peer = ROOT.parent / 'b49_hia_saved_quality_bridge_independent_review_v1'
for name in ['FINAL_STATIC_REVIEW_ZH.md', 'STATIC_INPUT_BYTE_CHECK.json', 'FINAL_CASE_BYTE_CHECK.json']:
    add(peer / name, 'review/' + name)
recovered = ROOT / 'archive_execution/recovered'
for name in ['HIA_SOURCE.hepta', 'HIA_CORE.json', 'HIA_BUILD.json', 'HIA_PRIOR_RESULT.json',
             'EXPECTED_TOOL_CONTRACTS.json']:
    add(recovered / 'original_qp/inputs' / name, 'reused_native/' + name)
for case in ['original_qp', 'exact_repair']:
    base = ROOT / 'cases' / case
    for name in ['PROTOCOL_FROZEN.json', 'H_REQUEST_FROZEN.json', 'H_ORIGINAL_START.json',
                 'H_ORIGINAL_TERMINAL.json', 'ROOT_ORIGINAL_H_READBACK.json',
                 'TERMINAL_FROM_H_STDOUT.json', 'STAGE_INPUT_INDEX_COMPLETE.json']:
        add(base / name, 'cases/' + case + '/' + name)
    for stream in ['stdout', 'stderr']:
        add(base / ('H_FULL_' + stream + '.bin'), 'cases/' + case + '/H_FULL_' + stream + '.log')
    for name in ['RESULT.json', 'BOUND_QUALITY_DECISION.json', 'HEAD.json',
                 'OUTPUT_MANIFEST.json', 'NATIVE_LOAD.json',
                 'NATIVE_forward_RECEIPT.json', 'NATIVE_inverse_RECEIPT.json']:
        add(recovered / case / 'output' / name, 'cases/' + case + '/' + name)
qualification = ROOT / 'slot_fault_qualification'
for name in ['PROTOCOL_FROZEN.json', 'H_REQUEST_FROZEN.json', 'H_ORIGINAL_START.json',
             'H_ORIGINAL_TERMINAL.json', 'ROOT_ORIGINAL_H_READBACK.json',
             'ROOT_QUALIFICATION_FREEZE_AUTHORIZATION.json', 'STAGE_FULL_READBACK.json']:
    add(qualification / name, 'qualification/' + name)
for name in ['RESULT.json', 'HEAD.json']:
    add(qualification / 'downloaded_output' / name, 'qualification/' + name)
add(qualification / 'FULL_OUTPUT_READBACK.json', 'review/QUALIFICATION_FULL_OUTPUT_READBACK.json')
for stream in ['stdout', 'stderr']:
    add(qualification / ('H_FULL_' + stream + '.bin'), 'qualification/H_FULL_' + stream + '.log')
for name in ['H_REQUEST_FROZEN.json', 'H_ORIGINAL_START.json', 'H_ORIGINAL_TERMINAL.json']:
    add(ROOT / 'archive_execution' / name, 'archive/' + name)
for name in ['FULL_ARCHIVE_READBACK.json', 'ROOT_FULL_ARCHIVE_READBACK.json']:
    add(ROOT / 'archive_execution' / name, 'review/' + name)
add(recovered / 'ARCHIVE_MANIFEST.json', 'archive/ARCHIVE_MANIFEST.json')
add(ROOT / 'metadata/RUNTIME_CURRENT_FILE_INFO_RAW.json', 'protocol/RUNTIME_CURRENT_FILE_INFO_RAW.json')
audit = json.loads((ROOT / 'archive_execution/FULL_ARCHIVE_READBACK.json').read_text())
archive_name = 'Hepta_B49_Saved_Quality_Formal_Bridge_20261222_0b80.remote.private.zip'
archive = {'schema': 'hepta.b49-saved-quality.private-archive-index.v1',
    'name': archive_name, **audit['archive'],
    'host': 'x230', 'path': '/home/qian/HeptaWspRead49F64Bridge0b80V1/b49_saved_quality_bridge_v1/delivery_v1/' + archive_name,
    'version': audit['remote_version'], 'CRC_members': audit['zip_members_crc_verified'],
    'SHA_manifest_members': audit['member_sha_verified'],
    'expanded_bytes': audit['expanded_bytes_including_manifest'],
    'contains': 'two full case source/protocol/input/output sets, confirmed runtime artifacts, shared fault qualification, archive source and manifest',
    'operator_H_control_receipts': 'published separately; not added to this immutable 194-member ZIP',
    'native_memory_evidence': 'wire/output and saved checks; no separately retained complete before/after mmap pages',
    'public_payload_exclusions': ['parameter bodies', 'Q/action arrays', 'axis payload', 'session raw bytes', 'MCP patch/read transcript payloads'],
    'Library': 'existing quota rejection retained; no duplicate upload attempted',
    'no_new_scientific_or_native_execution': True}
path = ROOT / 'PRIVATE_ARCHIVE_INDEX.json'
path.write_text(json.dumps(archive, ensure_ascii=False, indent=2) + '\n')
add(path, path.name)
inventory = {'repository': REPOSITORY, 'prefix': PREFIX, 'file_count_excluding_index': len(items),
    'files': items, 'total_bytes_excluding_index': sum(x['bytes'] for x in items),
    'private_payloads_excluded': True, 'no_new_scientific_execution': True}
path = ROOT / 'PUBLICATION_INDEX.json'
path.write_text(json.dumps(inventory, ensure_ascii=False, indent=2) + '\n')
add(path, path.name)
batches = []
current = []
lines = 0
for item in items:
    n = item['source_doc_lines']
    assert n < 500
    if current and (lines + n >= 500 or len(current) >= 12):
        batches.append({'files': current, 'source_doc_lines': lines})
        current, lines = [], 0
    current.append(item)
    lines += n
if current:
    batches.append({'files': current, 'source_doc_lines': lines})
plan = {'repository': REPOSITORY, 'prefix': PREFIX, 'files': items, 'batches': batches,
    'file_count': len(items), 'bytes': sum(x['bytes'] for x in items),
    'source_doc_lines': sum(x['source_doc_lines'] for x in items)}
(ROOT / 'PUBLICATION_PLAN.json').write_text(json.dumps(plan, ensure_ascii=False, indent=2) + '\n')
print(json.dumps({k: v for k, v in plan.items() if k not in ('files', 'batches')}, ensure_ascii=False))
print(json.dumps([{'batch': i + 1, 'files': len(x['files']), 'source_doc_lines': x['source_doc_lines']}
    for i, x in enumerate(batches)]))
