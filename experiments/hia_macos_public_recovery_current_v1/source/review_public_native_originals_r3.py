"""Read-only semantic review of the complete native Mac original artifacts."""
import base64
from collections import Counter
import hashlib
import json
from pathlib import Path
import stat
import zipfile

HERE = Path(__file__).resolve().parent
ARCHIVE = Path('/mnt/data/hia_core_runtime_a79e/original_artifacts/mac_public_7e6e_r3/Mac_7e6e_Policy_And_Public_Originals_R3.zip')
OLD = Path('/mnt/data/hia_core_runtime_a79e/original_artifacts/mac_public_7e6e_r1/Mac_7e6e_Build_And_Public_Originals_R1.zip')
PAIR = {'runtime': '7e6e30cd30f3b4b83286835e0a72ccb79e262d53', 'core': 'b0a7ad3ff2c01f1f68e4b03461c470bca355343b'}
PREFIX = 'mac-public-native-r3/'

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()

def reply(raw):
    items = [json.loads(line[6:]) for line in raw.decode().splitlines()
             if line.startswith('data: ') and line[6:].strip()]
    assert len(items) == 1
    return items[0]

def text(result):
    assert len(result['content']) == 1 and result['content'][0]['type'] == 'text'
    return result['content'][0]['text']

def main():
    assert pin(ARCHIVE.read_bytes()) == {'bytes': 5264482, 'sha256': '2cbb1cec3f874de7a0b03c0d70d0fde9fcb204b0e89d511ace7465829d4ac5a8'}
    with zipfile.ZipFile(ARCHIVE) as z, zipfile.ZipFile(OLD) as old:
        manifest = json.loads(z.read('MEMBERS.json'))
        assert len(z.namelist()) == 143 and set(z.namelist()) == set(manifest['files']) | {'MEMBERS.json'}
        assert z.testzip() is None and manifest['credential_contents_included'] is False
        for name, row in manifest['files'].items():
            assert pin(z.read(name)) == {k: row[k] for k in ('bytes', 'sha256')}
            assert stat.S_IMODE(z.getinfo(name).external_attr >> 16) == row['mode']
        native_raw = z.read(PREFIX + 'REPORT.json')
        owner_raw = z.read('mac-public-native-owner-r3/REPORT.json')
        native, owner = json.loads(native_raw), json.loads(owner_raw)
        assert pin(native_raw) == {'bytes': 9186, 'sha256': '278f0ea9316cb925218e5a350bf0cb066e9b27a8f3ddce8ae6a908045cfbab98'}
        assert pin(owner_raw) == {'bytes': 6959, 'sha256': '39e1af799a51ba92c7429e98801a0dc4911c475a3e44a2a0faf8299c55fc3588'}
        assert owner['source_pair'] == PAIR and owner['status'] == native['status'] == 'PASS'
        assert native['schema'] == 'hepta.macos.private-public-subset.v3'
        assert owner['native_finite_public_subset_checks_passed'] is True
        assert owner['native_finite_public_subset_qualified'] is True and owner['direct_child_namespace_echild'] is True
        assert owner['evidence_errors'] == native['cleanup_errors'] == []
        assert owner['command']['returncode'] == 0 and owner['command']['timeout_seconds'] == 240
        assert owner['observer_dispatches'] == 1 and owner['elapsed_seconds'] < 240
        assert len(native['checks']) == 10 and all(c['passed'] is True for c in native['checks'])
        checks = {c['name']: c['detail'] for c in native['checks']}
        for field in ('system_service_installed', 'whole_worker_qualified', 'cross_boot_recovery_qualified',
                      'full_runtime_release_qualified', 'arm_hia_native_read_qualified', 'linux_manager_qualified',
                      'ssh_authentication_qualified', 'remote_process_execution_qualified',
                      'authenticated_chatgpt_caller_isolation', 'automatic_effect_retry'):
            assert native[field] is False
        physical_counts = {}
        for key, count in (('runtime', 11652), ('core', 4765)):
            assert owner[key + '_source_unchanged'] is True and native[key + '_commit'] == PAIR[key]
            stem = 'mac-public-native-owner-r3/' + key.upper() + '_SOURCE_'
            before, after = z.read(stem + 'BEFORE.json'), z.read(stem + 'AFTER.json')
            assert before == after
            assert len(json.loads(before)) == count
            assert before == old.read('mac-product-build-r1/' + key.upper() + '_SOURCE_BEFORE.json')
            physical_counts[key] = count
        build = json.loads(old.read('mac-product-build-r1/REPORT.json'))
        assert build['status'] == 'FAIL' and build['commands'][2]['returncode'] == 0
        assert build['commands'][3]['returncode'] == 0 and build['commands'][4]['returncode'] == 1
        assert checks['actual native build and full source admission']['build_scope']['original_wrapper_reclassified'] is False
        assert native['installation']['binary']['sha256'] == '621238de2e2dafd64460439c2c938ba25845c9094bf881a717cbfa36ca69a081'
        assert len(native['controllers']) == 2 and native['controllers'][0]['pid'] != native['controllers'][1]['pid']
        for i, controller in enumerate(native['controllers']):
            assert controller['original_popen_reaped'] is True and controller['returncode'] == 0
            for stream in ('stdout', 'stderr'):
                assert z.read(PREFIX + 'controller-' + str(i) + '.' + stream) == b''
        old_negative = reply(old.read('mac-public-native-r1/epoch-0-0006.response.bin'))['result']
        assert text(old_negative) == 'idempotency_key is mandatory and must contain 1..256 nonblank bytes'
        old_request = json.loads(old.read('mac-public-native-r1/epoch-0-0006.request.json'))
        assert 'idempotency_key' not in old_request['params']['arguments']
        result = {'schema': 'hepta.audit.mac-native-public-originals-semantic-review.v1', 'status': 'PASS',
                  'archive': {'path': str(ARCHIVE), **pin(ARCHIVE.read_bytes())}, 'archive_members': 143,
                  'source_pair': PAIR, 'full_physical_source_counts': physical_counts,
                  'native_report': pin(native_raw), 'owner_report': pin(owner_raw),
                  'original_build_wrapper_status': 'FAIL', 'original_build_phase_status': 'PASS',
                  'prior_negative_supported_only_parameter_refusal': True, 'old_report_rewritten': False,
                  'finite_checks': 10, 'original_budget_seconds': 240, 'controllers_reaped': 2,
                  'whole_worker_qualified': False, 'full_release_qualified': False, 'new_native_executions': 0}
        names = sorted(n for n in z.namelist() if n.startswith(PREFIX) and n.endswith('.request.json'))
        assert len(names) == 37
        assert sum('/epoch-0-' in n for n in names) == 25 and sum('/epoch-1-' in n for n in names) == 12
        calls, original_bindings, starts, pending, reconstructions = Counter(), {}, Counter(), {}, []
        origins = {}
        for name in names:
            request = json.loads(z.read(name))
            raw = z.read(name.replace('.request.json', '.response.bin'))
            transport = json.loads(z.read(name.replace('.request.json', '.transport.json')))
            assert pin(raw) == {key: transport[key] for key in ('bytes', 'sha256')}
            method = request['method']
            epoch = int(name.split('/epoch-')[1][0])
            if method == 'notifications/initialized':
                assert transport['status'] == 202 and not raw and 'id' not in request
                calls[method] += 1
                continue
            assert transport['status'] == 200 and transport['content_type'] == 'text/event-stream'
            response = reply(raw)
            assert response['jsonrpc'] == request['jsonrpc'] == '2.0' and response['id'] == request['id']
            assert 'error' not in response
            value = response['result']
            if method == 'initialize':
                assert value['protocolVersion'] == '2025-11-25'
                calls[method] += 1
                continue
            if method == 'tools/list':
                assert len(value['tools']) == len({v['name'] for v in value['tools']}) == 114
                assert checks['native public MCP discovery']['catalog_sha256'] == pin(canonical(value))['sha256']
                calls[method] += 1
                continue
            assert method == 'tools/call'
            tool, args = request['params']['name'], request['params']['arguments']
            calls[tool] += 1
            if tool == 'view':
                if args['path'].endswith('/workspace/read.txt'):
                    assert value['isError'] is False
                    assert text(value) == '1:17|MAC_NATIVE_PRIVATE_INSTALL_READ_OK\n2:d2|unicode: α 中文'
                else:
                    assert value['isError'] is True
                    assert text(value) == 'local path `' + args['path'] + '` is outside configured controller workspaces'
                continue
            if tool == 'process_start':
                assert args == {'args': [], 'executable': '/usr/bin/true', 'host': 'mac-readonly-observed',
                                'idempotency_key': 'mac-public-execution-policy-refusal-v1', 'timeout_seconds': 3}
                assert value['isError'] is True
                assert text(value) == 'process execution is disabled for host `mac-readonly-observed`'
                policy = checks['remote execution remains disabled']
                assert policy['fully_specified_request'] is True and policy['reason'] == 'execution_policy_disabled'
                assert policy['request_sha256'] == pin(canonical(args))['sha256']
                assert policy['response_sha256'] == pin(canonical(value))['sha256']
                continue
            if tool == 'request_start' and value['isError'] is True:
                assert text(value) == 'async key unavailable to this scope, arguments or current policy'
                assert args['idempotency_key'] in original_bindings
                assert original_bindings[args['idempotency_key']][0] != args['operation']
                continue
            assert value['isError'] is False
            data = json.loads(text(value))
            assert data['automatic_retry'] is False and data['authenticated_chatgpt_caller_isolation'] is False
            if tool == 'request_start':
                key, operation = args['idempotency_key'], args['operation']
                if data['reused'] is False:
                    assert epoch == 0 and key not in original_bindings
                    original_bindings[key] = (operation, data['request_id'])
                    origins[data['request_id']] = operation['tool']
                    assert data == checks['original ' + operation['tool'] + ' request retained']['admission']
                else:
                    assert original_bindings[key] == (operation, data['request_id'])
                    assert data['this_call_dispatch_started'] is False and data['original_request_replayed'] is False
                starts[(epoch, data['reused'])] += 1
            elif tool == 'request_status':
                assert data['request_id'] == args['request_id'] and data['request_id'] in origins
                assert data['async_state'] == data['dispatch_state'] == 'completed'
                assert data['result_state'] == 'stored' and data['audit_metadata_available'] is True
                assert data['owned_future_active'] is False and data['execution_resume_after_restart'] is False
            elif tool == 'request_result':
                rid = data['request_id']
                assert rid == args['request_id'] and rid in origins and args['limit'] == 509
                part = base64.b64decode(data['data_base64'], validate=True)
                assert data['offset'] == args['offset']
                assert len(part) <= args['limit'] and data['next_offset'] == data['offset'] + len(part)
                assert data['immutable_snapshot'] is True and data['delivery_proven'] is False
                assert data['ownership_scope'] == data['session_scope'] == 'authenticated_private_operator_credential'
                original = z.read(PREFIX + origins[rid] + '.original-result.json')
                assert data['total_bytes'] == len(original) and data['result_sha256'] == pin(original)['sha256']
                assert data['eof'] is (data['next_offset'] == len(original))
                if data['offset'] == 0:
                    assert rid not in pending
                    pending[rid] = (bytearray(), [])
                buffer, pages = pending[rid]
                assert len(buffer) == data['offset']
                buffer.extend(part); pages.append(name)
                if data['eof']:
                    assert bytes(buffer) == original
                    parsed = json.loads(original)
                    assert parsed['isError'] is False
                    assert parsed['_meta']['io.hepta.runtime/request-v8']['request_id'] == rid
                    reconstructions.append({'epoch': epoch, 'tool': origins[rid], 'request_id': rid,
                                            'pages': len(pages), **pin(original)})
                    del pending[rid]
            else:
                raise AssertionError('unexpected RPC tool: ' + tool)
        assert not pending and len(original_bindings) == 2 and len(reconstructions) == 6
        assert starts == {(0, False): 2, (0, True): 2, (1, True): 2}
        assert calls == {'initialize': 2, 'notifications/initialized': 2, 'tools/list': 1, 'view': 2,
                         'process_start': 1, 'request_start': 7, 'request_status': 4, 'request_result': 18}
        for tool, pages, size in (('effective_config', 4, 1604), ('host_list', 2, 566)):
            matches = [r for r in reconstructions if r['tool'] == tool]
            assert len(matches) == 3 and all(r['pages'] == pages and r['bytes'] == size for r in matches)
            assert len({r['sha256'] for r in matches}) == len({r['request_id'] for r in matches}) == 1
        assert checks['same-controller original id and full result replay']['new_bindings'] == 0
        assert checks['same-prefix controller restart observes original requests']['new_bindings'] == 0
        result.update(rpc_calls=dict(calls), complete_rpc_records=37, original_async_bindings=2,
                      same_controller_reused_bindings=2, new_controller_reused_bindings=2,
                      complete_original_result_reconstructions=reconstructions,
                      execution_policy_negative_reaches_exact_policy_refusal=True)
    status = json.loads((HERE/'public-native-original-r3/status.json').read_bytes())
    observed = json.loads((HERE/'public-native-original-r3/read.json').read_bytes())
    assert status['job_id'] == observed['job_id'] == '1a2a3b68593-d253-1439a'
    assert status['state'] == 'succeeded' and status['exit_code'] == 0
    assert status['cancelled'] is False and status['timed_out'] is False
    assert status['output_complete'] is True and status['output_durable'] is True
    assert status['terminal_publication_confirmed'] is True
    for key in ('stdout', 'stderr'):
        row = observed[key]
        raw = bytes.fromhex(row['bytes_hex'])
        assert row['text'].encode() == raw and row['eof'] is True
        assert row['offset'] == 0 and row['next_offset'] == row['size'] == len(raw)
        assert status['log_bytes'][key] == {'seen': len(raw), 'stored': len(raw)}
        assert status['log_synced'][key] is True and status['log_truncated'][key] is False
        assert status['log_errors'][key] is None
    assert not observed['stderr']['text']
    completion = json.loads(observed['stdout']['text'])
    assert completion['status'] == 'PASS'
    assert {k: completion['report'][k] for k in ('bytes', 'sha256')} == result['owner_report']
    result['original_h_job_id'] = status['job_id']
    raw = (json.dumps(result, sort_keys=True, indent=2) + '\n').encode()
    path = HERE/'PUBLIC_NATIVE_SEMANTIC_REVIEW_R3.json'
    with path.open('xb') as f:
        assert f.write(raw) == len(raw)
    print(json.dumps({'status': 'PASS', 'report': str(path), **pin(raw)}, sort_keys=True))


if __name__ == '__main__':
    main()
