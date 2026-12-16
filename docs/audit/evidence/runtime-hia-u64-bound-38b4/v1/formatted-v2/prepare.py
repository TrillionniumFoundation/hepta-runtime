from pathlib import Path
import difflib,hashlib,json
ROOT=Path(__file__).resolve().parent
OLD=Path('/tmp/runtime-hia-capability-contract-001/source/src/mcp/hia_contract_tests.rs')
FORMAT=Path('/tmp/runtime-hia-u64-original-49864968794/job153659561502/members/format.log')
def pin(x):
 return {'bytes':len(x),'sha256':hashlib.sha256(x).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()}
old=OLD.read_bytes(); assert pin(old)['git_blob']=='a2a823203fdd95888ab7cdf47442e03b9c5b05a9'
fmt=FORMAT.read_text()
before='\n'.join(x[1:] for x in fmt.splitlines() if x.startswith('-'))+'\n'
after='\n'.join(x[1:] for x in fmt.splitlines() if x.startswith('+'))+'\n'
assert before=='\t\tassert!(check(schema, &value, "in_flight_leases", 0).is_err(), "{text}");\n'
assert after=='\t\tassert!(\n\t\t\tcheck(schema, &value, "in_flight_leases", 0).is_err(),\n\t\t\t"{text}"\n\t\t);\n'
assert old.count(before.encode())==1
new=old.replace(before.encode(),after.encode())
assert new.count(after.encode())==1 and new.replace(after.encode(),before.encode())==old
assert b''.join(old.split())==b''.join(new.split())
target=ROOT/'source/src/mcp/hia_contract_tests.rs';target.parent.mkdir(parents=True,exist_ok=True)
target.write_bytes(new)
(ROOT/'ORIGINAL.rs').write_bytes(old)
diff=''.join(difflib.unified_diff(old.decode().splitlines(True),new.decode().splitlines(True),fromfile='a/src/mcp/hia_contract_tests.rs',tofile='b/src/mcp/hia_contract_tests.rs'))
(ROOT/'SOURCE.diff').write_text(diff)
result={'schema':'runtime.u64.format-successor-static.v1','status':'PASS_FORMAT_DIFF_APPLIED_FROM_ORIGINAL_CI',
 'parent':'dc0e3bce92f418fc200d835afae9ddc140505b67','original_run':49864968794,'original_job':153659561502,
 'format_log':pin(FORMAT.read_bytes()),'path':'src/mcp/hia_contract_tests.rs','before':pin(old),'after':pin(new),'diff':pin(diff.encode()),
 'only_original_formatter_hunk':True,'full_inverse_equal':True,'nonwhitespace_bytes_identical':True,
 'production_blob_unchanged':'399f9c2fb40e046d4c2cf557eb845845bea116f2',
 'rustfmt_executed_locally':False,'rust_tests_executed':False,'nextest_qualification':False}
(ROOT/'STATIC.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
print(json.dumps(result,sort_keys=True))
