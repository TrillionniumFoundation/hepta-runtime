"""Pure source/data comparison; neither Rust nor HIA is executed."""
from pathlib import Path
import ast
import difflib
import hashlib
import json
import math
import re
import struct
import time

ROOT=Path(__file__).resolve().parent
LIMIT=1<<64
MAXIMUM=LIMIT-1

def pin(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())

def capture(path):
    before=path.stat();raw=path.read_bytes();after=path.stat()
    fields=('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_mode','st_uid','st_nlink')
    assert tuple(getattr(before,k) for k in fields)==tuple(getattr(after,k) for k in fields)
    return dict(path=str(path.relative_to(ROOT)),**pin(raw),physical=[getattr(after,k) for k in fields])

paths=[ROOT/k for k in ('before/src/mcp/hia_contract.rs','before/src/mcp/hia_contract_tests.rs',
    'source/src/mcp/hia_contract.rs','source/src/mcp/hia_contract_tests.rs',
    'hepta-base/tools/generate_hia_agent_schema.py','hepta-base/docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json')]
before=[capture(p) for p in paths]
started=time.monotonic_ns()
old=paths[0].read_text();oldtests=paths[1].read_text();new=paths[2].read_text();tests=paths[3].read_text()
assert pin(old.encode())['git_blob']=='189e04e1b8014e3f8c7dcb5036a5499a309dc578'
assert pin(oldtests.encode())['git_blob']=='736679adf5d4994111370bef5110265806c61327'
head='/// Check the wire u64 interval without rounding its inclusive maximum to 2^64.\n'
start=new.index(head);end=new.index('fn matches_type',start);helper=new[start:end]
assert 'number < 18_446_744_073_709_551_616.0' in helper
assert 'number.fract() == 0.0' in helper and 'value.as_u64().is_some()' in helper
check_start=new.index('\tif rule.get("type").and_then(Value::as_str) == Some("integer")')
check_end=new.index('\t\tif rule\n',check_start)
branch=new[check_start:check_end]
assert 'Some(u64::MAX)' in branch and 'Some(0)' in branch
assert branch.endswith('} else if let Some(number) = value.as_f64() {\n')
inverse=new.replace(helper,'',1).replace(branch,'\tif let Some(number) = value.as_f64() {\n',1)
assert inverse==old
assert tests.startswith(oldtests)
added=tests[len(oldtests):]
names=re.findall(r'^fn ([A-Za-z0-9_]+)\(',added,re.M)
assert names==['slot_lease_count_preserves_the_exact_unsigned_wire_boundary',
    'slot_lease_count_uses_binary64_semantics_for_floating_json_values']
author=paths[4].read_bytes();assert pin(author)['git_blob']=='8eec67574f0ad914a5576ede245546fa66c42acf'
node=next(n for n in ast.parse(author).body if isinstance(n,ast.Assign)
    and any(isinstance(t,ast.Name) and t.id=='UNSIGNED_U64_HELPER' for t in n.targets))
reference=ast.literal_eval(node.value)
assert 'exponent > 1086' in reference and 'exponent >= 1075' in reference
assert '1844674407370955161' in reference and 'digit > 5' in reference
catalog=json.loads(paths[5].read_bytes())
tool=next(t for t in catalog['tools'] if t['name']=='hia_slot_status')
schema=tool['outputSchema']['properties']['result']['properties']['in_flight_leases']
assert schema=={'type':'integer','minimum':0,'maximum':MAXIMUM}

def binary64_reference(bits):
    exponent=(bits>>52)&2047;fraction=bits&((1<<52)-1)
    if exponent==0:return fraction==0
    if (bits>>63)!=0 or exponent<1023 or exponent>1086:return False
    if exponent>=1075:return True
    return fraction&((1<<(1075-exponent))-1)==0

def numeric_range(value):
    if type(value) is int and 0<=value<=MAXIMUM:return True
    if type(value) not in (int,float):return False
    number=float(value)
    return math.isfinite(number) and number.is_integer() and number>=0.0 and number<float(LIMIT)

checked=0
fractions=sorted({0,1,(1<<52)-1,*[(1<<i) for i in range(52)],*[(1<<i)-1 for i in range(1,53)]})
for sign in (0,1):
    for exponent in range(2048):
        for fraction in fractions:
            bits=(sign<<63)|(exponent<<52)|fraction
            number=struct.unpack('<d',struct.pack('<Q',bits))[0]
            actual=math.isfinite(number) and number.is_integer() and number>=0.0 and number<float(LIMIT)
            assert actual==binary64_reference(bits),(hex(bits),actual)
            checked+=1
cases=[]
for token,want in [('0',True),('-0',True),('1',True),('9007199254740993',True),
    ('18446744073709551614',True),('18446744073709551615',True),('-1',False),
    ('18446744073709551616',False),('18446744073709551617',False),('true',False),('null',False),('"1"',False),
    ('0.0',True),('-0.0',True),('1.0',True),('1e3',True),('9007199254740992.0',True),
    ('18446744073709549568.0',True),('0.5',False),('-0.5',False),
    ('18446744073709551615.0',False),('18446744073709551616.0',False),('1e100',False)]:
    value=json.loads(token);got=numeric_range(value);assert got is want
    cases.append(dict(token=token,accepted=got))
assert float(MAXIMUM)==float(LIMIT)
assert not(float(LIMIT)>float(MAXIMUM))
diff=''
for p in ('src/mcp/hia_contract.rs','src/mcp/hia_contract_tests.rs'):
    a=(ROOT/'before'/p).read_text();b=(ROOT/'source'/p).read_text()
    diff+=''.join(difflib.unified_diff(a.splitlines(True),b.splitlines(True),fromfile='a/'+p,tofile='b/'+p))
(ROOT/'SOURCE.diff').write_text(diff)
after=[capture(p) for p in paths];assert after==before
result=dict(schema='hepta.audit.runtime-u64-source-and-data-check.v1',status='PASS',
    source_base='fe1e1d507d6c9ab69418a9d743859be6a848233c',hepta_reference='352d4edc034859c31fc18eb33c47b36e7d79ee65',
    full_production_inverse_exact=True,old_test_prefix_exact=True,added_rust_methods=names,
    schema_exact_u64_interval=True,catalog_modified=False,binary64_model_cases=checked,token_model_cases=cases,
    original_f64_rounding_counterexample=dict(value=str(LIMIT),old_inclusive_f64_bound_accepts=True,new_exclusive_bound_accepts=False),
    source_before_after_equal=True,rust_compiled=False,rust_tests_executed=False,hia_executed=False,
    live_mcp_calls=False,scope='Source inverse and mathematical data model only; not an execution of Rust serde_json or HIA.',
    elapsed_ns=time.monotonic_ns()-started,inputs=before,outputs=[dict(path=p,**pin((ROOT/'source'/p).read_bytes())) for p in ('src/mcp/hia_contract.rs','src/mcp/hia_contract_tests.rs')])
(ROOT/'STATIC_DATA_RESULT.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
print(json.dumps({k:v for k,v in result.items() if k not in ('inputs','outputs','token_model_cases')}))
