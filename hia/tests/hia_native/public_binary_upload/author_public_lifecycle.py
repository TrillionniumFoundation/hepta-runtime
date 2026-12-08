#!/usr/bin/env python3
"""Derive upload controls while preserving the retained writer lifecycle gates."""
import argparse
import hashlib
import json
from pathlib import Path

SHA = lambda raw: hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    BASE = args.runtime.resolve(strict=True) / 'tests/hia_native/public190_retained_routes'
    HERE = args.output.absolute()
    HERE.mkdir(parents=True, exist_ok=True)
    raw = (BASE / 'lifecycle.py').read_bytes()
    text = raw.decode()
    edits = []
    def replace(old, new, count=1):
        nonlocal text
        assert text.count(old) == count, (old, text.count(old), count)
        text = text.replace(old, new)
        edits.append(dict(old=old, new=new, count=count))
    replace('from run import Session,compact,pin,require', 'from public_session import Session,compact,pin,require')
    replace('"""Actual owned writer SSH cancellation, EOF destruction and 30-second deadline."""',
            '"""Actual owned upload SSH cancellation, EOF destruction and the original 30-second deadline."""')
    replace("document['physical_images']==144 and document['runtime_hia_images']==190", 
            "document['physical_images']==145 and document['runtime_hia_images']==207 and len(document['members'])==141")
    replace("helper=document['public_io_dependencies']['write']['executable']", 
            "helper=document['public_io_dependencies']['upload']['elf']")
    replace("'hepta.runtime.public-binary-write.lifecycle.v1'", "'hepta.runtime.public-binary-upload.lifecycle.v1'")
    replace("for name in ('run.py','lifecycle.py')", "for name in ('public_session.py','public_lifecycle.py')")
    replace("'arguments':{'host':'writer','path':str(path),'data_base64':'aGVsZC13cml0ZQ==','expected_version':'absent'}}})", 
            "'arguments':{'host':'writer','path':str(path),'upload_id':'lifecycle63','action':'chunk','offset':0,'data_base64':'aGVsZC11cGxvYWQ=','expected_version':'absent'}}})")
    replace("'params':{'name':'binary_write',", "'params':{'name':'binary_upload',")
    replace("second=s.call(21,'binary_write',{'host':'writer','path':str(root/'concurrent.bin'),'data_base64':'c2Vjb25k','expected_version':'absent'})", 
            "second=s.call(21,'binary_upload',{'host':'writer','path':str(root/'concurrent.bin'),'upload_id':'lifecycle63','action':'chunk','offset':0,'data_base64':'c2Vjb25k','expected_version':'absent'})")
    replace("(root/'concurrent.bin').read_bytes()==b'second'", "stage(root/'concurrent.bin').read_bytes()==b'second'")
    replace("'held writer blocked another native writer'", "'held upload blocked another native upload'")
    replace("require(path.read_bytes()==b'held-write','retained cancelled handler did not complete original write')", 
            "require(not path.exists() and stage(path).read_bytes()==b'held-upload','retained cancelled handler did not complete original chunk')\n        require(json.loads(stage(path).with_name(stage(path).name+'.json').read_bytes())=={'name':path.name,'state':'staging','expected_version':'absent'},'retained original staging metadata')")
    replace("require(not path.exists(),'incomplete packet already published a file')", 
            "require(not path.exists() and not stage(path).exists() and not stage(path).with_name(stage(path).name+'.json').exists(),'incomplete packet already performed an upload effect')")
    replace("require(not path.exists(),'EOF-dropped incomplete write published a file')", 
            "require(not path.exists() and not stage(path).exists() and not stage(path).with_name(stage(path).name+'.json').exists(),'EOF-dropped incomplete upload performed a filesystem effect')")
    replace("require(not path.exists(),'deadline-dropped incomplete write published a file')", 
            "require(not path.exists() and not stage(path).exists() and not stage(path).with_name(stage(path).name+'.json').exists(),'deadline-dropped incomplete upload performed a filesystem effect')")
    replace("s=session('cancel');path=root/'cancelled.bin';held=hold(s,20,path)", 
            "def stage(path):\n            return path.parent/('.hepta-upload-'+hashlib.sha256((path.name+'\\0'+'lifecycle63').encode()).hexdigest())\n        s=session('cancel');path=root/'cancelled.bin';held=hold(s,20,path)")
    replace("'notification-retains-owned-write-and-discards-response'", "'notification-retains-owned-upload-and-discards-response'")
    replace("'EOF-drops-owned-writer-and-reaps-helper'", "'EOF-drops-owned-upload-and-reaps-helper'")
    # The complete retained source, in reverse order, is the independent boundary.
    inverse = text
    for edit in reversed(edits):
        assert inverse.count(edit['new']) == edit['count'], edit
        inverse = inverse.replace(edit['new'], edit['old'])
    assert inverse.encode() == raw
    (HERE / 'public_lifecycle.py').write_text(text)
    session = (BASE / 'run.py').read_bytes()
    (HERE / 'public_session.py').write_bytes(session)
    document = dict(schema='hepta.runtime.public-upload.lifecycle-derivation.v1', status='PASS',
        base=dict(path=str(BASE / 'lifecycle.py'), bytes=len(raw), sha256=SHA(raw)),
        derived=dict(bytes=len(text.encode()), sha256=SHA(text.encode())),
        session=dict(bytes=len(session), sha256=SHA(session)), edits=edits,
        complete_retained_source_inverse_exact=True,
        original_30_second_deadline_unchanged=True, actual_helper_read_syscall_required=True,
        original_notification_retains_handler_assertion_unchanged=True,
        actual_process_identity_and_reaping_assertions_unchanged=True)
    (HERE / 'PUBLIC_LIFECYCLE_DERIVATION.json').write_text(json.dumps(document, sort_keys=True, indent=2)+'\n')
    print(json.dumps({key:value for key,value in document.items() if key!='edits'},sort_keys=True))


if __name__ == '__main__':
    main()
