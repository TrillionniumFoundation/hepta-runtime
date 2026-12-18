"""Finite-score test inputs and a Python-numeric first-legal oracle.

This module does not import HIA, run a native library, read model parameters, or
evaluate an Actor. It preserves score words when packing the input wire.
"""
import struct

MAGIC=int.from_bytes(b'HFARGM01','little')
SIGN=1<<63

def wire(rows):
    return struct.pack('<6Q',MAGIC,1,len(rows),6,56,0)+b''.join(struct.pack('<7Q',mask,*words) for mask,words in rows)

def oracle(rows):
    result=[]
    for mask,words in rows:
        assert 0<mask<64 and len(words)==6
        values=struct.unpack('<6d',struct.pack('<6Q',*words))
        legal=[i for i in range(6) if mask&(1<<i)]
        # Python compares numeric binary64 values; first occurrence wins ties.
        result.append(max(legal,key=lambda i:values[i]))
    return bytes(result)

def fixtures():
    cases=[]
    def valid(name,rows):
        raw=wire(rows)
        cases.append({'name':name,'raw':raw,'output_bytes':len(rows),'expected_status':0,'expected':oracle(rows)})
    def bad(name,raw,size,status,override=None):
        cases.append({'name':name,'raw':raw,'output_bytes':size,'expected_status':status,'abi_override':override})

    # Exhaust all signed-zero patterns and all 63 legal masks.
    zeros=[(mask,tuple(SIGN if signs&(1<<a) else 0 for a in range(6)))
           for signs in range(64) for mask in range(1,64)]
    valid('all_signed_zero_patterns_all_masks',zeros)

    # Exact IEEE words: zeros, least/greatest subnormal, smallest normal,
    # neighbors around one, ordinary normals, and largest finite magnitudes.
    positive=[0,1,0x000fffffffffffff,0x0010000000000000,
              0x3fefffffffffffff,0x3ff0000000000000,0x3ff0000000000001,
              0x4000000000000000,0x7feffffffffffffe,0x7fefffffffffffff]
    words=positive+[w|SIGN for w in positive]
    ordered_pairs=[(mask,(a,b,a,b,a,b)) for a in words for b in words for mask in range(1,64)]
    for start in range(0,len(ordered_pairs),4096):
        valid('boundary_pairs_all_masks_'+str(start//4096),ordered_pairs[start:start+4096])
    valid('exact_maximum_4096_rows',[(1<<5,(0,0,0,0,0,0x8000000000000001))]*4096)

    base=wire([(63,(0,0,0,0,0,0))])
    def altered(offset,value,raw=base):
        out=bytearray(raw);struct.pack_into('<Q',out,offset,value);return bytes(out)
    for offset,value,name in [(0,0,'magic'),(8,2,'version'),(24,5,'action_count'),(32,48,'row_width'),(40,1,'reserved')]:
        bad('reject_'+name,altered(offset,value),1,1)
    for n in (0,4097,(1<<64)-1):bad('reject_N_'+str(n),altered(16,n),1,2)
    for size in (0,1,47,48,103):bad('reject_short_'+str(size),base[:size],1,2)
    bad('reject_trailing_byte',base+b'\x00',1,2)
    bad('reject_output_short',base,0,2);bad('reject_output_long',base,2,2)
    for mask in (0,64,(1<<64)-1):bad('reject_mask_'+str(mask),altered(48,mask),1,3)
    nonfinite=[0x7ff0000000000000,0xfff0000000000000,0x7ff0000000000001,
               0xfff0000000000001,0x7ff8000000000000,0xfff8000000000000]
    for action in range(6):
        for word in nonfinite:
            bad('reject_nonfinite_slot_'+str(action)+'_'+hex(word),altered(56+8*action,word),1,4)
    # Even an illegal action's nonfinite score invalidates the whole row.
    masked=wire([(1,(0,0,0,0,0,0x7ff8000000000000))])
    bad('reject_nonfinite_masked_action',masked,1,4)
    two=wire([(1,(0,0,0,0,0,0)),(1,(0,0,0,0,0,0))])
    bad('reject_last_row_mask_before_any_output',altered(48+56,0,two),2,3)
    bad('reject_last_row_nonfinite_before_any_output',altered(56+56+40,0x7ff0000000000000,two),2,4)
    # Only existing borrowed-ABI refusal semantics; no pointer dereference tests.
    for override,abi in [('alias',4),('null_input',2),('null_output',2),('address_overflow',3),('extent_limit',1)]:
        bad('reject_ABI_'+override,base,1,abi<<32,override)
    return cases

if __name__=='__main__':
    import hashlib,json
    rows=[]
    for c in fixtures():
        record={k:v for k,v in c.items() if k not in ('raw','expected')}
        record.update(input_bytes=len(c['raw']),input_sha256=hashlib.sha256(c['raw']).hexdigest())
        if 'expected' in c:record['expected_sha256']=hashlib.sha256(c['expected']).hexdigest()
        rows.append(record)
    print(json.dumps({'fixture_calls':len(rows),'positive_calls':sum(c['expected_status']==0 for c in rows),
        'native_calls':0,'Actor_calls':0,'cases':rows},sort_keys=True,indent=2))
