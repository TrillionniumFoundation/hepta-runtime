"""SOURCE_ONLY bounded raw-fixture adapter; definitions do not evaluate cases."""
import struct

def make_cases(accepted, rejected):
    if type(accepted) is not tuple or type(rejected) is not tuple or (len(accepted),len(rejected))!=(32,16):
        raise ValueError('fixed source tuple dimensions')
    result=[]
    for name,t,c,literal in accepted:
        if not (type(t) is int and type(c) is int and 0<=t<1<<64 and 0<=c<1<<64):
            raise ValueError('literal raw words')
        wire=struct.pack('<8Q',0x0031563436414948,1,64,t,c,0,0,0)
        result.append({'id':name,'kind':'semantic','wire':wire,'output_bytes':64,
            'work_bytes':832,'expected_core_status':0,'literal_result_word':literal})
    seed=struct.pack('<8Q',0x0031563436414948,1,64,0x3ff0000000000000,0,0,0,0)
    for name,field,value,status in rejected:
        wire=bytearray(seed);output_bytes=64;work_bytes=832
        if field=='input_bytes':
            if value==63:wire=wire[:63]
            elif value==65:wire.extend(b'\0')
            else:raise ValueError('literal input length')
        elif field=='output_bytes':
            if value!=63:raise ValueError('literal output length')
            output_bytes=value
        elif field=='work_bytes':
            if value!=831:raise ValueError('literal workspace length')
            work_bytes=value
        elif field in ('u64_at_0','u64_at_8','u64_at_16','u64_at_24','u64_at_32','u64_at_40','u64_at_48','u64_at_56'):
            struct.pack_into('<Q',wire,int(field[7:]),value)
        else:raise ValueError('fixed mutation kind')
        result.append({'id':name,'kind':'preflight_refusal','wire':bytes(wire),
            'output_bytes':output_bytes,'work_bytes':work_bytes,
            'expected_core_status':status,'literal_result_word':None})
    if len({c['id'] for c in result})!=48:raise ValueError('unique fixed cases')
    return result
