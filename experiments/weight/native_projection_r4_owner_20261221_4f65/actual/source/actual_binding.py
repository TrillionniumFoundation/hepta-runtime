"""Raw-word causal joins only; no projection reference or F64 norm."""
import struct
from io_support import canonical,need,parse,sha,stable_read
from actual_inputs import f32_exact_word
from actual_wire import admit_bound_wire

N=112263146002103006206191890674319089359

def stored_inputs(root,p):
    def read(name,size):return stable_read(root/name,size)
    source=read('inputs/SHARED_PARAMETERS.f64le',5488)
    q32=read('inputs/E6_Q147.f32le',588);q64=read('inputs/E6_Q147.f64le',1176)
    r=read('actual_inputs/ORIGINAL_R196.f64le',1568)
    r3=read('actual_inputs/R3_HEAD196.f64le',1568);e6=read('actual_inputs/E6_HEAD196.f64le',1568)
    b=source[441*8:490*8]
    need(len(source)==5488 and r==source[490*8:686*8],'true R196 container slice')
    need(r3==source[:147*8]+b and e6==q64+b and b!=r[1176:],'unchanged nonzero-contribution F64 B49')
    need(sha(r3)==p['r3_head_sha256'] and sha(e6)==p['e6_head_sha256'],'full196 pins')
    r3gzip=read('inputs/R3_MODEL.json.gz',192<<10);e6gzip=read('inputs/E6_MODEL.json.gz',192<<10)
    need(sha(r3gzip)==p['r3_gzip_sha256'] and sha(e6gzip)==p['e6_gzip_sha256'],'whole model identities')
    return {'source':source,'R196':r,'B49':b,'R3_head':r3,'e6_head':e6,
            'q32':q32,'q64':q64,'R3_gzip':r3gzip,'e6_gzip':e6gzip}

def verify_box_input(root,p,values):
    c=p['cases'][0];wire=stable_read(root/c['wire']['path'],9664)
    header=stable_read(root/c['header']['path'],256)
    rows=b''.join(struct.pack('<8Q',i,r,N&((1<<64)-1),N>>64,128,q,0,0)
        for i,(r,q) in enumerate(zip(struct.unpack('<196Q',values['R196'])[:147],struct.unpack('<147Q',values['q64']))))
    digests=[p['problem_sha256'],sha(values['source']),sha(values['e6_gzip']),sha(values['q32']),sha(values['e6_head']),sha(rows)]
    expected=struct.pack('<8Q',int.from_bytes(b'HBXD0002','little'),2,147,64,101312,1,1,0)+b''.join(bytes.fromhex(h) for h in digests)
    need(header==expected and wire==expected+rows,'original center/exact eta/old query/complete box bindings')

def projection_join(raw,values):
    need(len(raw)==101312,'complete native box output')
    selected=b''.join(struct.pack('<I',struct.unpack_from('<Q',raw,3008+96*i+40)[0]) for i in range(147))
    need(selected==values['q32'],'native selection equals all original e6 F32 words')
    lifted=b''.join(struct.pack('<Q',f32_exact_word(w)) for w in struct.unpack('<147I',selected))
    need(lifted==values['q64'],'native-selected words lift exactly to original e6 F64 words')
    full=lifted+values['B49'];need(full==values['e6_head'],'planner output plus literal B49 is existing complete head')
    return full,{'native_output_sha256':sha(raw),'selected_F32_sha256':sha(selected),'lifted_F64_sha256':sha(lifted),
        'complete196_sha256':sha(full),'existing_candidate_unchanged':True,'F32_lift_word_checks':147,
        'B49_requantized':False,'candidate_searches':0}

def verify_R4_input(root,p,values,projected):
    c=p['cases'][1];wire=stable_read(root/c['wire']['path'],6528)
    header=stable_read(root/c['header']['path'],256)
    return admit_bound_wire(wire,header,c['wire']['sha256'],p['problem_sha256'],values['source'],
        values['e6_gzip'],values['R196'],projected)
