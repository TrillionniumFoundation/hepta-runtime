#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Deterministic request/identity boundary vectors and explicit private-frame controls."""
import hashlib, random, struct

COLLECTIONS = ('summary','sources','names','mappings')
PROFILE = b'hepta.source-map-declarations.v2'
ERRORS = {
 'source map exceeds 8 MiB':16,
 'source-map page requires limit 1..=256 and offset <=200000':17,
 'source-map continuation requires expected_analysis_sha256':18,
 'source-map summary has no continuation rows':19,
 'source-map analysis identity must be a complete lowercase SHA-256':20,
 'source-map query line must be one-based':21,
 'source-map input or decoder identity changed':22,
}
def q(*values):
    return struct.pack('<'+'Q'*len(values),*values)
def identities(text):
    digest=hashlib.sha256(text.encode()).hexdigest()
    return digest,hashlib.sha256(PROFILE+b'\0'+digest.encode()).hexdigest()
def frame(request, mode):
    expected=request['expected_analysis_sha256']
    digest=b'' if expected is None else expected.encode()
    text=request['text'].encode()
    pos=request['generated_position']
    return b'HSRQ0001'+q(1,mode,len(text),COLLECTIONS.index(request['collection']),
        request['offset'],request['limit'],int(expected is not None),len(digest),
        int(pos is not None),pos['line'] if pos else 0,pos['column'] if pos else 0,0,0,0,0)+digest+text
def vectors():
    cases,requests=[],[]
    baseline='{"version":3,"mappings":""}'
    def add(label,text=baseline,mode=1,capacity=217,workspace=2056,**kwargs):
        request=dict(text=text,expected_analysis_sha256=None,collection='summary',
                     offset=0,limit=64,generated_position=None)
        request.update(kwargs)
        if request['expected_analysis_sha256']=='@correct':
            request['expected_analysis_sha256']=identities(text)[1]
        number=len(requests)
        requests.append({'op':'request','mode':mode,'request':request})
        cases.append(dict(label=label,input=frame(request,mode),mode=mode,request=request,
                          capacity=capacity,workspace=workspace,reference_index=number,
                          vm=len(text.encode())<=4096))
    for col in COLLECTIONS:
        for limit in [1,64,256]:
            for offset in [0,1,200000,200001]:
                for mode in [0,1]:
                    add(f'page-{col}-{limit}-{offset}-mode{mode}',mode=mode,
                        collection=col,limit=limit,offset=offset,
                        expected_analysis_sha256='@correct' if offset else None)
    for limit in [0,257,2**64-1]:
        for mode in [0,1]:
            add(f'invalid-limit-{limit}-mode{mode}',mode=mode,limit=limit)
    for line,column in [(0,0),(0,2**32-1),(1,0),(1,2**32-1),(2,17),(2**32-1,0),(2**32-1,2**32-1)]:
        for mode in [0,1]:
            add(f'position-{line}-{column}-mode{mode}',mode=mode,
                generated_position={'line':line,'column':column})
    for value in ['', '0', '0'*63,'0'*65,'F'*64,'g'*64,'é'*32,'\0'*64]:
        add('bad-digest-'+repr(value[:3])+'-'+str(len(value.encode())),
            expected_analysis_sha256=value)
    for index in range(64):
        bad='0'*index+'A'+'0'*(63-index)
        add(f'bad-digest-byte-{index}',expected_analysis_sha256=bad)
    for mode in [0,1]:
        add(f'well-formed-wrong-identity-mode{mode}',mode=mode,expected_analysis_sha256='0'*64)
        add(f'legacy-profile-identity-mode{mode}',mode=mode,
            expected_analysis_sha256=hashlib.sha256(b'hepta.source-map-declarations.v1\0'+identities(baseline)[0].encode()).hexdigest())
    add('priority-page-before-continuation',limit=0,offset=200001,generated_position={'line':0,'column':0})
    add('priority-continuation-before-summary',offset=1)
    add('priority-summary-before-format',offset=1,expected_analysis_sha256='bad')
    add('priority-format-before-query',expected_analysis_sha256='bad',generated_position={'line':0,'column':0})
    add('priority-query-before-identity',expected_analysis_sha256='0'*64,generated_position={'line':0,'column':0})
    for size in [0,1,2,3,7,15,31,54,55,56,57,62,63,64,65,118,119,120,121,126,127,128,129,255,256,511,512,1023,1024]:
        add(f'sha-padding-{size}','a'*size,expected_analysis_sha256='@correct')
    for i,text in enumerate(['\0','é','中文','😀','a\r\nb\rc\nd\u2028e\u2029f','\ufeff\0\u0085𝄞','{not JSON}','[]','null']):
        add(f'unicode-or-unparsed-text-{i}',text,expected_analysis_sha256='@correct')
    rng=random.Random(0xcf09)
    alphabet='aZ09 "{}\\\n\r\té中😀𐀀\u2028\u0085\0'
    for i in range(32):
        text=''.join(rng.choice(alphabet) for _ in range(rng.randrange(1,130)))
        add(f'random-utf8-{i}',text,expected_analysis_sha256='@correct')
    add('validator-min-output',mode=0,capacity=64,workspace=2048)
    add('identity-min-output',mode=1,capacity=192,workspace=2048)
    for n in [8388607,8388608,8388609]:
        add(f'map-byte-boundary-{n}','a'*n,mode=1,expected_analysis_sha256=None)
    add('priority-size-before-all-scalars','a'*8388609,limit=0,offset=200001,
        expected_analysis_sha256='bad',generated_position={'line':0,'column':0})
    base_request=dict(text=baseline,expected_analysis_sha256=None,collection='summary',
                      offset=0,limit=64,generated_position=None)
    base=frame(base_request,1)
    def private(label,data,code=225,capacity=217,workspace=2056):
        cases.append(dict(label='private-'+label,input=data,mode=1,request=None,
                          capacity=capacity,workspace=workspace,reference_index=None,code=code,vm=True))
    def changed(offset,value,data=base):
        raw=bytearray(data)
        raw[offset:offset+8]=q(value)
        return bytes(raw)
    private('empty',b'')
    private('short-header',base[:127])
    private('truncated',base[:-1])
    private('extra-tail',base+b'\0')
    private('magic',b'BAD00001'+base[8:])
    for offset,value in [(8,0),(16,2),(32,4),(56,2),(72,2),(80,2**32),(88,2**32),
                         (64,1),(24,2**64-1),(64,2**64-1),
                         (80,1),(88,1),(96,1),(104,1),(112,1),(120,1)]:
        private(f'header-{offset}-{value}',changed(offset,value))
    for capacity in [0,63,64,191]:
        private(f'output-capacity-{capacity}',base,224,capacity=capacity)
    for workspace in [0,2047]:
        private(f'workspace-capacity-{workspace}',base,224,workspace=workspace)
    for i,bad in enumerate([b'\x80',b'\xc0\x80',b'\xc2',b'\xe0\x80\x80',b'\xed\xa0\x80',
                            b'\xf0\x80\x80\x80',b'\xf4\x90\x80\x80',b'\xf5\x80\x80\x80',b'\xff']):
        private(f'utf8-text-{i}',changed(24,len(bad),base[:128])+bad)
    # A UTF-8 scalar may not cross the expected-digest/text boundary.
    raw=bytearray(base[:128]);raw[24:32]=q(1);raw[56:64]=q(1);raw[64:72]=q(1)
    private('utf8-cross-field',bytes(raw)+b'\xc2\x80')
    assert len({c['label'] for c in cases})==len(cases)
    return cases,requests
