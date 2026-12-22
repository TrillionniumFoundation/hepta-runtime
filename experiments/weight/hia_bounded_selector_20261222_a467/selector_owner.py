# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Host ownership binding for an actual pinned native selector; no host ranking."""
import json,struct
from hashlib import sha256
from selector_codegen import TARGET,OUT_MAGIC,U64
from owner_metadata_v2 import OwnerRejected,wire

class NativeSelector:
    def __init__(self,backend,lease):
        self.backend=backend
        self.lease=json.loads(wire(lease))
    def select(self,raw,extent):
        if type(raw) is not bytes or type(extent) is not int:
            raise OwnerRejected('E_WSP_SELECTION_INPUT','immutable bytes and exact extent required')
        result=self.backend.invoke(self.lease,TARGET,[{'bytes_hex':raw.hex()},{'byte_length':extent,'fill_byte':165}])
        if result.get('termination_confirmed') is not True or result.get('status')!='returned':
            raise RuntimeError('native selection has no confirmed complete return')
        if wire(result.get('artifact'))!=wire(self.lease['artifact']) or result.get('generation')!=self.lease['generation']:
            raise RuntimeError('selection changed original code lease')
        values=result.get('values')
        if type(values) is not list or len(values)!=1 or type(values[0]) is not int or not 0<=values[0]<=6:
            raise RuntimeError('noncanonical selection status')
        buffers=result.get('buffers',[])
        if len(buffers)!=2 or [(v.get('argument'),v.get('kind')) for v in buffers]!=[(0,'readbuf'),(1,'mutbuf')]:
            raise RuntimeError('selection omitted exact external snapshots')
        readback=self.backend.read(buffers[0]['artifact']);output=self.backend.read(buffers[1]['artifact'])
        if readback!=raw or len(output)!=extent:raise RuntimeError('selection snapshot or extent changed')
        status=values[0]
        report={'status':status,'input_sha256':sha256(raw).hexdigest(),'output_sha256':sha256(output).hexdigest(),
          'lease':self.lease,'invocation':result,'selection_only':True,'native_computed_metrics':False,
          'weight_changes_applied':False,'selected':None,'inverse':[],'reasons':[]}
        if status>=2:
            if output!=bytes([165])*extent:raise RuntimeError('malformed batch exposed an output prefix')
            report['malformed_output_unchanged']=True
            return report,output
        header=struct.unpack_from('<8Q',output)
        n=struct.unpack_from('<Q',raw,16)[0];e=struct.unpack_from('<Q',raw,32)[0]
        if n>32 or e>8192 or extent!=64+16*n+16*e:raise RuntimeError('success escaped input bounds')
        batch=struct.unpack_from('<2Q',raw,96)
        if header[0]!=OUT_MAGIC or tuple(header[6:8])!=batch:raise RuntimeError('selection batch identity changed')
        selected,ordinal,count,rejected,feasible=header[1:6]
        report['reasons']=[list(struct.unpack_from('<2Q',output,64+16*i)) for i in range(n)]
        report.update(rejected_mask=rejected,feasible_mask=feasible)
        if status==1:
            if (selected,ordinal,count)!=(U64,U64,0) or feasible!=0:raise RuntimeError('no-selection response contradicted its scope')
            return report,output
        if ordinal>=n or selected>=64 or not 1<=count<=e:raise RuntimeError('selected record escaped bounds')
        row=struct.unpack_from('<8Q',raw,128+64*ordinal)
        if (row[0],row[6])!=(selected,count):raise RuntimeError('selected ID/count changed')
        start=row[5];r=struct.unpack_from('<Q',raw,24)[0]
        editbase=128+n*64+r*16
        inverse=[struct.unpack_from('<2Q',output,64+16*n+16*j) for j in range(count)]
        for j,(coord,index) in enumerate(inverse):
            if index!=start+j or coord!=struct.unpack_from('<Q',raw,editbase+8*index)[0]:
                raise RuntimeError('inverse reference escaped selected frozen edit slice')
        if not (feasible>>selected)&1 or (rejected>>selected)&1:raise RuntimeError('selected feasibility masks disagree')
        report['selected']={'id':selected,'ordinal':ordinal,'count':count,'start':start}
        report['inverse']=[list(x) for x in inverse]
        return report,output
