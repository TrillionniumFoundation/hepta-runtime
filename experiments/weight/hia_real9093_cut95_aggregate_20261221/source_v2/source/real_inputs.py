"""Saved-byte join, no midpoint/projection/interval-intersection reference.

The only arithmetic here is integer wire addressing and field serialization.
Raw projection inputs/outputs and all local/global intervals already exist.
New cut results must match their old exact H26 input before that H26 output is
made available to the aggregate input. No independent caller success flag.
"""
from dataclasses import dataclass
import struct
from io_support import need, read_pin, decode, digest
from retained_dataset import bind_retained_dataset
from saved_projection_adapter import FAMILY_SHA

STATES=319; CUTS=9093; FAMILIES=95; TOTAL=9188
NONE=(1<<64)-1; MAG=(1<<63)-1; LIMIT=(1023+508)<<52
CUT_MAGIC=0x3156363254554348; CUT_OUT=0x3152363254554348
AGG_MAGIC=0x3137343152474148; AGG_OUT=0x3152343152474148
H26_IN=0x0031563632504648; H26_OUT=0x0031523632504648
EXPECTED_AXIS=tuple(i for i in range(98) if i not in (25,29,78))

def word(raw,off):return struct.unpack_from('<Q',raw,off)[0]
def pack_interval(value):
    if value is None:return 1
    need(type(value) in (tuple,list) and len(value)==2 and
         all(type(x)is int for x in value) and 0<=value[0]<=value[1]<=0xfefffffe,
         'saved finite rank interval')
    return (value[1]<<32)|value[0]
def stored_interval(raw,off):
    a,b=struct.unpack_from('<II',raw,off)
    return 1 if (a,b)==(0xffffffff,0xffffffff) else pack_interval((a,b))
def previous_word(t):
    # IEEE numeric adjacent WORD only, no floating or inverse calculation.
    return (1<<63)|1 if (t&MAG)==0 else t+1 if t>>63 else t-1

@dataclass(frozen=True)
class Call:
    ordinal:int
    entry:str
    state:int
    coordinate:int
    wire:bytes
    expected_output:bytes
    expected_workspace:object
    source_state_sha256:str
    source_record_sha256:str
    projection_ordinal:int
    old_projection_input:bytes
    old_projection_output:bytes

class RealPlan:
    def __init__(self,p):
        raw={k:read_pin(v) for k,v in p['dataset_roles'].items()}
        ds=bind_retained_dataset(raw,p['dataset_roles'])
        need(ds.geometry.active_coordinates==EXPECTED_AXIS,'exact original95 axis, not all-three-row coverage')
        self.geometry=ds.geometry;self.states=[];self.records={};self.cuts=[];self.joins={}
        self.accepted_cuts=0;self.accepted_aggregates=0
        self.counters={'dataset_bind_calls':1,'state_byte_decodes':0,'family_byte_decodes':0,
                       'retained_projection_frame_decodes':0,'constant_illegal_records':0,
                       'product_cut_inputs':0,'bias_cut_inputs':0,
                       'global_result_rows_serialized':0,'new_midpoint_or_projection_reference_calls':0}
        old=p['projection_roles']
        catalog=read_pin(old['catalog'])
        need(len(catalog)==872992 and catalog[:8]==b'H26CAT01' and
             struct.unpack_from('<4I',catalog,8)==(1,96,9093,319),'complete prior9093 catalog')
        frames=[]
        old_sha=bytes.fromhex(p['prior_projection_protocol_sha256'])
        for part,count in enumerate((2048,2048,2048,2048,901)):
            b=read_pin(old['frames_%02d'%part])
            need(len(b)==64+count*1648 and b[:64]==struct.pack('<8sIIII32s8x',b'H26PRT01',1,1648,part*2048,count,old_sha),
                 'complete prior native projection physical frame page')
            frames.extend(b[64+i*1648:64+(i+1)*1648] for i in range(count))
        for state in range(STATES):
            b,ss=ds.state_bytes(state)
            need(digest(b)==ss and len(b)==28416,'original indexed state bytes')
            magic,version,axis,n,legal,inner,outer,gh=struct.unpack_from('<8sHHHBBB15x32s',b)
            need((magic,version,axis,n)==(b'S147STA1',1,state,95) and gh.hex()==self.geometry.sha256 and
                 b[17:32]==bytes(15) and b[4024:4096]==bytes(72),'full state header and reserved bytes')
            need(0<inner<=63 and 0<outer<=63 and 0<legal<=63 and inner&~outer==0 and outer&~legal==0,
                 'three original nonempty masks and containment')
            self.states.append((b,ss,legal|(inner<<8)|(outer<<16)))
            self.counters['state_byte_decodes']+=1
            for fi,coord in enumerate(EXPECTED_AXIS):
                rec=b[4096+fi*256:4096+(fi+1)*256]
                rc,kind,flags=struct.unpack_from('<HBB',rec)
                row,feature=divmod(coord,49);target=row+1;cache=496+1176*row
                winner=b[cache+2];lo,hi=self.geometry.intervals[coord]
                need(rc==coord and rec[248:]==bytes(8) and kind in (1,3,4),'frozen actual three kinds')
                need(winner<6 and legal&(1<<winner) and winner!=target,'saved fixed legal competitor')
                winning,local_inner,local_outer=(stored_interval(rec,4+8*k) for k in range(3))
                self.records[state,coord]=(rec,winner,winning,local_inner,local_outer)
                self.counters['family_byte_decodes']+=1
                if kind==4:
                    need(not legal&(1<<target) and winning==1 and flags==0 and rec[28:248]==bytes(220),
                         'target-illegal saved constant; no fabricated cut')
                    self.counters['constant_illegal_records']+=1
                    continue
                need(legal&(1<<target),'nonconstant target is legal')
                t=word(rec,36);prefix=word(rec,28)
                aux=word(b,112+8*feature) if kind==1 else prefix
                need((t&MAG)<LIMIT and ((aux&MAG)<=0x3ff0000000000000 if kind==1 else (aux&MAG)<LIMIT),
                     'actual raw threshold and auxiliary within qualified cut domain')
                if kind==1:
                    need(feature<48 and (aux&MAG)!=0 and flags<=3 and bool(flags&2)==bool(aux>>63) and
                         prefix==word(b,cache+400+8*feature),'bound nonzero hidden and exact saved prefix')
                    self.counters['product_cut_inputs']+=1
                else:
                    need(feature==48 and flags<=1 and prefix==word(b,cache+400+48*8) and t==word(b,cache+8),
                         'bias uses original unrounded midpoint and prefix48')
                    self.counters['bias_cut_inputs']+=1
                need(flags&1==1-(t&1),'closed midpoint parity preserved')
                ordinal=len(self.cuts);frame=frames[ordinal]
                fm,fo,fs,fc,fkind,control,res,ret,source_hash=struct.unpack_from('<8sQHHBBHQ32s',frame)
                need((fm,fo,fs,fc,fkind,res,ret,source_hash)==
                     (b'H26R1471',ordinal,state,coord,kind,0,0,bytes.fromhex(ss)),
                     'actual prior same-subject native projection return')
                old_wire=frame[64:544];old_out=frame[544:608];old_work=frame[608:]
                sign=rec[247];nb=int.from_bytes(rec[44:247],'little').bit_length()
                db=word(old_out,48)
                need(sign in (0,1) and (nb or sign==0) and nb<=1584 and 0<db<=1076,
                     'actual retained cut magnitude capacity and canonical sign')
                need(control==sign|((flags&1)<<1)|((flags&2)<<1) and
                     old_wire[:64]==struct.pack('<8Q',H26_IN,1,480,26,control,lo,hi,0) and
                     old_wire[64:272]==rec[44:247]+bytes(5),'full stored H26 numerator/header join')
                need(old_out[:24]==struct.pack('<3Q',H26_OUT,1,1) and word(old_out,24)==winning and
                     word(old_out,40)==nb and word(old_out,56)==0 and
                     len(old_work)==1040 and old_work[:416]==old_wire[64:480],
                     'full saved projection header, interval and retained workspace copies')
                cat=struct.unpack('<HHHBBIIHHI32s32s8x',catalog[64+ordinal*96:64+(ordinal+1)*96])
                expected_pair=(0xffffffff,0xffffffff) if winning==1 else (winning&0xffffffff,winning>>32)
                need(cat==(state,coord,fi,kind,control,*expected_pair,nb,db,0,
                           bytes.fromhex(digest(rec)),bytes.fromhex(digest(old_wire))),
                     'entire original catalog row and native input identity')
                wire=struct.pack('<8Q',CUT_MAGIC,1,64,0 if kind==1 else 1,t,aux,lo,hi)
                expected=struct.pack('<8Q',CUT_OUT,1,1,0,previous_word(t),control,nb,db)+old_wire
                self.cuts.append(Call(ordinal,'cut',state,coord,wire,expected,None,ss,digest(rec),ordinal,old_wire,old_out))
                self.counters['retained_projection_frame_decodes']+=1
        need(len(self.cuts)==9093 and self.counters['product_cut_inputs']==8901 and
             self.counters['bias_cut_inputs']==192 and self.counters['constant_illegal_records']==21212,
             'all30305 actual records with exact fixed branch counts')
        need(self.geometry.sha256==p['subject']['geometry_sha256'] and
             p['subject']['original_family_report_sha256']==FAMILY_SHA,
             'separate geometry file and original family report identities')
        global_result=decode(read_pin(p['global_result']))
        need(global_result['parent_sha256']==p['subject']['parent_sha256'] and
             global_result['geometry_sha256']==p['subject']['original_family_report_sha256'] and
             global_result['status']=='CONDITIONAL_MATHEMATICAL_CORE_COMPLETE' and
             global_result['new_parameter_or_checkpoint_selected'] is False and
             global_result['value_or_ndu_optimum_claimed'] is False,'original result scope/identity')
        self.global_rows=global_result['all147_families']
        need(len(self.global_rows)==147 and all(r['coordinate']==i for i,r in enumerate(self.global_rows)),
             'complete original147 result order')
        for i,r in enumerate(self.global_rows):
            need(r['status']==('ALL319_CONDITIONAL_CONSTRAINTS_COMPLETED' if i in EXPECTED_AXIS else
                              'PRIOR_GEOMETRIC_EMPTY_NO_NEW_INVERSION'),'52 prior empty families preserved')

    def accept_cut(self,call,actual_output,actual_workspace):
        need(call is self.cuts[self.accepted_cuts] and actual_output==call.expected_output,
             'new actual cut full544 bytes equal saved-data serialization')
        need(len(actual_workspace)==1040 and actual_workspace[624:832]==call.old_projection_input[64:272] and
             actual_workspace[832:1040]==call.old_projection_input[272:480],
             'actual new cut full N/D workspace equals prior native input')
        need(actual_output[64:]==call.old_projection_input,'same complete480B input before retained output reuse')
        self.joins[call.state,call.coordinate]=word(call.old_projection_output,24)
        self.accepted_cuts+=1

    def aggregate(self,family_index):
        need(self.accepted_cuts==CUTS and len(self.joins)==CUTS and family_index==self.accepted_aggregates,
             'all new cut joins required and canonical aggregate order')
        coord=EXPECTED_AXIS[family_index];lo,hi=self.geometry.intervals[coord]
        wire=bytearray(struct.pack('<8Q',AGG_MAGIC,1,10272,319,coord,lo,hi,0))
        expected=bytearray(10400);struct.pack_into('<6Q',expected,0,AGG_OUT,1,1,319,coord,(hi<<32)|lo)
        for state,(_,_,masks) in enumerate(self.states):
            rec,winner,winning,local_inner,local_outer=self.records[state,coord]
            kind=rec[2]
            if kind in (1,3):
                need((state,coord) in self.joins and self.joins[state,coord]==winning,'actual join supplies winning interval')
                winning=self.joins[state,coord]
            else:need(kind==4 and winning==1,'unchanged illegal-target constant')
            wire+=struct.pack('<4Q',state,masks,winner,winning)
            struct.pack_into('<4Q',expected,192+32*state,state,local_inner,local_outer,
                             int(local_inner==1)|2*int(local_outer==1))
        work=bytearray(128)
        for arm,out_base,work_base in (('inner',48,0),('outer',104,64)):
            r=self.global_rows[coord][arm];empty=r['empty_states']
            need(type(empty)is list and all(type(s)is int and 0<=s<319 for s in empty) and empty==sorted(set(empty)),
                 'original complete empty-state list')
            values=(r['lower'],r['upper'],NONE if r['lower_witness']is None else r['lower_witness'],
                    NONE if r['upper_witness']is None else r['upper_witness'],len(empty),NONE if not empty else empty[0])
            struct.pack_into('<7Q',expected,out_base,*values,pack_interval(r['interval']))
            struct.pack_into('<8Q',work,work_base,*values,0,0)
        struct.pack_into('<Q',expected,160,319)
        need(len(wire)==10272,'complete319 actual aggregate records')
        self.counters['global_result_rows_serialized']+=1
        return Call(CUTS+family_index,'aggregate',NONE,coord,bytes(wire),bytes(expected),bytes(work),
                    '', '', NONE,b'',b'')

    def accept_aggregate(self,call,output,workspace):
        need(call.ordinal==CUTS+self.accepted_aggregates and output==call.expected_output and
             workspace==call.expected_workspace,'full aggregate output/workspace and all saved witnesses')
        self.accepted_aggregates+=1
