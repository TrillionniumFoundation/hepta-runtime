"""Literal wire codec. No scientific potential is constructed by import."""
import struct
from rawmass_layout import *

def encode(nodes, edges, mode, commitments):
    n,e=len(nodes),len(edges)
    if len(commitments)!=8 or any(type(x) is not bytes or len(x)!=32 for x in commitments):
        raise ValueError('eight exact32-byte commitments')
    h=(MAGIC,1,mode,n,e,NODE_BYTES,EDGE_BYTES,GRID_SHIFT,MAG_LIMBS,
       MAX_DEGREE,6,HEADER_BYTES,HEADER_BYTES+NODE_BYTES*n,output_bytes(n),0,0)
    return (struct.pack('<16Q',*h)+b''.join(commitments)
            +b''.join(struct.pack('<8Q',*row) for row in nodes)
            +b''.join(struct.pack('<3Q',*row) for row in edges))

def replace_word(wire, offset, value):
    result=bytearray(wire)
    struct.pack_into('<Q',result,offset,value)
    return bytes(result)
