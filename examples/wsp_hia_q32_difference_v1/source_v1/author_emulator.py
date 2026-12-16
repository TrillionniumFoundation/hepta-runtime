# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Host-only checked u64 interpretation of the sealed authoring AST, never native."""
import ast
from pathlib import Path
import contract as c

class Wrap(ast.NodeTransformer):
    def visit_BinOp(self,node):
        self.generic_visit(node)
        if isinstance(node.op,(ast.Add,ast.Sub,ast.Mult)):
            return ast.copy_location(ast.BinOp(node,ast.BitAnd(),ast.Constant(c.MAX_U64)),node)
        if isinstance(node.op,(ast.LShift,ast.RShift)):
            return ast.copy_location(ast.Call(ast.Name("_shift",ast.Load()),
                [node.left,node.right,ast.Constant(isinstance(node.op,ast.LShift))],[]),node)
        return node

def interpret(graph,box,output_length=512):
    output=bytearray(b"\xa5"*output_length)
    def load(buf,at):
        if type(at) is not int or at<0 or at+8>len(buf):
            raise AssertionError("authoring load outside declared buffer")
        return int.from_bytes(buf[at:at+8],"little")
    def put(buf,at,value):
        if type(buf) is not bytearray or type(at) is not int or at<0 or at+8>len(buf):
            raise AssertionError("authoring store outside declared buffer")
        if type(value) is not int or not 0<=value<=c.MAX_U64:
            raise AssertionError("authoring store not a u64")
        buf[at:at+8]=value.to_bytes(8,"little")
        return 0
    def shift(value,amount,left):
        if not 0<=amount<64:
            raise AssertionError("checked HIA shift domain")
        return ((value<<amount)&c.MAX_U64) if left else value>>amount
    env=dict(c.HIA_CONSTANTS,load=load,load_work=load,put=put,length=len,
             u64=int,u32=int,readbuf=bytes,mutbuf=bytearray,_shift=shift)
    tree=ast.parse((Path(__file__).resolve().parent/"difference_plan.pseudo").read_text())
    tree=ast.fix_missing_locations(Wrap().visit(tree))
    exec(compile(tree,"sealed_difference_plan.pseudo","exec"),env)
    status=env["entry"](graph,box,output)
    return status,bytes(output)
