#!/usr/bin/env python3
"""Independent lexical oracle for the actual completed catalog source output."""
import argparse,hashlib,json
from pathlib import Path

def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def require(ok,why):
    if not ok:raise ValueError(why)
def skip(s,i):
    while i<len(s) and s[i] in ' \t\r\n':i+=1
    return i

def compact(s):
    out=[];quoted=False;escaped=False
    for c in s:
        if quoted:
            out.append(c)
            if escaped:escaped=False
            elif c=='\\':escaped=True
            elif c=='"':quoted=False
        elif c=='"':out.append(c);quoted=True
        elif c not in ' \t\r\n':out.append(c)
    require(not quoted and not escaped,'quoted lexical span not closed');return ''.join(out)

def rows(raw):
    source=raw.decode('utf-8');d=json.JSONDecoder();i=skip(source,0);require(source[i]=='{','root object required');i+=1;found=None
    while True:
        i=skip(source,i)
        if source[i]=='}':break
        key,i=d.raw_decode(source,i);i=skip(source,i);require(source[i]==':','property separator missing');i=skip(source,i+1)
        if key=='tools':
            require(found is None and source[i]=='[','unique tool array required');i+=1;found=[]
            while True:
                i=skip(source,i)
                if source[i]==']':i+=1;break
                start=i;value,end=d.raw_decode(source,i);row=source[start:end];require(isinstance(value,dict) and row.startswith('{') and row.endswith('}'),'tool object span required');found.append((value,row));i=skip(source,end)
                if source[i]==']':i+=1;break
                require(source[i]==',','tool row separator missing');i+=1
        else:_,i=d.raw_decode(source,i)
        i=skip(source,i)
        if source[i]=='}':break
        require(source[i]==',','root property separator missing');i+=1
    require(found is not None and [v for v,_ in found]==json.loads(raw)['tools'],'complete original row spans differ');return found

def main():
    p=argparse.ArgumentParser();p.add_argument('--catalog',type=Path,required=True);p.add_argument('--actual-wire',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();raw=a.catalog.read_bytes();actual=a.actual_wire.read_bytes();r=rows(raw)
    require(pin(raw)['sha256']=='f8db4c9da2e5a2ee4d647df29bb145048e983423b2c846fa1cd25ecf2213e171','exact current catalog pin differs');expected_rows=[];metadata=[]
    for value,span in r:
        title=value['name'].replace('_',' ').upper();prefix='{"title":'+json.dumps(title,ensure_ascii=True)+',';exact=(prefix+compact(span)[1:]).encode('utf-8');expected_rows.append(exact);metadata.append({'name':value['name'],'source_lexical_span':pin(span.encode('utf-8')),'expected_projection_span':pin(exact)})
    expected=b'{"tools":['+b','.join(expected_rows)+b']}\n';require(actual==expected,'actual HIA projection differs from independent exact original lexical row oracle')
    require(not a.output.exists(),'fresh output required');report={'schema':'hepta.audit.current1420-full-catalog-exact-lexical-row-oracle.v1','catalog':pin(raw),'actual':pin(actual),'independent_expected':pin(expected),'all_original_tool_schema_text_and_escaped_bytes_preserved':True,'row_count':len(r),'rows':metadata,'not_a_native_execution_claim':True};a.output.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True),flush=True)
if __name__=='__main__':main()
