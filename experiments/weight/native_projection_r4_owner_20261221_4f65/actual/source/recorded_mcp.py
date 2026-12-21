"""Reuse the qualified stdio client, adding durable single-path request records."""
import json
from mcp_fixture_client import Mcp
from io_support import canonical,need

ORDER=[('initialize',None),('tools/list',None),('tools/call','weight_gzip_f64_patch'),
       ('tools/call','weight_gzip_f64_subject'),('tools/call','weight_gzip_f64_restore'),
       ('tools/call','weight_gzip_f64_subject')]

class RecordedMcp(Mcp):
    def __init__(self,binary,config,log,journal):
        self.j=journal;self.writes=0;self.close_result=None
        self.j.bump('MCP_launch_started','MCP_launch_intent',binary=str(binary),config=str(config))
        super().__init__(binary,config,log)
        self.j.bump('MCP_launch_ready','MCP_initialized',pid=self.p.pid)

    def send(self,value):
        self.writes+=1;need(self.writes<=7,'exact six requests and initialized notification')
        raw=(json.dumps(value,separators=(',',':'),allow_nan=False)+'\n').encode()
        self.j.save('MCP_WIRE_SEND_%02d.json'%self.writes,raw)
        self.j.bump('MCP_wire_send_started','MCP_wire_send_intent',ordinal=self.writes)
        super().send(value)
        self.j.bump('MCP_wire_send_returned','MCP_wire_send_return',ordinal=self.writes)

    def request(self,method,params):
        ordinal=self.sequence
        need(ordinal<len(ORDER) and ORDER[ordinal]==(method,params.get('name')),'fixed MCP operation order')
        self.j.save('MCP_REQUEST_%02d.json'%(ordinal+1),{'method':method,'params':params,'expected_id':ordinal+1})
        self.j.bump('MCP_requests_started','MCP_request_intent',ordinal=ordinal+1,method=method)
        result=super().request(method,params)
        self.j.save('MCP_RESPONSE_%02d.json'%(ordinal+1),result)
        self.j.bump('MCP_requests_returned','MCP_request_return',ordinal=ordinal+1)
        return result

    def close(self):
        need(self.close_result is None,'one EOF closure attempt')
        self.j.bump('MCP_EOF_started','MCP_EOF_intent')
        result=super().close();self.close_result=result
        self.j.save('MCP_EOF_RESULT.json',result)
        self.j.bump('MCP_EOF_returned','MCP_EOF_return',returncode=result['process_returncode'])
        return result
