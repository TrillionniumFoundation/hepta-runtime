async function readAsync(key,id){
const u=eval("("+load("unpack_tool_function")+")"),dec=eval("("+load("wsp_base64_bytes_function")+")"),txt=eval("("+load("wsp_bytes_utf8_function")+")"),sha=eval("("+load("wsp_hash_bytes_function")+")");
let st=load(key+"_async_pages")||{operation_id:id,next:0,parts:[],total:null,sha256:null,kind:null};if(st.operation_id!==id)throw Error("operation binding");
while(st.total===null||st.next<st.total){const r=u(await tools.mcp__codex_apps__h_operation_result({operation_id:id,offset:st.next,limit:16384}));if(r.operation_id!==id||r.offset!==st.next||r.total_bytes>1048576||r.total_bytes<0||!r.immutable_snapshot||typeof r.data_base64!=="string")throw Error("original page identity");
const b=dec(r.data_base64);if(b.length>16384||r.next_offset!==r.offset+b.length||r.eof!==(r.next_offset===r.total_bytes)||(!r.eof&&!b.length))throw Error("original extent");
if(st.total===null){st.total=r.total_bytes;st.sha256=r.result_sha256;st.kind=r.payload_kind;}if(st.total!==r.total_bytes||st.sha256!==r.result_sha256||st.kind!==r.payload_kind)throw Error("original changed");
st.parts.push({offset:r.offset,data_base64:r.data_base64});st.next=r.next_offset;store(key+"_async_pages",st);if(r.eof)break;}
const b=new Uint8Array(st.total);for(const p of st.parts)b.set(dec(p.data_base64),p.offset);if(sha(b)!==st.sha256)throw Error("original whole SHA");
const raw=txt(b),native=JSON.parse(raw);store(key+"_native_original_text",raw);store(key+"_native_original",native);store(key+"_original_identity",{bytes:b.length,sha256:st.sha256,payload_kind:st.kind,operation_id:id});
let decoded;try{decoded=u(native);}catch(e){decoded={original_tool_error:true,payload_kind:st.kind,original:native};}store(key+"_decoded",decoded);return decoded;}
