// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Bound one request independently of the transport's chunk boundaries.
function framer(endpoint,decode) {
  const input=new Uint8Array(65536)
  let size=0, oversized=false
  function finish() {
    const wasLong=oversized, n=size
    oversized=false
    size=0
    if (wasLong) return {jsonrpc:"2.0",id:null,error:{code:-32600,message:"Message length"}}
    let line
    try { line=decode(input.subarray(0,n)) } catch {
      return {jsonrpc:"2.0",id:null,error:{code:-32700,message:"Invalid UTF-8"}}
    }
    return endpoint(line)
  }
  return function* consume(chunk) {
    for (const b of chunk) {
      if (b===10) {
        const output=finish()
        if (output!==null) yield JSON.stringify(output)+"\n"
      } else if (size<input.length) input[size++]=b
      else oversized=true
    }
  }
}

export {framer}
