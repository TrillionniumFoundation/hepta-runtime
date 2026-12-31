// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// All CSV fields apart from elapsed nanoseconds are prescribed by the
// benchmark schedule and independently recomputed deterministic input model.
function recover(elapsed,tools) {
  const {names,methods,lengths,modes,signatures}=tools
  const layouts=Object.keys(lengths)
  const words=new DataView(elapsed.buffer,elapsed.byteOffset,elapsed.length)
  if (words.byteLength!==31500*4) throw Error("sample size")
  let state=0xd27a8b45
  function shuffle(values) {
    for (let i=values.length-1;i>0;i--) {
      state^=state<<13
      state^=state>>>17
      state^=state<<5
      const j=(state>>>0)%(i+1)
      const tmp=values[i]
      values[i]=values[j]
      values[j]=tmp
    }
  }
  let at=0
  const jobs=Array.from({length:90},(_,i)=>i)
  const rows=["name,mode,layout,group,rotation,position,method,seed,answers,taken,ops,ns"]
  for (let g=-1;g<14;g++) {
    shuffle(jobs)
    const ref=new Map()
    for (const job of jobs) {
      const permutation=[0,1,2,3,4]
      shuffle(permutation)
      if (g<0) continue
      const id=Math.floor(job/18),mode=modes[Math.floor(job/9)%2]
      const name=names[id],layout=layouts[job%9],n=lengths[layout]
      const key=name+"/"+mode
      if (!ref.has(key)) ref.set(key,signatures(id,mode,g))
      const sig=ref.get(key).get(n).split("/")
      for (let r=0;r<5;r++) for (let p=0;p<5;p++) {
        const method=methods[permutation[(r+p)%5]]
        const ns=words.getUint32(at,true)
        at+=4
        if (!ns) throw Error("zero duration")
        rows.push([name,mode,layout,g,r,p,method,...sig,n,ns].join(","))
      }
    }
  }
  if (at!==elapsed.length) throw Error("unused data")
  return rows.join("\n")+"\n"
}
export {recover}
