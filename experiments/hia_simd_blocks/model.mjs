// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
const median=values=>{
  const a=values.slice().sort((x,y)=>x-y), m=a.length>>1
  return a.length%2?a[m]:(a[m-1]+a[m])/2
}
const controls=["rust","cpp","best"],versions=["hia","u2","u4"]
const positive=(x,msg)=>{if(!x) throw Error(msg)}
const round=v=>+v.toFixed(7)
const stats=a=>({n:a.length,under:a.filter(x=>x<1).length,equal:a.filter(x=>x===1).length,
  median:round(median(a)),min:round(Math.min(...a)),max:round(Math.max(...a))})

function compare(groups,methods,calls) {
  const cells=[]
  for (const {name,layout,mode,n,paired_ns} of groups) {
    positive(paired_ns.length===14,"group count")
    const hold=paired_ns.slice(7).map(a=>a.map(v=>v/calls))
    const scores={}
    for(const method of versions) for(const target of controls) {
      const ratios=hold.map(a=>{
        const denominator=target==="best"?Math.min(a[methods.indexOf("cpp")],a[methods.indexOf("rust")])
          :a[methods.indexOf(target)]
        return a[methods.indexOf(method)]/denominator
      })
      const pass=median(ratios)<=0.98 && ratios.every(v=>v<1)
      scores[method+"/"+target]={ratios,pass}
    }
    cells.push({name,layout,mode,n,scores,hold})
  }
  return cells
}

function combine(cells) {
  const result={}
  for(const key of Object.keys(cells[0].scores)) {
    const batch=cells.map(v=>v.scores[key])
    const group=batch.flatMap(v=>v.ratios), med=batch.map(v=>median(v.ratios))
    result[key]={groups:stats(group),cells:stats(med),clear:batch.filter(v=>v.pass).length}
  }
  return result
}

function clock(csv) {
  const samples=csv.trimEnd().split("\n").slice(1).map(row=>row.split(","))
  const whole=samples.map(a=>+a.at(-1))
  const small=samples.filter(a=>a[2]==="small").map(a=>+a.at(-1))
  const wide=samples.filter(a=>a[2]!=="small").map(a=>+a.at(-1))
  const stats=a=>({n:a.length,unique:new Set(a).size,shortest:Math.min(...a),median:median(a),longest:Math.max(...a),
    upTo10Ticks:a.filter(v=>v*3<=1250).length,grid:a.filter(v=>Math.abs(3*v-125*Math.round(3*v/125))<=2).length})
  return {all:stats(whole),small:stats(small),large:stats(wide)}
}

// template contains the deterministic schedule of one original sweep.
// Adjacent passes alternate between one and 64 calls to the same function.
function decode(template,bytes,tools) {
  positive(bytes.length===63000*4,"block size")
  const view=new DataView(bytes.buffer,bytes.byteOffset,bytes.length)
  const [header,...lines]=template.trimEnd().split("\n")
  positive(lines.length===31500,"template size")
  const split={1:[header],64:[header]}
  const raw=[header.replace(",ns",",count,ns")]
  const layouts=Object.keys(tools.lengths)
  let at=0
  for(let i=0;i<lines.length;i+=5) {
    const [name,mode,layout,g,r]=lines[i].split(",")
    const job=tools.names.indexOf(name)*18+tools.modes.indexOf(mode)*9+layouts.indexOf(layout)
    for (let pass=0;pass<2;pass++) {
      const count=(job+(+g)+1+(+r)+pass)&1?64:1
      for(let position=0;position<5;position++) {
        const line=lines[i+position]
        const head=line.slice(0,line.lastIndexOf(","))
        const time=view.getUint32(at,true)
        at+=4
        positive(time>0,"empty time")
        split[count].push(head+","+time)
        raw.push(head+","+count+","+time)
      }
    }
  }
  return [raw,...[1,64].map(n=>split[n])].map(a=>a.join("\n")+"\n")
}
export {compare,combine,clock,decode}
