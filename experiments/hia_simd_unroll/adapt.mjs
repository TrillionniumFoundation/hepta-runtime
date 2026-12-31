// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Controlled changes to the pinned hia_simd_timing harness.
function patch(s,changes) {
  for (const [a,b] of changes) {
    if (s.indexOf(a)<0 || s.indexOf(a)!==s.lastIndexOf(a)) throw Error("patch context "+a)
    s=s.replace(a,()=>b)
  }
  return s
}

function driver(cpp) {
  return patch(cpp,[
    ["impl[3]","impl[5]"],["groups=7","groups=14"],
    ["N,N+1,N+2,N+3,N,2051","N,N+1,N+2,N+3,N,2051,N+7,N+11,N+15"],
    ['"offset","small"','"offset","small","tail7","tail11","tail15"'],
    ['{"hia","cpp","rust"}','{"hia","cpp","rust","u2","u4"}'],
    ["n>N+3","n>N+15"],["m<3;m++","m<5;m++"],
    ["center-3;n<=center+3","center-15;n<=center+15"],
    ["cases!=5580","cases!=7020"],["cases*3","cases*5"],
    ["job/12,mode=(job/6)%2,layout=job%6","job/18,mode=(job/9)%2,layout=job%9"],
    ["permutation[]={0,1,2}","permutation[]={0,1,2,3,4}"],
    ["shuffle(permutation,3)","shuffle(permutation,5)"],
    ["r<3;r++","r<5;r++"],["p<3;p++","p<5;p++"],["(r+p)%3","(r+p)%5"],
    ["std::size(lengths)==6","std::size(lengths)==9"],
    ["array<int,60>","array<int,90>"],["i<60;i++","i<90;i++"],["jobs.data(),60","jobs.data(),90"]
  ])
}

function registry(original) {
  const extra=[]
  for (const line of original.split("\n")) {
    if (line.startsWith('extern "C" void hia_batch_'))
      for (const name of ["u2","u4"]) extra.push(line.replace("hia_batch_",name+"_batch_"))
  }
  if (extra.length!==10) throw Error("declarations")
  return extra.join("\n")+"\n"+original.replace(/rust_batch_([a-z]+)}}/g,
    (_,id)=>"rust_batch_"+id+",u2_batch_"+id+",u4_batch_"+id+"}}")
}

function reader(original) {
  return patch(original,[
    ['["hia","cpp","rust"]','["hia","cpp","rust","u2","u4"]'],
    ['if (method==="hia") need(test.words',
     'const code=method==="hia"?test.words:test[method]\n    if (code) need(code'],
    ['method==="hia"?raw.slice(0,test.words.length)','code?raw.slice(0,code.length)'],
    ["length===15","length===25"]
  ])
}

function checks(original) {
  const analysis=patch(original.slice(0,original.indexOf("const report=analyze(")),[
    ['["hia","cpp","rust"]','["hia","cpp","rust","u2","u4"]'],
    ["small:2051","small:2051,tail7:131079,tail11:131083,tail15:131087"],
    ["i<=131075","i<=131087"],["lines.length===3780","lines.length===31500"],
    ["[012]$/.test(r) && /^[012]$/.test(p)","[01234]$/.test(r) && /^[01234]$/.test(p)"],
    ["^[0-6]$","^(?:[0-9]|1[0-3])$"],
    ["length:7","length:14"],["list?.length===9","list?.length===25"],
    ["r.r+r.p)).size===9","r.r+r.p)).size===25"],
    ["samples.length===3","samples.length===5"],
    ["s.r)).size===3","s.r)).size===5"],["s.p)).size===3","s.p)).size===5"]
  ])
  return analysis+'\nexport {analyze,names,methods,lengths,modes,signatures}\n'
}

export {driver,registry,reader,checks}
