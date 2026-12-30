// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
function demo(version=2, kind="pair") {
  const make = (name,n,ops,answer,instructions) => {
    const params = "xyztuv".slice(0,n).split("").map(s=>s+":u32").join(",")
    const lines = ["hia-asm.v"+version+" hepta.hia.program.v8 scalar","exports("+name+")",
      "fn "+name+"("+params+") -> (u32) effects() entry(e)","block e("+(version===1 ? params : "*")+")"]
    for (const [dst,op,x,y] of ops) {
      const rhs=op==="lit" ? (version===1 ? 'const() {"value":'+x+'}' : "const "+x) :
        "int."+op+".wrap("+x+","+y+")"
      lines.push("  "+dst+":u32 = "+rhs)
    }
    const source=lines.concat("  ret("+answer+")","end","").join("\n")
    const plan=["HIAREG02 "+n+" "+name,...instructions,"ret",""].join("\n")
    return {source,symbol:name,plan,objective:"textBytes",minimumSaving:4}
  }
  switch (kind) {
    case "pair": return make(kind,2,[["a","lit",3],["b","mul","x","a"],["c","mul","y","a"],
      ["d","add","b","c"],["e0","lit",10],["f","add","d","e0"]],"f",
      ["add w0 w1 w0","add.lsl w0 w0 w0 1","add.i w0 w0 10"])
    case "scale": return make(kind,3,[["a","mul","x","z"],["b","mul","y","z"],["r","sub","a","b"]],"r",
      ["sub w1 w0 w1","mul w0 w1 w2"])
    case "dot": return make(kind,6,[["a","mul","x","y"],["b","mul","z","t"],["c","mul","u","v"],
      ["d","add","a","c"],["r","add","d","b"]],"r",
      ["mul w6 w2 w3","madd w7 w1 w0 w6","madd w0 w4 w5 w7"])
    case "carry": return make(kind,1,[["a","lit",305419896],["b","lit",4294967295],
      ["c","sub","b","x"],["r","add","a","c"]],"r",
      ["lit w2 305419896","not w0 w0","add w0 w0 w2"])
    case "negative": return make(kind,2,[["a","lit",0],["b","sub","a","x"],["c","lit",8],
      ["d","mul","y","c"],["e0","sub","b","d"],["f","lit",3],["r","sub","e0","f"]],"r",
      ["neg w0 w0","sub.lsl w0 w0 w1 3","sub.i w0 w0 3"])
    case "wrap": return make(kind,1,[["a","lit",2147483648],["b","mul","x","x"],
      ["c","sub","b","x"],["r","mul","c","a"]],"r",["lit w0 0"])
    case "double": return make(kind,2,[["a","mul","x","x"],["b","sub","a","x"],
      ["c","mul","y","y"],["d","sub","c","y"],["e0","mul","b","d"],
      ["f","lit",1073741824],["r","mul","e0","f"]],"r",["lit w0 0"])
    case "high": return make(kind,2,[["a","lit",2147483648],["b","mul","y","a"],
      ["r","add","x","b"]],"r",["lsl w9 w1 31","add w0 w0 w9"])
    case "identity": return make(kind,1,[],"x",["mov w0 w0"])
    case "voidop": return make(kind,1,[],"x",[])
    default: throw new Error("unknown demo")
  }
}
export {demo}
