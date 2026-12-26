"""Emit explicit primitive HIA. Runtime selection never calls this generator."""

ROW = "flags words unsafe m0 r0 n0 bad0 p0 m1 r1 n1 bad1 p1".split()
HEADER = "mode budget".split()


def declaration(symbol, args):
    parsed = ",".join(k+":i64" for k in args)
    return f"fn {symbol}({parsed}) -> (i64) effects() entry(entry)\nblock entry({parsed})"


def generate():
    text=["hia-asm.v1 hepta.hia.program.v8 wsp_e6_robust_planner",
          "exports(wsp_choose4,wsp_rank)",declaration("law",["mean","risk","calls","bad","price","scope"])]
    text.append("""  zero:i64 = const() {"value":0}
  one:i64 = const() {"value":1}
  two:i64 = const() {"value":2}
  unknown:i64 = const() {"value":-1}
  cap:i64 = const() {"value":10000000000}
  floor:i64 = const() {"value":-10000000000}
  hundred:i64 = const() {"value":100}
  fine:i64 = const() {"value":25}
  mmin:bool = compare.ge(mean,zero)
  mmax:bool = compare.le(mean,cap)
  rmin:bool = compare.ge(risk,floor)
  rmax:bool = compare.le(risk,zero)
  nmin:bool = compare.ge(calls,floor)
  nmax:bool = compare.le(calls,zero)
  no_loss:bool = compare.eq(bad,zero)
  mean_ok:bool = bool.and(mmin,mmax)
  tail_ok:bool = bool.and(rmin,rmax)
  calls_ok:bool = bool.and(nmin,nmax)
  okay_a:bool = bool.and(mean_ok,tail_ok)
  okay_b:bool = bool.and(calls_ok,no_loss)
  quality:bool = bool.and(okay_a,okay_b)
  strict:bool = compare.eq(scope,zero)
  exploratory:bool = compare.eq(scope,one)
  stress:bool = compare.eq(scope,two)
  priced:bool = bool.or(strict,stress)
  pmin:bool = compare.ge(price,zero)
  pmax:bool = compare.le(price,cap)
  valid_price:bool = bool.and(pmin,pmax)
  priced_ok:bool = bool.and(valid_price,priced)
  missing:bool = compare.eq(price,unknown)
  gross_ok:bool = bool.and(missing,exploratory)
  cost_ok:bool = bool.or(priced_ok,gross_ok)
  valid:bool = bool.and(quality,cost_ok)
  cost:i64 = select(exploratory,zero,price)
  branch valid net(mean,risk,calls,cost,hundred,fine) skip()
block net(mu:i64,r:i64,n:i64,c:i64,h:i64,f:i64)
  surplus:i64 = int.sub.wrap(mu,c)
  gross:i64 = int.mul.wrap(h,surplus)
  loss:i64 = int.mul.wrap(f,r)
  after:i64 = int.sub.wrap(gross,loss)
  value:i64 = int.sub.wrap(after,n)
  ret(value)
block skip()
  failed:i64 = const() {"value":0}
  ret(failed)
end""")
    text.append(declaration("wsp_rank",["id"]+HEADER+ROW))
    text.append("""  zero:i64 = const() {"value":0}
  one:i64 = const() {"value":1}
  last:i64 = const() {"value":4}
  maxwords:i64 = const() {"value":147}
  limited:i64 = const() {"value":31}
  complete:i64 = const() {"value":255}
  isstrict:bool = compare.eq(mode,zero)
  required:i64 = select(isstrict,complete,limited)
  evidence:bool = compare.eq(flags,required)
  pmin:bool = compare.ge(id,one)
  pmax:bool = compare.le(id,last)
  named:bool = bool.and(pmin,pmax)
  safe:bool = compare.eq(unsafe,zero)
  starts:bool = compare.ge(words,zero)
  within:bool = compare.le(words,budget)
  size_ok:bool = compare.le(budget,maxwords)
  edit:bool = bool.and(starts,within)
  fits:bool = bool.and(edit,size_ok)
  bound:bool = bool.and(evidence,named)
  domain:bool = bool.and(safe,fits)
  eligible:bool = bool.and(bound,domain)
  left:i64 = call(m0,r0,n0,bad0,p0,mode) {"function":"law"}
  right:i64 = call(m1,r1,n1,bad1,p1,mode) {"function":"law"}
  lmin:bool = compare.lt(left,right)
  worst:i64 = select(lmin,left,right)
  incumbent_beaten:bool = compare.gt(worst,zero)
  admitted:bool = bool.and(eligible,incumbent_beaten)
  branch admitted encode(worst,maxwords,words,id) skip()
block encode(gain:i64,capacity:i64,edits:i64,arm:i64)
  stride:i64 = const() {"value":2048}
  unit:i64 = const() {"value":8}
  bias:i64 = const() {"value":5}
  price:i64 = int.mul.wrap(gain,stride)
  unused:i64 = int.sub.wrap(capacity,edits)
  sparsity:i64 = int.mul.wrap(unused,unit)
  priority:i64 = int.sub.wrap(bias,arm)
  tail:i64 = int.add.wrap(sparsity,priority)
  result:i64 = int.add.wrap(price,tail)
  ret(result)
block skip()
  fallback:i64 = const() {"value":0}
  ret(fallback)
end""")
    columns=[[f"a{i}_{v}" for v in ROW] for i in range(1,5)]
    text.append(declaration("wsp_choose4",HEADER+sum(columns,[])))
    text.append('  base:i64 = const() {"value":0}')
    winner="base"
    for i, fields in enumerate(columns,1):
        text.append('  id%d:i64 = const() {"value":%d}'%(i,i))
        args=",".join([f"id{i}"]+HEADER+fields)
        text.append('  arm%d:i64 = call(%s) {"function":"wsp_rank"}'%(i,args))
        text.append(f'  higher{i}:bool = compare.gt(arm{i},{winner})')
        text.append(f'  win{i}:i64 = select(higher{i},arm{i},{winner})')
        winner=f'win{i}'
    text.append('  ret(win4)\nend')
    return "\n".join(text)+"\n"


if __name__=="__main__":
    print(generate(),end="")
