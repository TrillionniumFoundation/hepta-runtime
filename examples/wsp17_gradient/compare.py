"""Paired release benchmark. Only the primal solver changes in a temporary source copy."""
import hashlib
import json
import math
import os
from pathlib import Path
import random
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / 'wsp17_generate'
FP = 'src/fit.rs'
METHODS = ('dual', 'pgd16', 'pgd256', 'pgd_stop', 'accelerated')
ROUNDS = 15
N = 935
D = 768
PACKET_BYTES = 20134272
SEED = 170612

# The dual search raises the diagonal from rho to rho + the ball multiplier.
# PGD takes a step on the same primal objective and projects to the same ball.
PGD = """
        let trace = (0..7).map(|k| self.gram[k][k]).sum::<f64>();
        let rho = (trace * 1e-10).max(1e-12);
        let budget = radius * 0.99999;
        let step_size = 1.0 / (trace + rho);
        let mut x = [0.0; D];
        for _ in 0..STEPS {
            let mut grad = x.map(|v|rho*v);
            for (m,t) in self.design.iter().zip(residual) {
                let error=dot(m,&x)-t;
                for (g,v) in grad.iter_mut().zip(m) { *g+=error*v; }
            }
            let mut next:Array=std::array::from_fn(|j| x[j]-step_size*grad[j]);
            let s=norm(&next);
            if s>budget{
                let coeff=budget/s;
                for v in &mut next { *v *= coeff; }
            }
            STOP
            x=next;
        }
        ensure!(norm(&x)<=budget*(1.0+1e-12),"PGD budget");
        Ok((x,rho))
    }
}
"""

STOP = """
            let diff=std::array::from_fn(|j|next[j]-x[j]);
            if norm(&diff)<=1e-10*budget { x=next; break; }
"""


ACCEL = """
            let displacement:Array=std::array::from_fn(|j| next[j]-previous[j]);
            let inward:Array=std::array::from_fn(|j| x[j]-next[j]);
            // A momentum step pointing uphill resets to the last projected iterate.
            if dot(&inward,&displacement)>0.0 {
                t=1.0;
                x=next;
            } else {
                let u=0.5*(1.0+(1.0+4.0*t*t).sqrt());
                let beta=(t-1.0)/u;
                x=std::array::from_fn(|j| next[j]+beta*displacement[j]);
                t=u;
            }
            previous=next;
            if norm(&inward)<=1e-13*budget && norm(&displacement)<=1e-12*budget { break; }
        }
        let x=previous;
"""


def sha(b):
    return hashlib.sha256(b).hexdigest()


def variant(source, method):
    if method == 'dual':
        return source
    # Leave all preprocessing, the log-count histogram and all other files intact.
    base, tail = source.split('let candidate = |rho: f64| -> Result<Array> {')
    if ('let budget = radius * 0.99999;' not in tail or
            'let mut low = (trace * 1e-10).max(1e-12);' not in tail):
        raise ValueError('unexpected original objective')
    pre, body = base.split('fn solve(')
    base = pre + 'impl Fit {' + body.split('impl Fit {')[1]
    base = base.replace('let residual = std::array::', 'let residual:Logits = std::array::')
    if method == 'accelerated':
        prolog = PGD.split('STOP')[0].replace('STEPS', '4096')
        prolog = prolog.replace('for _ in 0..4096', 'let mut t:f64=1.0; let mut previous=x; for _ in 0..4096')
        return base + prolog + ACCEL + '        ensure!' + PGD.split('ensure!')[1]
    n = {'pgd16': 16, 'pgd256': 256, 'pgd_stop': 4096}[method]
    return base + PGD.replace('STEPS', str(n)).replace('STOP', STOP if method == 'pgd_stop' else '')


def build(tmp):
    work = tmp / 'wsp17_generate'
    for rel in ('Cargo.lock', 'Cargo.toml', 'rustfmt.toml', 'build.rs', 'objects.json',
                'w17_choose.hepta', 'src/main.rs', 'src/fit.rs', 'src/main_tests.rs'):
        dest = work / rel
        dest.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(SRC / rel, dest)
    for rel in ('w17_group.hepta', 'w17_review.hepta', 'w17_exchange.hepta', 'src/scores.rs'):
        dest = tmp / 'wsp17' / rel
        dest.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(ROOT / 'wsp17' / rel, dest)
    (work/'target/hia').mkdir(parents=True)
    for k, h in json.loads((SRC/'objects.json').read_text()).items():
        image = (SRC / 'target/hia' / (k+'.o')).read_bytes()
        if sha(image) != h['object']:
            raise ValueError('unexpected object '+k)
        (work/'target/hia'/(k+'.o')).write_bytes(image)
    original = (work/FP).read_text()
    env = dict(os.environ, CARGO_BUILD_JOBS='1', CARGO_NET_OFFLINE='true',
               CARGO_PROFILE_RELEASE_CODEGEN_UNITS='1', RAYON_NUM_THREADS='1')
    manifest = {}
    for method in METHODS:
        text = variant(original, method)
        (work/FP).write_text(text)
        subprocess.run(['cargo', 'build', '--release', '--offline', '--locked', '-j', '1'],
                       env=env, cwd=work, stdout=sys.stderr, check=True)
        artifact = work / 'target/release/wsp17-generate'
        shutil.copy2(artifact, tmp/method)
        manifest[method] = dict(fit_sha256=sha(text.encode()), executable=sha(artifact.read_bytes()))
    if len({m['executable'] for m in manifest.values()}) != len(METHODS):
        raise RuntimeError('solver binaries did not vary')
    return manifest


def design(raw):
    # Reconstruct the class means independently for a post-rounding objective check.
    tagoffset = 9996 + 769*4
    y = struct.unpack_from('<935q', raw, tagoffset+8*N)
    labels = [a for a in y[:224] if a >= 0]
    counts = [labels.count(k) for k in range(7)]
    w = struct.unpack_from('<768f', raw, 9996)
    before = struct.unpack_from('<768f', raw, 8+6912)
    b, = struct.unpack_from('<f', raw, 8+9984)
    start = tagoffset+16*N
    means = [[0.0]*D for _ in range(7)]
    for i in range(224):
        if y[i] < 0:
            continue
        for k in range(7):
            values = struct.unpack_from('<768f', raw, start+(i*7+k)*D*4)
            for j,v in enumerate(values):
                means[k][j] += v
    avg = [sum(col)/7 for col in zip(*means)]
    matrix = [[(m-v)/len(labels) for m,v in zip(row,avg)] for row in means]
    rho = max(1e-12, 1e-10 * math.fsum(m*m for row in matrix for m in row))
    return counts, matrix, rho, before, b, w


def norm(v):
    return math.sqrt(math.fsum(x*x for x in v))


def dot(a,b):
    return math.fsum(x*y for x,y in zip(a,b,strict=True))


def diagnose(model, record, private, dual):
    counts, m, rho, before, b, w = model
    row = struct.unpack('<768f',struct.pack('<768f', *private['row']))
    order = record['selection']['index']
    best = record['selection']['choices'][order]
    result = dict(selected=record['selected'], index=order, alpha=best['alpha'],
                  radius=best['radius'], c_day_nll=best['c']['day_nll'],
                  f=record['f']['candidate'], later=record['later']['candidate'],
                  reject_source=record['f']['vs_source'], reject_hist=record['f']['vs_histogram'],
                  restored=record['source']==record['restored'], rho=rho)
    if not result['restored'] or record['live_writes'] or record['deployment_authorized']:
        raise RuntimeError('unexpected mutation or authorization')
    if order:
        x = [b*(a-v) for a,v in zip(row,before)]
        base = [wi+b*ai for wi,ai in zip(w,before)]
        target = [math.log(c+best['alpha'])-dot(r,base) for c,r in zip(counts,m)]
        tmean = sum(target)/7
        error = [dot(r,x)-(v-tmean) for r,v in zip(m,target)]

        # For the Euclidean ball, the linear minimization gap bounds suboptimality.
        radius = best['radius']*0.99999
        factor = min(1.0,radius/max(norm(x),1e-300))
        p = [factor*v for v in x]
        residual = [dot(r,p)-(v-tmean) for r,v in zip(m,target)]
        grad = [rho*v+dot(col,residual) for col,v in zip(zip(*m),p)]
        result.update(objective=0.5*(dot(error,error)+rho*dot(x,x)),
                      projected_linear_gap=max(0.,dot(grad,p)+radius*norm(grad)),
                      stored_radius_excess=norm(x)-radius,
                      stored_norm=norm(x))
    if dual is not None:
        result['different_words_vs_dual']=sum(a!=d for a,d in zip(row,dual))
        result['effective_l2_vs_dual']=abs(b)*norm(a-d for a,d in zip(row,dual))
    return row, result


def benchmark(packet,tmp,meta):
    def run(method, audit=False):
        args=[str(tmp/method)]+(['--private-oracle'] if audit else [])
        start = time.perf_counter_ns()
        output = subprocess.check_output(args, input=packet)
        elapsed = time.perf_counter_ns()-start
        return output, elapsed

    model = design(packet)
    expected = {}
    dual = None
    for m in METHODS:
        record=json.loads(run(m,True)[0])
        private=record.pop('private_oracle')
        row, summary=diagnose(model, record, private, dual)
        if m == 'dual':
            dual=row
        expected[m]=run(m)[0]
        if json.loads(expected[m])!=record:
            raise RuntimeError('oracle changed ordinary replay')
        meta[m].update(summary,receipt=sha(expected[m]),ns=[])
    rng=random.Random(SEED)
    blocks=[]
    for _ in range(ROUNDS):
        order=list(METHODS)
        rng.shuffle(order)
        blocks.append(order)
        for m in order:
            output,t=run(m)
            if expected[m]!=output:
                raise RuntimeError('unstable result '+m)
            meta[m]['ns'].append(t)
    for m in METHODS:
        t=meta[m]['ns']
        baseline=meta['dual']
        diffs=[a-v for a,v in zip(t,baseline['ns'])]
        meta[m].update(median_ns=statistics.median(t),
                       median_paired_delta_ns=statistics.median(diffs),
                       faster_blocks=sum(d<0 for d in diffs),
                       identical_choice=meta[m]['index']==baseline['index'])
        if meta[m]['identical_choice'] and meta[m]['index']:
            meta[m]['objective_delta_vs_dual']=meta[m]['objective']-baseline['objective']
    return dict(packet=sha(packet),rounds=ROUNDS,order=blocks,methods=meta,
                rustc=subprocess.check_output(['rustc','--version'],text=True).strip(),
                scale='nanoseconds',timing='warm full subprocess, frozen stdin to receipt')


if __name__ == '__main__':
    data=sys.stdin.buffer.read(PACKET_BYTES+1)
    if len(data)!=PACKET_BYTES or data[:8]!=b'W17GEN01':
        raise SystemExit('expected the bounded generator packet')
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)
        report=benchmark(data,root,build(root))
    print(json.dumps(report,sort_keys=True,separators=(',',':')))
