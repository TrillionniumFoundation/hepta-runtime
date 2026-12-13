"""Append to ../exp/pocket.py within one read-only process, with audit helpers loaded."""
def replay_native(candidate):
    q=load(candidate)
    require_replay=lambda x,s:audit.require(x,s)
    require_replay(encode(q)==candidate, "native adapter")
    a=score_a(q)
    grid=logits(hidden(g,q),q)
    u=act(g[4],grid,q)
    early=logits(hidden(t,q),q)
    reference,_=merge(pool)
    svd_grid=logits(hidden(g,reference),reference)
    svd_u=act(g[4],svd_grid,reference)
    info=pin(D/'family.npz','420926740d97320b01af9b02713d4919fe38481dec8a45776e65c6d3456108f4')
    with np.load(io.BytesIO(info)) as family:
        expected=torch.tensor(family['score'][114])
        require_replay(torch.equal(expected[:177],logits(hidden(t,reference),reference)),"early")
        require_replay(torch.equal(expected[177:],score_a(reference)),"panel")
    def match(x,y):
        require_replay(torch.isfinite(x).all() and x.shape==y.shape,"replay shape or finite")
        return {"n":len(x),"argmax_changes":int((x.argmax(-1)!=y.argmax(-1)).sum()),
                "max_abs":float((x-y).abs().max()),"exact_rows":int((x==y).all(dim=1).sum())}
    p0=match(early,expected[:177])
    p1=match(a,expected[177:])
    p2=match(grid,svd_grid)
    p3=match(u,svd_u)
    return dict(early_vs_svd=p0,panel_vs_svd=p1,grid_vs_svd=p2,act_vs_svd=p3,
                grid_vs_latest=match(grid,g[5]),act_vs_latest=match(u,g[6]),
                panel_vs_latest=match(a,expect),early_NLL_native=float(F.cross_entropy(early.double(),Y)),
                early_NLL_svd=float(F.cross_entropy(expected[:177].double(),Y)),
                early_NLL_latest=float(F.cross_entropy(t[5].double(),Y)))
