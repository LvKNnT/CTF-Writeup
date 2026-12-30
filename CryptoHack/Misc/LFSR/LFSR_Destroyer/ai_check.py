import itertools

# filter monomials in vars x0..x5
F = [[0,1,2,3],[0,1,2,4,5],[0,1,2,5],[0,1,2],[0,1,3,4,5],[0,1,3,5],[0,1,3],[0,1,4],[0,1,5],
     [0,2,3,4,5],[0,2,3],[0,3,5],[1,2,3,4,5],[1,2,3,4],[1,2,3,5],[1,2],[1,3,5],[1,3],[1,4],
     [1],[2,4,5],[2,4],[2],[3,4],[4,5],[4],[5]]

def f(x):  # pure filter (without the b xor)
    s = 0
    for m in F:
        p = 1
        for v in m:
            p &= x[v]
        s ^= p
    return s

pts = list(itertools.product([0,1],repeat=6))
fval = {x: f(x) for x in pts}

def monos(d):
    res=[]
    for k in range(d+1):
        for c in itertools.combinations(range(6),k):
            res.append(c)
    return res

def evalmono(c,x):
    p=1
    for v in c: p &= x[v]
    return p

def nullspace_gf2(rows):
    if not rows:
        return None
    ncols=len(rows[0])
    mat=[r[:] for r in rows]
    pivcol={}
    r=0
    for c in range(ncols):
        piv=None
        for i in range(r,len(mat)):
            if mat[i][c]:
                piv=i;break
        if piv is None: continue
        mat[r],mat[piv]=mat[piv],mat[r]
        for i in range(len(mat)):
            if i!=r and mat[i][c]:
                mat[i]=[a^bb for a,bb in zip(mat[i],mat[r])]
        pivcol[c]=r
        r+=1
    free=[c for c in range(ncols) if c not in pivcol]
    basis=[]
    for fc in free:
        vec=[0]*ncols
        vec[fc]=1
        for c,rr in pivcol.items():
            vec[c]=mat[rr][fc]
        basis.append(vec)
    return basis

def annihilators(target_set_one, d):
    M = monos(d)
    rows=[]
    for x in pts:
        if x in target_set_one:
            rows.append([evalmono(c,x) for c in M])
    return nullspace_gf2(rows), M

for d in [1,2,3]:
    f_one = set(x for x in pts if fval[x]==1)
    fc_one = set(x for x in pts if fval[x]==0)
    ann_f,M = annihilators(f_one,d)
    ann_fc,_ = annihilators(fc_one,d)
    nf = len(ann_f) if ann_f else 'all-free'
    nfc = len(ann_fc) if ann_fc else 'all-free'
    print("deg %d: #annihilators of f = %s, #annihilators of f+1 = %s" % (d, nf, nfc))
    if d==2 and ann_f:
        # print the annihilators of f as monomial lists
        for vec in ann_f:
            terms=[M[i] for i in range(len(M)) if vec[i]]
            print("   ann(f) deg<=2:", terms)
    if d==2 and ann_fc:
        for vec in ann_fc:
            terms=[M[i] for i in range(len(M)) if vec[i]]
            print("   ann(f+1) deg<=2:", terms)

# weight of f
print("wt(f) =", sum(fval.values()), "/ 64")
