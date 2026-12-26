"""95% confidence intervals for F1 and leakage-rate differences, using a paired chart-level bootstrap"""
import json,random
from pathlib import Path
R=Path(__file__).resolve().parent.parent/'results'
D=json.load(open(R/'detect_test.json')); P=json.load(open(R/'privacy_test.json'))
X=json.load(open(R/'detect_test_extra.json')); assert X['gold']==D['gold']; D['runs']+=X['runs']; P.update(json.load(open(R/'privacy_test_extra.json')))   # additional baseline (extra.py)
Y=json.load(open(R/'detect_test_ablation.json')); assert Y['gold']==D['gold']; D['runs']+=Y['runs']   # additional controls (ablation.py)
from detect import CHECKS,STRUCT,CTX
SETS={'all':list(CHECKS),'structural':STRUCT,'credential':CTX,'hardcoded':['HARDCODED_CRED'],'weak':['WEAK_CRED']}
idx=sorted(D['gold']); C=['raw','raw2','netconan','csl_rule','helmveil','hv_nosem','ts_json','hv_nosem_ctl','rule']; T={}
for r in D['runs']:
    for s,cs in SETS.items():
        a=[0,0,0]
        for c in cs:
            g=set(D['gold'][r['i']][c]); p=set((r['pred'] or {}).get(c,[])); a[0]+=len(g&p); a[1]+=len(p-g); a[2]+=len(g-p)
        T[r['cond'],r['model'],s,r['i']]=a
import numpy as np
A={(c,m,s):np.array([T[c,m,s,i] for i in idx]) for c in C for m in('haiku','sonnet') for s in SETS}; pos={i:n for n,i in enumerate(idx)}
def f(c,m,s,I):
    I=I if isinstance(I,np.ndarray) else np.array([pos[i] for i in I]); t=A[c,m,s][I].sum(0); p=t[0]/max(1,t[0]+t[1]); q=t[0]/max(1,t[0]+t[2]); return float(2*p*q/max(1e-9,p+q)),float(p),float(q)
rng=random.Random(7); B=[[rng.choice(idx) for _ in idx] for _ in range(2000)]
BN=[np.array([pos[i] for i in b]) for b in B]
def ci(fn,np_=True): v=sorted(fn(b) for b in (BN if np_ else B)); return v[49],v[1949]
out={'f1':{},'diff':{},'priv':{}}
for m in('haiku','sonnet'):
    for s in SETS:
        for c in C: x=f(c,m,s,idx); out['f1'][f'{m}|{s}|{c}']=[*x,*(ci(lambda b:f(c,m,s,b)[0]))]
        for a,b0 in(('helmveil','csl_rule'),('helmveil','netconan'),('helmveil','raw'),('csl_rule','raw'),('raw2','raw'),('helmveil','hv_nosem'),('helmveil','ts_json'),('csl_rule','ts_json'),('ts_json','raw'),('helmveil','hv_nosem_ctl'),('helmveil','rule'),('rule','hv_nosem_ctl')):
            out['diff'][f'{m}|{s}|{a}-{b0}']=[f(a,m,s,idx)[0]-f(b0,m,s,idx)[0],*ci(lambda b:f(a,m,s,b)[0]-f(b0,m,s,b)[0])]
def leak(c,I,t=None):
    v=[y for i in I for k,x in P[c][i]['leak'].items() if t in(None,k) for y in x]; return sum(v)/max(1,len(v))
for c in P:
    for t in(None,'credential','personal','internal','script'): out['priv'][f'{c}|{t or "all"}']=[leak(c,idx,t),*ci(lambda b:leak(c,b,t),False)]
out['priv']['diff helmveil-csl_rule']=[leak('helmveil',idx)-leak('csl_rule',idx),*ci(lambda b:leak('helmveil',b)-leak('csl_rule',b),False)]
out['priv']['diff helmveil-ts_json']=[leak('helmveil',idx)-leak('ts_json',idx),*ci(lambda b:leak('helmveil',b)-leak('ts_json',b),False)]
ns=lambda c,I:(lambda v:sum(v)/max(1,len(v)))([y for i in I for k,x in P[c][i]['leak'].items() if k!='script' for y in x])
for c in P: out['priv'][f'{c}|non-script']=[ns(c,idx),*ci(lambda b:ns(c,b),False)]
json.dump(out,open(R/'summary.json','w'),ensure_ascii=False,indent=1)
if __name__=='__main__':
    print({c:sum(len(D['gold'][i][c]) for i in idx) for c in CHECKS})
    for k,v in out['priv'].items(): print('PRIV',k,'%.3f [%.3f, %.3f]'%tuple(v))
    for k,v in out['f1'].items(): print('F1',k,'F%.3f P%.3f R%.3f [%.3f, %.3f]'%tuple(v))
    for k,v in out['diff'].items(): print('DIFF',k,'%+.3f [%+.3f, %+.3f]'%tuple(v))
    u={}
    for r in D['runs']:
        for k,v in r['usage'].items(): u[r['model'],k]=u.get((r['model'],k),0)+(v or 0)
    print(u,'used',{x for r in D['runs'] for x in r['used'] or []},'invalid',sum(r['pred'] is None for r in D['runs']))
