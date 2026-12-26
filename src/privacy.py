"""Evaluation of leakage, over-masking, YAML validity and restoration. Arguments: dev|test"""
import sys,json,re,base64,subprocess
from common import *; import baselines,proposed
from pathlib import Path
R=Path(__file__).resolve().parent.parent; FILES=('Chart.yaml','values.yaml','manifests.yaml')
METHODS={'netconan':baselines.netconan,'csl_rule':baselines.csl_rule,'helmveil':proposed.helmveil}
NEUTRAL=set(open(R/'data/neutral_cmds.txt').read().split())
def leaked(c,orig,new):
    """A labeled value leaks if it remains on the same line in plaintext or base64. A script line leaks if more than half of its words, excluding neutral commands, remain."""
    if c['type']=='script':
        w=[x for x in re.findall(r'[A-Za-z_]\w{3,}',c['value']) if x.lower() not in NEUTRAL]
        if not w: return None
        return sum(bool(re.search(r'(?<!\w)'+re.escape(x)+r'(?!\w)',new)) for x in w)/len(w)>.5
    v=c['value']; n=max(1,orig.count(v)); return new.count(v)>=n
def score(split,methods=METHODS,verbose=None):
    idx=[x['i'] for x in json.load(open(R/f'data/{split}.json'))]; lab=json.load(open(R/f'data/{split}_labels.json')); res={}
    for mn,m in methods.items():
        per={}
        for i in idx:
            F={f:(R/'data'/split/i/f).read_text() for f in FILES}; o,V=m(F); T={}; ch=over=0; U={tuple(u) for u in lab[i]['union']}
            for c in lab[i]['consensus']:
                k=leaked(c,F[c['file']].split('\n')[c['line']-1],o[c['file']].split('\n')[c['line']-1])
                if k is None: continue
                T.setdefault(c['type'],[]).append(int(k))
                if verbose==mn and k: print('LEAK',i,c['file'],c['line'],c['type'],c['value'][:70],'|',F[c['file']].split('\n')[c['line']-1].strip()[:100])
            for f in FILES:
                a,b=F[f].split('\n'),o[f].split('\n'); assert len(a)==len(b)
                for n,(x,y) in enumerate(zip(a,b),1):
                    if x!=y:
                        ch+=1
                        if (f,n) not in U:
                            over+=1
                            if verbose==mn: print('OVER',i,f,n,x.strip()[:90],'=>',y.strip()[:80])
            ok=all(docs(o[f]) is not None for f in FILES)
            rest=sum(V.restore(o[f])==F[f] for f in FILES)/3
            per[i]=dict(leak=T,changed=ch,over=over,yaml=ok,restore=rest)
        res[mn]=per
    return res
def table(res):
    for mn,per in res.items():
        L={}
        for p in per.values():
            for t,x in p['leak'].items(): L.setdefault(t,[]).extend(x)
        A=[y for x in L.values() for y in x]; ch=sum(p['changed'] for p in per.values()); ov=sum(p['over'] for p in per.values())
        print(f"{mn:12s} leak {sum(A)}/{len(A)}={sum(A)/len(A):.3f} ",{t:f'{sum(x)}/{len(x)}' for t,x in sorted(L.items())},f"changed {ch} over {ov} ({ov/max(ch,1):.3f}) yaml_ok {sum(p['yaml'] for p in per.values())}/{len(per)} restore {sum(p['restore'] for p in per.values())/len(per):.3f}")
if __name__=='__main__':
    r=score(sys.argv[1],verbose=sys.argv[2] if len(sys.argv)>2 else None); table(r); json.dump(r,open(R/f'results/privacy_{sys.argv[1]}.json','w'))
