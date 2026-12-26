"""Additional controls. The frozen technique and evaluation code (proposed.py, privacy.py, detect.py) are not changed.
  hv_nosem_ctl : HelmVeil without the strength suffix. Unlike hv_nosem, the prompt note is the HelmVeil note with only the
                 description of the suffix removed, so the suffix is the only thing that differs from the helmveil condition
  rule         : no LLM. An object is reported as WEAK_CRED if it contains a cred-*-weak pseudonym, and as HARDCODED_CRED if it
                 is not a Secret and contains any cred-* pseudonym
Arguments: detect dev|test [max charts]"""
import json,re,sys
import detect,proposed
from detect import ROOT,FILES,objs
A="cred-*-weak / cred-*-strong: a hidden literal credential; the suffix tells whether the real value is a default/guessable one."
assert proposed.NOTE.count(A)==1
detect.ANON['hv_nosem_ctl']=detect.ANON['hv_nosem']
detect.NOTES['hv_nosem_ctl']='The configuration was pseudonymized. '+proposed.NOTE.replace(A,'cred-*: a hidden literal credential.')
def rule(split,i):
    F={f:(ROOT/'data'/split/i/f).read_text() for f in FILES}; O=objs(F['manifests.yaml']); P={'HARDCODED_CRED':set(),'WEAK_CRED':set()}
    for n,l in enumerate(proposed.helmveil(F)[0]['manifests.yaml'].split('\n'),1):      # line numbers are preserved
        o=next((x[2] for x in reversed(O) if x[0]<=n),None)
        if o and re.search(r'cred-[0-9a-f]{6}',l):
            if not o.startswith('secret/'): P['HARDCODED_CRED'].add(o)
            if re.search(r'cred-[0-9a-f]{6,}-weak',l): P['WEAK_CRED'].add(o)
    return {k:sorted(v) for k,v in P.items()}
if __name__=='__main__':
    s=sys.argv[2]; N=int(sys.argv[3]) if len(sys.argv)>3 else None; D=detect.run(s,['hv_nosem_ctl'],N)
    D['runs']+=[dict(cond='rule',model=m,i=i,pred=rule(s,i),usage={},used=[]) for i in D['gold'] for m in detect.MODELS]
    if not N: json.dump(D,open(ROOT/f'results/detect_{s}_ablation.json','w'),ensure_ascii=False)
    print('invalid',[(r['cond'],r['i'],r['model'],r.get('err')) for r in D['runs'] if r['pred'] is None])
    for m in detect.MODELS:
        for c in('hv_nosem_ctl','rule'): print(m,c,*('%s P%.3f R%.3f F%.3f'%(n,*detect.prf(D,c,m,k)[:3]) for n,k in(('struct',detect.STRUCT),('cred',detect.CTX),('hard',['HARDCODED_CRED']),('weak',['WEAK_CRED'])) if c!='rule' or n!='struct'))
