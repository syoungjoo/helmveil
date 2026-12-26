"""Robustness checks on the test set, without LLM calls. Needs the result files of privacy.py, detect.py, extra.py and ablation.py.
  subset86 : leakage and credential F1 without the 14 charts whose empty required values were filled during collection
  strict   : leakage when any remaining occurrence of the value on the line counts (privacy.py requires as many as in the original)
  suffix   : agreement of the strength suffix with the ground-truth label, over masked credentials
  names    : reported objects that exist in the original chart, and object names changed by HelmVeil"""
import json,re
import detect,privacy,baselines,proposed
from detect import ROOT,FILES,CTX,objs,prf
R=ROOT/'results'; J=lambda n:json.load(open(R/n)); D=J('detect_test.json'); D['runs']+=J('detect_test_extra.json')['runs']+J('detect_test_ablation.json')['runs']
P={**J('privacy_test.json'),**J('privacy_test_extra.json')}; idx=sorted(D['gold']); lab=json.load(open(ROOT/'data/test_labels.json'))
F={i:{f:(ROOT/'data/test'/i/f).read_text() for f in FILES} for i in idx}; HV={i:proposed.helmveil(F[i])[0] for i in idx}; CS={i:baselines.csl_rule(F[i])[0] for i in idx}
fill=[i for i in idx if re.match(r'#.*[^\x00-\x7f].*->',F[i]['values.yaml'])]; keep=[i for i in idx if i not in fill]; out={'filled':fill}
lk=lambda c,I:(lambda v:[sum(v),len(v)])([y for i in I for x in P[c][i]['leak'].values() for y in x])
out['subset86']={'gold_cred':sum(len(D['gold'][i][c]) for i in keep for c in CTX),'leak':{c:lk(c,keep) for c in('csl_rule','ts_json','helmveil')},'f1':{f'{m}|{c}':prf(D,c,m,CTX,set(keep))[2] for m in detect.MODELS for c in('raw','csl_rule','ts_json','helmveil')}}
st={}
for n,A in(('csl_rule',CS),('helmveil',HV)):
    s=t=0
    for i in idx:
        for c in lab[i]['consensus']:
            a,b=(x[c['file']].split('\n')[c['line']-1] for x in(F[i],A[i])); k=privacy.leaked(c,a,b)
            if k is not None: t+=1; s+=k if c['type']=='script' else c['value'] in b
    st[n]=[int(s),t]
out['strict']=st; q={}
for i in idx:
    for c in lab[i]['consensus']:
        if c['type']=='credential' and (h:=re.search(r'cred-[0-9a-f]+-(weak|strong)',HV[i][c['file']].split('\n')[c['line']-1])): k=f"{'weak' if c['weak'] else 'strong'}->{h[1]}"; q[k]=q.get(k,0)+1
out['suffix']=q; rep=ex=ch=0
for r in D['runs']:
    if r['cond']=='helmveil':
        O={o[2] for o in objs(F[r['i']]['manifests.yaml'])}; v=[x for l in r['pred'].values() for x in l]; rep+=len(v); ex+=sum(x in O for x in v)
for i in idx: ch+=sum(a[2]!=b[2] for a,b in zip(objs(F[i]['manifests.yaml']),objs(HV[i]['manifests.yaml'])))
out['names']={'reported':rep,'exist':ex,'changed':ch}
json.dump(out,open(R/'robustness.json','w'),indent=1); print(json.dumps(out,indent=1))
