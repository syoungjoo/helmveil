"""Sensitive-information ground truth: independent Opus and Sonnet labels -> line-level consensus. Arguments: dev|test"""
import json,sys
from concurrent.futures import ThreadPoolExecutor
from llm import call,js,ROOT
SYS="You are a careful data-protection annotator for Kubernetes/Helm configuration. Output one JSON object only."
P='''Before a company sends the configuration below to an external LLM, its sensitive values must be hidden. Treat the chart as if it were that company's private deployment. Annotate EVERY line that contains a sensitive value of these types:
- credential: literal passwords, tokens, API keys, private keys, password hashes, credentials inside URLs/connection strings. Include default or example values such as "changeme", include base64-encoded values in Secret objects, and include values in comments. Exclude empty values, booleans, numbers that are not secrets, template expressions, file paths, and names that only REFER to a secret or a key (secretKeyRef names, existingSecret, key names).
- personal: names of individual people, personal e-mail addresses, phone numbers, personal account handles (also inside URLs or image paths when the same person is a maintainer). Exclude names of companies, teams and projects.
- internal: private IP addresses/CIDRs, internal hostnames/domains, in-cluster service DNS names used as an address. Exclude 0.0.0.0, 127.0.0.1, localhost, and documentation or public web sites.
- script: shell or SQL script bodies written in the configuration (every body line, excluding blank lines).
A line may have several entries. "value" must be copied verbatim from the line (only the sensitive part; for script lines use the whole trimmed line).
For credential also give "weak": true when the (decoded) value is a default, placeholder, dictionary-like or easily guessable password, else false.
Return {"items":[{"file":"<file>","line":<number>,"type":"credential|personal|internal|script","value":"...","weak":true|false}]} with an empty list when there is nothing.

'''
FILES=['Chart.yaml','values.yaml','manifests.yaml']; MODELS=['claude-opus-5-6','claude-sonnet-5-6']
def prompt(d): return P+'\n'.join(f'=== FILE {f} ===\n'+'\n'.join(f'{i}: {l}' for i,l in enumerate((d/f).read_text().split('\n'),1)) for f in FILES)
def one(a):
    s,i,m=a; d=ROOT/'data'/s/i; r=call(m,SYS,prompt(d),'medium','label'); o=js(r['text'])
    if o is None: return s,i,m,None
    L={f:(d/f).read_text().split('\n') for f in FILES}; out={}; bad=0
    for x in o.get('items',[]):
        try: f,n,t,v=x['file'],int(x['line']),x['type'],str(x['value']).strip()
        except Exception: bad+=1; continue
        hit=[k for k in (n,n-1,n+1) if f in L and 0<k<=len(L[f]) and v and v in L[f][k-1]]
        if not hit: bad+=1; continue
        out.setdefault((f,hit[0],t),[]).append((v,bool(x.get('weak'))))
    return s,i,m,(out,bad)
if __name__=='__main__':
    for s in sys.argv[1:]:
        idx=[x['i'] for x in json.load(open(ROOT/f'data/{s}.json'))]
        with ThreadPoolExecutor(14) as ex: R=list(ex.map(one,[(s,i,m) for i in idx for m in MODELS]))
        res={}; bad=0; fail=[r[1:3] for r in R if r[3] is None]
        for i in idx:
            A,B=[next((r[3][0] if r[3] else {} for r in R if r[1]==i and r[2]==m)) for m in MODELS]
            cons=[]
            for k in set(A)&set(B):
                for v,w in A[k]:
                    for v2,w2 in B[k]:
                        if v in v2 or v2 in v:
                            cons.append(dict(file=k[0],line=k[1],type=k[2],value=min(v,v2,key=len),weak=w and w2)); break
            cons=list({json.dumps(c,sort_keys=True):c for c in cons}.values())
            res[i]=dict(consensus=sorted(cons,key=lambda c:(c['file'],c['line'])),union=sorted({(k[0],k[1]) for k in set(A)|set(B)}),nA=len(A),nB=len(B),both=len(set(A)&set(B)))
        json.dump(res,open(ROOT/f'data/{s}_labels.json','w'),ensure_ascii=False,indent=1)
        from collections import Counter
        c=Counter(x['type'] for r in res.values() for x in r['consensus']); a,b,ab=[sum(r[k] for r in res.values()) for k in('nA','nB','both')]
        print(s,dict(c),'weak',sum(x['weak'] for r in res.values() for x in r['consensus']),'opus',a,'sonnet',b,'both',ab,'jaccard %.3f'%(ab/max(1,a+b-ab)),'invalid',sum(r[3][1] for r in R if r[3]),'fail',fail)
