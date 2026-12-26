"""Sampling: render -> eligibility criteria -> deduplicate by chart name -> stratify by presence of a Secret -> dev 30 / test 100.
The eligibility criteria use no detection result of any de-identification technique."""
import csv,random,re,subprocess,sys,json,shutil
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import yaml
DS=Path(sys.argv[1]); ROOT=Path(__file__).resolve().parent.parent
HELM=str(ROOT/'.tools/helm'); SEED=20261226; POOL=2600
rows=list(csv.DictReader(open(DS/'charts.tsv'),delimiter='\t'))
rows=[r for r in rows if r['needs_internet']!='yes']
rng=random.Random(SEED); rng.shuffle(rows)
WL=re.compile(r'^kind:\s*"?(Deployment|StatefulSet|DaemonSet|Job|CronJob|Pod)"?\s*$',re.M)
def p(x): return DS/x if (DS/x).exists() else DS/'charts'/x
def one(r):
    c=p(r['chart']); cmd=[HELM,'template','zzrel',str(c),'--namespace','zzns']
    v=c/'values.yaml'
    if r['values']:
        v=DS/r['values'] if (DS/r['values']).exists() else DS/'values'/r['values']; cmd+=['-f',str(v)]
    try: o=subprocess.run(cmd,capture_output=True,text=True,timeout=60)
    except Exception: return None
    if o.returncode or not v.exists(): return None
    try:
        meta=(c/'Chart.yaml').read_text(errors='strict'); vals=v.read_text(errors='strict')
        name=str(yaml.safe_load(meta)['name']).lower(); list(yaml.safe_load_all(o.stdout))
    except Exception: return None
    n=len(meta)+len(vals)+len(o.stdout)
    return dict(id=r['id'],name=name,n=n,meta=meta,vals=vals,man=o.stdout,wl=bool(WL.search(o.stdout)),
                sec=bool(re.search(r'^kind:\s*"?Secret"?\s*$',o.stdout,re.M)))
with ThreadPoolExecutor(24) as ex: res=[x for x in ex.map(one,rows[:POOL]) if x]
el=[x for x in res if x['wl'] and 2000<=x['n']<=32000]
GT3={'victoria-metrics-k8s-stack','kafka','guacamole'}   # charts already used to develop the rules of the extended Netconan
seen=set(); uq=[]
for x in el:
    if x['name'] in seen|GT3: continue
    seen.add(x['name']); uq.append(x)
S=[x for x in uq if x['sec']]; N=[x for x in uq if not x['sec']]
print('pool',POOL,'rendered',len(res),'eligible',len(el),'unique',len(uq),'secret/none',len(S),len(N))
sets={'test':S[:50]+N[:50],'dev':S[50:65]+N[50:65]}
for k,xs in sets.items():
    out=ROOT/'data'/k; shutil.rmtree(out,ignore_errors=True); idx=[]
    for i,x in enumerate(xs):
        d=out/f'{i:03d}'; d.mkdir(parents=True)
        (d/'Chart.yaml').write_text(x['meta']); (d/'values.yaml').write_text(x['vals']); (d/'manifests.yaml').write_text(x['man'])
        idx.append({'i':f'{i:03d}','id':x['id'],'name':x['name'],'chars':x['n'],'secret':x['sec']})
    (ROOT/'data'/f'{k}.json').write_text(json.dumps(idx,indent=1,ensure_ascii=False))
    print(k,len(xs),'mean chars',sum(x['n'] for x in xs)//len(xs))
