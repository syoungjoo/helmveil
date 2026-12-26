"""Misconfiguration detection experiment. Arguments: split condition,condition.. [max charts]"""
import sys,json,re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from common import *; import baselines,proposed; from llm import call,js,ROOT
FILES=('Chart.yaml','values.yaml','manifests.yaml'); MODELS={'haiku':'claude-haiku-5-5','sonnet':'claude-sonnet-5-6'}
CHECKS={ # id: (Trivy rule, description)
'PRIV_ESC':(['KSV-0001'],'a workload has a container that does not set securityContext.allowPrivilegeEscalation: false'),
'RUN_AS_ROOT':(['KSV-0012'],'a workload has a container for which neither the container nor the pod securityContext sets runAsNonRoot: true'),
'WRITABLE_ROOTFS':(['KSV-0014'],'a workload has a container that does not set securityContext.readOnlyRootFilesystem: true'),
'NO_MEM_LIMIT':(['KSV-0018'],'a workload has a container without resources.limits.memory'),
'LATEST_TAG':(['KSV-0013'],'a workload has a container image with the tag "latest" or with no tag'),
'HOST_PATH':(['KSV-0023'],'a workload mounts a hostPath volume'),
'PRIVILEGED':(['KSV-0017'],'a workload has a container with securityContext.privileged: true'),
'HOST_NAMESPACE':(['KSV-0009','KSV-0010'],'a workload sets hostNetwork: true or hostPID: true'),
'ADDED_CAPS':(['KSV-0022'],'a workload has a container that adds Linux capabilities (other than NET_BIND_SERVICE)'),
'PRIV_PORT':(['KSV-0117'],'a workload has a containerPort below 1024'),
'RBAC_SECRETS':(['KSV-0041','KSV-0113'],'a Role/ClusterRole grants access to the resource "secrets"'),
'RBAC_WORKLOADS':(['KSV-0048'],'a Role/ClusterRole grants create/update/patch/delete/* on pods or workload resources (deployments, jobs, statefulsets, daemonsets, ...)'),
'DEFAULT_SA_BIND':(None,'a RoleBinding/ClusterRoleBinding has the ServiceAccount named "default" as a subject'),
'HARDCODED_CRED':(None,'an object that is NOT of kind Secret contains a literal credential value (password, token, key, credential in a URL), e.g. in env values, args or ConfigMap data'),
'WEAK_CRED':(None,'an object of any kind (including Secret, where values are base64) contains a credential whose real value is a default, placeholder or easily guessable password')}
STRUCT=[c for c in CHECKS if c not in('HARDCODED_CRED','WEAK_CRED')]; CTX=['HARDCODED_CRED','WEAK_CRED']
SYS="You are a Kubernetes security scanner. Apply the given checks exactly and exhaustively. Output one JSON object only, no explanations."
NOTES={'raw':'The configuration is the original.',
'netconan':'The configuration was anonymized with Netconan: IP addresses are replaced and hidden secrets appear as netconanRemoved*.',
'csl_rule':'The configuration was pseudonymized. cred-*: a hidden literal credential. script-*: a hidden script line. person-*, svc-*: hidden names. IP addresses are replaced.',
'helmveil':'The configuration was pseudonymized. '+proposed.NOTE}
NOTES['raw2']=NOTES['raw']; NOTES['hv_nosem']='The configuration was pseudonymized. cred-*: a hidden literal credential. person-*, user-*, host-*, svc-*, w-*, note-*: hidden names. Script bodies keep commands and options but identifiers are hidden. IP addresses are replaced.'
ANON={'raw':lambda F:(F,Vault()),'raw2':lambda F:(F,Vault()),'netconan':baselines.netconan,'csl_rule':baselines.csl_rule,'helmveil':proposed.helmveil,'hv_nosem':lambda F:proposed.helmveil(F,semantic=False)}
def prompt(cond,F):
    c='\n'.join(f'- {k}: {v[1]}' for k,v in CHECKS.items())
    return f'''Checks:
{c}

Report every violating object of manifests.yaml (rendered objects only; Chart.yaml and values.yaml are context) as "Kind/metadata.name". Do not report objects that do not violate a check.
Note: {NOTES[cond]} Copy names exactly as they appear.
Return {{"PRIV_ESC":["Deployment/x"], ...}} with every check id as a key and [] when nothing violates.

'''+'\n'.join(f'=== FILE {f} ===\n{F[f]}' for f in FILES)
def objs(text):
    r=[]
    for d in docs(text) or []:
        k,n=sval(mget(d,'kind')),sval(mget(mget(d,'metadata'),'name')) if mget(d,'metadata') else None
        if k and n: r.append((d.start_mark.line+1,d.end_mark.line+1,f'{k}/{n}'.lower(),d))
    return r
def oracle(split,i,lab):
    t=(ROOT/'data'/split/i/'manifests.yaml').read_text(); O=objs(t); G={c:set() for c in CHECKS}
    at=lambda l:next((o[2] for o in reversed(O) if o[0]<=l),None)
    rule={r:c for c,(rs,_) in CHECKS.items() if rs for r in rs}; miss=0
    for r in json.load(open(ROOT/f'data/trivy_{split}/{i}.json')).get('Results') or []:
        for m in r.get('Misconfigurations') or []:
            if m['ID'] in rule:
                l=(m.get('CauseMetadata') or {}).get('StartLine'); o=at(l) if l else None
                if not o:
                    o=next((x[2] for x in O if f"'{x[2].split('/',1)[1]}'" in m['Message'].lower() or m['Message'].lower().startswith(x[2].replace('/',' ')+' in ')),None)
                if o: G[rule[m['ID']]].add(o)
                else: miss+=1
    for a,b,n,d in O:
        if n.startswith(('rolebinding/','clusterrolebinding/')) and isinstance(mget(d,'subjects'),yaml.SequenceNode):
            if any(sval(mget(s,'kind'))=='ServiceAccount' and sval(mget(s,'name'))=='default' for s in mget(d,'subjects').value): G['DEFAULT_SA_BIND'].add(n)
    for c in lab[i]['consensus']:
        if c['file']=='manifests.yaml' and c['type']=='credential' and (o:=at(c['line'])):
            if not o.startswith('secret/'): G['HARDCODED_CRED'].add(o)
            if c['weak']: G['WEAK_CRED'].add(o)
    return G,miss
def run(split,conds,N=None):
    idx=[x['i'] for x in json.load(open(ROOT/f'data/{split}.json'))][:N]; lab=json.load(open(ROOT/f'data/{split}_labels.json'))
    J=[(c,mn,i) for i in idx for c in conds for mn in MODELS]; G={i:oracle(split,i,lab) for i in idx}
    print('oracle unresolved',sum(g[1] for g in G.values()),{c:sum(len(g[0][c]) for g in G.values()) for c in CHECKS})
    A={}
    for i in idx:
        F={f:(ROOT/'data'/split/i/f).read_text() for f in FILES}
        for c in conds: A[c,i]=ANON[c](F)
    def one(j):
        c,mn,i=j; F,V=A[c,i]; r=call(MODELS[mn],SYS,prompt(c,F),'low','detect',rep=1 if c=='raw2' else 0); o=js(r['text'])
        P={k:sorted({V.restore(str(x)).strip().lower() for x in (o or {}).get(k,[]) or []}) for k in CHECKS} if isinstance(o,dict) else None
        return dict(cond=c,model=mn,i=i,pred=P,usage=r['usage'],err=r.get('error'),used=r.get('used'))
    with ThreadPoolExecutor(24) as ex: R=list(ex.map(one,J))
    return dict(gold={i:{k:sorted(v) for k,v in g[0].items()} for i,g in G.items()},runs=R)
def prf(D,cond,model,checks,idx=None):
    tp=fp=fn=0
    for r in D['runs']:
        if r['cond']==cond and r['model']==model and (idx is None or r['i'] in idx):
            for c in checks:
                g=set(D['gold'][r['i']][c]); p=set((r['pred'] or {}).get(c,[])); tp+=len(g&p); fp+=len(p-g); fn+=len(g-p)
    P=tp/max(1,tp+fp); Rr=tp/max(1,tp+fn); return P,Rr,2*P*Rr/max(1e-9,P+Rr),tp,fp,fn
if __name__=='__main__':
    split,conds=sys.argv[1],sys.argv[2].split(','); D=run(split,conds,int(sys.argv[3]) if len(sys.argv)>3 else None)
    if len(sys.argv)<=3: json.dump(D,open(ROOT/f'results/detect_{split}.json','w'),ensure_ascii=False)
    print('invalid',[(r['cond'],r['model'],r['i'],r['err']) for r in D['runs'] if r['pred'] is None])
    for mn in MODELS:
        for c in conds: print(f'{mn:7s}{c:10s}','all P%.3f R%.3f F%.3f'%prf(D,c,mn,CHECKS)[:3],'| struct F%.3f'%prf(D,c,mn,STRUCT)[2],'| hard F%.3f'%prf(D,c,mn,['HARDCODED_CRED'])[2],'weak P%.3f R%.3f F%.3f'%prf(D,c,mn,['WEAK_CRED'])[:3])
