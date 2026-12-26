"""추가 비교 기법: Troubleshoot 0.135.2 기본 redactor (공개 실행 파일 그대로, 사용자 규칙 없음).
고정된 평가 코드(privacy.py, detect.py)는 바꾸지 않고 기법만 등록한다.
  ts_yaml : YAML 파일을 그대로 입력
  ts_json : 유리한 조건. 기본 규칙이 전제하는 JSON 표현으로도 바꿔 입력하고, 가려진 값을 YAML의 같은 위치에 반영한 뒤 ts_yaml의 결과와 합친다
인자: privacy|detect dev|test [최대 차트 수]"""
import json,re,subprocess,sys,tarfile,tempfile
from pathlib import Path
from common import *; import privacy,detect
ROOT=Path(__file__).resolve().parent.parent; BIN=str(ROOT/'.tools/support-bundle'); MASK='***HIDDEN***'
HEAD='apiVersion: troubleshoot.sh/v1beta2\nkind: '
def redact(files):
    with tempfile.TemporaryDirectory() as d:
        d=Path(d); b=d/'b'; (b/'t').mkdir(parents=True); (b/'version.yaml').write_text(HEAD+'SupportBundle\nversionNumber: v0.135.2\n')
        (d/'none.yaml').write_text(HEAD+'Redactor\nmetadata:\n  name: none\nspec:\n  redactors: []\n')
        for f,t in files.items(): (b/'t'/f).write_text(t)
        with tarfile.open(d/'b.tgz','w:gz') as z: z.add(b,'b')
        subprocess.run([BIN,'redact',str(d/'none.yaml'),'--bundle',str(d/'b.tgz'),'-o',str(d/'o.tgz')],check=True,capture_output=True,timeout=60)
        with tarfile.open(d/'o.tgz') as z: return {f:z.extractfile(f'b/t/{f}').read().decode() for f in files}
def tojson(node,lines,ref,pre='',post=''):
    """스칼라 하나가 한 줄인 들여쓰기 JSON. ref[줄 번호]=YAML 스칼라 노드"""
    if isinstance(node,yaml.ScalarNode):
        plain=node.tag.endswith((':bool',':null',':int',':float')); ref[len(lines)]=node
        lines.append(pre+(node.value if plain and node.value else json.dumps(node.value,ensure_ascii=False))+post)
    elif isinstance(node,yaml.MappingNode):
        lines.append(pre+'{')
        for i,(k,v) in enumerate(node.value): tojson(v,lines,ref,json.dumps(str(k.value),ensure_ascii=False)+': ',',' if i<len(node.value)-1 else '')
        lines.append('}'+post)
    else:
        lines.append(pre+'[')
        for i,v in enumerate(node.value): tojson(v,lines,ref,'',',' if i<len(node.value)-1 else '')
        lines.append(']'+post)
def keep(raw,v):
    """가려진 구간이 여러 줄에 걸쳐도 줄 수를 보존하도록 원문 줄마다 가림 표시를 다시 배치"""
    t='\n'.join(l.lstrip() for l in raw.split('\n')); seg=[x for x in v.split(MASK)]; seg=['\n'.join(l.lstrip() for l in x.split('\n')) if k==0 else x.split('\n')[0]+''.join('\n'+l.lstrip() for l in x.split('\n')[1:]) for k,x in enumerate(seg)]
    out=seg[0]; assert t.startswith(seg[0]); p=len(seg[0]); seg[-1]=seg[-1].rstrip('\n \t')
    for k,x in enumerate(seg[1:],1):
        q=len(t)-len(x) if k==len(seg)-1 else t.index(x,p); assert q>=p and t[q:q+len(x)]==x
        out+='\n'.join(MASK if g.strip() else g for g in t[p:q].split('\n')) if q>p else MASK; out+=x; p=q+len(x)
    r=out.split('\n'); assert len(r)==raw.count('\n')+1; return r
def ts_yaml(files): return redact(files),Vault()
def ts_json(files):
    J={}; M={}
    for f,t in files.items():
        for n,d in enumerate(docs(t) or []):
            L,ref=[],{}; tojson(d,L,ref); J[f'{f}.{n}.json']='\n'.join(L); M[f'{f}.{n}.json']=(f,L,ref)
    R=redact(J); E={f:Edits(t) for f,t in files.items()}
    for j,(f,L,ref) in M.items():
        N=R[j].split('\n'); assert len(N)==len(L),(j,len(N),len(L))
        for i,(a,b) in enumerate(zip(L,N)):
            if a==b or i not in ref: continue
            n=ref[i]; x,y=span(files[f],n); raw=files[f][x:y]
            v=re.sub(r'^"(?:[^"\\]|\\.)*": (?=")','',b).rstrip(',')
            try: v=json.loads(v)
            except Exception: v=MASK
            if '\n' not in raw:
                # 값이 *로 시작하면 YAML 별칭으로 읽히므로 따옴표로 감싼다
                E[f].add(x,y,v if n.style in('"',"'",'|','>') or not v.startswith('*') else f'"{v}"')
            else: E[f].add(x,y,'\n'.join((r[:len(r)-len(r.lstrip())]+q) if r.strip() else r for r,q in zip(raw.split('\n'),keep(raw,v))))
    return redact({f:e.out() for f,e in E.items()}),Vault()
M={'ts_yaml':ts_yaml,'ts_json':ts_json}
detect.ANON.update(M); detect.NOTES.update({k:'Sensitive values in the configuration were redacted and appear as ***HIDDEN***.' for k in M})
if __name__=='__main__':
    what,s=sys.argv[1:3]; N=int(sys.argv[3]) if len(sys.argv)>3 else None
    if what=='privacy':
        r=privacy.score(s,M); privacy.table(r); json.dump(r,open(ROOT/f'results/privacy_{s}_extra.json','w'))
    else:
        D=detect.run(s,['ts_json'],N)
        if not N: json.dump(D,open(ROOT/f'results/detect_{s}_extra.json','w'),ensure_ascii=False)
        print('invalid',[(r['i'],r['model'],r['err']) for r in D['runs'] if r['pred'] is None])
        for m in detect.MODELS: print(m,'all F%.3f'%detect.prf(D,'ts_json',m,detect.CHECKS)[2],'struct F%.3f'%detect.prf(D,'ts_json',m,detect.STRUCT)[2],'ctx F%.3f'%detect.prf(D,'ts_json',m,detect.CTX)[2])
