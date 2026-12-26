"""Headless claude CLI calls (cache, retries, token accounting)."""
import hashlib,json,subprocess,tempfile,re,time
from pathlib import Path
ROOT=Path(__file__).resolve().parent.parent; CACHE=ROOT/'results/llm_cache'; CACHE.mkdir(parents=True,exist_ok=True)
CWD=tempfile.mkdtemp()
def call(model,system,prompt,effort='low',tag='',rep=0):
    k=hashlib.sha256('\0'.join([model,system,prompt,effort,str(rep)]).encode()).hexdigest()[:24]; f=CACHE/f'{k}.json'
    if f.exists(): return json.loads(f.read_text())
    err=''
    for a in range(4):
        try:
            p=subprocess.run(['claude','-p','--model',model,'--effort',effort,'--tools','','--system-prompt',system,'--output-format','json',
              '--no-session-persistence','--strict-mcp-config','--setting-sources',''],input=prompt,capture_output=True,text=True,timeout=400,cwd=CWD)
            d=json.loads(p.stdout)
            if not d.get('is_error'):
                r=dict(model=model,tag=tag,text=d['result'],usage={x:d['usage'].get(x) for x in('input_tokens','output_tokens','cache_read_input_tokens','cache_creation_input_tokens')},used=list(d.get('modelUsage',{})),ms=d['duration_ms'])
                f.write_text(json.dumps(r,ensure_ascii=False)); return r
            err=str(d.get('result'))[:200]
        except Exception as e: err=repr(e)[:200]
        time.sleep(5*2**a)
    return dict(model=model,tag=tag,text='',error=err,usage={})
def js(t):
    t=re.sub(r'^\s*```(?:json)?|```\s*$','',t.strip())
    for a,b in(('{','}'),('[',']')):
        i,j=t.find(a),t.rfind(b)
        if 0<=i<j:
            try: return json.loads(t[i:j+1])
            except Exception: pass
    return None
