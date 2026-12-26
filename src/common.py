"""Shared code: position-based edits, YAML node traversal and the pseudonym vault. Every technique preserves the number of lines."""
import hashlib,hmac,io,logging
import yaml
logging.getLogger().setLevel(logging.ERROR)
SALT='experiment-salt-2026'
class Vault:
    """Pseudonym <-> original mapping (kept inside the organization)."""
    def __init__(s,salt=SALT): s.salt=salt.encode(); s.p2o={}; s.o2p={}
    def h(s,v,n=6): return hmac.new(s.salt,v.encode(),hashlib.sha256).hexdigest()[:n]
    def get(s,prefix,orig,key=None,suffix=''):
        k=(prefix,key or orig,suffix)
        if k not in s.o2p:
            n=6
            while (p:=f'{prefix}-{s.h(prefix+(key or orig),n)}{suffix}') in s.p2o: n+=2
            s.o2p[k]=p; s.p2o[p]=orig
        return s.o2p[k]
    def put(s,p,o): s.p2o.setdefault(p,o); return p
    def restore(s,t):
        for p in sorted(s.p2o,key=len,reverse=True): t=t.replace(p,s.p2o[p])
        return t
class Edits:
    def __init__(s,text): s.t=text; s.e=[]; s.used=[]
    def add(s,a,b,r):
        if a>=b or any(a<y and x<b for x,y in s.used): return False
        s.used.append((a,b)); s.e.append((a,b,r)); return True
    def free(s,a,b): return not any(a<y and x<b for x,y in s.used)
    def out(s):
        t=s.t
        for a,b,r in sorted(s.e,reverse=True): t=t[:a]+r+t[b:]
        return t
def docs(text):
    try: return [n for n in yaml.compose_all(text,Loader=yaml.SafeLoader) if n is not None]
    except Exception: return None
def walk(node,path=(),parents=()):
    """Yield (path, scalar node, parents)"""
    if isinstance(node,yaml.ScalarNode): yield path,node,parents
    elif isinstance(node,yaml.MappingNode):
        for k,v in node.value: yield from walk(v,path+(str(k.value),),parents+(node,))
    elif isinstance(node,yaml.SequenceNode):
        for i,v in enumerate(node.value): yield from walk(v,path+(i,),parents+(node,))
def mget(node,key):
    if isinstance(node,yaml.MappingNode):
        for k,v in node.value:
            if k.value==key: return v
def sval(node): return node.value if isinstance(node,yaml.ScalarNode) else None
def span(text,node):
    """Span of the scalar value itself, without quotes. For a block scalar, the span of its body lines."""
    a,b=node.start_mark.index,node.end_mark.index
    if node.style in('|','>'):
        a=text.index('\n',a)+1 if '\n' in text[a:b] else b
        while b>a and text[b-1] in '\n \t': b-=1
        return a,b
    if node.style in('"',"'"): return a+1,b-1
    while b>a and text[b-1] in ' \n\t': b-=1
    return a,b
