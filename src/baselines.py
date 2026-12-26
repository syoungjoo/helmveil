"""B1 (netconan): unmodified public Netconan 0.15.0, options -a -p.
B2 (csl_rule): Netconan extended to Helm charts = Netconan IP anonymization + static rules, reimplemented from a rule specification."""
import io,re,ipaddress
from netconan.anonymize_files import FileAnonymizer
from netconan.ip_anonymization import IpAnonymizer,anonymize_ip_addr
from common import *
def netconan(files):
    fa=FileAnonymizer(anon_pwd=True,anon_ip=True,salt=SALT); v=Vault(); out={}
    for f,t in files.items():
        o=io.StringIO(); fa.anonymize_io(io.StringIO(t),o); out[f]=o.getvalue()
    for a in(fa.anonymizer4,fa.anonymizer6):
        s=io.StringIO(); a.dump_to_file(s)
        for l in s.getvalue().splitlines():
            p=l.split('\t')
            if len(p)==2: v.put(p[1],p[0])
    for o,p in fa.pwd_lookup.items(): v.put(str(p),str(o))
    return out,v
# --- constants taken verbatim from the rule specification
CRED_WORDS=('password','passwd','pwd','secret','token','key'); SECRET_FIELDS=('data','stringData')
URL_CRED_RX=re.compile(r'[A-Za-z][A-Za-z0-9+.-]*://[^\s:/@]*:([^\s/@]+)@')
GITHUB_RX=re.compile(r'gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}')
PEM_RX=re.compile(r'-----BEGIN ([A-Z ]*PRIVATE KEY)-----(.*?)-----END \1-----',re.S)
PERSON_FIELDS=('maintainers','maintainer','authors','author','contact','contacts'); PERSON_SUBFIELDS=('name','email')
RBAC_KINDS=('RoleBinding','ClusterRoleBinding')
EMAIL_RX=re.compile(r'([A-Za-z0-9._%+-]+)@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})')
PHONE_RX=re.compile(r'(?<![0-9])(?:010|\+82[-. ]?10)[-. ]?[0-9]{4}[-. ]?[0-9]{4}(?![0-9])')
SCRIPT_EXTS=('.sh','.sql'); SHELLS=('sh','bash','ash','dash','zsh','ksh'); SHELL_C_RX=re.compile(r'-[A-Za-z]*c[A-Za-z]*')
PRIVATE_NETS=[ipaddress.ip_network(n) for n in('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]
IPV4_RX=re.compile(r'(?<![0-9.])[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?![0-9]|\.[0-9])')
SVC_RX=re.compile(r'(?<![A-Za-z0-9.-])([a-z0-9-]+)\.([a-z0-9-]+)\.svc\.cluster\.local(?![A-Za-z0-9-])')
def is_shell_args(node,path,parents):
    """Whether the node is a script that follows sh -c inside command/args"""
    keys=[p for p in path if isinstance(p,str)]
    if not keys or keys[-1] not in('command','args') or not isinstance(path[-1],int): return False
    cont=parents[-2] if len(parents)>1 else None; seq=[]
    for k in('command','args'):
        n=mget(cont,k)
        if isinstance(n,yaml.SequenceNode): seq+=n.value
    for i,n in enumerate(seq):
        if n is node:
            prev=[sval(x) or '' for x in seq[:i]]
            return any(p.split('/')[-1] in SHELLS for p in prev) and any(SHELL_C_RX.fullmatch(p) for p in prev) and not n.value.startswith('-') and all(p.startswith('-') or p.split('/')[-1] in SHELLS for p in prev)
    return False
REF=re.compile(r'(name|ref|file|path|dir|mount|mountpath)$',re.I)
def csl_rule(files):
    v=Vault(); ip4=IpAnonymizer(SALT); out={}
    for f,t in files.items():
        E=Edits(t)
        for m in PEM_RX.finditer(t):
            b=t[m.start(2):m.end(2)]; E.add(m.start(2),m.end(2),re.sub(r'[^\s]+',lambda _:v.get('cred',b),b))
        for d in docs(t) or []:
            kind=sval(mget(d,'kind')) or ''
            for path,n,par in walk(d):
                val=n.value; a,b=span(t,n)
                if not val.strip() or n.tag.endswith((':bool',':null')): continue
                sk=[p for p in path if isinstance(p,str)]; last=sk[-1] if sk else ''; low=last.lower()
                if last.endswith(SCRIPT_EXTS) or val.lstrip().startswith('#!') or is_shell_args(n,path,par):
                    raw=t[a:b]; E.add(a,b,re.sub(r'[^\s\n][^\n]*',lambda m:v.get('script',m.group(0)),raw)); continue
                if kind=='Secret' and sk[0] in SECRET_FIELDS:
                    E.add(a,b,re.sub(r'\S[^\n]*',lambda m:v.get('cred',m.group(0)),t[a:b])); continue
                word=low
                if low=='value' and par: word=(sval(mget(par[-1],'name')) or '').lower()      # env name/value
                if any(w in word for w in CRED_WORDS) and '\n' not in t[a:b]:
                    ref=REF.search(word) or 'existing' in word or any(re.search('Ref$|^secretName$|Mounts?$',p) for p in sk) or '/' in val[:1] or re.fullmatch(r'[\w.-]+\.(ya?ml|json|pem|crt|key|conf|txt)',val)
                    # Field-structure check: skip non-secret structures such as selector/item keys, topology keys and keyword lists
                    ref=ref or low in('topologykey','keywords') or 'keywords' in sk or (low=='key' and any(p in sk for p in('matchExpressions','items','tolerations','matchLabelExpressions')))
                    ref=ref or any(p in('annotations','labels','matchLabels') for p in sk)
                    if not ref: E.add(a,b,v.get('cred',val)); continue
                if len(sk)>1 and last in PERSON_SUBFIELDS and any(p in PERSON_FIELDS for p in sk[:-1]):
                    if last=='name': E.add(a,b,v.get('person',val)); continue
                if kind in RBAC_KINDS and 'subjects' in sk and last=='name' and sval(mget(par[-1],'kind'))=='User': E.add(a,b,v.get('person',val))
        for m in URL_CRED_RX.finditer(t): E.add(m.start(1),m.end(1),v.get('cred',m.group(1)))
        for m in GITHUB_RX.finditer(t): E.add(m.start(),m.end(),v.get('cred',m.group(0)))
        for m in EMAIL_RX.finditer(t): E.add(m.start(1),m.end(1),v.get('person',m.group(1)))
        for m in PHONE_RX.finditer(t): E.add(m.start(),m.end(),v.get('person',m.group(0)))
        for m in SVC_RX.finditer(t): E.add(m.start(1),m.end(1),v.get('svc',m.group(1)))
        for m in IPV4_RX.finditer(t):
            try: ip=ipaddress.ip_address(m.group(0))
            except ValueError: continue
            if any(ip in x for x in PRIVATE_NETS): E.add(m.start(),m.end(),v.put(anonymize_ip_addr(ip4,m.group(0)),m.group(0)))
        out[f]=E.out()
    return out,v
