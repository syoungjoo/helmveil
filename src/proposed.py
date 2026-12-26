"""HelmVeil, the proposed technique: de-identification that preserves security semantics.
 (1) Structure and context detection: finds the head word of a field name, separates references and paths from values, and covers env name-value pairs, comments and embedded configuration (ConfigMap bodies)
 (2) Cross-form propagation: once found, a secret or personal identifier gets the same pseudonym in every file, in its plaintext, base64 and URL-encoded forms
 (3) Semantics-preserving pseudonyms: keep credential strength (weak/strong), IP subnet relations, private/public distinction, special addresses, URL schemes and the security-relevant skeleton of scripts
 (4) Security field protection: fields used for the verdict, such as RBAC, securityContext, ports and paths, are not changed
 (5) Restoration from the vault"""
import re,base64,ipaddress,math,urllib.parse
from collections import Counter
from netconan.ip_anonymization import IpAnonymizer,anonymize_ip_addr
from common import *
from baselines import PEM_RX,EMAIL_RX,PHONE_RX,IPV4_RX,is_shell_args
# ---------- (1) field-name semantics
HEAD={'password','passwd','pwd','pass','passphrase','secret','token','credential','credentials','apikey','accesskey','secretkey','privatekey','dsn','htpasswd','pat','salt','pepper','jwt','psk','authkey','encryptionkey','signingkey','masterkey','cookie','psw'}
PAIR={('api','key'),('access','key'),('secret','key'),('private','key'),('encryption','key'),('signing','key'),('master','key'),('auth','key'),('license','key'),('account','key'),('client','key'),('app','key'),('shared','key'),('session','key'),('ssh','key'),('tls','key'),('key','id'),('connection','string'),('webhook','url'),('secret','id'),('storage','key'),('key','base')}
REFTAIL={'name','names','ref','file','files','path','dir','mount','type','enabled','enable','create','created','ttl','length','size','expiry','expiration','expires','expire','timeout','url','uri','endpoint','issuer','policy','version','namespace','annotations','labels','provider','algorithm','alg','header','prefix','suffix','field','format','mode','keys','class','store','count','interval','period','duration','rotation','username','user','lifetime','days','seconds','minutes','hours','method','required','location','volume','engine','backend','manager','server','host','port','body','query','audience','review','reviews','key'}
REFPATH=re.compile(r'(Ref|Refs|KeySelector|Mounts?|matchLabels|matchExpressions|labels|annotations|keywords|resources|verbs|resourceNames|apiGroups|tolerations|nodeSelector)$|^(secretName|existing\w*|use[A-Z]\w*|imagePullSecrets?|pullSecrets?)$')
def toks(k): return [t.lower() for t in re.findall(r'[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+',k)]
def credkey(k):
    t=[x for x in toks(k) if not x.isdigit()]
    if not t: return False
    if 'existing' in t or t[-1] in('ref','name','names'): return False
    if t[-1] in HEAD: return True
    if len(t)>1 and tuple(t[-2:]) in PAIR: return True
    return any(x in HEAD-{'secret','token','salt','cookie','jwt','pass'} for x in t) and t[-1] not in REFTAIL
NONVAL=re.compile(r'(?i)(true|false|yes|no|on|off|null|none|nil|~|\d{1,5}(\.\d+)?|\d+(ms|s|m|h|d)|opaque|bearer|basic|plain|generic|kubernetes\.io/\S+|n/a|string|required|optional|disabled|enabled)')
def credval(v):
    v=v.strip()
    if len(v)<2 or NONVAL.fullmatch(v): return False
    if '{{' in v or re.fullmatch(r'\$[({]?[\w.:-]+[)}]?|%\w+%',v): return False
    if re.match(r'(\.{0,2}/|~/|[A-Za-z]:\\)[\w./-]*$',v) or re.fullmatch(r'[\w.-]+\.(ya?ml|json|pem|crt|key|conf|txt|cfg|ini|cert|toml|properties|env)',v): return False
    return not(' ' in v and len(v.split())>4)
VALUE_RX=[re.compile(x) for x in(r'gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{22,}',r'\bglpat-[\w-]{16,}',r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b',r'\bxox[abprs]-[\w-]{10,}',r'\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*',r'\bsk-[\w-]{16,}',r'\bAIza[\w-]{30,}',r'\$2[aby]?\$\d\d\$[./A-Za-z0-9]{40,}|\$apr1\$\S+|\$(?:5|6|argon2id?)\$\S{20,}',r'(?<=hooks\.slack\.com/services/)[\w/-]+')]
URLCRED=re.compile(r'\b([a-z][a-z0-9+.-]*://)([^\s:/@"\'{}$<>]*):([^\s/@"\'{}$]+)@')
KV=re.compile(r'''^(?P<ind>[\s#;/*-]*)(?P<exp>export\s+|set\s+|ENV\s+)?["']?(?P<k>[A-Za-z_][\w.\-/]*)["']?\s*(?P<sep>[:=]\s*)(?P<v>.*)$''')
FLAG=re.compile(r'''--?([A-Za-z][\w-]*)(?:=|\s+)(["']?)([^\s"',\]]+)\2''')
QS=re.compile(r'''[?&;]([\w.-]+)=([^&\s"';]+)''')
def unq(v):
    """Value without quotes, trailing comment and comma, with its relative position"""
    m=re.match(r'''(["'])(.*?)\1''',v)
    if m: return m.start(2),m.group(2)
    m=re.match(r'[^#\n]*?(?=\s+#|\s*,?\s*$)',v); s=m.group(0) if m else v
    return 0,s.rstrip()
# ---------- (3) semantics-preserving pseudonyms
WEAKWORDS='password passwd pass pwd secret admin administrator root user test testing changeme change change-me replace replaceme example default guest demo dummy sample qwerty letmein welcome postgres postgresql mysql mariadb mongo mongodb redis rabbitmq rabbit minio minioadmin grafana prom-operator harbor kafka elastic elasticsearch keycloak foo bar baz foobar hello your yourpassword mypassword mysecret my token key apikey xxx xxxx none todo insert placeholder temp dev local staging prod super supersecret strong secure this please update random here in production value string some a the not very it'.split()
WS=set(WEAKWORDS)
def entropy(s): n=len(s); return -sum(c/n*math.log2(c/n) for c in Counter(s).values()) if n else 0
def weak(v,ctx=()):
    l=v.lower().strip()
    if len(l)<8 or l in ctx or re.fullmatch(r'<.*>|\[.*\]',l) or len(set(l))<=3: return True
    w=[x for x in re.split(r'[^a-z]+',l.translate(str.maketrans('013457@$','oleastas')) if not l.isdigit() else l) if x]
    if l.isdigit() or (w and sum(x in WS or any(x.startswith(y) and len(y)>4 for y in WS) for x in w)>=max(1,len(w)/2) and len(l)<48): return True
    return entropy(v)<2.6 or (len(l)<=14 and l.isalpha()) or bool(re.fullmatch(r'[a-z]+([-_][a-z]+)*\d{0,4}[!@#]?',l) and len(l)<24)
def unb64(s):
    try:
        x=base64.b64decode(re.sub(r'\s','',s),validate=True).decode(); return x if x and all(c.isprintable() or c in '\n\r\t' for c in x) else None
    except Exception: return None
SHKEEP=set('''if then else elif fi for while until do done case esac in function return exit break continue set export unset local eval exec source trap shift read test true false echo printf cat cp mv rm ln ls mkdir touch chmod chown chgrp sudo su useradd usermod passwd mount umount sysctl modprobe insmod nsenter chroot unshare iptables ip nc ncat curl wget ssh scp openssl kubectl helm docker ctr crictl nerdctl apt apk yum dnf install update add pip npm sh bash ash python python3 perl base64 tar gzip sleep wait kill systemctl grep sed awk find xargs tee head tail sort date env null dev proc etc var tmp root shadow run docker.sock select from where create alter drop grant all privileges on to user role superuser with password identified by database table insert into values update delete'''.split())
IP4=IpAnonymizer(SALT)
def skeleton(line,V):
    """Keep only the shell skeleton: commands, options, operators, permission digits and schemes stay; identifiers and strings become pseudonyms."""
    if re.fullmatch(r'\s*#!\S+(\s+-?\w+)?\s*',line): return line
    ind=line[:len(line)-len(line.lstrip())]; s=line.strip()
    if s.startswith('#'): return ind+'# '+V.get('note',s)
    def r(m):
        w=m.group(0)
        if w.lower() in SHKEEP or re.fullmatch(r'\d{1,5}|https?|[a-zA-Z]',w): return w
        if m.start()>0 and s[m.start()-1]=='-' and len(w)<=4: return w
        return V.get('w',w)
    def rr(m):
        if IPV4_RX.fullmatch(m[0]):
            try: ip=ipaddress.ip_address(m[0])
            except ValueError: return V.get('w',m[0])
            return m[0] if any(ip in x for x in SPECIAL) else V.put(anonymize_ip_addr(IP4,m[0]),m[0])
        return r(m)
    return ind+re.sub(r'[A-Za-z0-9_][\w.]*[\w]|\w',rr,s)
INTTLD=r'(?:local|internal|intra|intranet|lan|corp|private|home|localdomain|cluster)'
HOST_RX=re.compile(r'(?<![\w.@/-])((?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?\.)+)(svc(?:\.[a-z0-9-]+)*|'+INTTLD+r')(?![\w-]|\.[a-z])(?!\.[\w])',re.I)
HOST_URL=re.compile(r'(?<=://)((?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?\.)+)(svc(?:\.[a-z0-9-]+)*|'+INTTLD+r')(?![\w-])',re.I)
BARE_URL=re.compile(r'(?<=://)([a-z0-9][a-z0-9-]*)(?=[:/"\'\s,]|$)(?!:[^/@\s]+@)')
SPECIAL=[ipaddress.ip_network(n) for n in('0.0.0.0/8','127.0.0.0/8','169.254.0.0/16','224.0.0.0/3','192.0.2.0/24','198.51.100.0/24','203.0.113.0/24','8.8.8.8/32','8.8.4.4/32','1.1.1.1/32')]
PF=('maintainers','maintainer','authors','author','contact','contacts','owner','owners')
HOSTKEY=re.compile(r'(host|hostname|address|addr|endpoint|server|servers|brokers?)$',re.I)
DEFPW=re.compile(r'(?i)(?<![\w-])(change[-_]?(me|it|this)\w*|p[a@]ss?w[o0]rd\d*!?|replace[-_]?me|<password>!?|supersecret|topsecret)(?![\w-])')
PUBHOST=re.compile(r'(?i)(^|\.)(github\.(com|io)|githubusercontent\.com|gitlab\.com|googleapis\.com|google\.com|gcr\.io|ghcr\.io|docker\.(io|com)|quay\.io|k8s\.io|kubernetes\.io|mcr\.microsoft\.com|microsoft\.com|azure\.com|azurecr\.io|amazonaws\.com|ecr\.aws|aws|nvcr\.io|ecr\.\S+|elastic\.co|helm\.sh|letsencrypt\.org|slack\.com|cloudflare\.com|sentry\.io|openai\.com|anthropic\.com|grafana\.com|datadoghq\.\w+|bitnami\.com|redhat\.(io|com)|apache\.org|example\.(com|org|net)|w3\.org|npmjs\.org|pypi\.org|telegram\.org|discord\.com|jetstack\.io|cncf\.io|prometheus\.io)$')
FQ=re.compile(r'(?i)^(?:([a-z][a-z0-9+.-]*)://)?(?:[^@/\s]*@)?([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)(:\d+)?(/\S*)?$')
URLKEY=re.compile(r'(?i)(host|hostname|hosts|address|addr|endpoint|endpoints|server|servers|brokers?|url|uri|domain|origin|baseurl)$')
IMGHOST=re.compile(r'(?i)^([a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?)/')
def norm(x): return re.sub(r'[^a-z0-9]','',x.lower())
STOP=set('admin root user test default true false password secret token postgres redis mysql latest http https public nginx kafka prometheus grafana kubernetes example'.split())
def helmveil(files,semantic=True,propagate=True,context=True,script_skel=True):
    V=Vault(); ip4=IpAnonymizer(SALT); ES={f:Edits(t) for f,t in files.items()}; found={}; persons={}; hosts={}
    svcs=set()
    if 'manifests.yaml' in files:
        for d in docs(files['manifests.yaml']) or []:
            if sval(mget(d,'kind'))=='Service': svcs.add(sval(mget(mget(d,'metadata'),'name')))
    svcs.discard(None)
    def cred(v,b64=False):
        """Derived from the decoded value so that plaintext and base64 get the same pseudonym"""
        p=unb64(v) if b64 else None; base=(p if p is not None else v).strip()
        if len(base)>=6 and base.lower() not in STOP: found[base]=1
        suf=('-weak' if weak(base) else '-strong') if semantic else ''
        n=V.get('cred',base,suffix=suf)
        return n
    def credspan(E,a,b,b64=False):
        raw=E.t[a:b]
        if '\n' in raw:
            c=cred(raw); return E.add(a,b,re.sub(r'\S[^\n]*',lambda m:c,raw))
        m=URLCRED.search(unb64(raw) or '') if b64 else None
        if m:                                              # connection string: keep the scheme and account structure
            return E.add(a,b,V.put(f'{m.group(1)}{V.get("user",m.group(2))}:{cred(m.group(3))}@{V.get("host",raw)}',raw))
        return E.add(a,b,cred(raw,b64))
    def line_scan(E,a,line,shell=False):
        """Secrets in key-value pairs, flags and query strings on one line of a comment, embedded configuration or script"""
        m=KV.match(line)
        if m and credkey(m['k']):
            o,v=unq(m['v'])
            if credval(v) and not v.startswith(('{','[','|','>','&','*')): E.add(a+m.start('v')+o,a+m.start('v')+o+len(v),cred(v))
        if m and URLKEY.search(m['k']) and f!='Chart.yaml':
            o,v=unq(m['v']); h=FQ.match(v)
            if h and '$' not in v and not re.fullmatch(r'[\d.]+',h[2]) and len(h[2])>2 and h[2].lower() not in('localhost','true','false','none','http','https','any','all') and not PUBHOST.search(h[2]) and not re.search(r'\.svc(\.|$)|\.('+INTTLD+r')$',h[2]) and (h[1] or h[3] or '.' in h[2]):
                s0=a+m.start('v')+o+h.start(2); E.add(s0,s0+len(h[2]),V.get('host' if '.' in h[2] else 'svc',h[2]))
        for rx in(FLAG,QS):
            for m in rx.finditer(line):
                g=3 if rx is FLAG else 2
                if credkey(m[1]) and credval(m[g]) and not m[g].startswith(('-','$')): E.add(a+m.start(g),a+m.end(g),cred(m[g]))
    for f,t in files.items():
        E=ES[f]
        for m in PEM_RX.finditer(t): b=m[2]; E.add(m.start(2),m.end(2),re.sub(r'\S+',lambda _:V.get('cred',b,suffix='-strong' if semantic else ''),b))
        for d in docs(t) or []:
            kind=sval(mget(d,'kind')) or ''
            for path,n,par in walk(d):
                val=n.value; a,b=span(t,n)
                if not val.strip() or n.tag.endswith((':bool',':null')): continue
                sk=[p for p in path if isinstance(p,str)]; last=sk[-1] if sk else ''; raw=t[a:b]
                if kind=='Secret' and sk[0] in('data','stringData'):
                    dec=unb64(raw) if sk[0]=='data' else raw
                    if dec and NONVAL.fullmatch(dec.strip()) and not credkey(last): continue
                    p=(dec if dec is not None else raw).strip()
                    if credkey(last) or URLCRED.search(p) or '-----BEGIN' in p or (len(p)>=16 and entropy(p)>3.5 and not re.search(r'[\s/=]|\.\w+$',p)) or dec is None or any(x.search(p) for x in VALUE_RX): credspan(E,a,b,sk[0]=='data')
                    else: E.add(a,b,re.sub(r'\S[^\n]*',lambda m:V.get('opaque',m[0]),raw))
                    continue
                if (last.endswith(('.sh','.sql','.bash')) or val.lstrip().startswith('#!') or is_shell_args(n,path,par)) and not re.fullmatch(r'[\w./-]+',val.strip()):
                    if '\n' in raw or n.style not in('|','>'):
                        i=a
                        for l in raw.split('\n'):
                            if l.strip(): E.add(i,i+len(l),skeleton(l,V) if script_skel else V.get('script',l.strip()))
                            i+=len(l)+1
                    else: E.add(a,b,skeleton(raw,V) if script_skel else V.get('script',raw.strip()))
                    continue
                if any(REFPATH.search(p) for p in sk): pass
                else:
                    key=last
                    if last=='value' and par: key=sval(mget(par[-1],'name')) or ''
                    isref=toks(key)[-1:] in(['secret'],['credentials'],['token']) and re.fullmatch(r'(tls|[a-z0-9]+(-[a-z0-9]+)*-(secrets?|tls|cert|creds?|credentials?|token|key))',val)
                    if '\n' not in raw and credkey(key) and credval(val) and not isref: credspan(E,a,b); continue
                if len(sk)>1 and any(p in PF for p in sk[:-1]) and last=='name' or (last in PF):
                    persons.setdefault(val,V.get('person',val)); E.add(a,b,V.get('person',val)); continue
                if len(sk)>1 and any(p in PF for p in sk[:-1]) and last=='url':
                    m=re.search(r'(?:github|gitlab|twitter|x|linkedin)\.com/(?:in/)?([\w.-]+)/?$',val)
                    if m: persons.setdefault(m[1],V.get('person',m[1]))
                if kind in('RoleBinding','ClusterRoleBinding') and 'subjects' in sk and last=='name' and sval(mget(par[-1],'kind'))=='User': E.add(a,b,V.get('person',val)); continue
                k=(sval(mget(par[-1],'name')) or '') if last=='value' and par else last
                kk=k if not isinstance(path[-1],int) else last
                if f!='Chart.yaml' and URLKEY.search(kk) and '\n' not in raw and '$' not in val and '{{' not in val and (m:=FQ.match(val)):
                    h=m[2]
                    numeric=re.fullmatch(r'[\d.]+',h)
                    if not numeric and h.lower() not in('localhost','true','false','http','https','kubernetes','kubernetes.default.svc','none','any','all') and not PUBHOST.search(h) and len(h)>2 and not re.search(r'\.svc(\.|$)|\.('+INTTLD+r')$',h) and (m[1] or m[3] or '.' in h or HOSTKEY.search(kk)) and '/' not in val[:1]:
                        lab=V.get('host' if '.' in h else 'svc',h); hosts[h]=lab
                        E.add(a+m.start(2),a+m.end(2),lab); continue
                if last in('image','repository','registry') and '\n' not in raw and (m:=IMGHOST.match(val+('/' if last=='registry' else ''))) and not PUBHOST.search(m[1].split(':')[0]) and (':' in m[1] or re.match(r'(harbor|registry|docker|nexus|artifactory|repo|hub|cr|reg)[.-]',m[1])):
                    E.add(a,a+len(m[1]),V.get('host',m[1]))
                if (val in svcs) and HOSTKEY.search(k): E.add(a,b,V.get('svc',val)); continue
                if (m:=re.fullmatch(r'([a-z0-9-]+)(:\d+)',val)) and m[1] in svcs: E.add(a,a+len(m[1]),V.get('svc',m[1]))
        for m in URLCRED.finditer(t):
            if m[2] and m[2].lower() not in('root','admin','postgres','user','guest'): E.add(m.start(2),m.end(2),V.get('user',m[2]))
            E.add(m.start(3),m.end(3),cred(m[3]))
        for rx in VALUE_RX:
            for m in rx.finditer(t): E.add(m.start(),m.end(),cred(m[0]))
        if context:                                          # comments and block scalars (embedded configuration)
            pos=0; envname=''; blk=set()
            for d in docs(t) or []:
                for _,n,_ in walk(d):
                    if n.style in('|','>') : blk.update(range(n.start_mark.line+1,n.end_mark.line+1))
            for i,l in enumerate(t.split('\n')):
                s=l.lstrip()
                if s.startswith('#') or i in blk:
                    m=KV.match(l)
                    if m and m['k']=='name': envname=unq(m['v'])[1]
                    elif m and m['k']=='value' and credkey(envname):
                        o,v=unq(m['v'])
                        if credval(v): E.add(pos+m.start('v')+o,pos+m.start('v')+o+len(v),cred(v))
                    line_scan(E,pos,l)
                elif '--' in l: 
                    for m in FLAG.finditer(l):
                        if credkey(m[1]) and credval(m[3]) and not m[3].startswith(('-','$')): E.add(pos+m.start(3),pos+m.end(3),cred(m[3]))
                pos+=len(l)+1
        for m in EMAIL_RX.finditer(t):
            E.add(m.start(1),m.end(1),V.get('person',m[1]))
            if len(m[1])>4 and m[1].lower() not in STOP|{'info','support','contact','noreply','hello','devops','email'}: persons.setdefault(m[1],V.get('person',m[1]))
        for m in PHONE_RX.finditer(t): E.add(m.start(),m.end(),V.get('phone',m[0]))
        for m in DEFPW.finditer(t):
            ln=t[t.rfind('\n',0,m.start())+1:m.start()]
            if re.search(r'''[:=]\s*["']?$''',ln) and not (m[0].lower()=='password' and re.search(r'''(?i)(\bkey|name|ref|type|keys|\w+(?<!api)(?<!secret)(?<!access)(?<!private)key)["']?\s*[:=]\s*["']?$''',ln)) and re.match(r'''["',]?\s*(#.*)?($|\n)''',t[m.end():]): E.add(m.start(),m.end(),cred(m[0]))
        for rx in(HOST_RX,HOST_URL):
            for m in rx.finditer(t):
                n,sf=m[1].rstrip('.'),m[2]
                if '.svc.' in n: n,_,x=n.partition('.svc.'); sf='svc.'+x
                if sf.lower()=='local' and n.lower().endswith('cluster') : continue
                if m[0].lower().startswith(('localhost','kubernetes.default')): continue
                if sf.startswith('svc') and '.' in n: h,ns=n.rsplit('.',1); E.add(m.start(1),m.start(1)+len(h),V.get('svc',h))
                else: E.add(m.start(1),m.start(1)+len(n),V.get('host',n))
        for m in BARE_URL.finditer(t):
            if m[1] not in('localhost','kubernetes','host','hostname','your') and not m[1].isdigit(): E.add(m.start(),m.end(),V.get('svc',m[1]))
        for m in IPV4_RX.finditer(t):
            try: ip=ipaddress.ip_address(m[0])
            except ValueError: continue
            pre=t[max(0,m.start()-12):m.start()]
            ln=t[t.rfind('\n',0,m.start())+1:m.start()]
            if re.search(r'(?i)(tag|version|image|chart)["\']?\s*[:=]',ln) or any(ip in x for x in SPECIAL) or re.search(r'[vV]ersion["\s:=]*$|[-_v]$|:$',pre): continue
            c=re.match(r'/(\d{1,2})(?!\d)',t[m.end():]); new=anonymize_ip_addr(ip4,m[0])
            if c and int(c[1])<=32: new=str(ipaddress.ip_network(f'{new}/{c[1]}',strict=False).network_address) if ipaddress.ip_network(f'{m[0]}/{c[1]}',strict=False).network_address==ip else new
            E.add(m.start(),m.end(),V.put(new,m[0]))
    # ---------- (2) cross-form propagation
    if propagate:
        vs={}; whole={}
        txt='\n'.join(files.values()).lower()
        for v in found:
            p=V.get('cred',v,suffix=('-weak' if weak(v) else '-strong') if semantic else '')
            simple=bool(re.fullmatch(r'[A-Za-z]+([-_.][A-Za-z]+)*\d{0,3}',v))
            if not simple: vs[v]=p
            elif len(v)>=8: whole[v]=p
            if len(v)>=6: vs[base64.b64encode(v.encode()).decode()]=p
            q=urllib.parse.quote(v,safe='')
            if q!=v: vs[q]=p
        # repository owner accounts that resemble a maintainer name or e-mail
        pn=[norm(x) for x in persons if len(norm(x))>3]; pt={w for x in persons for w in re.findall(r'[a-z]{4,}',x.lower())}
        for t in files.values():
            for m in re.finditer(r'(?:github|gitlab|bitbucket)\.(?:com|org)/([\w.-]+)|(?<![\w.])([\w-]+)\.github\.io',t):
                o=m[1] or m[2]; q=norm(o)
                if o not in persons and len(q)>3 and (any(q in x or x in q for x in pn) or any(w in q for w in pt)): persons[o]=V.get('person',o)
        for h,p in hosts.items():
            if len(h)>5 and '.' in h: whole[h]=p
        for v,p in persons.items():
            org=re.search(r'(?:@|//(?:www\.)?)(?:[\w-]+\.)*'+re.escape(v.lower())+r'\.[a-z]{2,}',txt)
            if len(v)>=4 and v.lower() not in STOP and not org: vs.setdefault(v,p)
        for f,t in files.items():
            for h in svcs:
                for m in re.finditer(r'(?<![\w./-])'+re.escape(h)+r'(?=:\d)',t):
                    if not re.search(r'(image|repository)["\']?\s*:[^\n]*$',t[max(0,m.start()-80):m.start()]): ES[f].add(m.start(),m.end(),V.get('svc',h))
            for v,p in whole.items():
                for m in re.finditer(r'''(?<=[:=]\s)(["']?)'''+re.escape(v)+r'''\1(?=\s*$)''',t,re.M):
                    if not re.search(r'(?i)(\bkey|name|ref|type|user|username)["\']?:\s*$',t[max(0,m.start()-40):m.start()]): ES[f].add(m.start()+len(m[1]),m.end()-len(m[1]),p)
            for v in sorted(vs,key=len,reverse=True):
                for m in re.finditer(r'(?<![A-Za-z0-9])'+re.escape(v)+r'(?![A-Za-z0-9])',t,re.I if v in persons else 0): ES[f].add(m.start(),m.end(),vs[v])
    return {f:E.out() for f,E in ES.items()},V
NOTE='''cred-*-weak / cred-*-strong: a hidden literal credential; the suffix tells whether the real value is a default/guessable one. The same pseudonym means the same secret value, also across plain and base64 forms. person-*, user-*, host-*, svc-*, w-*, note-*: hidden names. Script bodies keep commands and options but identifiers are hidden. IP addresses are replaced but keep their private/public class and subnet relations.'''
