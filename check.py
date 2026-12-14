import json,time,socket,urllib.request,ssl,os,base64,shutil,sys,re,subprocess
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

ITER=310000
PAGE_PTS=90          # history points per service shipped to the page
METRICS_ENABLED=os.environ.get('STATUS_METRICS')=='1'   # only the VPS run sets this
STALE_METRICS=1200

def get_password():
    p=os.environ.get('STATUS_PAGE_PASSWORD')
    if not p and os.environ.get('STATUS_PAGE_PASSWORD_FILE'):
        p=open(os.environ['STATUS_PAGE_PASSWORD_FILE']).read().rstrip('\r\n')
    if not p: sys.exit('check.py: no password (STATUS_PAGE_PASSWORD / STATUS_PAGE_PASSWORD_FILE)')
    return p
PW=get_password()

def kdf(salt,it): return PBKDF2HMAC(algorithm=hashes.SHA256(),length=32,salt=salt,iterations=it).derive(PW.encode())
def enc(obj):
    salt=os.urandom(16);iv=os.urandom(12)
    ct=AESGCM(kdf(salt,ITER)).encrypt(iv,json.dumps(obj,separators=(',',':')).encode(),None)
    b=lambda x:base64.b64encode(x).decode()
    return {"v":1,"iter":ITER,"salt":b(salt),"iv":b(iv),"ct":b(ct)}
def dec(path):
    j=json.load(open(path));d=base64.b64decode
    return json.loads(AESGCM(kdf(d(j['salt']),j['iter'])).decrypt(d(j['iv']),d(j['ct']),None))
def write_enc(path,obj):
    tmp=path+'.tmp';json.dump(enc(obj),open(tmp,'w'),separators=(',',':'));os.replace(tmp,path)

# ---- server metrics (VPS only; stdlib + /proc) ----
PREV_DETAILS=None

# ---- per-process / per-container details (encrypted payload only) ----
TOPN=10
HZ=os.sysconf('SC_CLK_TCK'); PGSZ=os.sysconf('SC_PAGE_SIZE')
UUID_RE=re.compile(r'^[0-9a-z]{24,}$')

def _run(cmd,timeout=60):
    return subprocess.run(cmd,capture_output=True,text=True,timeout=timeout).stdout

def _containers():
    out=_run(['docker','ps','-a','--no-trunc','--format','{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Label "com.docker.compose.project"}}\t{{.Label "com.docker.compose.service"}}\t{{.Label "coolify.resourceName"}}'],30)
    byid={};proj={}
    for l in out.splitlines():
        p=l.split('\t')
        if len(p)<6: continue
        cid,name,img,cp,cs,rn=[x.strip() for x in p]
        byid[cid]={"name":name,"image":img,"proj":cp,"svc":cs,"rn":rn}
        if rn and cp: proj.setdefault(cp,rn)
    return byid,proj

def _generated(s,name):
    return (not s) or s==name or bool(UUID_RE.match(s)) or bool(re.search(r'-\d{8}T\d{6}$',s)) or bool(re.search(r'-\d{9,}$',s))

def _friendly(c,proj):
    if not c: return ''
    rn,svc,name,cp=c['rn'],c['svc'],c['name'],c['proj']
    if rn:
        return rn if (svc==rn or _generated(svc,name)) else rn+' / '+svc
    owner=proj.get(cp) or (cp if cp and not UUID_RE.match(cp) and cp!='source' else '')
    if cp=='source': owner='coolify'
    if owner:
        return owner if (svc==owner or _generated(svc,name)) else owner+' / '+svc
    if svc and not _generated(svc,name): return svc
    return name

def _size(s):
    m=re.match(r'\s*([\d.]+)\s*([kKMGTP]?)i?B',s or '')
    if not m: return 0
    iec='i' in (s or '')
    return int(float(m.group(1))*(({''  :1,'k':1024,'K':1024,'M':2**20,'G':2**30,'T':2**40,'P':2**50}) if iec else {''  :1,'k':1e3,'K':1e3,'M':1e6,'G':1e9,'T':1e12,'P':1e15})[m.group(2)])

def _procs():
    res={}
    for pid in os.listdir('/proc'):
        if not pid.isdigit(): continue
        try:
            st=open('/proc/'+pid+'/stat').read()
            rp=st.rfind(')'); comm=st[st.find('(')+1:rp]; f=st[rp+2:].split()
            if f[0]=='Z': continue
            ticks=int(f[11])+int(f[12])
            rss=int(f[21])*PGSZ
            swap=0
            try:
                for l in open('/proc/'+pid+'/status'):
                    if l.startswith('VmSwap:'): swap=int(l.split()[1])*1024;break
            except OSError: pass
            cid=''
            try:
                m=re.search(r'docker[-/]([0-9a-f]{64})',open('/proc/'+pid+'/cgroup').read())
                if m: cid=m.group(1)
            except OSError: pass
            res[int(pid)]=(comm,ticks,rss,swap,cid)
        except (OSError,ValueError,IndexError): pass
    return res

def details(p1=None,p2=None,dt=1.0):
    d={"ts":int(time.time())}
    try: byid,proj=_containers()
    except Exception as e: byid,proj={},{}
    names={cid:_friendly(c,proj) for cid,c in byid.items()}
    # processes: CPU sampled over ~1 s
    if p1 is None or p2 is None:
        p1=_procs(); t1=time.monotonic(); time.sleep(1); p2=_procs(); dt=time.monotonic()-t1
    dt=max(dt,0.1)
    procs=[]
    for pid,(comm,ticks,rss,swap,cid) in p2.items():
        prev=p1.get(pid)
        cpu=round(100*(ticks-prev[1])/(HZ*dt),1) if prev and ticks>=prev[1] else 0.0
        procs.append({"pid":pid,"name":comm[:40],"ctr":names.get(cid,'') if cid else '',"cpu":cpu,"mem":rss,"swap":swap})
    slim=lambda p:{k:p[k] for k in ('pid','name','ctr','cpu','mem','swap')}
    d['cpu_procs']=[slim(p) for p in sorted(procs,key=lambda p:-p['cpu'])[:TOPN]]
    d['mem_procs']=[slim(p) for p in sorted(procs,key=lambda p:-p['mem'])[:TOPN]]
    d['swap_procs']=[slim(p) for p in sorted(procs,key=lambda p:-p['swap'])[:TOPN] if p['swap']>0]
    d['nproc']=len(procs)
    # containers
    try:
        cs=[]
        for l in _run(['docker','stats','--no-stream','--no-trunc','--format','{{.ID}}\t{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}'],60).splitlines():
            p=l.split('\t')
            if len(p)<5: continue
            cid,name,cpu,mem,mp=p
            used=mem.split('/')[0]
            cs.append({"name":names.get(cid) or _friendly(byid.get(cid),proj) or name,"cpu":float(cpu.strip().rstrip('%') or 0),"mem":_size(used)})
        d['cpu_ctrs']=sorted(cs,key=lambda c:-c['cpu'])[:TOPN]
        d['mem_ctrs']=sorted(cs,key=lambda c:-c['mem'])[:TOPN]
        d['nctr']=len(cs)
    except Exception as e: print('docker stats failed:',e,file=sys.stderr)
    # disk
    disk={}
    try:
        df=json.loads(_run(['docker','system','df','-v','--format','json'],90))
        vols=[]
        anon=[0,0]
        for v in df.get('Volumes',[]):
            n=v['Name'];sz=_size(v.get('Size'))
            links=v.get('Links','0')
            if re.fullmatch(r'[0-9a-f]{64}',n):
                if links in ('0','N/A',''): anon[0]+=1;anon[1]+=sz; continue
                n='volume anônimo '+n[:8]
            else:
                for cp,owner in proj.items():
                    if n.startswith(cp+'/') : break
                    if n.startswith(cp+'_') or n.startswith(cp+'-'):
                        rest=n[len(cp)+1:]
                        if rest.startswith(cp+'-'): rest=rest[len(cp)+1:]
                        n=owner+' / '+rest; break
            vols.append({"name":n[:70],"size":sz,"used":links not in ('0','N/A','')})
        if anon[0]: vols.append({"name":str(anon[0])+' volumes anônimos sem uso','size':anon[1],"used":False})
        disk['volumes']=sorted(vols,key=lambda v:-v['size'])[:TOPN]
        imgs={}
        for i in df.get('Images',[]):
            repo=i.get('Repository','<none>');tag=i.get('Tag','')
            base=repo.split('_')[0].split(':')[-1]
            owner=proj.get(base)
            label=(owner+repo[len(base):] if owner and repo.startswith(base) else repo)
            if label=='<none>': label='<sem nome>'
            k=label+':'+tag[:12]
            imgs[k]={"name":k[:70],"size":_size(i.get('Size')),"used":i.get('Containers','0') not in ('0','')}
        disk['images']=sorted(imgs.values(),key=lambda v:-v['size'])[:TOPN]
        disk['totals']={}
        tmap={'Images':'images','Local Volumes':'volumes','Build Cache':'build_cache','Containers':'containers'}
        for l in _run(['docker','system','df','--format','{{.Type}}\t{{.Size}}'],60).splitlines():
            p=l.split('\t')
            if len(p)==2 and p[0] in tmap: disk['totals'][tmap[p[0]]]=_size(p[1])
    except Exception as e: print('docker df failed:',e,file=sys.stderr)
    try:
        rows=[]
        for l in _run(['du','-x','-d3','-B1','/'],120).splitlines():
            sz,path=l.split('\t',1)
            if path=='/': continue
            rows.append({"name":path,"size":int(sz)})
        # drop a directory when one of its subdirectories holds >= 85% of it (keeps the most specific path)
        keep=[r for r in rows if not any(o['name'].startswith(r['name'].rstrip('/')+'/') and o['size']>=0.85*r['size'] for o in rows)]
        disk['dirs']=sorted(keep,key=lambda r:-r['size'])[:TOPN]
    except Exception as e: print('du failed:',e,file=sys.stderr)
    d['disk']=disk
    d['ts']=int(time.time())
    return d

def cpu_times():
    v=list(map(int,open('/proc/stat').readline().split()[1:]));idle=v[3]+(v[4] if len(v)>4 else 0);return idle,sum(v)
def metrics():
    m={}
    mi={l.split(':')[0]:int(l.split()[1])*1024 for l in open('/proc/meminfo')}
    tot=mi['MemTotal'];used=tot-mi['MemAvailable']
    m['mem']={"used":used,"total":tot,"pct":round(100*used/tot,1)}
    st=mi.get('SwapTotal',0)
    if st: m['swap']={"used":st-mi['SwapFree'],"total":st,"pct":round(100*(st-mi['SwapFree'])/st,1)}
    disks=[];seen=set()
    for p in ('/','/data'):
        try:
            if p!='/' and os.stat(p).st_dev==os.stat('/').st_dev: continue
            if os.stat(p).st_dev in seen: continue
            seen.add(os.stat(p).st_dev);u=shutil.disk_usage(p)
            disks.append({"mount":p,"used":u.used,"total":u.total,"pct":round(100*u.used/u.total,1)})
        except OSError: pass
    m['disks']=disks
    i1,t1=cpu_times()
    try: ps1=_procs()
    except Exception: ps1=None
    pt1=time.monotonic()
    time.sleep(1);i2,t2=cpu_times()
    try: ps2=_procs();pdt=time.monotonic()-pt1
    except Exception: ps2=None
    m['cpu']={"pct":round(100*(1-(i2-i1)/max(t2-t1,1)),1),"cores":os.cpu_count(),"load":[round(x,2) for x in os.getloadavg()]}
    m['uptime']=int(float(open('/proc/uptime').read().split()[0]))
    m['ts']=int(time.time())
    try: m['details']=details(ps1,ps2,pdt if ps2 else 1.0)
    except Exception as e:
        print('details failed:',e,file=sys.stderr)
        if isinstance(PREV_DETAILS,dict): m['details']=PREV_DETAILS   # keep last good details
    return m

# ---- checks ----
S=json.load(open('services.json'));now=int(time.time())
class NR(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**k): return None
op=urllib.request.build_opener(NR)
def http(s):
    t=time.time()
    try:
        r=op.open(urllib.request.Request(s['url'],headers={'User-Agent':'rednew-status'}),timeout=15);c=r.status
    except urllib.error.HTTPError as e: c=e.code
    except Exception: c=0
    return c,int((time.time()-t)*1000)
def tcp(s):
    h,p=s['tcp'].split(':');t=time.time()
    try: socket.create_connection((h,int(p)),10).close();c=1
    except Exception: c=0
    return c,int((time.time()-t)*1000)

# state (full history + incidents + last metrics) lives encrypted in data/state.enc.json
ST='data/state.enc.json'
if os.path.exists(ST): state=dec(ST)   # wrong password / corrupt file -> exception, never silently reset
else: state={"history":{},"incidents":[],"metrics":None}
hist=state.get('history',{});inc=state.get('incidents',[])
out=[]
for s in S:
    c,ms=tcp(s) if 'tcp' in s else http(s)
    up = c==1 if 'tcp' in s else c in s['ok']
    h=hist.setdefault(s['id'],[]);prev=h[-1][1] if h else 1
    h.append([now,1 if up else 0,ms]);hist[s['id']]=h[-8640:]
    if prev and not up: inc.insert(0,{"id":s['id'],"name":s['name'],"start":now,"end":None,"code":c})
    if up and not prev:
        for i in inc:
            if i['id']==s['id'] and i['end'] is None: i['end']=now
    def upt(sec):
        x=[p[1] for p in hist[s['id']] if p[0]>=now-sec];return round(100*sum(x)/len(x),2) if x else None
    out.append({**{k:s[k] for k in ('id','group','name')},"url":s.get('url'),"up":up,"code":c,"ms":ms,"uptime24h":upt(86400),"uptime7d":upt(604800),"uptime30d":upt(2592000)})
inc=inc[:100]
if METRICS_ENABLED:
    PREV_DETAILS=(state.get('metrics') or {}).get('details')
    try: state['metrics']=metrics()
    except Exception as e: print('metrics failed:',e,file=sys.stderr)
state.update(history=hist,incidents=inc)
write_enc(ST,state)
page={"updated":now,"services":out,"incidents":inc[:15],
      "history":{k:v[-PAGE_PTS:] for k,v in hist.items()},
      "metrics":state.get('metrics')}   # keeps last-known metrics (own ts) on GitHub runs
write_enc('data/status.enc.json',page)
