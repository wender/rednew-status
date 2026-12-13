import json,time,socket,urllib.request,ssl,os,base64,shutil,sys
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
    i1,t1=cpu_times();time.sleep(1);i2,t2=cpu_times()
    m['cpu']={"pct":round(100*(1-(i2-i1)/max(t2-t1,1)),1),"cores":os.cpu_count(),"load":[round(x,2) for x in os.getloadavg()]}
    m['uptime']=int(float(open('/proc/uptime').read().split()[0]))
    m['ts']=int(time.time())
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
    try: state['metrics']=metrics()
    except Exception as e: print('metrics failed:',e,file=sys.stderr)
state.update(history=hist,incidents=inc)
write_enc(ST,state)
page={"updated":now,"services":out,"incidents":inc[:15],
      "history":{k:v[-PAGE_PTS:] for k,v in hist.items()},
      "metrics":state.get('metrics')}   # keeps last-known metrics (own ts) on GitHub runs
write_enc('data/status.enc.json',page)
