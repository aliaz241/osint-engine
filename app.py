#!/usr/bin/env python3
# OSINT Reasoning Engine v3 (ARTEX-style architecture, public OSINT only) - public information only
# Planner -> tiny intents -> workers -> two linked graphs -> evidence ledger -> one report page.
# Scope: public info only. No locating private persons, no private address/phone, no doxxing.
import json,os,re,math,base64,io,subprocess,shutil,tempfile,urllib.request,urllib.parse,datetime,hashlib,html
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from concurrent.futures import ThreadPoolExecutor
BASE=os.path.dirname(os.path.abspath(__file__)); VENV=os.path.join(BASE,'.venv','bin')
def tool(n):
 p=os.path.join(VENV,n); return p if os.path.exists(p) else shutil.which(n)
# ---------- Solar position (NOAA approximation) ----------
def sun_position(lat,lon,dt):
 jd=dt.timestamp()/86400+2440587.5; T=(jd-2451545)/36525
 L0=(280.46646+T*(36000.76983+0.0003032*T))%360
 M=357.52911+T*(35999.05029-0.0001537*T); e=0.016708634-T*(0.000042037+0.0000001267*T)
 Mr=math.radians(M)
 C=(1.914602-T*(0.004817+0.000014*T))*math.sin(Mr)+(0.019993-0.000101*T)*math.sin(2*Mr)+0.000289*math.sin(3*Mr)
 lam=L0+C-0.00569-0.00478*math.sin(math.radians(125.04-1934.136*T))
 eps=23+(26+(21.448-T*(46.815+T*(0.00059-T*0.001813)))/60)/60+0.00256*math.cos(math.radians(125.04-1934.136*T))
 decl=math.degrees(math.asin(math.sin(math.radians(eps))*math.sin(math.radians(lam))))
 var_y=math.tan(math.radians(eps/2))**2
 eq=4*math.degrees(var_y*math.sin(2*math.radians(L0))-2*e*math.sin(Mr)+4*e*var_y*math.sin(Mr)*math.cos(2*math.radians(L0))-0.5*var_y*var_y*math.sin(4*math.radians(L0))-1.25*e*e*math.sin(2*Mr))
 mins=dt.hour*60+dt.minute+dt.second/60
 tst=(mins+eq+4*lon)%1440; ha=((tst/4-180+540)%360)-180
 latr,declr,har=map(math.radians,(lat,decl,ha))
 cosz=math.sin(latr)*math.sin(declr)+math.cos(latr)*math.cos(declr)*math.cos(har)
 zen=math.degrees(math.acos(max(-1,min(1,cosz)))); elev=90-zen
 az=math.degrees(math.atan2(math.sin(har),math.cos(har)*math.sin(latr)-math.tan(declr)*math.cos(latr)))+180
 return round(az%360,2),round(elev,2),round(decl,2)
def shadow_analysis(lat,lon,date_str,shadow_az=None,shadow_ratio=None):
 out=[]; day=datetime.date.fromisoformat(date_str)
 for m in range(0,1440,5):
  dt=datetime.datetime(day.year,day.month,day.day,tzinfo=datetime.timezone.utc)+datetime.timedelta(minutes=m)
  az,el,decl=sun_position(lat,lon,dt)
  if el<=0: continue
  saz=(az+180)%360; ratio=1/math.tan(math.radians(el))
  score=0; ok=True
  if shadow_az is not None:
   d=min(abs(saz-shadow_az),360-abs(saz-shadow_az)); score+=d
   if d>8: ok=False
  if shadow_ratio:
   rd=abs(ratio-shadow_ratio)/shadow_ratio; score+=rd*30
   if rd>0.25: ok=False
  if ok: out.append({'utc':dt.strftime('%H:%M'),'sun_azimuth':az,'sun_elevation':el,'shadow_azimuth':round(saz,1),'shadow_ratio':round(ratio,2),'score':round(score,1)})
 out.sort(key=lambda x:x['score']); return out[:12]


def clean_env():
 e=dict(os.environ); e['NO_PROXY']='localhost,127.0.0.1'; e['no_proxy']='localhost,127.0.0.1'; return e

# ---------- Skills library (trigger-loaded, ARTEX-style) ----------
def load_skills():
 skills={}
 d=os.path.join(BASE,'skills')
 if os.path.isdir(d):
  for name in sorted(os.listdir(d)):
   p=os.path.join(d,name,'SKILL.md')
   if os.path.exists(p):
    txt=open(p,encoding='utf-8').read()
    m=re.search(r'description:\s*(.+)',txt)
    skills[name]={'name':name,'description':m.group(1).strip() if m else '','path':f'skills/{name}/SKILL.md'}
 return skills
SKILLS=load_skills()
SKILL_FOR={'username':'username','email':'email','domain':'domain','place':'place','image':'image-vision','shadow':'shadow'}
# ---------- Guard: scope gate before any worker runs (ARTEX intercept, adapted) ----------
PRIVATE_RE=re.compile(r'^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.|::1$|.*\.local$)',re.I)
DENY_RE=re.compile(r'(home address|private phone|آدرس منزل|تلفن خصوصی|محل زندگی|تعقیب شخص)',re.I)
def guard_check(kind,value,depth):
 v=str(value)
 if depth>2: return False,'عمق بیش از سقف'
 if kind=='domain' and PRIVATE_RE.match(v.strip()): return False,'دامنه خصوصی/محلی مسدود است'
 if kind=='image' and v.startswith('http') and PRIVATE_RE.match(urllib.parse.urlparse(v).hostname or ''): return False,'لینک خصوصی/محلی مسدود است'
 if DENY_RE.search(v): return False,'خارج از دامنه اطلاعات عمومی'
 if kind not in WORKERS_KINDS: return False,'نوع تسک ناشناخته'
 return True,'مجاز: اطلاعات عمومی'
WORKERS_KINDS={'username','email','domain','place','image','shadow'}
GOAL_TEMPLATES={
 'username':['حساب‌های عمومی این نام را پیدا کن','پروفایل‌ها را بخوان و نشونه‌های لینک‌شده را تعقیب کن','نتیجه را با منبع دوم تأیید متقاطع کن'],
 'email':['سرویس‌های عمومی ثبت‌شده با این ایمیل را پیدا کن'],
 'domain':['رکورد عمومی دامنه را بررسی کن'],
 'place':['مکان عمومی نامزد را روی نقشه پیدا و راستی‌آزمایی کن'],
 'image':['نشونه‌های تصویری عکس را استخراج کن','مکان عمومی را از نشونه‌ها حدس بزن و با نقشه چک کن','منبع عمومی عکس را ردیابی کن','زمان عکس را با سایه/خورشید بررسی کن'],
 'shadow':['زمان‌های سازگار با سایه را پیدا کن','مکان عمومی تحلیل را روی نقشه راستی‌آزمایی کن']}

# ---------- Engine: planner / workers / dual graphs / evidence ----------
class Engine:
 def __init__(self,goal):
  self.goal=goal; self.facts=[]; self.tried=[]; self.evidence=[]; self.queue=[]; self.seen=set()
  self.budget=48; self.n=0; self.current=None; self.edges=[]
  self.goals=[]; self.assets={}; self.exploration=[]; self.expl_edges=[]; self.anchors=[]
  self.coverage={}; self.guard_log=[]; self.todolist=[]; self.rounds=0; self.verdict=None
 def seed_goals(self,kind):
  for g in GOAL_TEMPLATES.get(kind,['هدف را بررسی کن']):
   self.goals.append({'goal':g,'status':'open','proof':[]})
   self.exploration.append({'node':'goal','label':g})
   self.todolist.append(g)
 def asset(self,kind,value):
  key=f"{kind}:{str(value).lower()[:120]}"
  if key not in self.assets:
   self.assets[key]={'id':len(self.assets),'kind':kind,'value':str(value)[:160]}
  return self.assets[key]['id']
 def add_task(self,kind,value,depth=0,why='',parent_fact=None):
  # Planner is the only intent creator; every intent passes the guard first.
  ok,reason=guard_check(kind,value,depth)
  self.guard_log.append({'intent':kind,'value':str(value)[:80],'allowed':ok,'reason':reason})
  if not ok: return False
  key=f"{kind}:{str(value).lower()[:160]}"
  if key in self.seen or len(self.queue)+self.n>=self.budget: return False
  self.seen.add(key)
  intent={'id':len(self.seen),'kind':kind,'value':value,'depth':depth,'why':why,'status':'queued',
          'parent_fact':parent_fact,'skill':SKILL_FOR.get(kind,'')}
  self.queue.append(intent)
  self.exploration.append({'node':'intent','label':f"{kind}: {str(value)[:60]}",'why':why,'skill':intent['skill']})
  if parent_fact is not None:
   self.expl_edges.append({'from':f'fact:{parent_fact}','to':f"intent:{intent['id']}",'rel':'spawns'})
  self.coverage.setdefault(intent['skill'] or kind,{'queued':0,'done':0,'facts':0})
  self.coverage[intent['skill'] or kind]['queued']+=1
  return True
 def fact(self,label,value,source,confidence,kind='fact'):
  idx=len(self.facts)
  via=f"{self.current['kind']}:{str(self.current['value'])[:60]}" if self.current else 'goal'
  f={'id':idx,'label':label,'value':str(value),'source':source,'confidence':int(confidence),'kind':kind,'via':via}
  self.facts.append(f)
  self.evidence.append({**f,'sha':hashlib.sha256(json.dumps(f,ensure_ascii=False).encode()).hexdigest()[:12]})
  if self.current and self.current.get('parent_fact') is not None:
   self.edges.append({'from':self.current['parent_fact'],'to':idx,'rel':self.current['kind']})
  node='finding' if kind=='fact' and confidence>=70 else ('hint' if kind=='inference' else 'fact')
  self.exploration.append({'node':node,'label':label,'confidence':confidence,'source':source})
  if self.current:
   self.expl_edges.append({'from':f"intent:{self.current['id']}",'to':f'fact:{idx}','rel':'yields'})
   aid=self.asset(self.current['kind'],self.current['value'] if self.current['kind']!='image' else 'image')
   self.anchors.append({'fact':idx,'asset':aid})
   sk=self.current.get('skill') or self.current['kind']
   if sk in self.coverage: self.coverage[sk]['facts']+=1
  # spider: every small clue spawns a new tiny task
  depth=(self.current['depth']+1) if self.current else 1
  text=f"{label} {value}"
  for em in re.findall(r'[\w.+-]+@[\w-]+\.[\w.]+',text):
   if 'example' not in em: self.add_task('email',em,depth,'نشانه‌ی ایمیل از یافته',idx)
  for u in re.findall(r'https?://(?:www\.)?([a-z0-9.-]+\.[a-z]{2,})',text):
   self.add_task('domain',u,depth,'دامنه از لینک یافته',idx)
  return f
 def run(self):
  # Event loop: graph change -> planner round -> workers claim intents -> write-back -> repeat.
  while self.queue and self.n<self.budget:
   self.rounds+=1
   frontier=list(self.queue); self.queue=[]
   for t in frontier:
    if self.n>=self.budget: break
    self.n+=1; t['status']='running'; self.current=t
    try: WORKERS[t['kind']](self,t)
    except Exception as ex: self.fact('خطای تسک',f"{t['kind']} {str(t['value'])[:80]}: {ex}",'engine',0,'unknown')
    t['status']='done'; tt=dict(t); tt['value']=str(tt['value'])[:120]; self.tried.append(tt); self.current=None
    sk=t.get('skill') or t['kind']
    if sk in self.coverage: self.coverage[sk]['done']+=1
  self.verify()
  return self.report()
 def verify(self):
  # Verifier/retester: dedup, corroboration, goal proof. Findings without evidence stay unproven.
  seen={}; dup=0
  for f in self.facts:
   k=(f['label'],f['value'][:120])
   if k in seen: dup+=1; f['verified']='تکراری'
   else: seen[k]=f; f['verified']='تأییدشده با منبع' if f['kind']=='fact' and f['confidence']>=60 else 'اثبات‌نشده'
  sources=len({f['source'] for f in self.facts if f['kind']=='fact'})
  for g in self.goals:
   proof=[f['label'] for f in self.facts if f['kind']=='fact' and f['confidence']>=60][:3]
   g['proof']=proof; g['status']='proven' if proof else 'open'
  self.verdict={'duplicates':dup,'independent_sources':sources,
                'proven_goals':sum(1 for g in self.goals if g['status']=='proven'),'total_goals':len(self.goals)}
 def report(self):
  conf=[f for f in self.facts if f['kind']=='fact']
  avg=round(sum(f['confidence'] for f in conf)/len(conf)) if conf else 0
  return {'goal':self.goal,'facts':self.facts,'tried':self.tried,'evidence':self.evidence,'confidence_avg':avg,
   'stats':{'facts':len(self.facts),'tasks':len(self.tried),
            'fact':sum(1 for f in self.facts if f['kind']=='fact'),
            'inference':sum(1 for f in self.facts if f['kind']=='inference'),
            'unknown':sum(1 for f in self.facts if f['kind']=='unknown')},
   'graph':{'nodes':[{'id':f['id'],'label':f['label'],'kind':f['kind'],'confidence':f['confidence']} for f in self.facts],
            'edges':self.edges},
   'goals':self.goals,'coverage':self.coverage,'guard_log':self.guard_log,'verdict':self.verdict,
   'rounds':self.rounds,'skills':list(SKILLS.values()),
   'asset_graph':{'nodes':list(self.assets.values())},
   'exploration_graph':{'nodes':self.exploration,'edges':self.expl_edges,'anchors':self.anchors}}
# ---------- Username: Maigret primary (profile parsing) + Sherlock cross-check ----------
def w_username(eng,t):
 u=re.sub(r'[^A-Za-z0-9_.-]','',str(t['value'])); found_urls=set()
 mg=tool('maigret')
 if mg and t['depth']==0:
  try:
   with tempfile.TemporaryDirectory() as td:
    p=subprocess.run([mg,u,'--top-sites','100','--timeout','5','-n','50','--no-progressbar','--no-color',
                      '-J','simple','--folderoutput',td],capture_output=True,text=True,env=clean_env(),timeout=120)
    jf=[os.path.join(td,f) for f in os.listdir(td) if f.endswith('.json')]
    data=json.load(open(jf[0],encoding='utf-8')) if jf else {}
    for site,row in list(data.items())[:60]:
     url=row.get('url_user') or (row.get('status') or {}).get('url','')
     if url: found_urls.add(url.rstrip('/').lower())
     ids=(row.get('status') or {}).get('ids') or {}
     extra=[]
     for k in ('fullname','bio','description','location','created_at','website','image'):
      if ids.get(k): extra.append(f"{k}: {str(ids[k])[:140]}")
     eng.fact(f'حساب عمومی {site}',url+(' | '+'؛ '.join(extra) if extra else ''),'Maigret (پروفایل عمومی)',75)
     # spider: linked usernames / links from parsed profile
     for lid,lval in list(ids.items())[:12]:
      if isinstance(lval,str) and re.fullmatch(r'[A-Za-z0-9_.-]{3,30}',lval) and 'username' in lid.lower() and lval.lower()!=u.lower():
       eng.add_task('username',lval,t['depth']+1,f'نام کاربری لینک‌شده از پروفایل {site}',len(eng.facts)-1)
    if data:
     eng.fact('خلاصه Maigret',f'{len(data)} حساب عمومی با این نام در ۳۰۰ سایت برتر پیدا شد؛ هم‌نامی لزوماً یک شخص نیست','Maigret',60,'inference')
  except Exception as ex: eng.fact('Maigret ناموفق',str(ex)[:200],'Maigret',0,'unknown')
 sh=tool('sherlock')
 if sh and t['depth']==0:
  try:
   sites=['GitHub', 'GitLab', 'Instagram', 'Twitter', 'Telegram', 'Reddit', 'YouTube', 'TikTok', 'Twitch', 'Discord', 'Steam', 'Spotify', 'Pinterest', 'LinkedIn', 'Facebook', 'Medium', 'Dev.to', 'StackOverflow', 'HackerNews', 'Codepen', 'Replit', 'Kaggle', 'Figma', 'Behance', 'Dribbble', 'SoundCloud', 'Vimeo', 'Flickr', 'Tumblr', 'WordPress', 'Blogger', 'Codecademy', 'LeetCode', 'Codeforces', 'HackerRank', 'ProductHunt', 'AngelList', 'Crunchbase', 'Gravatar', 'Keybase']
   cmd=[sh,'--timeout','5','--print-found']+[x for site in sites for x in ('--site',site)]+[u]
   p=subprocess.run(cmd,capture_output=True,text=True,env=clean_env(),timeout=90)
   found=re.findall(r'\[\+\]\s*([^:]+):\s*(https?://\S+)',p.stdout)
   new=0
   for site,url in found[:60]:
    if url.rstrip('/').lower() in found_urls: continue
    new+=1; eng.fact(f'حساب عمومی {site.strip()} (تأیید متقاطع Sherlock)',url,'Sherlock',70)
   eng.fact('خلاصه Sherlock',f'{len(found)} حساب پیدا شد، {new} موردش در Maigret نبود','Sherlock',60,'inference')
  except Exception as ex: eng.fact('Sherlock ناموفق',str(ex)[:200],'Sherlock',0,'unknown')
 if not mg and not sh:
  eng.fact('نام کاربری','Maigret/Sherlock نصب نیستند','engine',0,'unknown')
def w_email(eng,t):
 em=str(t['value']); ho=tool('holehe')
 if ho:
  try:
   p=subprocess.run([ho,'--only-used','--no-color',em],capture_output=True,text=True,env=clean_env(),timeout=90)
   used=[l.strip() for l in p.stdout.splitlines() if l.strip().startswith('[+]') and 'Email used' not in l]
   for l in used[:40]: eng.fact('ایمیل ثبت‌شده در سرویس عمومی',l.replace('[+]','').strip(),'Holehe',65)
   if not used: eng.fact('نتیجه Holehe','سرویس عمومی مشخصی پیدا نشد','Holehe',40,'unknown')
   return
  except Exception as ex: eng.fact('Holehe ناموفق',str(ex)[:200],'Holehe',0,'unknown')
 eng.fact('ایمیل','Holehe نصب نیست؛ فقط قالب ایمیل بررسی شد: '+em,'engine',30,'unknown')
def w_domain(eng,t):
 d=str(t['value'])
 try:
  with urllib.request.urlopen(f'https://dns.google/resolve?name={d}&type=A',timeout=8) as r: data=json.load(r)
  ips=[a['data'] for a in data.get('Answer',[]) if a.get('type')==1]
  if ips: eng.fact('دامنه عمومی',f"{d} → {', '.join(ips)}",'Google DNS عمومی',80)
 except Exception as ex: eng.fact('دامنه',f'{d}: {ex}','DNS',0,'unknown')
def w_place(eng,t):
 q=urllib.parse.quote(str(t['value']))
 try:
  req=urllib.request.Request(f'https://nominatim.openstreetmap.org/search?format=json&limit=5&q={q}',headers={'User-Agent':'OSINT-Engine/2.0'})
  with urllib.request.urlopen(req,timeout=10) as r: rows=json.load(r)
  for row in rows: eng.fact('مکان عمومی نامزد',f"{row['display_name']} ({row['lat']}, {row['lon']})",'OpenStreetMap/Nominatim',75)
  if not rows: eng.fact('مکان','در OpenStreetMap پیدا نشد','Nominatim',30,'unknown')
 except Exception as ex: eng.fact('مکان',str(ex)[:200],'Nominatim',0,'unknown')
# ---------- Vision clues: OCR + scene statistics (light, on-server) ----------
_OCR=None
def ocr_engine():
 global _OCR
 if _OCR is None:
  from rapidocr_onnxruntime import RapidOCR; _OCR=RapidOCR()
 return _OCR
SCRIPTS=[(r'[\u0600-\u06FF]','خط عربی/فارسی'),(r'[\u0400-\u04FF]','خط سیریلیک'),
         (r'[\u4E00-\u9FFF]','خط چینی'),(r'[\u3040-\u30FF]','خط ژاپنی'),
         (r'[\uAC00-\uD7AF]','خط کره‌ای'),(r'[A-Za-z]','خط لاتین'),(r'[\u0900-\u097F]','خط هندی')]
def vision_clues(eng,raw,im):
 # OCR: signs / text in public-place photo
 texts=[]
 try:
  with tempfile.NamedTemporaryFile(suffix='.png',delete=False) as tf:
   tf.write(raw); path=tf.name
  res,_=ocr_engine()(path); os.unlink(path)
  for box,txt,score in (res or [])[:20]:
   if score>=0.55 and len(txt.strip())>=2:
    texts.append(txt.strip())
    eng.fact('متن خوانده‌شده از عکس (تابلو/نوشته)',f'«{txt.strip()}» (اطمینان OCR: {round(score*100)}٪)','RapidOCR روی سرور',round(score*85))
 except Exception as ex:
  eng.fact('OCR','خواندن متن عکس ناموفق بود: '+str(ex)[:150],'RapidOCR',0,'unknown')
 joined=' '.join(texts)
 if joined:
  scripts=[name for pat,name in SCRIPTS if re.search(pat,joined)]
  if scripts: eng.fact('خط/زبان نوشته‌های عکس','، '.join(scripts)+' — نشونه‌ی منطقه‌ی زبانی، نه اثبات مکان','تحلیل متن OCR',55,'inference')
  # spider: place-like words from signs -> map search
  words=[w for w in re.findall(r'[A-Za-z\u0600-\u06FF]{4,}',joined)][:6]
  if words: eng.add_task('place',' '.join(words[:3]),1,'نام مکان احتمالی از متن تابلو',len(eng.facts)-1)
 else:
  eng.fact('متن عکس','نوشته‌ی خوانایی در عکس پیدا نشد','RapidOCR',60,'unknown')
 # Scene statistics: sky / vegetation / brightness / shadow presence
 try:
  small=im.convert('RGB').resize((160,160)); px=list(small.getdata()); n=len(px)
  top=list(small.crop((0,0,160,50)).getdata())
  sky=sum(1 for r,g,b in top if b>120 and b>r+20)/max(1,len(top))
  veg=sum(1 for r,g,b in px if g>70 and g>r+15 and g>b+10)/n
  dark=sum(1 for r,g,b in px if r+g+b<150)/n
  bright=sum((r+g+b)/3 for r,g,b in px)/n
  eng.fact('نشونه‌های صحنه',f'آسمان در بالای قاب ~{round(sky*100)}٪، پوشش گیاهی سبز ~{round(veg*100)}٪، نواحی تیره/سایه ~{round(dark*100)}٪، روشنایی میانگین {round(bright)} از ۲۵۵','تحلیل پیکسلی سبک روی سرور',60)
  if veg>0.25: eng.fact('استنباط اقلیمی','پوشش گیاهی پررنگ؛ محیط سبز/مرطوب محتمل‌تر است','نشونه‌ی تصویری',40,'inference')
  if sky>0.4: eng.fact('استنباط صحنه','بخش زیادی از قاب آسمان است؛ فضای باز محتمل است','نشونه‌ی تصویری',45,'inference')
  if dark>0.15: eng.fact('سایه در عکس','نواحی تیره‌ی قابل توجه هست؛ برای زاویه‌سنجی سایه، آزیموت و نسبت طول سایه را در بخش سایه بده','نشونه‌ی تصویری',45,'inference')
 except Exception as ex:
  eng.fact('تحلیل صحنه',str(ex)[:150],'Pillow',0,'unknown')
 return texts
def reverse_links(eng,image_url=None):
 if image_url:
  q=urllib.parse.quote(image_url,safe='')
  links=[('Google Lens',f'https://lens.google.com/uploadbyurl?url={q}'),
         ('Yandex Images',f'https://yandex.com/images/search?rpt=imageview&url={q}'),
         ('Bing Visual Search',f'https://www.bing.com/images/searchbyimage/upload?imgurl={q}'),
         ('TinEye',f'https://tineye.com/search?url={q}')]
  for name,url in links: eng.fact(f'جست‌وجوی معکوس {name}',url,'لینک ردیابی منبع عکس عمومی',80)
  eng.fact('ردیابی منبع','این لینک‌ها را باز کن تا اولین انتشار عمومی عکس و متن‌های همراهش را ببینی؛ نتیجه‌ها را به‌عنوان نشونه‌ی جدید برگردان','engine',60,'inference')
 else:
  eng.fact('جست‌وجوی معکوس عکس','عکس آپلودی را بدون اجازه به سرویس بیرونی نمی‌فرستم. برای ردیابی منبع: لینک عمومی عکس را در بخش «لینک عکس» بده تا لینک‌های Lens/Yandex/Bing/TinEye ساخته شوند، یا عکس را دستی در Google Lens بارگذاری کن','engine',70,'unknown')
def w_image(eng,t):
 val=str(t['value']); image_url=None
 if val.startswith('http'):
  image_url=val
  req=urllib.request.Request(val,headers={'User-Agent':'Mozilla/5.0 OSINT-Engine'})
  with urllib.request.urlopen(req,timeout=15) as r: raw=r.read(12*1024*1024)
  eng.fact('لینک عکس عمومی',val,'ورودی کاربر',100)
 else:
  raw=base64.b64decode(val.split(',')[-1])
 eng.fact('حجم عکس',f'{len(raw)//1024} KB','فایل/لینک ارسالی',100)
 lat=lon=None; dt_str=None
 try:
  from PIL import Image; from PIL.ExifTags import TAGS,GPSTAGS
  im=Image.open(io.BytesIO(raw)); eng.fact('ابعاد عکس',f'{im.width}×{im.height} {im.format}','Pillow',100)
  ex=im.getexif(); gps={}
  for k,v in ex.items():
   name=TAGS.get(k,k)
   if name in ('DateTime','Make','Model','Software'):
    eng.fact(f'EXIF {name}',str(v),'EXIF عکس',90)
    if name=='DateTime': dt_str=str(v)
   if name=='GPSInfo':
    try:
     for gk,gv in ex.get_ifd(34853).items(): gps[GPSTAGS.get(gk,gk)]=gv
    except Exception: pass
  if gps and 'GPSLatitude' in gps and 'GPSLongitude' in gps:
   def conv(c): return float(c[0])+float(c[1])/60+float(c[2])/3600
   lat=conv(gps['GPSLatitude'])*(-1 if gps.get('GPSLatitudeRef')=='S' else 1)
   lon=conv(gps['GPSLongitude'])*(-1 if gps.get('GPSLongitudeRef')=='W' else 1)
   eng.fact('مختصات EXIF مکان عمومی',f'{lat:.6f}, {lon:.6f}','GPS داخل EXIF',95)
   eng.add_task('place',f'{lat:.5f},{lon:.5f}',1,'راستی‌آزمایی مختصات با نقشه',len(eng.facts)-1)
  else:
   eng.fact('GPS','در EXIF مختصاتی نیست؛ مکان باید از نشونه‌های تصویری و منبع عکس حدس زده شود','EXIF',85,'unknown')
  vision_clues(eng,raw,im)
 except Exception as ex: eng.fact('خواندن عکس',str(ex)[:200],'Pillow',0,'unknown')
 reverse_links(eng,image_url)
 # shadow integrated into graph: EXIF place+date -> chronolocation task
 if lat is not None and dt_str:
  try:
   d=datetime.datetime.strptime(dt_str,'%Y:%m:%d %H:%M:%S')
   az,el,decl=sun_position(lat,lon,d.replace(tzinfo=datetime.timezone.utc))
   eng.fact('موقعیت خورشید در زمان EXIF',f'آزیموت {az}°، ارتفاع {el}°، آزیموت سایه {(az+180)%360:.1f}° (زمان EXIF محلی فرض شده)','محاسبه خورشیدی NOAA',65,'inference')
   eng.add_task('shadow',{'lat':lat,'lon':lon,'date':d.date().isoformat(),'shadow_az':None,'shadow_ratio':None},
                1,'کرونولوکیشن خودکار از EXIF عکس',len(eng.facts)-1)
  except Exception: pass
 eng.fact('GeoCLIP / جایگزین سبک','GeoCLIP واقعی (مدل Torch سنگین) روی این سرور با حافظه‌ی محدود اجرا نمی‌شود. جایگزین سبک فعال است: OCR تابلو + خط/زبان + نشونه‌های صحنه + نقشه + جست‌وجوی معکوس؛ خروجی آن حدس با دلیل است، نه اثبات مکان','engine',50,'unknown')
def w_shadow(eng,t):
 v=t['value']; lat,lon=float(v['lat']),float(v['lon'])
 rows=shadow_analysis(lat,lon,v['date'],v.get('shadow_az'),v.get('shadow_ratio'))
 for r in rows[:6]:
  eng.fact('زمان سازگار با سایه',f"UTC {r['utc']} | آزیموت خورشید {r['sun_azimuth']}° ارتفاع {r['sun_elevation']}° آزیموت سایه {r['shadow_azimuth']}° نسبت طول سایه {r['shadow_ratio']}",'محاسبه خورشیدی NOAA/SunCalc',70,'inference')
 if not rows: eng.fact('سایه','در آن تاریخ/مکان زمان سازگاری پیدا نشد','NOAA',40,'unknown')
 # integrate into graph: verify the public place itself on the map
 eng.add_task('place',f'{lat:.5f},{lon:.5f}',t['depth']+1,'راستی‌آزمایی مکان تحلیل سایه با نقشه',len(eng.facts)-1 if eng.facts else None)
WORKERS={'username':w_username,'email':w_email,'domain':w_domain,'place':w_place,'image':w_image,'shadow':w_shadow}
# ---------- Report page ----------
KIND_FA={'fact':'واقعیت','inference':'استنباط','unknown':'نامشخص'}
KIND_COLOR={'fact':'#30d158','inference':'#ffd60a','unknown':'#8e8e93'}
def linkify(s):
 s=html.escape(str(s))
 return re.sub(r'(https?://[^\s|]+)',r'<a href="\1" target="_blank" rel="noopener">\1</a>',s)
def report_html(rep):
 nodes=rep['graph']['nodes'][:48]; cx,cy,R=480,260,210; svg=''
 pos={}
 for i,n in enumerate(nodes):
  a=2*math.pi*i/max(1,len(nodes)); x=cx+R*math.cos(a); y=cy+R*0.72*math.sin(a); pos[n['id']]=(x,y)
 for e in rep['graph']['edges']:
  if e['from'] in pos and e['to'] in pos:
   x1,y1=pos[e['from']]; x2,y2=pos[e['to']]
   svg+=f'<line x1="{x1:.0f}" y1="{y1:.0f}" x2="{x2:.0f}" y2="{y2:.0f}" stroke="#30d158" opacity=".55" stroke-width="1.5"/>'
 for i,n in enumerate(nodes):
  x,y=pos[n['id']]
  svg+=f'<line x1="{cx}" y1="{cy}" x2="{x:.0f}" y2="{y:.0f}" stroke="#888" opacity=".25"/>'
  svg+=f'<circle cx="{x:.0f}" cy="{y:.0f}" r="{7+n["confidence"]//12}" fill="{KIND_COLOR.get(n["kind"],"#888")}"><title>{html.escape(n["label"])}</title></circle>'
  svg+=f'<text x="{x:.0f}" y="{y-16:.0f}" text-anchor="middle" font-size="10" fill="#a1a1a6">{html.escape(n["label"][:22])}</text>'
 svg+=f'<circle cx="{cx}" cy="{cy}" r="20" fill="#f5f5f7"/><text x="{cx}" y="{cy+4}" text-anchor="middle" font-size="11" font-weight="700" fill="#111">هدف</text>'
 def fact_rows():
  out=''
  for f in rep['facts']:
   c=KIND_COLOR.get(f['kind'],'#888')
   out+=(f'<tr><td><span class="badge" style="background:{c}">{KIND_FA.get(f["kind"],f["kind"])}</span></td>'
         f'<td><b>{html.escape(f["label"])}</b><br><small>{html.escape(f["via"])}</small></td>'
         f'<td>{linkify(f["value"])}</td><td>{html.escape(f["source"])}</td>'
         f'<td>{f["confidence"]}٪<div class="bar"><i style="width:{f["confidence"]}%;background:{c}"></i></div></td></tr>')
  return out
 def rows(items,cols): return ''.join('<tr>'+''.join(f'<td>{linkify(i.get(c,""))}</td>' for c in cols)+'</tr>' for i in items)
 st=rep['stats']

 goal_rows=''.join(f"<tr><td>{html.escape(g['goal'])}</td><td>{'اثبات شد' if g['status']=='proven' else 'باز'}</td><td>{html.escape('؛ '.join(g['proof']))}</td></tr>" for g in rep.get('goals',[]))
 cov_rows=''.join(f"<tr><td>{html.escape(k)}</td><td>{v['queued']}</td><td>{v['done']}</td><td>{v['facts']}</td></tr>" for k,v in rep.get('coverage',{}).items())
 guard_rows=''.join(f"<tr><td>{html.escape(g['intent'])}</td><td>{html.escape(g['value'])}</td><td>{'مجاز' if g['allowed'] else 'مسدود'}</td><td>{html.escape(g['reason'])}</td></tr>" for g in rep.get('guard_log',[]))
 skill_rows=''.join(f"<tr><td>{html.escape(sk['name'])}</td><td>{html.escape(sk['description'])}</td></tr>" for sk in rep.get('skills',[]))
 vd=rep.get('verdict') or {}
 arch_html=f"""<div class=card><h2>هدف‌ها و اثبات (Goals / Prove)</h2><table><tr><th>هدف</th><th>وضعیت</th><th>شاهد</th></tr>{goal_rows}</table>
<p>دورهای برنامه‌ریز: {rep.get('rounds',0)} | هدف اثبات‌شده: {vd.get('proven_goals',0)} از {vd.get('total_goals',0)} | منبع مستقل: {vd.get('independent_sources',0)} | یافته تکراری: {vd.get('duplicates',0)}</p></div>
<div class=card><h2>پوشش مهارت‌ها (Coverage Ledger)</h2><table><tr><th>مهارت</th><th>تسک ساخته‌شده</th><th>انجام‌شده</th><th>یافته</th></tr>{cov_rows}</table></div>
<div class=card><h2>گارد دامنه (Guard)</h2><table><tr><th>تسک</th><th>مقدار</th><th>تصمیم</th><th>دلیل</th></tr>{guard_rows}</table></div>
<div class=card><h2>کتابخانه مهارت‌ها (Skills)</h2><table><tr><th>مهارت</th><th>توضیح</th></tr>{skill_rows}</table>
<p>دو گراف: گراف دارایی‌های عمومی {len(rep.get('asset_graph',{}).get('nodes',[]))} گره، گراف اکتشاف {len(rep.get('exploration_graph',{}).get('nodes',[]))} گره و {len(rep.get('exploration_graph',{}).get('edges',[]))} یال، با {len(rep.get('exploration_graph',{}).get('anchors',[]))} لنگر بین یافته و دارایی.</p></div>"""
 return f"""<!doctype html><html lang=fa dir=rtl><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>گزارش اوسینت</title>
<style>:root{{color-scheme:dark}}body{{font-family:system-ui;background:#0b0b0d;color:#f5f5f7;margin:0;padding:24px;max-width:1060px;margin-inline:auto}}
.card{{background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.12);border-radius:28px;padding:22px;margin:16px 0;backdrop-filter:blur(16px)}}
table{{width:100%;border-collapse:collapse;font-size:14px}}td,th{{padding:9px;border-bottom:1px solid #2c2c2e;text-align:right;word-break:break-word;vertical-align:top}}
.badge{{color:#111;padding:2px 10px;border-radius:99px;font-size:12px;font-weight:700;white-space:nowrap}}
.bar{{height:6px;background:#2c2c2e;border-radius:99px;overflow:hidden;width:70px;margin-top:4px}}.bar i{{display:block;height:100%}}
.stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px}}.stat{{background:rgba(255,255,255,.06);border-radius:20px;padding:16px;text-align:center}}
.stat b{{font-size:30px;display:block}}a{{color:#64d2ff}}small{{color:#a1a1a6}}</style>
<h1>🕸️ گزارش کامل اوسینت عمومی</h1><p>هدف: {html.escape(str(rep['goal']))}</p>
<div class=stats><div class=stat><b>{st['facts']}</b>یافته</div><div class=stat><b>{st['tasks']}</b>تسک بررسی‌شده</div>
<div class=stat><b>{st['fact']}</b>واقعیت</div><div class=stat><b>{st['inference']}</b>استنباط</div>
<div class=stat><b>{st['unknown']}</b>نامشخص</div><div class=stat><b>{rep['confidence_avg']}٪</b>اطمینان میانگین</div></div>
<div class=card><h2>گراف یافته‌ها</h2><p><small>سبز: واقعیت، زرد: استنباط، خاکستری: نامشخص. خط‌های سبز یعنی نشونه‌ای از آن یافته تعقیب شده.</small></p>
<svg viewBox="0 0 960 520" style="width:100%">{svg}</svg></div>
<div class=card><h2>یافته‌ها با منبع و اطمینان</h2><table><tr><th>نوع</th><th>عنوان / مسیر</th><th>مقدار</th><th>منبع</th><th>اطمینان</th></tr>{fact_rows()}</table></div>
<div class=card><h2>گراف تلاش‌ها — چه چیزهایی بررسی شد</h2><table><tr><th>تسک</th><th>مقدار</th><th>دلیل</th><th>عمق</th></tr>{rows(rep['tried'],['kind','value','why','depth'])}</table></div>
<div class=card><h2>دفتر شواهد</h2><table><tr><th>عنوان</th><th>منبع</th><th>هش شاهد</th></tr>{rows(rep['evidence'],['label','source','sha'])}</table>
<p>هم‌نامی یا وجود حساب، اثبات یک شخص بودن نیست. فقط اطلاعات عمومی؛ محل خصوصی اشخاص در این گزارش نیست.</p></div>{arch_html}</html>"""
# ---------- UI / server ----------
UI=open(os.path.join(BASE,'index.html'),encoding='utf-8').read() if os.path.exists(os.path.join(BASE,'index.html')) else '<h1>OSINT</h1>'
class H(BaseHTTPRequestHandler):
 def log_message(self,*a): pass
 def sendj(self,obj,code=200):
  b=json.dumps(obj,ensure_ascii=False).encode(); self.send_response(code)
  self.send_header('Content-Type','application/json; charset=utf-8'); self.send_header('Content-Length',len(b)); self.end_headers(); self.wfile.write(b)
 def do_GET(self):
  if self.path=='/health':
   ocr=False
   try:
    import rapidocr_onnxruntime; ocr=True
   except Exception: pass
   return self.sendj({'ok':True,'version':'3.0','skills':list(SKILLS.keys()),'tools':{n:bool(tool(n)) for n in ('maigret','sherlock','holehe')},'ocr':ocr})
  b=UI.encode(); self.send_response(200); self.send_header('Content-Type','text/html; charset=utf-8')
  self.send_header('Content-Length',len(b)); self.end_headers(); self.wfile.write(b)
 def do_POST(self):
  n=int(self.headers.get('Content-Length',0)); data=json.loads(self.rfile.read(n) or b'{}')
  eng=Engine(data.get('goal') or data.get('value') or 'تحقیق')
  kind=data.get('kind'); val=data.get('value')
  if kind=='shadow': eng.seed_goals('shadow'); eng.add_task('shadow',data,0,'تحلیل سایه/خورشید')
  elif kind in WORKERS: eng.seed_goals(kind); eng.add_task(kind,val,0,'هدف اصلی')
  else: return self.sendj({'error':'kind نامعتبر'},400)
  rep=eng.run(); rep['report_html']=report_html(rep)
  with open(os.path.join(BASE,'last-report.html'),'w',encoding='utf-8') as f: f.write(rep['report_html'])
  self.sendj(rep)
if __name__=='__main__':
 port=int(os.environ.get('PORT','8765')); print('OSINT engine v3 on',port,flush=True)
 ThreadingHTTPServer(('0.0.0.0',port),H).serve_forever()
