"""teile.py            -> schreibt i18n/quelle/teilNN.json (90 Einträge je Datei) für alle in lang/<code> fehlenden Schlüssel
   teile.py pruefe xx  -> prüft i18n/<xx>/teilNN.json
   teile.py bau xx     -> prüft und schreibt hive/web/lang/xx.json (vorhandene Einträge bleiben)"""
import json,sys,re,os,glob
SC=os.path.dirname(os.path.abspath(__file__)); WEB="C:/claude/hivornet/hive/web/lang"
FORM={"en":["one","other"],"hi":["one","other"],"es":["one","other"],"fr":["one","other"],"zh":["other"],"ar":["zero","one","two","few","many","other"]}
META={"en":("English","ltr","en-GB"),"zh":("简体中文","ltr","zh-CN"),"hi":("हिन्दी","ltr","hi-IN"),"es":("Español","ltr","es-ES"),"ar":("العربية","rtl","ar-u-nu-latn"),"fr":("Français","ltr","fr-FR")}
q=json.load(open(SC+"/../quelle.json",encoding="utf-8"))
ph=lambda s:sorted(set(re.findall(r"\{\d+\}",s)))
code=lambda s:sorted(re.findall(r"`[^`]+`|https?://[\w./-]+|HIVE_\w+|CVE-\d+-\d+|sudo [\w ./-]+\.sh",s))
def laden(xx):
    p=f"{WEB}/{xx}.json"
    return json.load(open(p,encoding="utf-8")) if os.path.exists(p) else {"meta":{},"ui":{},"plural":{},"server":{}}
if len(sys.argv)<2:
    k=laden("en"); out=[]
    for art in("ui","server","plural"):
        for e in q[art]:
            if e["key"] in k[art]: continue
            out.append((art[0]+str(len(out)+1),art,e))
    d=SC+"/quelle"; os.makedirs(d,exist_ok=True)
    for f in glob.glob(d+"/*.json"): os.remove(f)
    json.dump([[i,a,e["key"]] for i,a,e in out],open(d+"/index.json","w",encoding="utf-8"),ensure_ascii=False)
    n=90
    for t in range(0,len(out),n):
        with open(f"{d}/teil{t//n+1:02}.json","w",encoding="utf-8",newline="\n") as fh:
            z=[]
            for i,a,e in out[t:t+n]:
                w=e["key"]
                if len(w)<16 and a!="plural": z.append(json.dumps(i)+": "+json.dumps([w,"Kontext: "+e["wo"][0].split(":")[0]+" "+e["zeile"][:110]],ensure_ascii=False))
                else: z.append(json.dumps(i)+": "+json.dumps(w,ensure_ascii=False))
            fh.write("{\n"+",\n".join(z)+"\n}\n")
    print(len(out),"Einträge,",(len(out)+n-1)//n,"Teile"); sys.exit()
xx=sys.argv[2]; idx=json.load(open(SC+"/quelle/index.json",encoding="utf-8")); got={}; feh=[]
for f in sorted(glob.glob(f"{SC}/{xx}/teil*.json")):
    try: got.update(json.load(open(f,encoding="utf-8")))
    except Exception as e: feh.append(f"{os.path.basename(f)}: kein gültiges JSON: {e}")
k=laden(xx); m=META[xx]; k["meta"]={"name":m[0],"dir":m[1],"locale":m[2]}
fehlt=[]
for n,(i,a,key) in enumerate(idx):
    v=got.get(i)
    if v is None: fehlt.append((i,n//90+1)); continue
    if a=="plural":
        if not isinstance(v,dict) or sorted(v)!=sorted(FORM[xx]): feh.append(f"{i}: Pluralformen {FORM[xx]} nötig, da {v}"); continue
    elif not isinstance(v,str) or not v.strip(): feh.append(f"{i}: Text fehlt"); continue
    else:
        if ph(v)!=ph(key): feh.append(f"{i}: Platzhalter {ph(key)} statt {ph(v)}: {key[:60]}")
        if code(v)!=code(key): feh.append(f"{i}: Technisches verändert {code(key)} -> {code(v)}")
        if v==key and len(key)>25 and re.search(r"\b(der|die|das|und|nicht|ist|wird)\b",key): feh.append(f"{i}: unübersetzt: {key[:60]}")
        if xx!="en" and len(re.findall(r"[a-zäöüß]{4,}",key))>5 and xx in("zh","ar","hi") and not re.search(r"[^\x00-\u024f\u2000-\u20ff]",v): feh.append(f"{i}: falsche Schrift")
    k[a][key]=v
print(f"{xx}: {len(got)} von {len(idx)} übersetzt, {len(feh)} Fehler; fehlende Teile: {sorted({t for _,t in fehlt})}")
for f in feh[:40]: print(" ",f)
if sys.argv[1]=="bau" and not feh and not fehlt:
    os.makedirs(WEB,exist_ok=True)
    for a in("ui","plural","server"):
        jetzt={e["key"] for e in q[a]}; k[a]={x:y for x,y in k[a].items() if x in jetzt}
    json.dump(k,open(f"{WEB}/{xx}.json","w",encoding="utf-8",newline="\n"),ensure_ascii=False,indent=1); print("geschrieben")
